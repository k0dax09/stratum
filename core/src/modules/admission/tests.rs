use super::*;
use crate::module_bundle::{self, Release, SignedRelease};
use crate::publisher_trust::TrustStore;
use ring::signature::{Ed25519KeyPair, KeyPair};

#[test]
fn publication_failure_after_rename_is_uncertain_and_never_overwrites() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("catalog");
    fs::create_dir(&root).unwrap();
    let id = root.join("probe");
    let destination = id.join("1.0.0");
    let stage = temp.path().join("stage/probe");
    let version = stage.join("1.0.0");
    fs::create_dir_all(&version).unwrap();
    fs::write(version.join("module"), b"first").unwrap();
    let failure = publish_staged(&root, &id, &destination, &stage, &version, |_| {
        Err("simulated fsync failure after rename")
    })
    .unwrap_err();
    assert_eq!(failure.kind, AdmissionFailureKind::Uncertain);
    assert_eq!(fs::read(destination.join("module")).unwrap(), b"first");
    assert!(failure.local_message().contains("outcome uncertain"));
    let second = stage.join("2.0.0");
    let destination2 = id.join("2.0.0");
    fs::create_dir_all(&second).unwrap();
    fs::write(second.join("module"), b"second version").unwrap();
    let failure = publish_staged(&root, &id, &destination2, &stage, &second, |path| {
        assert_eq!(path, id);
        Err("simulated ID directory sync failure")
    })
    .unwrap_err();
    assert_eq!(failure.kind, AdmissionFailureKind::Uncertain);
    assert_eq!(
        fs::read(destination2.join("module")).unwrap(),
        b"second version"
    );

    // An exact destination conflict must never replace the visible release.
    fs::create_dir_all(&version).unwrap();
    fs::write(version.join("module"), b"second").unwrap();
    let failure = publish_staged(&root, &id, &destination, &stage, &version, sync_dir).unwrap_err();
    assert_eq!(failure.kind, AdmissionFailureKind::Conflict);
    assert_eq!(fs::read(destination.join("module")).unwrap(), b"first");
    assert_eq!(fs::read(version.join("module")).unwrap(), b"second");
}

#[test]
fn catalog_lock_classifies_missing_storage_separately_from_busy() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("catalog");
    assert_eq!(
        lock_catalog_classified(&root).unwrap_err().kind,
        AdmissionFailureKind::Unavailable
    );
    fs::create_dir(&root).unwrap();
    let guard = lock_catalog_classified(&root).unwrap();
    assert_eq!(
        lock_catalog_classified(&root).unwrap_err().kind,
        AdmissionFailureKind::Conflict
    );
    drop(guard);
    assert!(lock_catalog_classified(&root).is_ok());
}
#[test]
fn dropped_catalog_guard_releases_lock_even_if_descriptor_is_inherited() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("catalog");
    fs::create_dir(&root).unwrap();
    let guard = lock_catalog_classified(&root).unwrap();
    // Model a concurrent fork retaining the open-file description until exec.
    let inherited = guard.0.try_clone().unwrap();
    assert!(lock_catalog_classified(&root).is_err());
    drop(guard);
    let next = lock_catalog_classified(&root).unwrap();
    drop(inherited);
    assert!(lock_catalog_classified(&root).is_err());
    drop(next);
    assert!(lock_catalog_classified(&root).is_ok());
}

use std::{
    fs,
    path::{Path, PathBuf},
};

fn source(parent: &Path, key: &Ed25519KeyPair, version: &str) -> PathBuf {
    source_bytes(parent, key, version, b"print('hello')\n")
}
fn source_bytes(parent: &Path, key: &Ed25519KeyPair, version: &str, bytes: &[u8]) -> PathBuf {
    let path = parent.join("probe").join(version);
    fs::create_dir_all(&path).unwrap();
    let release = Release {
        id: "probe".into(),
        version: version.into(),
        protocol: 1,
        schema: "ping".into(),
        platform: "linux-x86_64-python3".into(),
        publisher: "lab".into(),
        author: "Lab".into(),
        license: "Apache-2.0".into(),
        permissions: vec![],
        size: bytes.len() as u64,
        sha256: ring::digest::digest(&ring::digest::SHA256, bytes)
            .as_ref()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect(),
    };
    let signature = key.sign(&module_bundle::signing_bytes(&release));
    let signed = SignedRelease {
        release,
        signature: signature
            .as_ref()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect(),
    };
    fs::write(
        path.join("release.json"),
        serde_json::to_vec(&signed).unwrap(),
    )
    .unwrap();
    fs::write(path.join("module"), bytes).unwrap();
    path
}
#[test]
fn plan_apply_replay_and_reject_unknown_publisher() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("catalog");
    fs::create_dir(&root).unwrap();
    let key = Ed25519KeyPair::from_seed_unchecked(&[9; 32]).unwrap();
    let trust =
        TrustStore::single("lab".into(), key.public_key().as_ref().try_into().unwrap()).unwrap();
    let staging = temp.path().join("staging");
    let release = source(&staging, &key, "1.0.0");
    assert_eq!(
        admit(&root, trust.clone(), &release, false).unwrap().status,
        "planned"
    );
    assert!(!root.join("probe").exists());
    assert_eq!(
        admit(&root, trust.clone(), &release, true).unwrap().status,
        "imported"
    );
    assert_eq!(
        admit(&root, trust.clone(), &release, true).unwrap().status,
        "already_present"
    );
    let catalog = crate::module_catalog::Catalog::open_with_trust(&root, trust.clone()).unwrap();
    assert_eq!(catalog.list().len(), 1);
    let second = source(&staging, &key, "1.0.1");
    assert_eq!(
        admit(&root, trust.clone(), &second, true).unwrap().status,
        "imported"
    );
    assert_eq!(
        crate::module_catalog::Catalog::open_with_trust(&root, trust.clone())
            .unwrap()
            .list()
            .len(),
        2
    );
    let alien = Ed25519KeyPair::from_seed_unchecked(&[10; 32]).unwrap();
    let wrong = source(&staging, &alien, "2.0.0");
    assert!(admit(&root, trust.clone(), &wrong, true).is_err());
    assert!(!root.join("probe/2.0.0").exists());
    let conflicting = source_bytes(
        &temp.path().join("other"),
        &key,
        "1.0.0",
        b"print('different')\n",
    );
    assert!(admit(&root, trust.clone(), &conflicting, true).is_err());
    let original = fs::read(root.join("probe/1.0.0/module")).unwrap();
    assert_eq!(original, b"print('hello')\n");
    let locked = lock_catalog(&root).unwrap();
    assert!(admit(&root, trust.clone(), &second, true).is_err());
    drop(locked);
    assert_eq!(
        admit(&root, trust.clone(), &second, true).unwrap().status,
        "already_present"
    );
    fs::write(release.join("module"), b"tampered").unwrap();
    assert!(admit(&root, trust, &release, false).is_err());
}
#[test]
fn admission_receipt_is_published_with_release_and_survives_replay() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("catalog");
    fs::create_dir(&root).unwrap();
    let key = Ed25519KeyPair::from_seed_unchecked(&[17; 32]).unwrap();
    let trust =
        TrustStore::single("lab".into(), key.public_key().as_ref().try_into().unwrap()).unwrap();
    let staged = source(&temp.path().join("staging"), &key, "1.0.0");
    let receipt_path = root.join("probe/1.0.0/admission.json");
    admit(&root, trust.clone(), &staged, false).unwrap();
    assert!(!receipt_path.exists());
    let imported = admit(&root, trust.clone(), &staged, true).unwrap();
    let receipt =
        fs::read(&receipt_path).expect("receipt must be atomically published with the release");
    let value: serde_json::Value = serde_json::from_slice(&receipt).unwrap();
    assert_eq!(value["id"], "probe");
    assert_eq!(value["version"], "1.0.0");
    assert_eq!(value["publisher"], "lab");
    assert_eq!(value["sha256"], imported.sha256);
    assert_eq!(value["source"], "local_cli");
    assert!(value["admitted_at"].as_u64().unwrap() > 0);
    assert_eq!(
        admit(&root, trust.clone(), &staged, true).unwrap().status,
        "already_present"
    );
    assert_eq!(fs::read(&receipt_path).unwrap(), receipt);
    assert!(Catalog::open_with_trust(&root, trust.clone()).is_ok());
    let mut bad = value;
    bad["sha256"] = serde_json::json!("0".repeat(64));
    fs::write(&receipt_path, serde_json::to_vec(&bad).unwrap()).unwrap();
    assert!(Catalog::open_with_trust(&root, trust).is_err());
}

#[test]
fn publisher_cannot_supply_receipt_and_legacy_release_has_no_invented_history() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("catalog");
    fs::create_dir(&root).unwrap();
    let key = Ed25519KeyPair::from_seed_unchecked(&[18; 32]).unwrap();
    let trust =
        TrustStore::single("lab".into(), key.public_key().as_ref().try_into().unwrap()).unwrap();
    let staged = source(&temp.path().join("staging"), &key, "1.0.0");
    fs::write(staged.join("admission.json"), b"{}").unwrap();
    assert!(admit(&root, trust.clone(), &staged, true).is_err());
    assert!(!root.join("probe").exists());
    fs::remove_file(staged.join("admission.json")).unwrap();
    let legacy = root.join("probe/1.0.0");
    fs::create_dir_all(&legacy).unwrap();
    for name in ["release.json", "module"] {
        fs::copy(staged.join(name), legacy.join(name)).unwrap();
    }
    let before = Catalog::open_with_trust(&root, trust.clone()).unwrap();
    assert_eq!(before.list().len(), 1);
    assert!(before.admissions().is_empty());
    assert_eq!(
        admit(&root, trust.clone(), &staged, true).unwrap().status,
        "already_present"
    );
    assert!(!legacy.join("admission.json").exists());
    assert!(Catalog::open_with_trust(&root, trust)
        .unwrap()
        .admissions()
        .is_empty());
}

#[test]
fn candidate_trust_plan_reports_impact_without_changing_catalog() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("catalog");
    fs::create_dir(&root).unwrap();
    let key = Ed25519KeyPair::from_seed_unchecked(&[19; 32]).unwrap();
    let rotated = Ed25519KeyPair::from_seed_unchecked(&[20; 32]).unwrap();
    let current =
        TrustStore::single("lab".into(), key.public_key().as_ref().try_into().unwrap()).unwrap();
    let staged = source(&temp.path().join("staging"), &key, "1.0.0");
    let admitted = admit(&root, current.clone(), &staged, true).unwrap();
    let path = root.join("probe/1.0.0/admission.json");
    let original = fs::read(&path).unwrap();
    let compatible = serde_json::to_value(
        crate::modules::trust_plan::plan(&root, current.clone(), current.clone()).unwrap(),
    )
    .unwrap();
    assert_eq!(compatible["status"], "compatible");
    assert_eq!(compatible["affected"], 0);
    assert_eq!(compatible["catalog_verification_compatible"], true);
    assert_eq!(compatible["unverifiable"], 0);
    assert_eq!(compatible["items"][0]["verification_status"], "verified");
    let replacement = TrustStore::single(
        "lab".into(),
        rotated.public_key().as_ref().try_into().unwrap(),
    )
    .unwrap();
    let blocked = serde_json::to_value(
        crate::modules::trust_plan::plan(&root, current.clone(), replacement).unwrap(),
    )
    .unwrap();
    assert_eq!(blocked["status"], "blocked");
    assert_eq!(blocked["affected"], 1);
    assert_eq!(blocked["catalog_verification_compatible"], false);
    assert_eq!(blocked["unverifiable"], 1);
    assert_eq!(blocked["items"][0]["verification_status"], "unverifiable");
    assert_eq!(
        blocked["items"][0]["verification_reason"],
        "candidate_key_rejects_signature"
    );
    assert_eq!(blocked["items"][0]["id"], "probe");
    assert_eq!(blocked["items"][0]["sha256"], admitted.sha256);
    assert_eq!(
        blocked["items"][0]["reason"],
        "candidate_key_rejects_signature"
    );
    let other = TrustStore::single(
        "other".into(),
        key.public_key().as_ref().try_into().unwrap(),
    )
    .unwrap();
    let revoked = serde_json::to_value(
        crate::modules::trust_plan::plan(&root, current.clone(), other).unwrap(),
    )
    .unwrap();
    assert_eq!(
        revoked["items"][0]["reason"],
        "candidate_publisher_not_trusted"
    );
    let public = key
        .public_key()
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let unrelated = TrustStore::parse(
        serde_json::to_vec(&serde_json::json!({
            "publishers":[{"id":"lab","public_key":public,"ids":["other-probe"]}]
        }))
        .unwrap()
        .as_slice(),
    )
    .unwrap();
    let removed_id = serde_json::to_value(
        crate::modules::trust_plan::plan(&root, current.clone(), unrelated).unwrap(),
    )
    .unwrap();
    assert_eq!(
        removed_id["items"][0]["reason"],
        "candidate_publisher_not_trusted"
    );
    let encoded = serde_json::to_string(&removed_id).unwrap();
    assert!(!encoded.contains("public_key"));
    assert!(!encoded.contains(&public));
    assert_eq!(fs::read(&path).unwrap(), original);
    assert_eq!(
        fs::read(root.join("probe/1.0.0/module")).unwrap(),
        b"print('hello')\n"
    );
    fs::write(root.join("probe/1.0.0/module"), b"tampered").unwrap();
    assert!(crate::modules::trust_plan::plan(&root, current.clone(), current).is_err());
}

#[test]
fn explicit_revocation_keeps_catalog_readable_and_denies_active_use() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("catalog");
    fs::create_dir(&root).unwrap();
    let key = Ed25519KeyPair::from_seed_unchecked(&[21; 32]).unwrap();
    let public = key
        .public_key()
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let current =
        TrustStore::single("lab".into(), key.public_key().as_ref().try_into().unwrap()).unwrap();
    let staged = source(&temp.path().join("staging"), &key, "1.0.0");
    admit(&root, current.clone(), &staged, true).unwrap();
    let mut signed: SignedRelease =
        serde_json::from_slice(&fs::read(staged.join("release.json")).unwrap()).unwrap();
    let revoked_release = signed.clone();
    signed.release.id = "other-probe".into();
    signed.signature = key
        .sign(&module_bundle::signing_bytes(&signed.release))
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let other = temp.path().join("staging/other-probe/1.0.0");
    fs::create_dir_all(&other).unwrap();
    fs::copy(staged.join("module"), other.join("module")).unwrap();
    fs::write(
        other.join("release.json"),
        serde_json::to_vec(&signed).unwrap(),
    )
    .unwrap();
    admit(&root, current, &other, true).unwrap();
    let policy = serde_json::json!({"publishers":[{"id":"lab","public_key":public,"ids":["probe","other-probe"]}],"revoked_module_ids":["probe"]});
    let candidate = TrustStore::parse(&serde_json::to_vec(&policy).unwrap()).unwrap();
    let catalog = Catalog::open_with_trust(&root, candidate.clone())
        .expect("one revoked id must not break entire catalog");
    assert_eq!(
        catalog
            .list()
            .iter()
            .map(|m| m.id.as_str())
            .collect::<Vec<_>>(),
        ["other-probe"]
    );
    assert_eq!(
        catalog
            .revoked()
            .iter()
            .map(|m| m.id.as_str())
            .collect::<Vec<_>>(),
        ["probe"]
    );
    assert_eq!(catalog.admissions().len(), 2);
    assert!(catalog.get("probe", "1.0.0").is_none());
    assert!(catalog.artifact(&revoked_release).is_err());
    assert!(catalog.artifact(&signed).is_ok());
    assert!(admit(&root, candidate.clone(), &staged, true).is_err());
    let all_revoked = TrustStore::parse(
        &serde_json::to_vec(&serde_json::json!({
            "publishers":[{"id":"lab","public_key":public,"ids":["probe","other-probe"]}],
            "revoked_module_publishers":["lab"]
        }))
        .unwrap(),
    )
    .unwrap();
    let view = Catalog::open_with_trust(&root, all_revoked.clone()).unwrap();
    assert!(view.list().is_empty());
    assert_eq!(view.revoked().len(), 2);
    let plan = serde_json::to_value(
        crate::modules::trust_plan::plan(&root, candidate.clone(), all_revoked).unwrap(),
    )
    .unwrap();
    assert_eq!(plan["affected"], 2);
    assert_eq!(plan["catalog_verification_compatible"], true);
    assert_eq!(plan["unverifiable"], 0);
    assert!(plan["items"]
        .as_array()
        .unwrap()
        .iter()
        .all(|r| r["verification_status"] == "verified" && r["verification_reason"].is_null()));
    assert!(plan["items"]
        .as_array()
        .unwrap()
        .iter()
        .all(|r| r["reason"] == "candidate_explicitly_revoked"));
    let unverified_revocation = TrustStore::parse(
        &serde_json::to_vec(&serde_json::json!({
            "publishers":[{"id":"lab","public_key":"ac".repeat(32),"ids":["probe","other-probe"]}],
            "revoked_module_publishers":["lab"]
        }))
        .unwrap(),
    )
    .unwrap();
    let invalid = serde_json::to_value(
        crate::modules::trust_plan::plan(&root, candidate, unverified_revocation).unwrap(),
    )
    .unwrap();
    assert_eq!(invalid["affected"], 2);
    assert_eq!(invalid["catalog_verification_compatible"], false);
    assert_eq!(invalid["unverifiable"], 2);
    assert!(invalid["items"]
        .as_array()
        .unwrap()
        .iter()
        .all(|r| r["reason"] == "candidate_explicitly_revoked"
            && r["verification_reason"] == "candidate_key_rejects_signature"));
}

#[test]
fn rotation_accepts_only_exact_historical_pin_and_current_key_for_new_admission() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("catalog");
    fs::create_dir(&root).unwrap();
    let old_key = Ed25519KeyPair::from_seed_unchecked(&[23; 32]).unwrap();
    let new_key = Ed25519KeyPair::from_seed_unchecked(&[24; 32]).unwrap();
    let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let old = source(&tmp.path().join("old"), &old_key, "1.0.0");
    let old_signed: SignedRelease =
        serde_json::from_slice(&fs::read(old.join("release.json")).unwrap()).unwrap();
    let original = TrustStore::single(
        "lab".into(),
        old_key.public_key().as_ref().try_into().unwrap(),
    )
    .unwrap();
    admit(&root, original, &old, true).unwrap();
    let pin = module_bundle::signed_fingerprint(&old_signed).unwrap();
    let candidate=TrustStore::parse(&serde_json::to_vec(&serde_json::json!({
            "publishers":[{"id":"lab","public_key":hex(new_key.public_key().as_ref()),"ids":["probe"]}],
            "retired_module_keys":[{"publisher":"lab","public_key":hex(old_key.public_key().as_ref()),
                "pins":[{"id":"probe","version":"1.0.0","signed_sha256":pin}]}]
        })).unwrap()).unwrap();
    let catalog = Catalog::open_with_trust(&root, candidate.clone())
        .expect("retained exact old release must remain verifiable");
    assert!(catalog.artifact(&old_signed).is_ok());
    assert_eq!(
        admit(&root, candidate.clone(), &old, true).unwrap().status,
        "already_present"
    );
    let new = source(&tmp.path().join("new"), &new_key, "2.0.0");
    assert_eq!(
        admit(&root, candidate.clone(), &new, true).unwrap().status,
        "imported"
    );
    let unpinned = source(&tmp.path().join("forged"), &old_key, "1.0.1");
    assert!(admit(&root, candidate.clone(), &unpinned, true).is_err());
    let mut altered = old_signed.clone();
    altered.release.author = "Changed metadata".into();
    altered.signature = hex(old_key
        .sign(&module_bundle::signing_bytes(&altered.release))
        .as_ref());
    assert_ne!(module_bundle::signed_fingerprint(&altered).unwrap(), pin);
    assert!(candidate.resolve_module_for_verification(&altered).is_err());
    // Even an active replacement key cannot repurpose the reserved
    // historical ID/version with different canonical metadata.
    altered.signature = hex(new_key
        .sign(&module_bundle::signing_bytes(&altered.release))
        .as_ref());
    assert!(candidate.resolve_module_for_verification(&altered).is_err());
    let empty = tmp.path().join("empty");
    fs::create_dir(&empty).unwrap();
    assert!(
        admit(&empty, candidate, &old, true).is_err(),
        "retired key never admits missing historical release"
    );
}

#[test]
fn revoked_releases_still_count_toward_global_capacity() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("catalog");
    fs::create_dir(&root).unwrap();
    let key = Ed25519KeyPair::from_seed_unchecked(&[22; 32]).unwrap();
    let public = key
        .public_key()
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    for index in 0..MAX_RELEASES {
        let version = format!("1.0.{index}");
        let staged = source(&temp.path().join("staging"), &key, &version);
        let id_dir = root.join("probe").join(version);
        fs::create_dir_all(&id_dir).unwrap();
        for name in ["release.json", "module"] {
            fs::copy(staged.join(name), id_dir.join(name)).unwrap();
        }
    }
    let staged = source(&temp.path().join("other-staging"), &key, "1.0.0");
    let mut signed: SignedRelease =
        serde_json::from_slice(&fs::read(staged.join("release.json")).unwrap()).unwrap();
    signed.release.id = "other-probe".into();
    signed.signature = key
        .sign(&module_bundle::signing_bytes(&signed.release))
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let policy = TrustStore::parse(
        &serde_json::to_vec(&serde_json::json!({
            "publishers":[{"id":"lab","public_key":public,"ids":["probe","other-probe"]}],
            "revoked_module_ids":["probe"]
        }))
        .unwrap(),
    )
    .unwrap();
    assert_eq!(
        Catalog::open_with_trust(&root, policy.clone())
            .unwrap()
            .revoked()
            .len(),
        MAX_RELEASES
    );
    let artifact = fs::read(staged.join("module")).unwrap();
    assert!(admit_signed(
        &root,
        policy.clone(),
        signed.clone(),
        artifact.clone(),
        false,
        AdmissionSource::HttpsAdmin
    )
    .is_err());
    assert!(admit_signed(
        &root,
        policy.clone(),
        signed,
        artifact,
        true,
        AdmissionSource::HttpsAdmin
    )
    .is_err());
    assert!(!root.join("other-probe").exists());
    assert_eq!(
        Catalog::open_with_trust(&root, policy)
            .unwrap()
            .all_releases()
            .len(),
        MAX_RELEASES
    );
}

#[test]
fn empty_id_directories_cannot_exhaust_catalog_and_leave_invalid_state() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("catalog");
    fs::create_dir(&root).unwrap();
    for i in 0..MAX_RELEASES {
        fs::create_dir(root.join(format!("empty-{i}"))).unwrap();
    }
    let key = Ed25519KeyPair::from_seed_unchecked(&[11; 32]).unwrap();
    let trust =
        TrustStore::single("lab".into(), key.public_key().as_ref().try_into().unwrap()).unwrap();
    let staged = source(&temp.path().join("staging"), &key, "1.0.0");
    assert!(admit(&root, trust.clone(), &staged, false).is_err());
    assert!(admit(&root, trust.clone(), &staged, true).is_err());
    assert!(!root.join("probe").exists());
    assert!(Catalog::open_with_trust(&root, trust).is_ok());
}
