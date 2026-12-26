//! Isolated signed artifact contract fixture; not an installation endpoint.
#[cfg(test)]
#[path = "../src/catalog_fs.rs"]
mod catalog_fs;
#[allow(dead_code)] // Offline fixture does not expose server receipt handling.
#[path = "../src/modules/bundle/mod.rs"]
mod module_bundle;
#[cfg(test)]
#[path = "../src/modules/catalog.rs"]
mod module_catalog;
#[cfg(test)]
#[path = "../src/runtime/protected_file.rs"]
mod protected_file;
#[cfg(test)]
#[allow(dead_code)]
#[path = "../src/runtime/publisher_trust.rs"]
mod publisher_trust;

use module_bundle::{verify_bundle, SignedRelease};
use serde::Deserialize;
use std::{io::Read, path::Path};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    release: SignedRelease,
    publisher: String,
    public_key: String,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args_os().skip(1);
    let path = args.next().ok_or("expected artifact file")?;
    let destination = match args.next() {
        None => None,
        Some(flag) if flag == "--install-to" => Some(args.next().ok_or("expected managed root")?),
        _ => return Err("expected artifact [--install-to PRIVATE_ROOT]".into()),
    };
    if args.next().is_some() {
        return Err("too many fixture arguments".into());
    }
    let mut input = String::new();
    std::io::stdin().take(16385).read_to_string(&mut input)?;
    if input.len() > 16384 {
        return Err("oversized signed metadata".into());
    }
    let input: Input = serde_json::from_str(&input)?;
    let key = module_bundle::decode_hex::<32>(&input.public_key).ok_or("invalid key")?;
    let mut bytes = Vec::new();
    std::fs::File::open(Path::new(&path))?
        .take((module_bundle::MAX_ARTIFACT + 1) as u64)
        .read_to_end(&mut bytes)?;
    verify_bundle(&input.release, &input.publisher, &key, &bytes)?;
    if let Some(root) = destination {
        let result = module_bundle::install_bundle(
            std::path::Path::new(&root),
            &input.release,
            &input.publisher,
            &key,
            &bytes,
        )?;
        module_bundle::verify_installed(
            std::path::Path::new(&root),
            &input.release.release.id,
            &input.release.release.schema,
            &input.publisher,
            &key,
        )?;
        println!("{}", serde_json::to_string(&result)?);
    }

    println!("{}", serde_json::to_string(&input.release.release)?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use module_bundle::Release;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    fn hex(data: &[u8]) -> String {
        data.iter().map(|b| format!("{b:02x}")).collect()
    }
    fn signer() -> Ed25519KeyPair {
        Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap()
    }
    fn elf() -> Vec<u8> {
        // Minimal structural ELF header fixture, never executed.
        let mut b = vec![0u8; 128];
        b[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        b[16..18].copy_from_slice(&2u16.to_le_bytes());
        b[18..20].copy_from_slice(&62u16.to_le_bytes());
        b[20..24].copy_from_slice(&1u32.to_le_bytes());
        b[32..40].copy_from_slice(&64u64.to_le_bytes());
        b[52..54].copy_from_slice(&64u16.to_le_bytes());
        b[54..56].copy_from_slice(&56u16.to_le_bytes());
        b[56..58].copy_from_slice(&1u16.to_le_bytes());
        b[64..68].copy_from_slice(&1u32.to_le_bytes());
        b
    }
    fn release(bytes: &[u8]) -> Release {
        Release {
            id: "package-assess".into(),
            version: "1.0.0".into(),
            protocol: 1,
            schema: "package_assess".into(),
            platform: "linux-x86_64-static".into(),
            publisher: "stratum-lab".into(),
            author: "Laboratory".into(),
            license: "AGPL-3.0-only".into(),
            permissions: vec![],
            size: bytes.len() as u64,
            sha256: hex(ring::digest::digest(&ring::digest::SHA256, bytes).as_ref()),
        }
    }
    fn sign(release: Release, key: &Ed25519KeyPair) -> SignedRelease {
        let signature = hex(key.sign(&module_bundle::signing_bytes(&release)).as_ref());
        SignedRelease { release, signature }
    }
    #[test]
    fn receipt_checks_bind_exact_identity_and_state_without_accessing_store() {
        let release = release(&elf());
        let mut install = serde_json::json!({
            "module": release.id, "version": release.version, "sha256": release.sha256,
            "installed": true, "result": "installed",
        });
        assert!(module_bundle::valid_install_receipt(
            &release,
            &install.to_string()
        ));
        install["sha256"] = serde_json::json!("11".repeat(32));
        assert!(!module_bundle::valid_install_receipt(
            &release,
            &install.to_string()
        ));
        let signed = sign(release.clone(), &signer());
        let installed =
            serde_json::json!({"module":release.id,"state":"installed","release":signed});
        assert!(module_bundle::valid_status_receipt(
            &release.id,
            &installed.to_string()
        ));
        let missing_with_release =
            serde_json::json!({"module":release.id,"state":"missing","release":signed});
        assert!(!module_bundle::valid_status_receipt(
            &release.id,
            &missing_with_release.to_string()
        ));
        let missing = serde_json::json!({"module":release.id,"state":"missing","release":null});
        assert!(module_bundle::valid_status_receipt(
            &release.id,
            &missing.to_string()
        ));
        assert!(!module_bundle::valid_status_receipt(
            "other",
            &missing.to_string()
        ));
    }
    #[test]
    fn curated_catalog_handles_distinct_publishers_and_rejects_cross_owner() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let a = signer();
        let b = Ed25519KeyPair::from_seed_unchecked(&[8; 32]).unwrap();
        let policy = serde_json::json!({"publishers":[{"id":"stratum-lab","public_key":hex(a.public_key().as_ref()),"ids":["package-assess"]},{"id":"other-lab","public_key":hex(b.public_key().as_ref()),"ids":["probe"]}]});
        let trust = crate::publisher_trust::TrustStore::parse(
            serde_json::to_vec(&policy).unwrap().as_slice(),
        )
        .unwrap();
        let payload = elf();
        let old = sign(release(&payload), &a);
        let mut second = release(&payload);
        second.id = "probe".into();
        second.publisher = "other-lab".into();
        second.schema = "ping".into();
        let probe = sign(second.clone(), &b);
        for r in [&old, &probe] {
            let dir = root.join(&r.release.id).join(&r.release.version);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("release.json"), serde_json::to_vec(r).unwrap()).unwrap();
            std::fs::write(dir.join("module"), &payload).unwrap();
        }
        let catalog = crate::module_catalog::Catalog::open_with_trust(root, trust.clone()).unwrap();
        assert_eq!(catalog.list().len(), 2);
        assert_eq!(catalog.artifact(&old).unwrap(), payload);
        assert_eq!(catalog.artifact(&probe).unwrap(), payload);
        second.publisher = "stratum-lab".into();
        let impostor = sign(second, &a);
        std::fs::write(
            root.join("probe/1.0.0/release.json"),
            serde_json::to_vec(&impostor).unwrap(),
        )
        .unwrap();
        assert!(crate::module_catalog::Catalog::open_with_trust(root, trust).is_err());
    }
    #[test]
    fn managed_store_preflight_is_sorted_and_rejects_unverified_or_unexpected_entries() {
        use module_bundle::{install_bundle, remove_bundle, ManagedState, ReleasePin};
        use std::os::unix::fs::{symlink, PermissionsExt};
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("managed");
        std::fs::create_dir(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let key = signer();
        let public: &[u8; 32] = key.public_key().as_ref().try_into().unwrap();
        let resolve = |_: &SignedRelease| Ok(("stratum-lab".to_owned(), *public));
        assert!(module_bundle::inspect_store_with_keys(&root, &resolve)
            .unwrap()
            .is_empty());
        let bytes = elf();
        let mut first = release(&bytes);
        first.id = "z-probe".into();
        let mut second = release(&bytes);
        second.id = "a-probe".into();
        let first = sign(first, &key);
        let second = sign(second, &key);
        install_bundle(&root, &first, "stratum-lab", public, &bytes).unwrap();
        install_bundle(&root, &second, "stratum-lab", public, &bytes).unwrap();
        remove_bundle(
            &root,
            &second.release.id,
            &ReleasePin::from_release(&second.release),
            "stratum-lab",
            public,
        )
        .unwrap();
        let receipts = module_bundle::inspect_store_with_keys(&root, &resolve).unwrap();
        assert_eq!(receipts.len(), 2);
        assert_eq!(receipts[0].state, ManagedState::Removed);
        assert_eq!(receipts[0].release.as_ref(), Some(&second));
        assert_eq!(receipts[1].state, ManagedState::Installed);
        assert_eq!(receipts[1].release.as_ref(), Some(&first));
        let artifact = root.join("z-probe/module");
        assert_eq!(std::fs::read(&artifact).unwrap(), bytes);
        symlink(&artifact, root.join("untrusted")).unwrap();
        assert!(module_bundle::inspect_store_with_keys(&root, &resolve).is_err());
        std::fs::remove_file(root.join("untrusted")).unwrap();
        std::fs::create_dir(root.join(".staging-abandoned")).unwrap();
        assert!(module_bundle::inspect_store_with_keys(&root, &resolve).is_err());
        std::fs::remove_dir(root.join(".staging-abandoned")).unwrap();
        std::fs::set_permissions(&artifact, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::write(&artifact, b"corrupt").unwrap();
        assert!(module_bundle::inspect_store_with_keys(&root, &resolve).is_err());
        // Still present: inspection never repairs or removes a module.
        assert_eq!(std::fs::read(&artifact).unwrap(), b"corrupt");
    }

    #[test]
    fn managed_lifecycle_resolves_each_exact_release_key_during_rotation() {
        use module_bundle::{
            InstallOutcome, ManagedState, ReleasePin, RemoveOutcome, ReplaceOutcome,
        };
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("managed");
        std::fs::create_dir(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let old_key = signer();
        let new_key = Ed25519KeyPair::from_seed_unchecked(&[8; 32]).unwrap();
        let bytes = elf();
        let old = sign(release(&bytes), &old_key);
        let mut next_bytes = bytes.clone();
        next_bytes[127] = 9;
        let mut next = release(&next_bytes);
        next.version = "2.0.0".into();
        let next = sign(next, &new_key);
        let old_pin = ReleasePin::from_release(&old.release);
        let next_pin = ReleasePin::from_release(&next.release);
        let policy=crate::publisher_trust::TrustStore::parse(&serde_json::to_vec(&serde_json::json!({
            "publishers":[{"id":"stratum-lab","public_key":hex(new_key.public_key().as_ref()),"ids":[old.release.id]}],
            "retired_module_keys":[{"publisher":"stratum-lab","public_key":hex(old_key.public_key().as_ref()),
                "pins":[{"id":old.release.id,"version":old.release.version,"signed_sha256":module_bundle::signed_fingerprint(&old).unwrap()}]}]
        })).unwrap()).unwrap();
        let resolve = |signed: &SignedRelease| policy.resolve_module_for_use(signed);
        let old_pub: &[u8; 32] = old_key.public_key().as_ref().try_into().unwrap();
        assert_eq!(
            module_bundle::install_bundle(&root, &old, "stratum-lab", old_pub, &bytes),
            Ok(InstallOutcome::Installed)
        );
        let loaded = module_bundle::verify_installed_release_with_keys(
            &root,
            &old.release.id,
            &old.release.schema,
            &resolve,
        )
        .unwrap();
        assert_eq!(loaded.signed, old);
        drop(loaded);
        assert_eq!(
            module_bundle::replace_bundle_with_keys(&root, &old_pin, &next, &resolve, &next_bytes),
            Ok(ReplaceOutcome::Updated)
        );
        assert_eq!(
            module_bundle::replace_bundle_with_keys(&root, &old_pin, &next, &resolve, &next_bytes),
            Ok(ReplaceOutcome::AlreadyUpdated)
        );
        assert_eq!(
            module_bundle::replace_bundle_with_keys(&root, &next_pin, &old, &resolve, &bytes),
            Ok(ReplaceOutcome::Updated)
        );
        assert_eq!(
            module_bundle::inspect_bundle_with_keys(&root, &old.release.id, &resolve)
                .unwrap()
                .state,
            ManagedState::Installed
        );
        assert_eq!(
            module_bundle::remove_bundle_with_keys(&root, &old.release.id, &old_pin, &resolve),
            Ok(RemoveOutcome::Removed)
        );
        assert_eq!(
            module_bundle::restore_bundle_with_keys(&root, &old_pin, &next, &resolve, &next_bytes),
            Ok(ReplaceOutcome::Updated)
        );
        assert_eq!(
            module_bundle::inspect_bundle_with_keys(&root, &next.release.id, &resolve)
                .unwrap()
                .release,
            Some(next)
        );
    }

    #[test]
    fn update_requires_exact_previous_identity_and_is_atomic_replay_safe() {
        use module_bundle::{
            install_bundle, replace_bundle, InstallOutcome, ReleasePin, ReplaceOutcome,
        };
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("managed");
        std::fs::create_dir(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let key = signer();
        let public: &[u8; 32] = key.public_key().as_ref().try_into().unwrap();
        let old_bytes = elf();
        let old = sign(release(&old_bytes), &key);
        let mut new_bytes = old_bytes.clone();
        new_bytes[127] = 7;
        let mut new_meta = release(&new_bytes);
        new_meta.version = "2.0.0".into();
        let new = sign(new_meta, &key);
        assert_eq!(
            install_bundle(&root, &old, "stratum-lab", public, &old_bytes),
            Ok(InstallOutcome::Installed)
        );
        let old_pin = ReleasePin::from_release(&old.release);
        let new_pin = ReleasePin::from_release(&new.release);
        let mut wrong = old_pin.clone();
        wrong.sha256 = "ab".repeat(32);
        assert!(replace_bundle(&root, &wrong, &new, "stratum-lab", public, &new_bytes).is_err());
        assert!(replace_bundle(&root, &old_pin, &new, "stratum-lab", public, &old_bytes).is_err());
        assert_eq!(
            std::fs::read(root.join("package-assess/module")).unwrap(),
            old_bytes
        );
        let held = module_bundle::verify_installed_release(
            &root,
            "package-assess",
            "package_assess",
            "stratum-lab",
            public,
        )
        .unwrap();
        assert!(replace_bundle(&root, &old_pin, &new, "stratum-lab", public, &new_bytes).is_err());
        drop(held);
        assert_eq!(
            replace_bundle(&root, &old_pin, &new, "stratum-lab", public, &new_bytes),
            Ok(ReplaceOutcome::Updated)
        );
        assert_eq!(
            replace_bundle(&root, &old_pin, &new, "stratum-lab", public, &new_bytes),
            Ok(ReplaceOutcome::AlreadyUpdated)
        );
        assert!(replace_bundle(&root, &wrong, &new, "stratum-lab", public, &new_bytes).is_err());
        assert_eq!(
            std::fs::read(root.join("package-assess/module")).unwrap(),
            new_bytes
        );
        assert_eq!(
            replace_bundle(&root, &new_pin, &old, "stratum-lab", public, &old_bytes),
            Ok(ReplaceOutcome::Updated)
        );
        assert_eq!(
            std::fs::read(root.join("package-assess/module")).unwrap(),
            old_bytes
        );
    }
    #[test]
    fn removal_keeps_tombstone_and_explicit_restore_requires_exact_pin() {
        use module_bundle::{
            install_bundle, remove_bundle, restore_bundle, ReleasePin, RemoveOutcome,
            ReplaceOutcome,
        };
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("managed");
        std::fs::create_dir(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let key = signer();
        let public: &[u8; 32] = key.public_key().as_ref().try_into().unwrap();
        let bytes = elf();
        let signed = sign(release(&bytes), &key);
        let pin = ReleasePin::from_release(&signed.release);
        install_bundle(&root, &signed, "stratum-lab", public, &bytes).unwrap();
        let mut wrong = pin.clone();
        wrong.sha256 = "ab".repeat(32);
        assert!(remove_bundle(&root, &signed.release.id, &wrong, "stratum-lab", public).is_err());
        assert_eq!(
            remove_bundle(&root, &signed.release.id, &pin, "stratum-lab", public),
            Ok(RemoveOutcome::Removed)
        );
        assert_eq!(
            remove_bundle(&root, &signed.release.id, &pin, "stratum-lab", public),
            Ok(RemoveOutcome::AlreadyRemoved)
        );
        assert!(root.join("package-assess").is_dir());
        assert!(!root.join("package-assess/module").exists());
        assert!(module_bundle::verify_installed_release(
            &root,
            "package-assess",
            "package_assess",
            "stratum-lab",
            public
        )
        .is_err());
        assert!(install_bundle(&root, &signed, "stratum-lab", public, &bytes).is_err());
        assert!(restore_bundle(&root, &wrong, &signed, "stratum-lab", public, &bytes).is_err());
        assert_eq!(
            restore_bundle(&root, &pin, &signed, "stratum-lab", public, &bytes),
            Ok(ReplaceOutcome::Updated)
        );
        assert_eq!(
            restore_bundle(&root, &pin, &signed, "stratum-lab", public, &bytes),
            Ok(ReplaceOutcome::AlreadyUpdated)
        );
        assert_eq!(
            std::fs::read(root.join("package-assess/module")).unwrap(),
            bytes
        );
    }
    #[test]
    fn atomic_install_replay_and_conflicts_leave_existing_artifact_unchanged() {
        use module_bundle::{install_bundle, InstallOutcome};
        use std::os::unix::fs::{symlink, PermissionsExt};
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("managed");
        std::fs::create_dir(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let key = signer();
        let public: &[u8; 32] = key.public_key().as_ref().try_into().unwrap();
        let artifact = elf();
        let meta = release(&artifact);
        let signed = sign(meta.clone(), &key);
        let mut invalid = artifact.clone();
        invalid[127] = 1;
        assert!(install_bundle(&root, &signed, "stratum-lab", public, &invalid).is_err());
        assert!(!root.join(&meta.id).exists());
        assert_eq!(
            install_bundle(&root, &signed, "stratum-lab", public, &artifact),
            Ok(InstallOutcome::Installed)
        );
        let installed = root.join(&meta.id);
        assert_eq!(std::fs::read(installed.join("module")).unwrap(), artifact);
        assert_eq!(
            install_bundle(&root, &signed, "stratum-lab", public, &artifact),
            Ok(InstallOutcome::AlreadyInstalled)
        );
        assert_eq!(
            module_bundle::verify_installed(&root, &meta.id, &meta.schema, "stratum-lab", public)
                .unwrap(),
            installed.join("module")
        );
        assert!(
            module_bundle::verify_installed(&root, &meta.id, "ping", "stratum-lab", public)
                .is_err()
        );
        std::fs::set_permissions(
            installed.join("module"),
            std::fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        std::fs::write(installed.join("module"), &invalid).unwrap();
        assert!(module_bundle::verify_installed(
            &root,
            &meta.id,
            &meta.schema,
            "stratum-lab",
            public
        )
        .is_err());
        std::fs::write(installed.join("module"), &artifact).unwrap();
        std::fs::set_permissions(
            installed.join("module"),
            std::fs::Permissions::from_mode(0o500),
        )
        .unwrap();

        let replaced = sign(
            Release {
                version: "2.0.0".into(),
                ..meta.clone()
            },
            &key,
        );
        assert!(install_bundle(&root, &replaced, "stratum-lab", public, &artifact).is_err());
        assert_eq!(std::fs::read(installed.join("module")).unwrap(), artifact);
        let external = tmp.path().join("outside");
        std::fs::create_dir(&external).unwrap();
        symlink(&external, root.join("other")).unwrap();
        let other = sign(
            Release {
                id: "other".into(),
                ..meta.clone()
            },
            &key,
        );
        assert!(install_bundle(&root, &other, "stratum-lab", public, &artifact).is_err());
        assert_eq!(std::fs::read_dir(&external).unwrap().count(), 0);
        let link = tmp.path().join("root-link");
        symlink(&root, &link).unwrap();
        assert!(install_bundle(&link, &other, "stratum-lab", public, &artifact).is_err());
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(install_bundle(&root, &signed, "stratum-lab", public, &artifact).is_err());
    }

    #[test]
    fn managed_store_rejects_hardlinked_release_files_and_lock() {
        use module_bundle::{
            install_bundle, remove_bundle, replace_bundle, restore_bundle, InstallOutcome,
            ReleasePin, ReplaceOutcome,
        };
        use std::fs;
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("managed");
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let key = signer();
        let public: &[u8; 32] = key.public_key().as_ref().try_into().unwrap();
        let resolve = |_: &SignedRelease| Ok(("stratum-lab".to_owned(), *public));
        let bytes = elf();
        let old = sign(release(&bytes), &key);
        let old_pin = ReleasePin::from_release(&old.release);
        install_bundle(&root, &old, "stratum-lab", public, &bytes).unwrap();
        let installed = root.join(&old.release.id);
        let alias = tmp.path().join("external-alias");
        let mut accepted = Vec::new();
        for path in [
            installed.join("module"),
            installed.join("manifest.json"),
            installed.join("release.json"),
            root.join(".install.lock"),
        ] {
            let before = fs::read(&path).unwrap();
            let inode = fs::metadata(&path).unwrap().ino();
            fs::hard_link(&path, &alias).unwrap();
            if install_bundle(&root, &old, "stratum-lab", public, &bytes).is_ok()
                || module_bundle::inspect_store_with_keys(&root, &resolve).is_ok()
            {
                accepted.push(path.file_name().unwrap().to_string_lossy().into_owned());
            }
            assert_eq!(fs::read(&alias).unwrap(), before);
            assert_eq!(fs::metadata(&path).unwrap().ino(), inode);
            fs::remove_file(&alias).unwrap();
            assert_eq!(
                install_bundle(&root, &old, "stratum-lab", public, &bytes),
                Ok(InstallOutcome::AlreadyInstalled)
            );
        }
        let mut next = release(&bytes);
        next.version = "2.0.0".into();
        let next = sign(next, &key);
        let next_pin = ReleasePin::from_release(&next.release);
        replace_bundle(&root, &old_pin, &next, "stratum-lab", public, &bytes).unwrap();
        let transition = installed.join("transition.json");
        let before = fs::read(&transition).unwrap();
        fs::hard_link(&transition, &alias).unwrap();
        if replace_bundle(&root, &old_pin, &next, "stratum-lab", public, &bytes).is_ok() {
            accepted.push("transition.json".into());
        }
        assert_eq!(fs::read(&alias).unwrap(), before);
        fs::remove_file(&alias).unwrap();
        assert_eq!(
            replace_bundle(&root, &old_pin, &next, "stratum-lab", public, &bytes),
            Ok(ReplaceOutcome::AlreadyUpdated)
        );
        remove_bundle(&root, &next.release.id, &next_pin, "stratum-lab", public).unwrap();
        let removed = installed.join("removed.json");
        let before = fs::read(&removed).unwrap();
        fs::hard_link(&removed, &alias).unwrap();
        if module_bundle::inspect_store_with_keys(&root, &resolve).is_ok() {
            accepted.push("removed.json".into());
        }
        assert_eq!(fs::read(&alias).unwrap(), before);
        fs::remove_file(&alias).unwrap();
        assert_eq!(
            restore_bundle(&root, &next_pin, &next, "stratum-lab", public, &bytes),
            Ok(ReplaceOutcome::Updated)
        );
        assert!(
            accepted.is_empty(),
            "accepted hardlinked private files: {accepted:?}"
        );
    }

    #[test]
    fn curated_catalog_rejects_tamper_and_pin_mismatch() {
        use crate::module_catalog::Catalog;
        use std::fs;
        let tmp = tempfile::tempdir().unwrap();
        let key = signer();
        let public: &[u8; 32] = key.public_key().as_ref().try_into().unwrap();
        let bytes = elf();
        let meta = release(&bytes);
        let signed = sign(meta.clone(), &key);
        let dir = tmp.path().join(&meta.id).join(&meta.version);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("module"), &bytes).unwrap();
        fs::write(
            dir.join("release.json"),
            serde_json::to_vec(&signed).unwrap(),
        )
        .unwrap();
        let catalog = Catalog::open(tmp.path(), "stratum-lab".into(), *public).unwrap();
        assert_eq!(catalog.list(), vec![meta.clone()]);
        assert_eq!(catalog.get(&meta.id, &meta.version), Some(&signed));
        assert_eq!(catalog.artifact(&signed).unwrap(), bytes);
        let wrong = sign(
            Release {
                version: "2.0.0".into(),
                ..meta.clone()
            },
            &key,
        );
        assert!(catalog.artifact(&wrong).is_err());
        let mut altered = bytes.clone();
        altered[127] = 1;
        fs::write(dir.join("module"), altered).unwrap();
        assert!(catalog.artifact(&signed).is_err());
        assert!(Catalog::open(tmp.path(), "stratum-lab".into(), *public).is_err());
    }

    #[test]
    fn optional_script_contract_requires_literal_utf8_and_exact_runtime() {
        let key = signer();
        let public: &[u8; 32] = key.public_key().as_ref().try_into().unwrap();
        for platform in ["linux-x86_64-bash", "linux-x86_64-lua54"] {
            let body = b"automation";
            let meta = Release {
                platform: platform.into(),
                ..release(body)
            };
            assert!(verify_bundle(&sign(meta, &key), "stratum-lab", public, body).is_err());
        }
        for platform in ["linux-x86_64-python3"] {
            let script = b"test module script";
            let meta = Release {
                platform: platform.into(),
                ..release(script)
            };
            assert!(verify_bundle(&sign(meta, &key), "stratum-lab", public, script).is_ok());
            for script in [b"bad\0text".as_slice(), &[0xff], b""] {
                let meta = Release {
                    platform: platform.into(),
                    ..release(script)
                };
                assert!(verify_bundle(&sign(meta, &key), "stratum-lab", public, script).is_err());
            }
        }
    }
    #[test]
    fn signed_metadata_binds_identity_version_bytes_and_supported_contract() {
        let key = signer();
        let public: &[u8; 32] = key.public_key().as_ref().try_into().unwrap();
        let artifact = elf();
        let meta = release(&artifact);
        let valid = sign(meta.clone(), &key);
        assert!(verify_bundle(&valid, "stratum-lab", public, &artifact).is_ok());
        assert!(verify_bundle(&valid, "another-publisher", public, &artifact).is_err());
        let wrong_key = Ed25519KeyPair::from_seed_unchecked(&[8; 32]).unwrap();
        assert!(verify_bundle(
            &valid,
            "stratum-lab",
            wrong_key.public_key().as_ref().try_into().unwrap(),
            &artifact
        )
        .is_err());
        let mut altered = artifact.clone();
        altered[127] = 1;
        assert!(verify_bundle(&valid, "stratum-lab", public, &altered).is_err());
        let mut changed = valid.clone();
        changed.release.version = "2.0.0".into();
        assert!(verify_bundle(&changed, "stratum-lab", public, &artifact).is_err());
        for wrong in [
            Release {
                id: "../escape".into(),
                ..meta.clone()
            },
            Release {
                id: "os_release".into(),
                ..meta.clone()
            },
            Release {
                version: "../1".into(),
                ..meta.clone()
            },
            Release {
                protocol: 2,
                ..meta.clone()
            },
            Release {
                schema: "arbitrary_command".into(),
                ..meta.clone()
            },
            Release {
                platform: "linux-aarch64".into(),
                ..meta.clone()
            },
            Release {
                permissions: vec!["shell.exec".into()],
                ..meta.clone()
            },
            Release {
                size: module_bundle::MAX_ARTIFACT as u64 + 1,
                ..meta.clone()
            },
            Release {
                author: "Bad\nAuthor".into(),
                ..meta.clone()
            },
        ] {
            assert!(verify_bundle(&sign(wrong, &key), "stratum-lab", public, &artifact).is_err());
        }
        let mut dynamic = artifact.clone();
        dynamic[64..68].copy_from_slice(&3u32.to_le_bytes());
        assert!(verify_bundle(
            &sign(release(&dynamic), &key),
            "stratum-lab",
            public,
            &dynamic
        )
        .is_err());
        let mut wrong_arch = artifact.clone();
        wrong_arch[18..20].copy_from_slice(&183u16.to_le_bytes());
        assert!(verify_bundle(
            &sign(release(&wrong_arch), &key),
            "stratum-lab",
            public,
            &wrong_arch
        )
        .is_err());
        let mut unknown = serde_json::to_value(&valid).unwrap();
        unknown["release"]["unreviewed_hook"] = serde_json::json!("danger");
        assert!(serde_json::from_value::<SignedRelease>(unknown).is_err());
    }
}
