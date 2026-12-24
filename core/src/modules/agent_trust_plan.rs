//! Unprivileged local impact plan for installed modules and removal markers.
//! No network, execution, enrollment or policy changes.
use crate::{
    module_bundle::{self, ManagedState},
    publisher_trust::{policy_document::PolicyDocument, TrustStore},
};
use serde::Serialize;
use std::{env, path::Path};

#[derive(Serialize)]
pub(crate) struct AgentTrustPlan {
    checked: usize,
    policy_blocked: usize,
    unverifiable: usize,
    store_verification_compatible: bool,
    current_policy_sha256: Option<String>,
    current_file_sha256: Option<String>,
    candidate_policy_sha256: Option<String>,
    items: Vec<Impact>,
}

#[derive(Serialize)]
struct Impact {
    id: String,
    version: String,
    publisher: String,
    sha256: String,
    signed_sha256: String,
    state: ManagedState,
    current_revoked: bool,
    verification_status: &'static str,
    verification_reason: Option<&'static str>,
    policy_use_status: &'static str,
    reason: Option<&'static str>,
}

fn plan(
    root: &Path,
    current: TrustStore,
    candidate: TrustStore,
) -> Result<AgentTrustPlan, &'static str> {
    // The snapshot includes cryptographically verified receipts and exact
    // artifact digests; removed modules have no executable by construction.
    let receipts = module_bundle::inspect_store_with_keys(root, &|signed| {
        current.resolve_module_for_verification(signed)
    })?;
    let mut items = Vec::with_capacity(receipts.len());
    let mut policy_blocked = 0;
    let mut unverifiable = 0;
    for receipt in receipts {
        let signed = receipt
            .release
            .ok_or("verified module receipt missing release")?;
        let release = &signed.release;
        let verification_reason = if candidate
            .select_for_verification(&release.id, Some(&release.publisher))
            .is_err()
        {
            Some("candidate_publisher_not_trusted")
        } else if candidate.resolve_module_for_verification(&signed).is_err() {
            Some("candidate_key_rejects_signature")
        } else {
            None
        };
        if verification_reason.is_some() {
            unverifiable += 1;
        }
        let reason = if candidate.is_revoked(&release.id) {
            Some("candidate_explicitly_revoked")
        } else {
            verification_reason
        };
        if reason.is_some() {
            policy_blocked += 1;
        }
        items.push(Impact {
            id: release.id.clone(),
            version: release.version.clone(),
            publisher: release.publisher.clone(),
            sha256: release.sha256.clone(),
            signed_sha256: module_bundle::signed_fingerprint(&signed)?,
            state: receipt.state,
            current_revoked: current.is_revoked(&release.id),
            verification_status: if verification_reason.is_some() {
                "unverifiable"
            } else {
                "verified"
            },
            verification_reason,
            policy_use_status: if reason.is_some() {
                "blocked"
            } else {
                "allowed_by_policy"
            },
            reason,
        });
    }
    Ok(AgentTrustPlan {
        checked: items.len(),
        policy_blocked,
        unverifiable,
        store_verification_compatible: unverifiable == 0,
        current_policy_sha256: None,
        current_file_sha256: None,
        candidate_policy_sha256: None,
        items,
    })
}

pub(crate) fn configured(candidate_path: &Path) -> Result<AgentTrustPlan, &'static str> {
    let root = env::var_os("STRATUM_MANAGED_MODULE_DIR")
        .ok_or("explicit managed module store required")?;
    let candidate = PolicyDocument::read(candidate_path)?;
    if !candidate.history().is_empty() {
        return Err("candidate must be a plain policy, not imported history");
    }
    let current_document = if let Some(path) = env::var_os("STRATUM_MODULE_TRUST_FILE") {
        if env::var_os("STRATUM_MODULE_PUBLISHER").is_some()
            || env::var_os("STRATUM_MODULE_PUBLISHER_KEY").is_some()
        {
            return Err("configure either a publisher policy file or one publisher and key");
        }
        Some(PolicyDocument::read(Path::new(&path))?)
    } else {
        None
    };
    let current = if let Some(document) = &current_document {
        document.trust()?
    } else {
        crate::publisher_trust::module_agent_trust()?
    };
    let mut result = plan(Path::new(&root), current, candidate.trust()?)?;
    if let Some(document) = current_document {
        result.current_policy_sha256 = Some(document.policy_sha256());
        result.current_file_sha256 = Some(document.file_sha256().into());
    }
    result.candidate_policy_sha256 = Some(candidate.policy_sha256());
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::module_bundle::{self, Release, ReleasePin, SignedRelease};
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use serde_json::json;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn agent_preflight_checks_installed_and_removed_exact_releases_under_candidate_policy() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("store");
        std::fs::create_dir(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let old = Ed25519KeyPair::from_seed_unchecked(&[11; 32]).unwrap();
        let new = Ed25519KeyPair::from_seed_unchecked(&[12; 32]).unwrap();
        let hex = |b: &[u8]| b.iter().map(|v| format!("{v:02x}")).collect::<String>();
        let key: &[u8; 32] = old.public_key().as_ref().try_into().unwrap();
        let artifact = b"print('preflight fixture')\n";
        let make = |id: &str| {
            let release = Release {
                id: id.into(),
                version: "1.0.0".into(),
                protocol: 1,
                schema: "ping".into(),
                platform: "linux-x86_64-python3".into(),
                publisher: "lab".into(),
                author: "Lab".into(),
                license: "Apache-2.0".into(),
                permissions: vec![],
                size: artifact.len() as u64,
                sha256: hex(ring::digest::digest(&ring::digest::SHA256, artifact).as_ref()),
            };
            let signature = hex(old.sign(&module_bundle::signing_bytes(&release)).as_ref());
            SignedRelease { release, signature }
        };
        let installed = make("a-installed");
        let removed = make("z-removed");
        for signed in [&installed, &removed] {
            module_bundle::install_bundle(&root, signed, "lab", key, artifact).unwrap();
        }
        module_bundle::remove_bundle(
            &root,
            &removed.release.id,
            &ReleasePin::from_release(&removed.release),
            "lab",
            key,
        )
        .unwrap();
        let current = crate::publisher_trust::TrustStore::single("lab".into(), *key).unwrap();
        let pin = |signed: &SignedRelease| json!({"id":signed.release.id,"version":signed.release.version,"signed_sha256":module_bundle::signed_fingerprint(signed).unwrap()});
        let mut candidate = json!({"publishers":[{"id":"lab","public_key":hex(new.public_key().as_ref()),"ids":["a-installed","z-removed"]}],
            "retired_module_keys":[{"publisher":"lab","public_key":hex(key),"pins":[pin(&installed)]}],
            "revoked_module_ids":["a-installed"]});
        let trust =
            crate::publisher_trust::TrustStore::parse(&serde_json::to_vec(&candidate).unwrap())
                .unwrap();
        let value = serde_json::to_value(plan(&root, current.clone(), trust).unwrap()).unwrap();
        assert_eq!(value["checked"], 2);
        assert_eq!(value["unverifiable"], 1);
        assert_eq!(value["items"][0]["state"], "installed");
        assert_eq!(value["items"][0]["verification_status"], "verified");
        assert_eq!(value["items"][0]["policy_use_status"], "blocked");
        assert_eq!(value["items"][0]["reason"], "candidate_explicitly_revoked");
        assert_eq!(value["items"][1]["state"], "removed");
        assert_eq!(value["items"][1]["verification_status"], "unverifiable");
        candidate["retired_module_keys"][0]["pins"]
            .as_array_mut()
            .unwrap()
            .push(pin(&removed));
        let trust =
            crate::publisher_trust::TrustStore::parse(&serde_json::to_vec(&candidate).unwrap())
                .unwrap();
        let after =
            serde_json::to_value(plan(&root, current.clone(), trust.clone()).unwrap()).unwrap();
        assert_eq!(after["store_verification_compatible"], true);
        assert_eq!(after["unverifiable"], 0);
        assert_eq!(after["policy_blocked"], 1);
        assert_eq!(after["items"][1]["policy_use_status"], "allowed_by_policy");
        assert!(!after.to_string().contains(&hex(key)));
        assert_eq!(
            std::fs::read(root.join("a-installed/module")).unwrap(),
            artifact
        );
        assert!(!root.join("z-removed/module").exists());

        // The offline review helper consumes the actual serialized planner
        // shapes from this synthetic, signed fixture. Never read host policy
        // files or expose keys. The configured commands add this canonical
        // candidate digest after planning; reproduce that field in memory.
        if std::env::var("STRATUM_TEST_TRUST_REVIEW").as_deref() == Ok("1") {
            let catalog = tmp.path().join("catalog");
            std::fs::create_dir(&catalog).unwrap();
            for signed in [&installed, &removed] {
                let directory = catalog
                    .join(&signed.release.id)
                    .join(&signed.release.version);
                std::fs::create_dir_all(&directory).unwrap();
                std::fs::write(
                    directory.join("release.json"),
                    serde_json::to_vec(signed).unwrap(),
                )
                .unwrap();
                std::fs::write(directory.join("module"), artifact).unwrap();
            }
            let digest = PolicyDocument::parse(&serde_json::to_vec(&candidate).unwrap())
                .unwrap()
                .policy_sha256();
            let mut catalog_report = serde_json::to_value(
                crate::modules::trust_plan::plan(&catalog, current, trust).unwrap(),
            )
            .unwrap();
            let mut agent_report = after;
            catalog_report["candidate_policy_sha256"] = json!(digest);
            agent_report["candidate_policy_sha256"] = json!(digest);
            println!(
                "STRATUM_TRUST_REVIEW_FIXTURE:{}",
                json!({
                    "candidate":digest, "catalog":catalog_report, "agent":agent_report
                })
            );
        }
    }
}
