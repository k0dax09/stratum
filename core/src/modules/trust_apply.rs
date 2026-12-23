//! Explicit local root-only transaction for changing the module policy file.
//! Neither agents, groups, tasks nor artifact directories are changed here.
use crate::{
    module_bundle::decode_hex,
    module_catalog::Catalog,
    publisher_trust::policy_document::{self, PolicyDocument, PolicyEvent},
};
use serde::Serialize;
use std::{
    env,
    path::{Path, PathBuf},
};

#[derive(Clone, Serialize)]
pub(crate) struct PolicyHistory {
    revision: usize,
    policy_sha256: String,
    current_file_sha256: String,
    items: Vec<PolicyEvent>,
}
impl PolicyHistory {
    pub(crate) fn digest(&self) -> &str {
        &self.policy_sha256
    }
    pub(crate) fn from_document(doc: &PolicyDocument) -> Self {
        Self {
            revision: doc.history().len(),
            policy_sha256: doc.policy_sha256(),
            current_file_sha256: doc.file_sha256().into(),
            items: doc.history().to_vec(),
        }
    }
}
#[derive(Serialize)]
pub(crate) struct ApplyReceipt {
    status: &'static str,
    revision: usize,
    policy_sha256: String,
    current_file_sha256: String,
    restart_required: bool,
}

fn configured_path() -> Result<PathBuf, &'static str> {
    if env::var_os("STRATUM_CORE_MODULE_PUBLISHER").is_some()
        || env::var_os("STRATUM_CORE_MODULE_PUBLISHER_KEY").is_some()
    {
        return Err("module policy history requires the explicit file configuration, not a single publisher key");
    }
    env::var_os("STRATUM_CORE_MODULE_TRUST_FILE")
        .map(PathBuf::from)
        .ok_or("module policy file not configured")
}
pub(crate) fn history() -> Result<PolicyHistory, &'static str> {
    let path = configured_path()?;
    Ok(PolicyHistory::from_document(&PolicyDocument::read(&path)?))
}
pub(crate) fn configured(
    candidate: &Path,
    expected: &str,
    expected_candidate: &str,
    reason: &str,
) -> Result<ApplyReceipt, &'static str> {
    let root = env::var_os("STRATUM_CORE_MODULE_CATALOG_DIR")
        .ok_or("explicit global catalog directory required")?;
    let current = configured_path()?;
    apply(
        Path::new(&root),
        &current,
        candidate,
        expected,
        expected_candidate,
        reason,
    )
}
fn verify_candidate_digest(candidate: &PolicyDocument, expected: &str) -> Result<(), &'static str> {
    if decode_hex::<32>(expected).is_none() {
        return Err("expected exact candidate policy SHA256 from catalog-trust-plan");
    }
    if !candidate.history().is_empty() {
        return Err("candidate must be a plain policy, not imported history");
    }
    if candidate.policy_sha256() != expected {
        return Err("candidate policy changed; review the new plan");
    }
    Ok(())
}

fn apply(
    root: &Path,
    current: &Path,
    candidate: &Path,
    expected: &str,
    expected_candidate: &str,
    reason: &str,
) -> Result<ApplyReceipt, &'static str> {
    // SAFETY: geteuid has no pointer arguments. No actual host root changes
    // are made by fixtures using a rootless user namespace.
    if unsafe { libc::geteuid() } != 0 {
        return Err("module policy apply requires local root");
    }
    if decode_hex::<32>(expected).is_none() {
        return Err("expected exact revision SHA256 from catalog-trust-plan");
    }
    if current == candidate {
        return Err("candidate must be a separate root-owned plain policy file");
    }
    // Require exclusivity across configured server and offline imports. The
    // catalog lock also excludes non-coordinated concurrent artifact imports.
    let _policy_lock = policy_document::lock_directory(current, true)?;
    let _catalog_lock = super::admission::lock_catalog(root)?;
    let before = PolicyDocument::read(current)?;
    if before.file_sha256() != expected {
        return Err("module policy revision changed; refresh the plan");
    }
    let candidate = PolicyDocument::read(candidate)?;
    verify_candidate_digest(&candidate, expected_candidate)?;
    // A corrupt current catalog and an incompatible candidate are errors.
    Catalog::open_with_trust(root, before.trust()?)?;
    Catalog::open_with_trust(root, candidate.trust()?)?;
    let at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| "invalid server clock")?
        .as_secs();
    let after = before.updated(&candidate, reason, at)?;
    let changed = after.policy_sha256() != before.policy_sha256();
    if changed {
        policy_document::publish(current, expected, &after)?;
    }
    let verified = PolicyDocument::read(current)?;
    if verified.policy_sha256() != after.policy_sha256() || verified.history() != after.history() {
        return Err("applied policy verification failed; inspect revision before retry");
    }
    Ok(ApplyReceipt {
        status: if changed { "applied" } else { "unchanged" },
        revision: verified.history().len(),
        policy_sha256: verified.policy_sha256(),
        current_file_sha256: verified.file_sha256().into(),
        restart_required: changed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn reviewed_candidate_digest_rejects_a_different_valid_policy() {
        let mut policy =
            json!({"publishers":[{"id":"lab","public_key":"ab".repeat(32),"ids":["probe"]}]});
        let reviewed = PolicyDocument::parse(&serde_json::to_vec(&policy).unwrap()).unwrap();
        let expected = reviewed.policy_sha256();
        let formatted =
            PolicyDocument::parse(&serde_json::to_vec_pretty(&policy).unwrap()).unwrap();
        assert!(verify_candidate_digest(&formatted, &expected).is_ok());
        policy["revoked_module_ids"] = json!(["probe"]);
        let substituted = PolicyDocument::parse(&serde_json::to_vec(&policy).unwrap()).unwrap();
        assert!(verify_candidate_digest(&substituted, &expected).is_err());
        assert!(verify_candidate_digest(&reviewed, "bad").is_err());
        let managed = reviewed.updated(&substituted, "test revoke", 1).unwrap();
        assert!(verify_candidate_digest(&managed, &managed.policy_sha256()).is_err());
    }
}
