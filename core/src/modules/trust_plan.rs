//! Offline publisher-policy impact planning for the existing verified catalog.
//! The command never changes trust, artifacts, credentials or task state.
use crate::{module_bundle, module_catalog::Catalog, publisher_trust::TrustStore};
use serde::Serialize;
use std::{env, path::Path};

#[derive(Debug, Serialize)]
pub(crate) struct TrustPlan {
    status: &'static str,
    checked: usize,
    affected: usize,
    catalog_verification_compatible: bool,
    unverifiable: usize,
    current_policy_sha256: Option<String>,
    current_file_sha256: Option<String>,
    candidate_policy_sha256: Option<String>,
    items: Vec<Impact>,
}

#[derive(Debug, Serialize)]
struct Impact {
    id: String,
    version: String,
    publisher: String,
    sha256: String,
    status: &'static str,
    reason: Option<&'static str>,
    verification_status: &'static str,
    verification_reason: Option<&'static str>,
    current_revoked: bool,
    signed_sha256: String,
}

pub(crate) fn plan(
    root: &Path,
    current: TrustStore,
    candidate: TrustStore,
) -> Result<TrustPlan, &'static str> {
    // A corrupt current catalog is not a candidate-policy incompatibility.
    let catalog = Catalog::open_with_trust(root, current.clone())?;
    let mut items = Vec::new();
    let mut affected = 0;
    let mut unverifiable = 0;
    for release in catalog.all_releases() {
        let signed = catalog
            .get_for_verification(&release.id, &release.version)
            .ok_or("verified release missing")?;
        let artifact = catalog.artifact_for_verification(signed)?;
        let current_revoked = current.is_revoked(&release.id);
        // An explicit revocation blocks active use but is compatible with
        // retaining a verified historical release. These are different gates.
        let verification_reason =
            match candidate.select_for_verification(&release.id, Some(&release.publisher)) {
                Err(_) => Some("candidate_publisher_not_trusted"),
                Ok(_) => match candidate.resolve_module_for_verification(signed) {
                    Ok((publisher, key))
                        if module_bundle::verify_bundle(signed, &publisher, &key, &artifact)
                            .is_ok() =>
                    {
                        None
                    }
                    _ => Some("candidate_key_rejects_signature"),
                },
            };
        let verification_status = if verification_reason.is_some() {
            unverifiable += 1;
            "unverifiable"
        } else {
            "verified"
        };
        let reason = if candidate.is_revoked(&release.id) {
            Some("candidate_explicitly_revoked")
        } else {
            verification_reason
        };
        let status = if reason.is_some() {
            affected += 1;
            "blocked"
        } else {
            "compatible"
        };
        items.push(Impact {
            id: release.id,
            version: release.version,
            publisher: release.publisher,
            sha256: release.sha256,
            status,
            reason,
            verification_status,
            verification_reason,
            current_revoked,
            signed_sha256: module_bundle::signed_fingerprint(signed)?,
        });
    }
    Ok(TrustPlan {
        status: if affected == 0 {
            "compatible"
        } else {
            "blocked"
        },
        checked: items.len(),
        affected,
        catalog_verification_compatible: unverifiable == 0,
        unverifiable,
        current_policy_sha256: None,
        current_file_sha256: None,
        candidate_policy_sha256: None,
        items,
    })
}

pub(crate) fn configured(candidate_path: &Path) -> Result<TrustPlan, &'static str> {
    let root = env::var_os("STRATUM_CORE_MODULE_CATALOG_DIR")
        .ok_or("explicit global catalog directory required")?;
    use crate::publisher_trust::policy_document::PolicyDocument;
    let candidate = PolicyDocument::read(candidate_path)?;
    if !candidate.history().is_empty() {
        return Err("candidate must be a plain policy, not imported history");
    }
    let file = env::var_os("STRATUM_CORE_MODULE_TRUST_FILE");
    let current_document = if let Some(path) = file {
        if env::var_os("STRATUM_CORE_MODULE_PUBLISHER").is_some()
            || env::var_os("STRATUM_CORE_MODULE_PUBLISHER_KEY").is_some()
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
        TrustStore::configured(
            "STRATUM_CORE_MODULE_TRUST_FILE",
            "STRATUM_CORE_MODULE_PUBLISHER",
            "STRATUM_CORE_MODULE_PUBLISHER_KEY",
        )?
        .ok_or("explicit current module publisher trust required")?
    };
    let mut result = plan(Path::new(&root), current, candidate.trust()?)?;
    if let Some(document) = current_document {
        result.current_policy_sha256 = Some(document.policy_sha256());
        result.current_file_sha256 = Some(document.file_sha256().into());
    }
    result.candidate_policy_sha256 = Some(candidate.policy_sha256());
    Ok(result)
}
