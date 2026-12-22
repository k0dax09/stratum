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
}

pub(crate) fn plan(
    root: &Path,
    current: TrustStore,
    candidate: TrustStore,
) -> Result<TrustPlan, &'static str> {
    // A corrupt current catalog is not a candidate-policy incompatibility.
    let catalog = Catalog::open_with_trust(root, current)?;
    let mut items = Vec::new();
    let mut affected = 0;
    for release in catalog.list() {
        let signed = catalog
            .get(&release.id, &release.version)
            .ok_or("verified release missing")?;
        let artifact = catalog.artifact(signed)?;
        let reason = match candidate.select(&release.id, Some(&release.publisher)) {
            Err(_) => Some("candidate_publisher_not_trusted"),
            Ok((publisher, key)) => {
                if module_bundle::verify_bundle(signed, &publisher, &key, &artifact).is_ok() {
                    None
                } else {
                    Some("candidate_key_rejects_signature")
                }
            }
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
        items,
    })
}

pub(crate) fn configured(candidate_path: &Path) -> Result<TrustPlan, &'static str> {
    let root = env::var_os("STRATUM_CORE_MODULE_CATALOG_DIR")
        .ok_or("explicit global catalog directory required")?;
    let current = TrustStore::configured(
        "STRATUM_CORE_MODULE_TRUST_FILE",
        "STRATUM_CORE_MODULE_PUBLISHER",
        "STRATUM_CORE_MODULE_PUBLISHER_KEY",
    )?
    .ok_or("explicit current module publisher trust required")?;
    let candidate = TrustStore::open(candidate_path)?;
    plan(Path::new(&root), current, candidate)
}
