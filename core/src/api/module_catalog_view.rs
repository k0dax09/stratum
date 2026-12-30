//! Read-only global catalog projections, independent of task dispatch.
use super::*;

// Filters only verified signed metadata from the local global catalog.
// No group parameter, filesystem access, external index or fuzzy version choice.
#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CatalogFilters {
    q: Option<String>,
    id: Option<String>,
    version: Option<String>,
    publisher: Option<String>,
    schema: Option<String>,
    platform: Option<String>,
    capability: Option<String>,
}

impl CatalogFilters {
    fn validate(&self) -> Result<(), ApiError> {
        use crate::module_bundle::{self, RuntimeKind};
        if self.q.as_ref().is_some_and(|q| {
            q.is_empty() || q.len() > 128 || q.trim() != q || q.chars().any(char::is_control)
        }) || self
            .id
            .as_deref()
            .is_some_and(|id| !module_bundle::valid_id(id))
            || self
                .version
                .as_deref()
                .is_some_and(|v| !module_bundle::valid_version(v))
            || self
                .publisher
                .as_deref()
                .is_some_and(|id| !module_bundle::valid_id(id))
            || self
                .schema
                .as_deref()
                .is_some_and(|s| !matches!(s, "ping" | "package_assess" | "read_report"))
            || self.platform.as_deref().is_some_and(|p| {
                !matches!(
                    RuntimeKind::from_platform(p),
                    Some(RuntimeKind::Static | RuntimeKind::Python3)
                )
            })
            || self
                .capability
                .as_deref()
                .is_some_and(|c| !module_bundle::READ_CAPABILITIES.contains(&c))
        {
            return Err(ApiError::bad("invalid module catalog filter"));
        }
        Ok(())
    }

    fn matches(&self, release: &crate::module_bundle::Release, q: Option<&str>) -> bool {
        self.id.as_ref().is_none_or(|v| v == &release.id)
            && self.version.as_ref().is_none_or(|v| v == &release.version)
            && self
                .publisher
                .as_ref()
                .is_none_or(|v| v == &release.publisher)
            && self.schema.as_ref().is_none_or(|v| v == &release.schema)
            && self
                .platform
                .as_ref()
                .is_none_or(|v| v == &release.platform)
            && self
                .capability
                .as_ref()
                .is_none_or(|v| release.permissions.contains(v))
            && q.is_none_or(|q| {
                [
                    &release.id,
                    &release.version,
                    &release.publisher,
                    &release.author,
                    &release.license,
                    &release.schema,
                    &release.platform,
                ]
                .into_iter()
                .chain(release.permissions.iter())
                .any(|field| field.to_lowercase().contains(q))
            })
    }
}

pub(super) async fn list(
    actor: Actor,
    State(app): State<App>,
    filters: Result<Query<CatalogFilters>, axum::extract::rejection::QueryRejection>,
) -> Result<Json<Value>, ApiError> {
    actor.admin()?;
    let Query(filters) = filters.map_err(|_| ApiError::bad("invalid module catalog query"))?;
    filters.validate()?;
    let catalog = app.module_catalog()?;
    Ok(Json(project(&catalog, &filters)))
}

fn project(catalog: &crate::module_catalog::Catalog, filters: &CatalogFilters) -> Value {
    let q = filters.q.as_ref().map(|q| q.to_lowercase());
    // The immutable snapshot outlives this projection. Filter borrowed
    // metadata before materializing the existing JSON response value.
    let items: Vec<_> = catalog
        .active_releases()
        .filter(|r| filters.matches(r, q.as_deref()))
        .collect();
    json!({"items":items})
}

pub(super) async fn revoked(actor: Actor, State(app): State<App>) -> Result<Json<Value>, ApiError> {
    actor.admin()?;
    Ok(Json(json!({"items": app.module_catalog()?.revoked()})))
}

pub(super) async fn trust_history(
    actor: Actor,
    State(app): State<App>,
) -> Result<Json<Value>, ApiError> {
    actor.admin()?;
    let history = app.0.module_policy_history.as_ref().ok_or(ApiError(
        StatusCode::SERVICE_UNAVAILABLE,
        "module policy file history unavailable",
    ))?;
    Ok(Json(json!(history)))
}

pub(super) async fn admissions(
    actor: Actor,
    State(app): State<App>,
) -> Result<Json<Value>, ApiError> {
    actor.admin()?;
    Ok(Json(json!({"items": app.module_catalog()?.admissions()})))
}

/// Authorized online error history, separate from successful signed receipts.
pub(super) async fn admission_errors(
    actor: Actor,
    State(app): State<App>,
) -> Result<Json<crate::modules::admission_journal::AdmissionErrorHistory>, ApiError> {
    actor.admin()?;
    if app.0.module_admission_journal.is_none() {
        return Err(ApiError(
            StatusCode::SERVICE_UNAVAILABLE,
            "module admission error journal not configured",
        ));
    }
    let history = tokio::task::spawn_blocking(move || {
        app.0
            .module_admission_journal
            .as_ref()
            .ok_or(ApiError(
                StatusCode::SERVICE_UNAVAILABLE,
                "module admission error journal not configured",
            ))?
            .history()
            .map_err(|error| {
                eprintln!("module admission error journal read failed: {error}");
                ApiError(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "module admission error journal unavailable",
                )
            })
    })
    .await
    .map_err(ApiError::internal)??;
    Ok(Json(history))
}

#[cfg(test)]
mod projection_tests {
    use super::*;
    use crate::module_bundle::{self, Release, SignedRelease};
    use crate::module_catalog::Catalog;
    use crate::publisher_trust::TrustStore;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    fn signed_catalog() -> (tempfile::TempDir, Catalog) {
        let root = tempfile::tempdir().unwrap();
        let key = Ed25519KeyPair::from_seed_unchecked(&[69; 32]).unwrap();
        let payload = b"print('synthetic catalog metadata fixture')\n";
        let ids: Vec<_> = (0..32).map(|i| format!("probe-{i:02}")).collect();
        let trust = TrustStore::parse(&serde_json::to_vec(&json!({
            "publishers":[{"id":"lab","public_key":module_bundle::encode_hex(key.public_key().as_ref()),"ids":ids}],
            "revoked_module_ids":["probe-00"]
        })).unwrap()).unwrap();
        for i in 0..32 {
            for version in ["1.0.0", "2.0.0"] {
                let release = Release {
                    id: format!("probe-{i:02}"),
                    version: version.into(),
                    protocol: 1,
                    schema: "read_report".into(),
                    platform: "linux-x86_64-python3".into(),
                    publisher: "lab".into(),
                    author: format!("Автор {i:02}"),
                    license: "Apache-2.0".into(),
                    permissions: vec!["inventory.read".into(), "package.read".into()],
                    size: payload.len() as u64,
                    sha256: module_bundle::encode_hex(
                        ring::digest::digest(&ring::digest::SHA256, payload).as_ref(),
                    ),
                };
                let dir = root.path().join(&release.id).join(version);
                std::fs::create_dir_all(&dir).unwrap();
                let signature = module_bundle::encode_hex(
                    key.sign(&module_bundle::signing_bytes(&release)).as_ref(),
                );
                std::fs::write(
                    dir.join("release.json"),
                    serde_json::to_vec(&SignedRelease { release, signature }).unwrap(),
                )
                .unwrap();
                std::fs::write(dir.join("module"), payload).unwrap();
            }
        }
        let catalog = Catalog::open_with_trust(root.path(), trust).unwrap();
        assert_eq!(catalog.release_count(), 64);
        (root, catalog)
    }

    // Historical projection, intentionally retained only in tests to compare
    // the exact JSON bytes and identity order of the production serializer.
    fn owned_projection(catalog: &Catalog, filters: &CatalogFilters) -> Value {
        let q = filters.q.as_ref().map(|q| q.to_lowercase());
        let items: Vec<_> = catalog
            .list()
            .into_iter()
            .filter(|r| filters.matches(r, q.as_deref()))
            .collect();
        json!({"items":items})
    }
    fn cases() -> Vec<(&'static str, CatalogFilters, usize)> {
        vec![
            ("all", CatalogFilters::default(), 62),
            (
                "exact",
                CatalogFilters {
                    id: Some("probe-12".into()),
                    ..Default::default()
                },
                2,
            ),
            (
                "exact-version",
                CatalogFilters {
                    id: Some("probe-12".into()),
                    version: Some("2.0.0".into()),
                    ..Default::default()
                },
                1,
            ),
            (
                "revoked",
                CatalogFilters {
                    id: Some("probe-00".into()),
                    ..Default::default()
                },
                0,
            ),
            (
                "unicode",
                CatalogFilters {
                    q: Some("АВТОР 12".into()),
                    ..Default::default()
                },
                2,
            ),
            (
                "all-query",
                CatalogFilters {
                    q: Some("inventory.read".into()),
                    ..Default::default()
                },
                62,
            ),
            (
                "miss",
                CatalogFilters {
                    q: Some("not-in-catalog".into()),
                    ..Default::default()
                },
                0,
            ),
            (
                "combined",
                CatalogFilters {
                    q: Some("PROBE-12".into()),
                    publisher: Some("lab".into()),
                    schema: Some("read_report".into()),
                    platform: Some("linux-x86_64-python3".into()),
                    capability: Some("package.read".into()),
                    ..Default::default()
                },
                2,
            ),
        ]
    }
    #[test]
    fn active_catalog_projection_retains_exact_bytes_order_and_policy_exclusions() {
        let (_root, catalog) = signed_catalog();
        assert_eq!(catalog.active_releases().count(), 62);
        for release in catalog.active_releases() {
            let signed = catalog.get(&release.id, &release.version).unwrap();
            assert!(std::ptr::eq(release, &signed.release));
        }
        for (name, filters, count) in cases() {
            filters.validate().unwrap();
            let actual = project(&catalog, &filters);
            let baseline = owned_projection(&catalog, &filters);
            let rows = actual["items"].as_array().unwrap();
            assert_eq!(rows.len(), count, "{name}");
            assert_eq!(
                serde_json::to_vec(&actual).unwrap(),
                serde_json::to_vec(&baseline).unwrap(),
                "{name}"
            );
            let identities: Vec<_> = rows
                .iter()
                .map(|r| (r["id"].as_str().unwrap(), r["version"].as_str().unwrap()))
                .collect();
            assert!(identities.windows(2).all(|w| w[0] < w[1]), "{name}");
            assert!(identities.iter().all(|(id, _)| *id != "probe-00"), "{name}");
            assert!(
                rows.iter()
                    .all(|r| r["sha256"].as_str().is_some_and(|v| v.len() == 64)),
                "{name}"
            );
        }
    }
}
