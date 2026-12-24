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
    let q = filters.q.as_ref().map(|q| q.to_lowercase());
    let catalog = app.module_catalog()?;
    let items: Vec<_> = catalog
        .list()
        .into_iter()
        .filter(|r| filters.matches(r, q.as_deref()))
        .collect();
    Ok(Json(json!({"items":items})))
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
