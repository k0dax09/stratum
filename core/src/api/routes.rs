//! HTTP route composition, body limits and TLS-only middleware.
use super::task_routes::dispatch;
use super::{
    catalog, enrollment, module_catalog_view, module_import, module_install, module_observations,
    module_registry, policy_status, reconciliation, recovery, recovery_health, registry,
    rollout_plan, script_run, service_operations, task_routes, ApiError, App, SecureTransport,
};
use axum::{
    extract::DefaultBodyLimit,
    response::Response,
    routing::{delete, get, post},
    Router,
};

// Only the real TLS transport layer inserts this extension; request headers
// alone cannot signal a secure connection.
async fn require_https(
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> Result<Response, ApiError> {
    if request.extensions().get::<SecureTransport>().is_none() {
        return Err(ApiError::forbidden());
    }
    Ok(next.run(request).await)
}
fn managed_routes() -> Router<App> {
    Router::new()
        .route("/v1/scripts", get(script_run::list))
        .route("/v1/scripts/run", post(script_run::run))
        .route(
            "/v1/agent/script-artifacts/{task_id}",
            get(script_run::artifact),
        )
        .route("/v1/modules", get(module_catalog_view::list))
        .route("/v1/modules/revoked", get(module_catalog_view::revoked))
        .route(
            "/v1/modules/trust-history",
            get(module_catalog_view::trust_history),
        )
        .route("/v1/modules/trust-status", get(policy_status::status))
        .route("/v1/modules/observations", get(module_observations::status))
        .route(
            "/v1/modules/update-candidates",
            get(module_observations::update_candidates),
        )
        .route(
            "/v1/modules/update-overview",
            get(module_observations::update_overview),
        )
        .route(
            "/v1/modules/admissions",
            get(module_catalog_view::admissions),
        )
        .route(
            "/v1/modules/admission-errors",
            get(module_catalog_view::admission_errors),
        )
        .route(
            "/v1/modules/import",
            post(module_import::import)
                .layer(DefaultBodyLimit::max(module_import::MAX_IMPORT_BODY)),
        )
        .route("/v1/module-registry/releases", get(module_registry::list))
        .route(
            "/v1/module-registry/refresh",
            post(module_registry::refresh),
        )
        .route(
            "/v1/module-registry/import-preview",
            post(module_registry::preview_import).layer(DefaultBodyLimit::max(2048)),
        )
        .route(
            "/v1/module-registry/import",
            post(module_registry::import).layer(DefaultBodyLimit::max(2048)),
        )
        .route("/v1/modules/install", post(module_install::install))
        .route(
            "/v1/modules/install-preview",
            post(module_install::preview_install),
        )
        .route("/v1/modules/replace", post(module_install::replace))
        .route("/v1/modules/remove", post(module_install::remove))
        .route("/v1/modules/status", post(module_install::status))
        .route("/v1/modules/invoke", post(module_install::invoke))
        .route(
            "/v1/agent/module-artifacts/{task_id}",
            get(module_install::artifact),
        )
        .route("/v1/reconciliation/fences", get(reconciliation::list))
        .route(
            "/v1/service-operations/epoch",
            post(service_operations::activate).layer(DefaultBodyLimit::max(256)),
        )
        .route(
            "/v1/service-operations",
            post(service_operations::admit).layer(DefaultBodyLimit::max(2048)),
        )
        .route(
            "/v1/service-operations/{id}",
            get(service_operations::inspect),
        )
        .route(
            "/v1/agent/service-operations/{id}/claim",
            post(service_operations::claim).layer(DefaultBodyLimit::max(256)),
        )
        .route(
            "/v1/agent/service-operations/receipt",
            post(service_operations::report).layer(DefaultBodyLimit::max(2048)),
        )
        .route_layer(axum::middleware::from_fn(require_https))
}

pub fn router(app: App) -> Router {
    Router::new()
        .route(
            "/v1/groups",
            get(registry::groups).post(registry::create_group),
        )
        .route(
            "/v1/devices",
            get(registry::devices).post(registry::register_device),
        )
        .route("/v1/devices/{id}", get(registry::device))
        .route("/v1/devices/{id}/key", delete(enrollment::revoke))
        .route("/v1/devices/{id}/key/reissue", post(enrollment::reissue))
        .route(
            "/v1/devices/{id}/recovery-key",
            axum::routing::put(recovery::register_key),
        )
        .route("/v1/invitations", post(enrollment::create_invitation))
        .route("/v1/packages", get(catalog::list).put(catalog::replace))
        .route("/v1/operators", post(registry::register_operator))
        .route("/v1/tasks", get(task_routes::tasks).post(dispatch))
        .merge(managed_routes())
        .route("/v1/batches/{id}/cancel", post(task_routes::cancel_batch))
        .route(
            "/v1/rollouts",
            get(rollout_plan::list)
                .post(rollout_plan::create)
                .layer(DefaultBodyLimit::max(128 * 1024)),
        )
        .route("/v1/rollouts/{id}", get(rollout_plan::get))
        .route("/v1/rollouts/{id}/stop", post(rollout_plan::stop))
        .route("/v1/rollouts/{id}/recovery", get(rollout_plan::recovery))
        .route(
            "/v1/rollouts/{id}/recovery/proofs/{task_id}",
            get(recovery::inspect_proof),
        )
        .route(
            "/v1/rollouts/{id}/recovery/challenges",
            post(recovery::issue_challenge),
        )
        .route(
            "/v1/rollouts/{id}/recovery/health-challenges",
            post(recovery_health::issue_challenge),
        )
        .route(
            "/v1/rollouts/{id}/stages/{stage}",
            get(rollout_plan::get_stage),
        )
        .route(
            "/v1/rollouts/{id}/stages/{stage}/submit",
            post(rollout_plan::submit_stage),
        )
        .route("/v1/events", get(task_routes::events))
        .route("/v1/agent/enroll", post(enrollment::enroll))
        .route("/v1/agent/claim", post(task_routes::claim))
        .route(
            "/v1/agent/recovery-proofs",
            post(recovery::accept_proof).layer(axum::middleware::from_fn(require_https)),
        )
        .route(
            "/v1/agent/recovery-health-proofs",
            post(recovery_health::accept_proof).layer(axum::middleware::from_fn(require_https)),
        )
        .route("/v1/agent/tasks/{id}/report", post(task_routes::report))
        .layer(DefaultBodyLimit::max(16 * 1024))
        .with_state(app)
}
