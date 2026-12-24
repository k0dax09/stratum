//! Typed task assignment and lease/report HTTP routes.
use super::{
    headers::single_header, script_run, storage, valid_id, Actor, ApiError, App, GroupQuery,
    SecureTransport,
};
use crate::contract::{Action, Report};
use axum::{
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Extension, Json,
};
use serde::Deserialize;

pub(super) async fn dispatch(
    actor: Actor,
    State(app): State<App>,
    secure: Option<Extension<SecureTransport>>,
    headers: HeaderMap,
    Json(input): Json<storage::DispatchInput>,
) -> Result<(StatusCode, Json<storage::DispatchResult>), ApiError> {
    if input.action.requires_managed_https() && secure.is_none() {
        return Err(ApiError::forbidden());
    }
    dispatch_checked(actor, State(app), headers, Json(input)).await
}

pub(super) async fn verify_install(
    app: &App,
    release: &crate::module_bundle::SignedRelease,
    expected_devices: Option<&[String]>,
) -> Result<(), ApiError> {
    let catalog = app.module_catalog()?;
    if catalog.get(&release.release.id, &release.release.version) != Some(release) {
        return Err(ApiError::conflict(
            "module release is not in trusted catalog",
        ));
    }
    if !matches!(expected_devices,Some(ids) if (1..=64).contains(&ids.len())) {
        return Err(ApiError::bad(
            "module installation requires explicit group roster (1–64 devices)",
        ));
    }
    // Verify the artifact before queuing; the agent independently verifies again.
    let release = release.clone();
    super::artifact_transfer::verify_for_dispatch(app, move || {
        catalog.artifact(&release).map_err(ApiError::internal)
    })
    .await?;
    Ok(())
}

// Managed-specific routes call this only behind require_https; the
// generic task route checks the action above before reaching shared dispatch.
pub(super) async fn dispatch_checked(
    actor: Actor,
    State(app): State<App>,
    headers: HeaderMap,
    Json(input): Json<storage::DispatchInput>,
) -> Result<(StatusCode, Json<storage::DispatchResult>), ApiError> {
    actor.operator_group(&input.group, true)?;
    if let Action::ModuleInstall { release } = &input.action {
        actor.admin()?;
        verify_install(&app, release, input.expected_devices.as_deref()).await?;
    }
    if matches!(
        &input.action,
        Action::ModuleReplace { .. }
            | Action::ModuleRemove { .. }
            | Action::ModuleStatus { .. }
            | Action::ModuleInvoke { .. }
    ) {
        actor.admin()?;
        if !matches!(input.expected_devices.as_ref(),Some(ids) if (1..=64).contains(&ids.len())) {
            return Err(ApiError::bad(
                "module lifecycle requires explicit group roster (1–64 devices)",
            ));
        }
        if let Action::ModuleReplace { release, .. } | Action::ModuleInvoke { release, .. } =
            &input.action
        {
            let catalog = app.module_catalog()?;
            if catalog.get(&release.release.id, &release.release.version) != Some(release) {
                return Err(ApiError::conflict(
                    "module release is not in trusted catalog",
                ));
            }
            let release = release.clone();
            super::artifact_transfer::verify_for_dispatch(&app, move || {
                catalog.artifact(&release).map_err(ApiError::internal)
            })
            .await?;
        }
    }
    if let Action::ScriptRun { script, .. } = &input.action {
        actor.admin()?;
        let catalog = app.0.scripts.as_ref().ok_or(script_run::UNAVAILABLE)?;
        if catalog.get(&script.script.id, &script.script.version) != Some(script) {
            return Err(ApiError::conflict(
                "script release is not in trusted catalog",
            ));
        }
        if !matches!(input.expected_devices.as_ref(),Some(ids) if (1..=64).contains(&ids.len())) {
            return Err(ApiError::bad(
                "script execution requires explicit group roster (1–64 devices)",
            ));
        }
        let script = script.clone();
        let read_app = app.clone();
        super::artifact_transfer::verify_for_dispatch(&app, move || {
            read_app
                .0
                .scripts
                .as_ref()
                .ok_or(script_run::UNAVAILABLE)?
                .artifact(&script)
                .map_err(ApiError::internal)
        })
        .await?;
    }
    let key = single_header(&headers, "idempotency-key")
        .map_err(|_| ApiError::bad("invalid or missing idempotency key"))?
        .and_then(|value| value.to_str().ok())
        .filter(|key| valid_id(key))
        .ok_or_else(|| ApiError::bad("invalid or missing idempotency key"))?;
    let mut request = storage::DispatchRequest::new(input)?;
    request.artifact_retry_required =
        app.0.artifact_limiter.is_some() && request.input.action.requires_artifact_download();
    #[cfg(feature = "postgres-storage")]
    if let Some(mut db) = app.pg().await? {
        let (created, batch) =
            storage::postgres::dispatch(&mut db, actor.pg_writer()?, key, &request).await?;
        return Ok((
            if created {
                StatusCode::CREATED
            } else {
                StatusCode::OK
            },
            Json(batch),
        ));
    }
    let mut db = app.db()?;
    let (created, receipt) = storage::sqlite_tasks::dispatch(&mut db, &actor, key, request)?;
    Ok((
        if created {
            StatusCode::CREATED
        } else {
            StatusCode::OK
        },
        Json(receipt),
    ))
}

pub(super) async fn cancel_batch(
    actor: Actor,
    State(app): State<App>,
    Path(id): Path<i64>,
    Query(scope): Query<GroupQuery>,
) -> Result<Json<storage::DispatchResult>, ApiError> {
    actor.operator_group(&scope.group, true)?;
    if id <= 0 || !valid_id(&scope.group) {
        return Err(ApiError::bad("invalid batch or group identifier"));
    }
    #[cfg(feature = "postgres-storage")]
    if let Some(mut db) = app.pg().await? {
        return Ok(Json(
            storage::postgres::cancel_batch(&mut db, actor.pg_writer()?, &scope.group, id).await?,
        ));
    }
    let mut db = app.db()?;
    Ok(Json(storage::sqlite_tasks::cancel_batch(
        &mut db,
        &actor,
        &scope.group,
        id,
    )?))
}

#[derive(Deserialize)]
pub(super) struct TaskQuery {
    pub(super) group: String,
    #[serde(default)]
    pub(super) after: i64,
    pub(super) device: Option<String>,
    pub(super) batch_id: Option<i64>,
    #[serde(default)]
    pub(super) recent: bool,
}

pub(super) async fn tasks(
    actor: Actor,
    State(app): State<App>,
    Query(scope): Query<TaskQuery>,
) -> Result<Json<Vec<storage::TaskSummary>>, ApiError> {
    actor.operator_group(&scope.group, false)?;
    if scope.device.as_deref().is_some_and(|id| !valid_id(id))
        || scope.batch_id.is_some_and(|id| id <= 0)
    {
        return Err(ApiError::bad("invalid device or batch identifier"));
    }
    #[cfg(feature = "postgres-storage")]
    if let Some(db) = app.pg().await? {
        return Ok(Json(storage::postgres::list_tasks(&db, scope).await?));
    }
    let db = app.db()?;
    Ok(Json(storage::sqlite_tasks::list_tasks(&db, scope)?))
}

pub(super) async fn events(
    actor: Actor,
    State(app): State<App>,
    Query(scope): Query<GroupQuery>,
) -> Result<Json<Vec<storage::AuditRecord>>, ApiError> {
    actor.operator_group(&scope.group, false)?;
    #[cfg(feature = "postgres-storage")]
    if let Some(db) = app.pg().await? {
        return Ok(Json(storage::postgres::list_events(&db, scope).await?));
    }
    let db = app.db()?;
    Ok(Json(storage::sqlite_tasks::list_events(&db, scope)?))
}

pub(super) async fn claim(
    actor: Actor,
    State(app): State<App>,
    secure: Option<Extension<SecureTransport>>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let (device, group, credential) = actor.agent()?;
    let supported = |name: &str| {
        single_header(&headers, name)
            .map(|value| value.is_some_and(|v| v == "1"))
            .map_err(|_| ApiError::bad("repeated agent capability header"))
    };
    let capabilities = storage::ClaimCapabilities {
        secure_transport: secure.is_some(),
        module_install: supported("x-stratum-module-install")?,
        script: supported("x-stratum-script-run")?,
        lifecycle: supported("x-stratum-module-lifecycle")?,
        read_report: supported("x-stratum-module-read-report")?,
        service_report: supported("x-stratum-module-service-report")?,
        artifact_retry: supported(crate::contract::ARTIFACT_RETRY_HEADER)?,
        artifact_retry_required: app.0.artifact_limiter.is_some(),
    };
    let catalog = app.module_catalog().ok();
    let policy = storage::ModuleClaimPolicy::new(catalog.as_deref());
    let audit_actor = actor.audit_id();
    let agent = storage::TaskAgent {
        device,
        group,
        credential: credential.as_ref(),
        audit_actor: &audit_actor,
    };
    #[cfg(feature = "postgres-storage")]
    if let Some(mut db) = app.pg().await? {
        return Ok(
            match storage::postgres::claim_task_capable(&mut db, agent, capabilities, &policy)
                .await?
            {
                Some(assignment) => Json(assignment).into_response(),
                None => StatusCode::NO_CONTENT.into_response(),
            },
        );
    }
    let mut db = app.db()?;
    Ok(
        match storage::claim_task_verified(&mut db, agent, capabilities, &policy)? {
            Some(assignment) => Json(assignment).into_response(),
            None => StatusCode::NO_CONTENT.into_response(),
        },
    )
}

pub(super) async fn report(
    actor: Actor,
    State(app): State<App>,
    secure: Option<Extension<SecureTransport>>,
    Path(id): Path<i64>,
    Json(input): Json<Report>,
) -> Result<StatusCode, ApiError> {
    let (device, group, credential) = actor.agent()?;
    if input.attempt <= 0 || input.detail.len() > 4096 {
        return Err(ApiError::bad("invalid report fields"));
    }
    let audit_actor = actor.audit_id();
    let agent = storage::TaskAgent {
        device,
        group,
        credential: credential.as_ref(),
        audit_actor: &audit_actor,
    };
    #[cfg(feature = "postgres-storage")]
    if let Some(mut db) = app.pg().await? {
        storage::postgres::report_task_verified(&mut db, agent, id, input, secure.is_some())
            .await?;
        return Ok(StatusCode::NO_CONTENT);
    }
    let mut db = app.db()?;
    storage::report_task(&mut db, agent, id, input, secure.is_some())?;
    Ok(StatusCode::NO_CONTENT)
}
