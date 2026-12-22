//! Typed task assignment and lease/report HTTP routes.
use super::{script_run, storage, valid_id, Actor, ApiError, App, GroupQuery};
use crate::contract::{Action, Report};
use axum::{
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use serde::Deserialize;

pub(super) async fn dispatch(
    actor: Actor,
    State(app): State<App>,
    headers: HeaderMap,
    Json(input): Json<storage::DispatchInput>,
) -> Result<(StatusCode, Json<storage::DispatchResult>), ApiError> {
    actor.operator_group(&input.group, true)?;
    if let Action::ModuleInstall { release } = &input.action {
        actor.admin()?;
        let catalog = app.module_catalog()?;
        if catalog.get(&release.release.id, &release.release.version) != Some(release) {
            return Err(ApiError::conflict(
                "module release is not in trusted catalog",
            ));
        }
        if !matches!(input.expected_devices.as_ref(),Some(ids) if (1..=64).contains(&ids.len())) {
            return Err(ApiError::bad(
                "module installation requires explicit group roster (1–64 devices)",
            ));
        }
        // Verify the artifact before queuing; the agent independently verifies again.
        catalog.artifact(release).map_err(ApiError::internal)?;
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
            catalog.artifact(release).map_err(ApiError::internal)?;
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
        catalog.artifact(script).map_err(ApiError::internal)?;
    }
    let key = headers
        .get("idempotency-key")
        .and_then(|value| value.to_str().ok())
        .filter(|key| valid_id(key))
        .ok_or_else(|| ApiError::bad("invalid or missing idempotency key"))?;
    let request = storage::DispatchRequest::new(input)?;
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
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let capable = headers
        .get("x-stratum-module-install")
        .is_some_and(|v| v == "1");
    let report_capable = headers
        .get("x-stratum-module-read-report")
        .is_some_and(|v| v == "1");
    let lifecycle_capable = headers
        .get("x-stratum-module-lifecycle")
        .is_some_and(|v| v == "1");
    let script_capable = headers
        .get("x-stratum-script-run")
        .is_some_and(|v| v == "1");
    let (device, group, credential) = actor.agent()?;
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
            match storage::postgres::claim_task_capable(
                &mut db,
                agent,
                capable,
                script_capable,
                lifecycle_capable,
                report_capable,
                &policy,
            )
            .await?
            {
                Some(assignment) => Json(assignment).into_response(),
                None => StatusCode::NO_CONTENT.into_response(),
            },
        );
    }
    let mut db = app.db()?;
    Ok(
        match storage::claim_task_verified(
            &mut db,
            agent,
            capable,
            script_capable,
            lifecycle_capable,
            report_capable,
            &policy,
        )? {
            Some(assignment) => Json(assignment).into_response(),
            None => StatusCode::NO_CONTENT.into_response(),
        },
    )
}

pub(super) async fn report(
    actor: Actor,
    State(app): State<App>,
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
        storage::postgres::report_task(&mut db, agent, id, input).await?;
        return Ok(StatusCode::NO_CONTENT);
    }
    let mut db = app.db()?;
    storage::report_task(&mut db, agent, id, input)?;
    Ok(StatusCode::NO_CONTENT)
}
