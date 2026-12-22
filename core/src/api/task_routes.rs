//! Typed task assignment and lease/report HTTP routes.
use super::{
    catalog, event, module_install, require_group, script_run, storage, valid_id, Actor, ApiError,
    App, GroupQuery,
};
use crate::contract::{Action, Report};
use axum::{
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use rusqlite::{params, OptionalExtension, TransactionBehavior};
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
        let catalog = app.0.modules.as_ref().ok_or(module_install::UNAVAILABLE)?;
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
            let catalog = app.0.modules.as_ref().ok_or(module_install::UNAVAILABLE)?;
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
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let (status, receipt) = dispatch_locked(&tx, &actor, key, request)?;
    tx.commit()?;
    Ok((status, Json(receipt)))
}

pub(super) fn dispatch_locked(
    tx: &rusqlite::Transaction<'_>,
    actor: &Actor,
    key: &str,
    request: storage::DispatchRequest,
) -> Result<(StatusCode, storage::DispatchResult), ApiError> {
    let action = request.canonical_action;
    let input = request.input;
    let expected = input.expected_devices.as_ref();
    require_group(tx, &input.group)?;
    let existing = tx
        .query_row(
            "SELECT id, group_id, action FROM batches WHERE actor = ?1 AND request_key = ?2",
            params![actor.audit_id(), key],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                ))
            },
        )
        .optional()?;
    let (status, batch_id) = if let Some((id, group, stored_action)) = existing {
        if group != input.group || stored_action != action {
            return Err(ApiError::conflict(
                "idempotency key was used with a different request",
            ));
        }
        if let Some(expected) = expected {
            let mut query =
                tx.prepare("SELECT device_id FROM tasks WHERE batch_id = ?1 ORDER BY device_id")?;
            let rows = query.query_map([id], |row| row.get::<_, String>(0))?;
            if &rows.collect::<Result<Vec<_>, _>>()? != expected {
                return Err(ApiError::conflict(
                    "existing batch differs from expected devices",
                ));
            }
        }
        (StatusCode::OK, id)
    } else {
        if let Some(expected) = expected {
            let mut query = tx.prepare("SELECT id FROM devices WHERE group_id = ?1 ORDER BY id")?;
            let rows = query.query_map([&input.group], |row| row.get::<_, String>(0))?;
            if &rows.collect::<Result<Vec<_>, _>>()? != expected {
                return Err(ApiError::conflict("group differs from expected devices"));
            }
        }
        let compatibility = storage::compatibility::Compatibility::for_action(&input.action);
        if let Some(missing_roster) = compatibility.roster_requirement() {
            for id in expected.ok_or_else(|| ApiError::bad(missing_roster))? {
                let detail = storage::device_card(tx, id, &input.group)?
                    .and_then(|card| card.inventory_detail);
                compatibility
                    .check(detail.as_deref())
                    .map_err(ApiError::conflict)?;
            }
        }
        if let Some(packages) = input.action.catalog_packages() {
            if catalog::read(tx, &input.group)? != packages {
                return Err(ApiError::conflict(
                    "group package list changed; refresh it before assigning",
                ));
            }
        }
        tx.execute(
            "INSERT INTO batches (actor, request_key, group_id, action) VALUES (?1, ?2, ?3, ?4)",
            params![actor.audit_id(), key, input.group, action],
        )?;
        let id = tx.last_insert_rowid();
        let count = tx.execute(
            "INSERT INTO tasks (batch_id, device_id) SELECT ?1, id FROM devices
             WHERE group_id = ?2 ORDER BY id",
            params![id, input.group],
        )?;
        if count == 0 {
            return Err(ApiError::conflict("group has no registered devices"));
        }
        event(
            tx,
            &input.group,
            actor,
            "batch.dispatched",
            &id.to_string(),
            None,
        )?;
        (StatusCode::CREATED, id)
    };
    let task_ids = {
        let mut query = tx.prepare("SELECT id FROM tasks WHERE batch_id = ?1 ORDER BY id")?;
        let rows = query.query_map([batch_id], |row| row.get::<_, i64>(0))?;
        rows.collect::<Result<Vec<_>, _>>()?
    };
    Ok((status, storage::DispatchResult { batch_id, task_ids }))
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
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if tx
        .query_row(
            "SELECT id FROM batches WHERE id=?1 AND group_id=?2",
            params![id, scope.group],
            |row| row.get::<_, i64>(0),
        )
        .optional()?
        .is_none()
    {
        return Err(ApiError::missing());
    }
    let rows = {
        let mut query = tx.prepare(
            "SELECT id,status,attempt,lease_until,detail FROM tasks WHERE batch_id=?1 ORDER BY id",
        )?;
        let rows = query.query_map([id], |row| {
            Ok(storage::CancelTask {
                id: row.get(0)?,
                status: row.get(1)?,
                attempt: row.get(2)?,
                lease_until: row.get(3)?,
                detail: row.get(4)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>()?
    };
    match storage::cancel_state(&rows) {
        storage::CancelState::Ready => {
            tx.execute(
                "UPDATE tasks SET status='failed', detail=?1 WHERE batch_id=?2",
                params![storage::CANCELLED_DETAIL, id],
            )?;
            event(
                &tx,
                &scope.group,
                &actor,
                "batch.cancelled",
                &id.to_string(),
                None,
            )?;
        }
        storage::CancelState::AlreadyCancelled => {}
        storage::CancelState::Conflict => return Err(ApiError::conflict(storage::CANCEL_CONFLICT)),
    }
    let task_ids = rows.into_iter().map(|row| row.id).collect();
    tx.commit()?;
    Ok(Json(storage::DispatchResult {
        batch_id: id,
        task_ids,
    }))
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
    require_group(&db, &scope.group)?;
    let order = if scope.recent {
        "DESC LIMIT 5"
    } else {
        "ASC LIMIT 200"
    };
    let mut query = db.prepare(&format!(
        "SELECT tasks.id, batch_id, device_id, action, status, attempt, lease_until, detail
         FROM tasks JOIN batches ON batches.id = tasks.batch_id
         WHERE group_id = ?1 AND tasks.id > ?2 AND (?3 IS NULL OR device_id = ?3) AND (?4 IS NULL OR batch_id=?4)
         ORDER BY tasks.id {order}",
    ))?;
    let rows = query.query_map(
        params![scope.group, scope.after, scope.device, scope.batch_id],
        |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, i64>(5)?,
                row.get::<_, Option<i64>>(6)?,
                row.get::<_, Option<String>>(7)?,
            ))
        },
    )?;
    let mut results = Vec::new();
    for row in rows {
        let (id, batch_id, device, stored_action, status, attempt, lease_until, detail) = row?;
        let action: Action = serde_json::from_str(&stored_action).map_err(ApiError::internal)?;
        let action = action
            .for_device(&device)
            .ok_or_else(|| ApiError::internal("missing snapshot target for task"))?;
        results.push(storage::TaskSummary {
            id,
            batch_id,
            device,
            action,
            status,
            attempt,
            lease_until,
            detail,
        });
    }
    Ok(Json(results))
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
    require_group(&db, &scope.group)?;
    let mut query = db.prepare(
        "SELECT id, actor, event, object, attempt, at FROM events
         WHERE group_id = ?1 AND id > ?2 ORDER BY id LIMIT 200",
    )?;
    let rows = query.query_map(params![scope.group, scope.after], |row| {
        Ok(storage::AuditRecord {
            id: row.get(0)?,
            actor: row.get(1)?,
            event: row.get(2)?,
            object: row.get(3)?,
            attempt: row.get(4)?,
            at: row.get(5)?,
        })
    })?;
    Ok(Json(rows.collect::<Result<_, _>>()?))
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
        match storage::claim_task(
            &mut db,
            agent,
            capable,
            script_capable,
            lifecycle_capable,
            report_capable,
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
