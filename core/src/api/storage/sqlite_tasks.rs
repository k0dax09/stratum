//! SQLite batch transactions and task/audit read models.
use crate::api::{
    catalog, event, require_group, storage, task_routes::TaskQuery, Actor, ApiError, GroupQuery,
};
use crate::contract::Action;
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};

pub(in crate::api) fn dispatch(
    db: &mut Connection,
    actor: &Actor,
    key: &str,
    request: storage::DispatchRequest,
) -> Result<(bool, storage::DispatchResult), ApiError> {
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let result = dispatch_locked(&tx, actor, key, request)?;
    tx.commit()?;
    Ok(result)
}

pub(in crate::api) fn dispatch_locked(
    tx: &rusqlite::Transaction<'_>,
    actor: &Actor,
    key: &str,
    request: storage::DispatchRequest,
) -> Result<(bool, storage::DispatchResult), ApiError> {
    let artifact_retry_required = request.artifact_retry_required;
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
    let (created, batch_id) = if let Some((id, group, stored_action)) = existing {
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
        (false, id)
    } else {
        check_new_roster(tx, &input, artifact_retry_required)?;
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
        (true, id)
    };
    let task_ids = {
        let mut query = tx.prepare("SELECT id FROM tasks WHERE batch_id = ?1 ORDER BY id")?;
        let rows = query.query_map([batch_id], |row| row.get::<_, i64>(0))?;
        rows.collect::<Result<Vec<_>, _>>()?
    };
    Ok((created, storage::DispatchResult { batch_id, task_ids }))
}

fn check_new_roster(
    tx: &rusqlite::Transaction<'_>,
    input: &storage::DispatchInput,
    artifact_retry_required: bool,
) -> Result<(), ApiError> {
    let expected = input.expected_devices.as_ref();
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
            let detail =
                storage::device_card(tx, id, &input.group)?.and_then(|card| card.inventory_detail);
            compatibility
                .check(detail.as_deref())
                .map_err(ApiError::conflict)?;
            if artifact_retry_required
                && !storage::compatibility::artifact_retry_compatible(detail.as_deref())
            {
                return Err(ApiError::conflict(
                    storage::compatibility::ARTIFACT_RETRY_INCOMPATIBLE,
                ));
            }
        }
    }
    Ok(())
}

pub(in crate::api) fn preview_install(
    db: &mut Connection,
    request: &storage::DispatchRequest,
) -> Result<(), ApiError> {
    let tx = db.transaction_with_behavior(TransactionBehavior::Deferred)?;
    require_group(&tx, &request.input.group)?;
    let count: i64 = tx.query_row(
        "SELECT count(*) FROM (SELECT id FROM devices WHERE group_id=?1 LIMIT 65)",
        [&request.input.group],
        |r| r.get(0),
    )?;
    if count > 64 {
        return Err(ApiError::conflict("group differs from expected devices"));
    }
    check_new_roster(&tx, &request.input, request.artifact_retry_required)?;
    tx.commit()?;
    Ok(())
}

pub(in crate::api) fn cancel_batch(
    db: &mut Connection,
    actor: &Actor,
    group: &str,
    id: i64,
) -> Result<storage::DispatchResult, ApiError> {
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if tx
        .query_row(
            "SELECT id FROM batches WHERE id=?1 AND group_id=?2",
            params![id, group],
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
            event(&tx, group, actor, "batch.cancelled", &id.to_string(), None)?;
        }
        storage::CancelState::AlreadyCancelled => {}
        storage::CancelState::Conflict => return Err(ApiError::conflict(storage::CANCEL_CONFLICT)),
    }
    let task_ids = rows.into_iter().map(|row| row.id).collect();
    tx.commit()?;
    Ok(storage::DispatchResult {
        batch_id: id,
        task_ids,
    })
}

pub(in crate::api) fn list_tasks(
    db: &Connection,
    scope: TaskQuery,
) -> Result<Vec<storage::TaskSummary>, ApiError> {
    require_group(db, &scope.group)?;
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
    Ok(results)
}

pub(in crate::api) fn list_events(
    db: &Connection,
    scope: GroupQuery,
) -> Result<Vec<storage::AuditRecord>, ApiError> {
    require_group(db, &scope.group)?;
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
    Ok(rows.collect::<Result<_, _>>()?)
}
