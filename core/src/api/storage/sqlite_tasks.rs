//! SQLite batch transactions and task/audit read models.
use crate::api::{
    catalog, event, require_group, storage, task_routes::TaskQuery, Actor, ApiError, GroupQuery,
};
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
        let expected = expected.ok_or_else(|| ApiError::bad(missing_roster))?;
        if expected.is_empty() {
            return Ok(());
        }
        let inventories = storage::dispatch_inventory(tx, &input.group)?;
        if inventories.iter().map(|(id, _)| id).ne(expected.iter()) {
            return Err(ApiError::conflict("group differs from expected devices"));
        }
        for (_, detail) in inventories {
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

fn task_history_sql(scope: &TaskQuery) -> String {
    let order = if scope.recent {
        "DESC LIMIT 5"
    } else {
        "ASC LIMIT 200"
    };
    if scope.batch_id.is_none() && scope.device.is_some() {
        // The existing (device_id,status,id) index provides an ordered stream
        // for each of the four schema-constrained states. Merge streams by ID
        // and stop at the page limit, rather than scanning unrelated devices
        // or sorting the selected device's entire history. Each branch keeps
        // the authoritative batch group scope and cursor.
        let branches = ["queued", "leased", "applied", "failed"].map(|status| {
            format!(
                "SELECT tasks.id AS task_id,batch_id,device_id,action,status,attempt,lease_until,detail
                 FROM tasks JOIN batches ON batches.id = tasks.batch_id
                 WHERE group_id = ?1 AND tasks.id > ?2 AND device_id = ?3
                 AND ?4 IS NULL AND status = '{status}'"
            )
        });
        return format!("{} ORDER BY task_id {order}", branches.join(" UNION ALL "));
    }
    // A selected batch can use UNIQUE(batch_id, device_id) directly.
    // The nullable OR predicate hides this index from SQLite and may scan
    // the entire task history just to find the last five tasks of an old batch.
    // Unfiltered history keeps the existing primary-key ordering plan.
    let (device_filter, batch_filter) = if scope.batch_id.is_some() {
        (
            if scope.device.is_some() {
                "device_id = ?3"
            } else {
                "?3 IS NULL"
            },
            "batch_id = ?4",
        )
    } else {
        ("(?3 IS NULL OR device_id = ?3)", "?4 IS NULL")
    };
    format!(
        "SELECT tasks.id, batch_id, device_id, action, status, attempt, lease_until, detail
         FROM tasks JOIN batches ON batches.id = tasks.batch_id
         WHERE group_id = ?1 AND tasks.id > ?2 AND {device_filter} AND {batch_filter}
         ORDER BY tasks.id {order}",
    )
}

pub(in crate::api) fn list_tasks(
    db: &Connection,
    scope: TaskQuery,
) -> Result<Vec<storage::TaskSummary>, ApiError> {
    require_group(db, &scope.group)?;
    let mut query = db.prepare(&task_history_sql(&scope))?;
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
    let mut history = storage::HistoryActionCache::default();
    for row in rows {
        let (id, batch_id, device, stored_action, status, attempt, lease_until, detail) = row?;
        let action = history
            .project(batch_id, std::borrow::Cow::Owned(stored_action), &device)
            .map_err(ApiError::internal)?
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

#[cfg(test)]
mod history_tests {
    use super::*;
    use rusqlite::{types::Value, StatementStatus};

    fn baseline(recent: bool) -> String {
        let order = if recent {
            "DESC LIMIT 5"
        } else {
            "ASC LIMIT 200"
        };
        format!(
            "SELECT tasks.id, batch_id, device_id, action, status, attempt, lease_until, detail
             FROM tasks JOIN batches ON batches.id = tasks.batch_id
             WHERE group_id = ?1 AND tasks.id > ?2 AND (?3 IS NULL OR device_id = ?3) AND (?4 IS NULL OR batch_id=?4)
             ORDER BY tasks.id {order}"
        )
    }

    fn query(db: &Connection, sql: &str, scope: &TaskQuery) -> (Vec<Vec<Value>>, i32) {
        let mut stmt = db.prepare(sql).unwrap();
        let rows = stmt
            .query_map(
                params![scope.group, scope.after, scope.device, scope.batch_id],
                |row| {
                    (0..8)
                        .map(|i| row.get(i))
                        .collect::<rusqlite::Result<Vec<Value>>>()
                },
            )
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        (rows, stmt.get_status(StatementStatus::VmStep))
    }

    #[test]
    fn device_history_avoids_unrelated_fleet_history() {
        let mut db = Connection::open_in_memory().unwrap();
        db.execute_batch(crate::db::SQLITE_SCHEMA).unwrap();
        let tx = db.transaction().unwrap();
        tx.execute_batch(
            "INSERT INTO groups VALUES ('lab'),('other');
                          INSERT INTO devices(id,group_id) VALUES ('sparse','other');",
        )
        .unwrap();
        let statuses = ["queued", "leased", "applied", "failed"];
        for (i, status) in statuses.iter().enumerate() {
            let batch = i as i64 + 1;
            tx.execute(
                "INSERT INTO batches VALUES (?1,'fixture',?2,'other','{\"type\":\"inventory\"}')",
                params![batch, batch.to_string()],
            )
            .unwrap();
            tx.execute(
                "INSERT INTO tasks(batch_id,device_id,status,detail) VALUES (?1,'sparse',?2,?2)",
                params![batch, status],
            )
            .unwrap();
        }
        for i in 0..64 {
            tx.execute(
                "INSERT INTO devices(id,group_id) VALUES (?1,'lab')",
                [format!("pc{i:02}")],
            )
            .unwrap();
        }
        for batch in 5..=404 {
            tx.execute(
                "INSERT INTO batches VALUES (?1,'fixture',?2,'lab','{\"type\":\"inventory\"}')",
                params![batch, batch.to_string()],
            )
            .unwrap();
            for i in 0..64 {
                tx.execute(
                    "INSERT INTO tasks(batch_id,device_id,status) VALUES (?1,?2,?3)",
                    params![
                        batch,
                        format!("pc{i:02}"),
                        statuses[(batch as usize + i) % 4]
                    ],
                )
                .unwrap();
            }
        }
        tx.commit().unwrap();
        db.execute_batch("PRAGMA query_only=ON").unwrap();
        for (group, device) in [
            ("lab", "pc00"),
            ("other", "sparse"),
            ("lab", "sparse"),
            ("lab", "missing"),
        ] {
            for recent in [false, true] {
                for after in [0, 2, 25_000] {
                    let scope = TaskQuery {
                        group: group.into(),
                        after,
                        device: Some(device.into()),
                        batch_id: None,
                        recent,
                    };
                    let old = query(&db, &baseline(recent), &scope);
                    let new = query(&db, &task_history_sql(&scope), &scope);
                    assert_eq!(
                        new.0, old.0,
                        "group={group}, device={device}, recent={recent}, after={after}"
                    );
                    if after == 0 {
                        eprintln!("SQLite {} device history {group}/{device}, recent={recent}: VM steps {} -> {}", rusqlite::version(), old.1, new.1);
                        let factor = if device == "pc00" { 2 } else { 20 };
                        assert!(
                            new.1 < old.1 / factor,
                            "device history must avoid unrelated task scans: {} -> {}",
                            old.1,
                            new.1
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn dense_device_history_work_is_bounded_by_page_size() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(crate::db::SQLITE_SCHEMA).unwrap();
        db.execute_batch(
            "INSERT INTO groups VALUES ('lab');
             INSERT INTO devices(id,group_id) VALUES ('pc','lab');
             WITH RECURSIVE n(v) AS (SELECT 1 UNION ALL SELECT v+1 FROM n WHERE v<26000)
             INSERT INTO batches SELECT v,'fixture',CAST(v AS TEXT),'lab','{\"type\":\"inventory\"}' FROM n;
             INSERT INTO tasks(batch_id,device_id,status)
             SELECT id,'pc',CASE id%4 WHEN 0 THEN 'queued' WHEN 1 THEN 'leased'
               WHEN 2 THEN 'applied' ELSE 'failed' END FROM batches ORDER BY id;
             PRAGMA query_only=ON;",
        )
        .unwrap();
        for recent in [false, true] {
            let scope = TaskQuery {
                group: "lab".into(),
                after: 0,
                device: Some("pc".into()),
                batch_id: None,
                recent,
            };
            let old = query(&db, &baseline(recent), &scope);
            let new = query(&db, &task_history_sql(&scope), &scope);
            assert_eq!(new.0, old.0);
            // The merge has fixed overhead in a one-device database; do not
            // claim a speedup here, but prevent work proportional to history.
            let budget = if recent { 600 } else { 10_000 };
            eprintln!(
                "SQLite {} dense device, recent={recent}: VM steps {} -> {}",
                rusqlite::version(),
                old.1,
                new.1
            );
            assert!(new.1 < budget, "page work must stay bounded: {}", new.1);
            let expected: Vec<i64> = new
                .0
                .iter()
                .map(|row| match row[0] {
                    Value::Integer(id) => id,
                    _ => panic!("invalid task id"),
                })
                .collect();
            assert_eq!(
                list_tasks(&db, scope)
                    .unwrap()
                    .iter()
                    .map(|row| row.id)
                    .collect::<Vec<_>>(),
                expected
            );
        }
    }

    #[test]
    fn batch_history_uses_existing_index_and_preserves_scope_and_order() {
        let mut db = Connection::open_in_memory().unwrap();
        db.execute_batch(crate::db::SQLITE_SCHEMA).unwrap();
        let tx = db.transaction().unwrap();
        tx.execute_batch("INSERT INTO groups VALUES ('lab'),('other'),('empty');")
            .unwrap();
        for i in 0..64 {
            tx.execute(
                "INSERT INTO devices(id,group_id) VALUES (?1,'lab')",
                [format!("pc{i:02}")],
            )
            .unwrap();
        }
        tx.execute(
            "INSERT INTO devices(id,group_id) VALUES ('foreign','other')",
            [],
        )
        .unwrap();
        for batch in 1..=400 {
            tx.execute(
                "INSERT INTO batches VALUES (?1,'fixture',?2,'lab','{\"type\":\"inventory\"}')",
                params![batch, batch.to_string()],
            )
            .unwrap();
            for i in 0..64 {
                tx.execute(
                    "INSERT INTO tasks(batch_id,device_id) VALUES (?1,?2)",
                    params![batch, format!("pc{i:02}")],
                )
                .unwrap();
            }
        }
        tx.execute_batch("INSERT INTO batches VALUES (401,'fixture','foreign','other','{\"type\":\"inventory\"}');
                          INSERT INTO tasks(batch_id,device_id) VALUES (401,'foreign');").unwrap();
        tx.commit().unwrap();
        db.execute_batch("PRAGMA query_only=ON").unwrap();
        for group in ["lab", "other", "empty", "missing"] {
            for batch_id in [None, Some(1), Some(400), Some(401), Some(402)] {
                for device in [None, Some("pc00"), Some("foreign"), Some("missing")] {
                    for recent in [false, true] {
                        for after in [0, 32, 25600] {
                            let scope = TaskQuery {
                                group: group.into(),
                                after,
                                device: device.map(str::to_owned),
                                batch_id,
                                recent,
                            };
                            let old = query(&db, &baseline(recent), &scope);
                            let new = query(&db, &task_history_sql(&scope), &scope);
                            assert_eq!(new.0, old.0, "group={group}, batch={batch_id:?}, device={device:?}, recent={recent}, after={after}");
                        }
                    }
                }
            }
        }
        // Oldest batch in a long history, selected by batch ID in the UI.
        for device in [None, Some("pc00")] {
            let scope = TaskQuery {
                group: "lab".into(),
                after: 0,
                device: device.map(str::to_owned),
                batch_id: Some(1),
                recent: true,
            };
            let old = query(&db, &baseline(true), &scope);
            let new = query(&db, &task_history_sql(&scope), &scope);
            eprintln!(
                "SQLite {} batch history {device:?}, VM steps {} -> {}",
                rusqlite::version(),
                old.1,
                new.1
            );
            assert!(
                new.1 < old.1 / 20,
                "batch history must avoid whole-history scan: {} -> {}",
                old.1,
                new.1
            );
            let expected: Vec<i64> = new
                .0
                .iter()
                .map(|row| match row[0] {
                    Value::Integer(id) => id,
                    _ => panic!("invalid task id"),
                })
                .collect();
            let actual = list_tasks(&db, scope).unwrap();
            assert_eq!(
                actual.iter().map(|row| row.id).collect::<Vec<_>>(),
                expected
            );
        }
    }
}
