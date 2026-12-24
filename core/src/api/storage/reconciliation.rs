//! Read-only relational snapshots for the operator's two independent fences.
use super::service_operations as ops;
use crate::api::{
    reconciliation::{page, Item, Page, Scope, Source},
    valid_id, ApiError,
};
use rusqlite::{params, Connection, TransactionBehavior};

// The same stopped-stage/issued-pending predicate used by the task queue.
// This is a visibility index, not validation of a recovery proof or rollout plan.
const ROLLOUT: &str =
    "SELECT t.id,b.group_id,t.device_id,s.rollout_id,s.stage,t.attempt,t.lease_until,t.status
      FROM rollout_stages s JOIN rollout_plans p ON p.id=s.rollout_id
      JOIN batches b ON b.id=s.batch_id JOIN tasks t ON t.batch_id=b.id
      JOIN devices d ON d.id=t.device_id AND d.group_id=b.group_id
      WHERE p.phase='stopped' AND t.status IN ('queued','leased') AND t.attempt>0
      AND b.group_id=$1 AND t.id>$2";
const SERVICE: &str = " WHERE o.group_id=$1 AND o.id>$2 AND i.operation_id IS NOT NULL
      AND (r.operation_id IS NULL OR r.outcome='uncertain')";

fn bad_row() -> ApiError {
    ApiError::internal("invalid reconciliation record")
}

fn service_item(
    raw: ops::Raw,
    now: i64,
    runtime_epoch: Option<&str>,
    db_epoch: Option<&str>,
    key: Option<&[u8]>,
) -> Result<Item, ApiError> {
    let key_active = key == Some(raw.credential.as_slice());
    let row = raw.decode()?;
    let issue = row.issue.ok_or_else(bad_row)?;
    let (state, reason, terminal_at) = if let Some(terminal) = row.terminal {
        let reason = match terminal.receipt {
            ops::Receipt::Agent {
                report: ops::Report::Uncertain,
            } => "agent_uncertain",
            ops::Receipt::Fence { reason } => match reason {
                ops::Fence::EpochClosed => "epoch_closed",
                ops::Fence::CredentialInactive => "credential_inactive",
                ops::Fence::LeaseExpired => "lease_expired",
                ops::Fence::ClockRegressed => "clock_regressed",
            },
            _ => return Err(bad_row()),
        };
        ("uncertain_fenced", reason, Some(terminal.at))
    } else {
        let reason = if db_epoch != Some(row.epoch.as_str()) {
            "epoch_closed"
        } else if runtime_epoch != Some(row.epoch.as_str()) {
            "epoch_not_active"
        } else if now < row.created_at || now < issue.issued_at {
            "clock_regressed"
        } else if !key_active {
            "credential_inactive"
        } else if now >= issue.deadline {
            "lease_expired"
        } else {
            "awaiting_receipt"
        };
        (
            if reason == "awaiting_receipt" {
                "issued_live"
            } else {
                "uncertain_fenced"
            },
            reason,
            None,
        )
    };
    Ok(Item::Service {
        id: row.id,
        group: row.group,
        device: row.device,
        epoch: row.epoch,
        unit: row.command.unit,
        verb: row.command.verb,
        issued_at: issue.issued_at,
        deadline: issue.deadline,
        terminal_at,
        state,
        reason,
    })
}

struct RolloutRow {
    id: i64,
    group: String,
    device: String,
    rollout_id: String,
    stage: String,
    attempt: i64,
    lease_until: Option<i64>,
    status: String,
}
fn rollout_item(row: RolloutRow, now: i64) -> Result<Item, ApiError> {
    if row.id <= 0
        || row.attempt <= 0
        || !valid_id(&row.group)
        || !valid_id(&row.device)
        || !valid_id(&row.rollout_id)
        || !matches!(row.stage.as_str(), "test" | "pilot" | "production")
        || !matches!(row.status.as_str(), "queued" | "leased")
    {
        return Err(bad_row());
    }
    let live = row.status == "leased" && row.lease_until.is_some_and(|v| v > now);
    Ok(Item::Rollout {
        id: row.id.to_string(),
        group: row.group,
        device: row.device,
        rollout_id: row.rollout_id,
        stage: row.stage,
        attempt: row.attempt,
        lease_until: row.lease_until,
        state: if live {
            "issued_live"
        } else {
            "uncertain_fenced"
        },
        reason: if live {
            "awaiting_receipt"
        } else {
            "stopped_rollout"
        },
    })
}

pub(in crate::api) fn sqlite(
    db: &mut Connection,
    scope: &Scope,
    runtime_epoch: Option<&str>,
) -> Result<Page, ApiError> {
    let tx = db.transaction_with_behavior(TransactionBehavior::Deferred)?;
    let version = tx.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))?;
    let now = tx.query_row("SELECT unixepoch()", [], |r| r.get::<_, i64>(0))?;
    let mut items = Vec::new();
    if scope.source.supported(version) {
        match scope.source {
            Source::Service => {
                let db_epochs = tx
                    .prepare(
                        "SELECT id FROM service_operation_epochs WHERE closed_at IS NULL LIMIT 2",
                    )?
                    .query_map([], |r| r.get::<_, String>(0))?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                if db_epochs.len() > 1 {
                    return Err(bad_row());
                }
                let db_epoch = db_epochs.first().map(String::as_str);
                let sql = format!(
                    "{}{SERVICE} AND ($3 IS NULL OR o.device_id=$3) ORDER BY o.id LIMIT 51",
                    ops::SELECT
                );
                let after = scope.after.as_deref().unwrap_or("");
                let rows = tx
                    .prepare(&sql)?
                    .query_map(params![scope.group, after, scope.device], ops::sqlite::raw)?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                for r in rows {
                    let keys = tx
                        .prepare(ops::ACTIVE_KEY)?
                        .query_map(params![r.device, r.group], |r| r.get::<_, Vec<u8>>(0))?
                        .collect::<rusqlite::Result<Vec<_>>>()?;
                    let key = if keys.len() == 1 {
                        Some(keys[0].as_slice())
                    } else {
                        None
                    };
                    items.push(service_item(r, now, runtime_epoch, db_epoch, key)?);
                }
            }
            Source::Rollout => {
                let sql =
                    format!("{ROLLOUT} AND ($3 IS NULL OR t.device_id=$3) ORDER BY t.id LIMIT 51");
                let rows = tx
                    .prepare(&sql)?
                    .query_map(
                        params![scope.group, scope.task_after(), scope.device],
                        |r| {
                            Ok(RolloutRow {
                                id: r.get(0)?,
                                group: r.get(1)?,
                                device: r.get(2)?,
                                rollout_id: r.get(3)?,
                                stage: r.get(4)?,
                                attempt: r.get(5)?,
                                lease_until: r.get(6)?,
                                status: r.get(7)?,
                            })
                        },
                    )?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                for r in rows {
                    items.push(rollout_item(r, now)?);
                }
            }
        }
    }
    tx.commit()?;
    Ok(page(scope, version, now, items))
}

#[cfg(feature = "postgres-storage")]
pub(in crate::api) async fn postgres(
    db: &mut tokio_postgres::Client,
    scope: &Scope,
    runtime_epoch: Option<&str>,
) -> Result<Page, ApiError> {
    let tx = db
        .build_transaction()
        .isolation_level(tokio_postgres::IsolationLevel::RepeatableRead)
        .read_only(true)
        .start()
        .await?;
    let version: i64 = tx
        .query_one("SELECT max(version) FROM stratum_schema_migrations", &[])
        .await?
        .try_get::<_, i32>(0)?
        .into();
    let now: i64 = tx
        .query_one(
            "SELECT floor(extract(epoch FROM clock_timestamp()))::bigint",
            &[],
        )
        .await?
        .try_get(0)?;
    let mut items = Vec::new();
    if scope.source.supported(version) {
        match scope.source {
            Source::Service => {
                let db_epochs = tx
                    .query(
                        "SELECT id FROM service_operation_epochs WHERE closed_at IS NULL LIMIT 2",
                        &[],
                    )
                    .await?;
                if db_epochs.len() > 1 {
                    return Err(bad_row());
                }
                let db_epoch = db_epochs
                    .first()
                    .map(|r| r.try_get::<_, String>(0))
                    .transpose()?;
                // IDs are canonical lowercase hex; C collation is stable independent of DB locale.
                let sql=format!("{}{SERVICE} AND ($3::text IS NULL OR o.device_id=$3) ORDER BY o.id COLLATE \"C\" LIMIT 51",ops::SELECT)
                    .replace("o.id>$2","o.id COLLATE \"C\">$2");
                let after = scope.after.as_deref().unwrap_or("");
                for row in tx
                    .query(&sql, &[&scope.group, &after, &scope.device])
                    .await?
                {
                    let r = ops::pg::raw(row)?;
                    let keys = tx.query(ops::ACTIVE_KEY, &[&r.device, &r.group]).await?;
                    let key = if keys.len() == 1 {
                        Some(keys[0].try_get::<_, Vec<u8>>(0)?)
                    } else {
                        None
                    };
                    items.push(service_item(
                        r,
                        now,
                        runtime_epoch,
                        db_epoch.as_deref(),
                        key.as_deref(),
                    )?);
                }
            }
            Source::Rollout => {
                let sql = format!(
                    "{ROLLOUT} AND ($3::text IS NULL OR t.device_id=$3) ORDER BY t.id LIMIT 51"
                );
                for r in tx
                    .query(&sql, &[&scope.group, &scope.task_after(), &scope.device])
                    .await?
                {
                    items.push(rollout_item(
                        RolloutRow {
                            id: r.try_get(0)?,
                            group: r.try_get(1)?,
                            device: r.try_get(2)?,
                            rollout_id: r.try_get(3)?,
                            stage: r.try_get(4)?,
                            attempt: r.try_get(5)?,
                            lease_until: r.try_get(6)?,
                            status: r.try_get(7)?,
                        },
                        now,
                    )?);
                }
            }
        }
    }
    tx.commit().await?;
    Ok(page(scope, version, now, items))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn issued() -> ops::Raw {
        let id = |n: u8| format!("{n:02x}").repeat(16);
        let command = ops::Command {
            unit: ops::UNIT.into(),
            verb: ops::Verb::Restart,
            before: ops::Observation {
                boot: id(4),
                state: ops::State::Active,
                invocation: Some(id(5)),
                changed: 10,
            },
        };
        ops::Raw {
            id: id(1),
            epoch: id(2),
            device: "pc".into(),
            group: "lab".into(),
            credential: vec![3; 32],
            request: serde_json::to_string(&command).unwrap(),
            created_at: 99,
            issued_at: Some(100),
            deadline: Some(190),
            terminal_at: None,
            outcome: None,
            receipt: None,
        }
    }
    #[test]
    fn pure_service_classification_does_not_require_stored_settlement() {
        let epoch = "02".repeat(16);
        let other = "09".repeat(16);
        for (now, runtime, db, key, expected) in [
            (
                189,
                Some(epoch.as_str()),
                Some(epoch.as_str()),
                Some(&[3; 32][..]),
                "awaiting_receipt",
            ),
            (
                190,
                Some(epoch.as_str()),
                Some(epoch.as_str()),
                Some(&[3; 32][..]),
                "lease_expired",
            ),
            (
                99,
                Some(epoch.as_str()),
                Some(epoch.as_str()),
                Some(&[3; 32][..]),
                "clock_regressed",
            ),
            (
                110,
                Some(epoch.as_str()),
                Some(epoch.as_str()),
                None,
                "credential_inactive",
            ),
            (
                110,
                None,
                Some(epoch.as_str()),
                Some(&[3; 32][..]),
                "epoch_not_active",
            ),
            (
                110,
                Some(other.as_str()),
                Some(other.as_str()),
                Some(&[3; 32][..]),
                "epoch_closed",
            ),
        ] {
            let item = service_item(issued(), now, runtime, db, key).unwrap();
            let json = serde_json::to_value(item).unwrap();
            assert_eq!(json["reason"], expected);
            assert_eq!(
                json["state"],
                if expected == "awaiting_receipt" {
                    "issued_live"
                } else {
                    "uncertain_fenced"
                }
            );
            assert!(json["terminal_at"].is_null());
            assert!(json.get("credential").is_none());
            assert!(json.get("receipt").is_none());
        }
    }
    #[test]
    fn corrupt_record_refuses_instead_of_suggesting_safe_retry() {
        let mut raw = issued();
        raw.deadline = Some(1);
        assert!(service_item(raw, 100, None, None, None).is_err());
        let mut raw = issued();
        raw.outcome = Some("uncertain".into());
        assert!(service_item(raw, 100, None, None, None).is_err());
    }
}
