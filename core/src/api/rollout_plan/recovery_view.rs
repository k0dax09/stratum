//! Read-only stopped-rollout recovery view and exact receipt reconciliation.
use super::stages::{dispatch_for, require_stage, select_stage, stage_receipt};
use super::{load, RolloutPlan};
use crate::api::{storage, Actor, ApiError, App};
use axum::{
    extract::{Path, State},
    Json,
};
use rusqlite::{Connection, TransactionBehavior};
use serde::Serialize;

// Read-only: a visible fence is not a verified recovery authorization.
#[derive(Serialize)]
pub(in crate::api) struct RecoveryView {
    pub(in crate::api) id: String,
    pub(in crate::api) phase: String,
    pub(in crate::api) tasks: Vec<RecoveryTask>,
}
#[derive(Serialize)]
pub(in crate::api) struct RecoveryTask {
    pub(in crate::api) stage: String,
    pub(in crate::api) group: String,
    pub(in crate::api) task_id: i64,
    pub(in crate::api) device: String,
    pub(in crate::api) snapshot_id: String,
    pub(in crate::api) package: String,
    pub(in crate::api) from_version: String,
    pub(in crate::api) version: String,
    pub(in crate::api) status: String,
    pub(in crate::api) attempt: i64,
    pub(in crate::api) lease_until: Option<i64>,
    pub(in crate::api) disposition: &'static str,
}
pub(in crate::api) struct RecoveryRow {
    pub(in crate::api) id: i64,
    pub(in crate::api) device: String,
    pub(in crate::api) status: String,
    pub(in crate::api) attempt: i64,
    pub(in crate::api) lease_until: Option<i64>,
    pub(in crate::api) detail: Option<String>,
}
pub(in crate::api) fn recovery_rows(
    plan: &RolloutPlan,
    stage: &str,
    group: &str,
    action: &str,
    rows: Vec<RecoveryRow>,
    now: i64,
) -> Result<Vec<RecoveryTask>, ApiError> {
    let expected = dispatch_for(plan, stage, false)?;
    if expected.input.group != group
        || expected.canonical_action != action
        || rows.iter().map(|row| row.device.as_str()).ne(expected
            .input
            .expected_devices
            .as_ref()
            .unwrap()
            .iter()
            .map(String::as_str))
    {
        return Err(ApiError::internal("rollout recovery receipt mismatch"));
    }
    let targets = &select_stage(plan, stage)?.targets;
    rows.into_iter()
        .zip(targets)
        .map(|(row, target)| {
            let disposition = match (row.status.as_str(), row.attempt, row.lease_until) {
                ("failed", 0, None) if row.detail.as_deref() == Some(storage::CANCELLED_DETAIL) => {
                    "not_issued"
                }
                ("leased", attempt, Some(until)) if attempt > 0 && until > now => "issued_live",
                ("leased" | "queued", attempt, _) if attempt > 0 => "uncertain_fenced",
                ("applied", attempt, None) if attempt > 0 => "reported_applied",
                ("failed", attempt, None) if attempt > 0 => "reported_failed",
                _ => return Err(ApiError::internal("inconsistent stopped rollout task")),
            };
            Ok(RecoveryTask {
                stage: stage.into(),
                group: group.into(),
                task_id: row.id,
                device: row.device,
                snapshot_id: target.snapshot_id.clone(),
                package: plan.name.clone(),
                from_version: plan.from_version.clone(),
                version: plan.version.clone(),
                status: row.status,
                attempt: row.attempt,
                lease_until: row.lease_until,
                disposition,
            })
        })
        .collect()
}
pub(in crate::api) async fn recovery(
    actor: Actor,
    State(app): State<App>,
    Path(id): Path<String>,
) -> Result<Json<RecoveryView>, ApiError> {
    actor.admin()?;
    if !crate::api::valid_id(&id) {
        return Err(ApiError::bad("invalid rollout ID"));
    }
    #[cfg(feature = "postgres-storage")]
    if let Some(mut db) = app.pg().await? {
        return Ok(Json(storage::postgres::recovery_view(&mut db, &id).await?));
    }
    let mut db = app.db()?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Deferred)?;
    let now: i64 = tx.query_row("SELECT unixepoch()", [], |r| r.get(0))?;
    let view = recovery_view_sqlite(&tx, &id, now)?;
    tx.commit()?;
    Ok(Json(view))
}
pub(in crate::api) fn recovery_view_sqlite(
    tx: &Connection,
    id: &str,
    now: i64,
) -> Result<RecoveryView, ApiError> {
    require_stage(tx, "test")?;
    let view = load(tx, id)?.ok_or_else(ApiError::missing)?;
    if view.phase != "stopped" {
        return Err(ApiError::conflict(
            "stop rollout before inspecting recovery",
        ));
    }
    let mut tasks = Vec::new();
    for stage in ["test", "pilot", "production"] {
        let Some(receipt) = stage_receipt(tx, id, stage)? else {
            continue;
        };
        let (group, action) = tx.query_row(
            "SELECT group_id,action FROM batches WHERE id=?1",
            [receipt.batch_id],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
        )?;
        let mut q=tx.prepare("SELECT id,device_id,status,attempt,lease_until,detail FROM tasks WHERE batch_id=?1 ORDER BY device_id")?;
        let rows = q
            .query_map([receipt.batch_id], |r| {
                Ok(RecoveryRow {
                    id: r.get(0)?,
                    device: r.get(1)?,
                    status: r.get(2)?,
                    attempt: r.get(3)?,
                    lease_until: r.get(4)?,
                    detail: r.get(5)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        tasks.extend(recovery_rows(
            &view.plan, stage, &group, &action, rows, now,
        )?);
    }
    Ok(RecoveryView {
        id: id.into(),
        phase: view.phase,
        tasks,
    })
}
