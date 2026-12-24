//! Exact stage submission, predecessor checks, fresh probes and receipts.
use super::{confirmed_report, load, sqlite_version, RolloutPlan, Stage, CATALOG, ROSTER};
use crate::api::{catalog, event, storage, Actor, ApiError, App};
use crate::contract::{Action, PackageGroupUpdatePin};
use axum::{
    extract::{Path, State},
    http::StatusCode,
    Json,
};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};

// The stage receipt points at a batch created under the same writer lock.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::api) struct ApproveInput {
    approve: String,
}
pub(in crate::api) const STAGE_UNAVAILABLE: ApiError = ApiError(
    StatusCode::SERVICE_UNAVAILABLE,
    "rollout stage requires explicit schema v3 upgrade",
);
pub(in crate::api) const FRESH_UNAVAILABLE: &str =
    "pilot and production require explicit schema v4 upgrade";
pub(in crate::api) const STOPPED: &str = "rollout is stopped";
pub(in crate::api) const OFFLINE: &str = "rollout target is offline or heartbeat is stale";
pub(in crate::api) const PRIOR_UNCONFIRMED: &str =
    "previous rollout stage has not confirmed exact version";
pub(in crate::api) const PROBE_UNCONFIRMED: &str = "fresh package version not confirmed";
pub(in crate::api) const PROBE_TTL: i64 = 120;

#[derive(Serialize)]
pub(in crate::api) struct ProbeReceipt {
    pub(in crate::api) prior_stage: String,
    pub(in crate::api) batch_id: i64,
    pub(in crate::api) task_ids: Vec<i64>,
    pub(in crate::api) created_at: i64,
}
pub(in crate::api) enum StageSubmit {
    Ready(bool, storage::DispatchResult),
    Pending(Vec<ProbeReceipt>),
}
impl StageSubmit {
    fn response(self) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
        match self {
            Self::Ready(created, receipt) => Ok((
                if created {
                    StatusCode::CREATED
                } else {
                    StatusCode::OK
                },
                Json(serde_json::to_value(receipt).map_err(ApiError::internal)?),
            )),
            Self::Pending(probes) => Ok((
                StatusCode::ACCEPTED,
                Json(serde_json::json!({"state":"awaiting_fresh_checks","probes":probes})),
            )),
        }
    }
}
pub(in crate::api) enum BatchCheck {
    Confirmed,
    Pending,
    Rejected,
}
pub(in crate::api) struct BatchRow {
    pub(in crate::api) device: String,
    pub(in crate::api) status: String,
    pub(in crate::api) attempt: i64,
    pub(in crate::api) detail: Option<String>,
}
pub(in crate::api) fn batch_check(
    plan: &RolloutPlan,
    stage: &str,
    probe: bool,
    group: &str,
    action: &str,
    rows: &[BatchRow],
) -> Result<BatchCheck, ApiError> {
    let expected = dispatch_for(plan, stage, probe)?;
    if group != expected.input.group
        || action != expected.canonical_action
        || rows.iter().map(|r| r.device.as_str()).ne(expected
            .input
            .expected_devices
            .as_ref()
            .unwrap()
            .iter()
            .map(String::as_str))
    {
        return Ok(BatchCheck::Rejected);
    }
    let mut pending = false;
    for row in rows {
        match row.status.as_str() {
            "queued" | "leased" => pending = true,
            "applied"
                if row.attempt > 0
                    && confirmed_report(row.detail.as_deref(), &plan.name, &plan.version) => {}
            _ => return Ok(BatchCheck::Rejected),
        }
    }
    Ok(if pending {
        BatchCheck::Pending
    } else {
        BatchCheck::Confirmed
    })
}
pub(super) fn require_stage(db: &Connection, stage: &str) -> Result<(), ApiError> {
    let version = sqlite_version(db)?;
    if !matches!(version, 3..=7) {
        return Err(STAGE_UNAVAILABLE);
    }
    if stage != "test" && version < 4 {
        return Err(ApiError::conflict(FRESH_UNAVAILABLE));
    }
    Ok(())
}
pub(in crate::api) fn select_stage<'a>(
    plan: &'a RolloutPlan,
    stage: &str,
) -> Result<&'a Stage, ApiError> {
    match stage {
        "test" => Ok(&plan.test),
        "pilot" => Ok(&plan.pilot),
        "production" => Ok(&plan.production),
        _ => Err(ApiError::bad("invalid rollout stage")),
    }
}
pub(in crate::api) fn predecessors(stage: &str) -> &'static [&'static str] {
    match stage {
        "pilot" => &["test"],
        "production" => &["test", "pilot"],
        _ => &[],
    }
}
pub(in crate::api) fn dispatch_for(
    plan: &RolloutPlan,
    stage: &str,
    probe: bool,
) -> Result<storage::DispatchRequest, ApiError> {
    let target = select_stage(plan, stage)?;
    storage::DispatchRequest::new(storage::DispatchInput {
        group: target.group.clone(),
        action: if probe {
            Action::PackageListCheck {
                packages: vec![plan.name.clone()],
            }
        } else {
            Action::PackageUpdateGroupExact {
                update: PackageGroupUpdatePin {
                    name: plan.name.clone(),
                    from_version: plan.from_version.clone(),
                    version: plan.version.clone(),
                    targets: target.targets.clone(),
                },
            }
        },
        expected_devices: Some(target.targets.iter().map(|t| t.device_id.clone()).collect()),
    })
    .map_err(Into::into)
}
pub(in crate::api) fn stage_key() -> Result<String, ApiError> {
    use ring::rand::{SecureRandom, SystemRandom};
    let mut bytes = [0u8; 16];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| ApiError::internal("stage key generation"))?;
    Ok(format!(
        "rollout-{}",
        bytes.iter().map(|b| format!("{b:02x}")).collect::<String>()
    ))
}
fn receipt_for(db: &Connection, batch_id: i64) -> Result<storage::DispatchResult, ApiError> {
    let mut query = db.prepare("SELECT id FROM tasks WHERE batch_id=?1 ORDER BY id")?;
    let task_ids = query
        .query_map([batch_id], |r| r.get::<_, i64>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    if task_ids.is_empty() {
        return Err(ApiError::internal("empty rollout stage receipt"));
    }
    Ok(storage::DispatchResult { batch_id, task_ids })
}
pub(super) fn stage_receipt(
    db: &Connection,
    id: &str,
    stage: &str,
) -> Result<Option<storage::DispatchResult>, ApiError> {
    let batch = db
        .query_row(
            "SELECT batch_id FROM rollout_stages WHERE rollout_id=?1 AND stage=?2",
            params![id, stage],
            |row| row.get::<_, i64>(0),
        )
        .optional()?;
    batch.map(|id| receipt_for(db, id)).transpose()
}
fn check_stage(id: &str, stage: &str) -> Result<(), ApiError> {
    if !crate::api::valid_id(id) {
        return Err(ApiError::bad("invalid rollout ID"));
    }
    if !matches!(stage, "test" | "pilot" | "production") {
        return Err(ApiError::bad("invalid rollout stage"));
    }
    Ok(())
}
fn check_current(db: &Connection, plan: &RolloutPlan, stage: &str) -> Result<(), ApiError> {
    let target = select_stage(plan, stage)?;
    let mut q=db.prepare("SELECT id,last_seen_at BETWEEN unixepoch()-120 AND unixepoch()+5 FROM devices WHERE group_id=?1 ORDER BY id")?;
    let rows = q
        .query_map([&target.group], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, Option<bool>>(1)?))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    if rows
        .iter()
        .map(|(id, _)| id.as_str())
        .ne(target.targets.iter().map(|t| t.device_id.as_str()))
    {
        return Err(ApiError::conflict(ROSTER));
    }
    if rows.iter().any(|(_, seen)| *seen != Some(true)) {
        return Err(ApiError::conflict(OFFLINE));
    }
    if catalog::read(db, &target.group)? != [plan.name.clone()] {
        return Err(ApiError::conflict(CATALOG));
    }
    Ok(())
}
fn check_saved_batch(
    db: &Connection,
    plan: &RolloutPlan,
    stage: &str,
    probe: bool,
    id: i64,
) -> Result<BatchCheck, ApiError> {
    let (group, action) = db.query_row(
        "SELECT group_id,action FROM batches WHERE id=?1",
        [id],
        |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
    )?;
    let mut q = db.prepare(
        "SELECT device_id,status,attempt,detail FROM tasks WHERE batch_id=?1 ORDER BY device_id",
    )?;
    let rows = q
        .query_map([id], |r| {
            Ok(BatchRow {
                device: r.get(0)?,
                status: r.get(1)?,
                attempt: r.get(2)?,
                detail: r.get(3)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    batch_check(plan, stage, probe, &group, &action, &rows)
}
fn sqlite_probe(
    tx: &rusqlite::Transaction<'_>,
    actor: &Actor,
    id: &str,
    plan: &RolloutPlan,
    stage: &str,
    prior: &str,
) -> Result<(ProbeReceipt, bool), ApiError> {
    let now: i64 = tx.query_row("SELECT unixepoch()", [], |r| r.get(0))?;
    let old=tx.query_row("SELECT batch_id,created_at FROM rollout_probes WHERE rollout_id=?1 AND target_stage=?2 AND prior_stage=?3 ORDER BY batch_id DESC LIMIT 1",params![id,stage,prior],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,i64>(1)?))).optional()?;
    if let Some((batch_id, created_at)) = old {
        if now
            .checked_sub(created_at)
            .is_some_and(|age| (0..=PROBE_TTL).contains(&age))
        {
            let receipt = receipt_for(tx, batch_id)?;
            let state = check_saved_batch(tx, plan, prior, true, batch_id)?;
            return match state {
                BatchCheck::Rejected => Err(ApiError::conflict(PROBE_UNCONFIRMED)),
                BatchCheck::Pending | BatchCheck::Confirmed => Ok((
                    ProbeReceipt {
                        prior_stage: prior.into(),
                        batch_id,
                        task_ids: receipt.task_ids,
                        created_at,
                    },
                    matches!(state, BatchCheck::Confirmed),
                )),
            };
        }
        // Probes are read-only. Discard an expired unfinished observation;
        // a late response cannot unlock a newer stage.
        tx.execute("UPDATE tasks SET status='failed',detail='rollout read-only probe expired',lease_until=NULL WHERE batch_id=?1 AND status IN('queued','leased')",[batch_id])?;
    }
    let (created, receipt) = storage::sqlite_tasks::dispatch_locked(
        tx,
        actor,
        &stage_key()?,
        dispatch_for(plan, prior, true)?,
    )?;
    if !created {
        return Err(ApiError::conflict("rollout probe key collision"));
    }
    tx.execute("INSERT INTO rollout_probes(rollout_id,target_stage,prior_stage,batch_id,created_at) VALUES (?1,?2,?3,?4,?5)",params![id,stage,prior,receipt.batch_id,now])?;
    event(
        tx,
        &select_stage(plan, prior)?.group,
        actor,
        "rollout.probe",
        id,
        None,
    )?;
    Ok((
        ProbeReceipt {
            prior_stage: prior.into(),
            batch_id: receipt.batch_id,
            task_ids: receipt.task_ids,
            created_at: now,
        },
        false,
    ))
}
pub(in crate::api) async fn get_stage(
    actor: Actor,
    State(app): State<App>,
    Path((id, stage)): Path<(String, String)>,
) -> Result<Json<storage::DispatchResult>, ApiError> {
    actor.admin()?;
    check_stage(&id, &stage)?;
    #[cfg(feature = "postgres-storage")]
    if let Some(db) = app.pg().await? {
        return Ok(Json(storage::postgres::get_stage(&db, &id, &stage).await?));
    }
    let db = app.db()?;
    require_stage(&db, &stage)?;
    Ok(Json(
        stage_receipt(&db, &id, &stage)?.ok_or_else(ApiError::missing)?,
    ))
}
pub(in crate::api) async fn submit_stage(
    actor: Actor,
    State(app): State<App>,
    Path((id, stage)): Path<(String, String)>,
    Json(input): Json<ApproveInput>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    actor.admin()?;
    check_stage(&id, &stage)?;
    if input.approve != stage {
        return Err(ApiError::bad("stage approval must match"));
    }
    #[cfg(feature = "postgres-storage")]
    if let Some(mut db) = app.pg().await? {
        return storage::postgres::submit_stage(&mut db, &id, &stage)
            .await?
            .response();
    }
    let mut db = app.db()?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    require_stage(&tx, &stage)?;
    let view = load(&tx, &id)?.ok_or_else(ApiError::missing)?;
    if view.phase != "open" {
        return Err(ApiError::conflict(STOPPED));
    }
    if let Some(receipt) = stage_receipt(&tx, &id, &stage)? {
        return StageSubmit::Ready(false, receipt).response();
    }
    check_current(&tx, &view.plan, &stage)?;
    for prior in predecessors(&stage) {
        check_current(&tx, &view.plan, prior)?;
        let receipt =
            stage_receipt(&tx, &id, prior)?.ok_or_else(|| ApiError::conflict(PRIOR_UNCONFIRMED))?;
        if !matches!(
            check_saved_batch(&tx, &view.plan, prior, false, receipt.batch_id)?,
            BatchCheck::Confirmed
        ) {
            return Err(ApiError::conflict(PRIOR_UNCONFIRMED));
        }
    }
    let mut probes = Vec::new();
    let mut pending = false;
    for prior in predecessors(&stage) {
        let (receipt, confirmed) = sqlite_probe(&tx, &actor, &id, &view.plan, &stage, prior)?;
        pending |= !confirmed;
        probes.push(receipt);
    }
    if pending {
        tx.commit()?;
        return StageSubmit::Pending(probes).response();
    }
    let now: i64 = tx.query_row("SELECT unixepoch()", [], |r| r.get(0))?;
    if probes.iter().any(|p| {
        !now.checked_sub(p.created_at)
            .is_some_and(|age| (0..=PROBE_TTL).contains(&age))
    }) {
        return Err(ApiError::conflict(
            "fresh verification expired; repeat submit",
        ));
    }
    check_current(&tx, &view.plan, &stage)?;
    let (created, receipt) = storage::sqlite_tasks::dispatch_locked(
        &tx,
        &actor,
        &stage_key()?,
        dispatch_for(&view.plan, &stage, false)?,
    )?;
    if !created {
        return Err(ApiError::conflict("rollout batch key collision"));
    }
    tx.execute(
        "INSERT INTO rollout_stages(rollout_id,stage,batch_id) VALUES (?1,?2,?3)",
        params![id, stage, receipt.batch_id],
    )?;
    event(
        &tx,
        &select_stage(&view.plan, &stage)?.group,
        &actor,
        &format!("rollout.{stage}.submitted"),
        &id,
        None,
    )?;
    tx.commit()?;
    StageSubmit::Ready(true, receipt).response()
}
