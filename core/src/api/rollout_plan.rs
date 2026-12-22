use crate::contract::{Action, PackageGroupUpdatePin, SnapshotTarget};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Stage {
    pub(super) group: String,
    pub(super) targets: Vec<SnapshotTarget>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RolloutPlan {
    pub(super) name: String,
    pub(super) from_version: String,
    pub(super) version: String,
    pub(super) test: Stage,
    pub(super) pilot: Stage,
    pub(super) production: Stage,
}

impl RolloutPlan {
    pub(super) fn canonical(mut self) -> Result<Self, &'static str> {
        let mut groups = HashSet::new();
        let mut devices = HashSet::new();
        let mut receipts = HashSet::new();
        for stage in [&mut self.test, &mut self.pilot, &mut self.production] {
            if !crate::api::valid_id(&stage.group) || !groups.insert(stage.group.clone()) {
                return Err("invalid or repeated rollout group");
            }
            // Reuse the exact wire validation rather than introducing a second package grammar.
            let action = Action::PackageUpdateGroupExact {
                update: PackageGroupUpdatePin {
                    name: self.name.clone(),
                    from_version: self.from_version.clone(),
                    version: self.version.clone(),
                    targets: stage.targets.clone(),
                },
            };
            if !action.validate() {
                return Err("invalid exact update or snapshot targets");
            }
            for target in &stage.targets {
                if !devices.insert(target.device_id.clone())
                    || !receipts.insert(target.snapshot_id.to_ascii_lowercase())
                {
                    return Err("repeated rollout device or snapshot");
                }
            }
            stage
                .targets
                .sort_unstable_by(|a, b| a.device_id.cmp(&b.device_id));
        }
        Ok(self)
    }
}

use super::{catalog, event, require_group, Actor, ApiError, App};
use axum::{
    extract::{Path, State},
    http::StatusCode,
    Json,
};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};

impl RolloutPlan {
    pub(super) fn stages(&self) -> [&Stage; 3] {
        [&self.test, &self.pilot, &self.production]
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CreateInput {
    id: String,
    plan: RolloutPlan,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct StopInput {
    reason: String,
}

#[derive(Serialize)]
pub(super) struct RolloutView {
    pub(super) id: String,
    pub(super) plan: RolloutPlan,
    pub(super) phase: String,
    pub(super) reason: Option<String>,
    pub(super) created_at: i64,
    pub(super) stopped_at: Option<i64>,
}

#[derive(Deserialize, Serialize, Debug, PartialEq, Eq)]
pub(super) struct RolloutCursor {
    pub(super) before_at: i64,
    pub(super) before_id: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RolloutListQuery {
    before_at: Option<i64>,
    before_id: Option<String>,
}
impl RolloutListQuery {
    fn cursor(self) -> Result<Option<RolloutCursor>, ApiError> {
        match (self.before_at, self.before_id) {
            (None, None) => Ok(None),
            (Some(before_at), Some(before_id))
                if before_at >= 0 && crate::api::valid_id(&before_id) =>
            {
                Ok(Some(RolloutCursor {
                    before_at,
                    before_id,
                }))
            }
            _ => Err(ApiError::bad("expected both valid rollout cursor fields")),
        }
    }
}
#[derive(Serialize)]
pub(super) struct RolloutSummary {
    pub(super) id: String,
    pub(super) package: String,
    pub(super) from_version: String,
    pub(super) target_version: String,
    pub(super) phase: String,
    pub(super) reason: Option<String>,
    pub(super) created_at: i64,
    pub(super) stopped_at: Option<i64>,
}
#[derive(Serialize)]
pub(super) struct RolloutPage {
    pub(super) items: Vec<RolloutSummary>,
    pub(super) next: Option<RolloutCursor>,
}
pub(super) fn page_from_views(mut views: Vec<RolloutView>) -> RolloutPage {
    let more = views.len() > 50;
    views.truncate(50);
    let next = more.then(|| {
        let last = views.last().expect("nonempty next page");
        RolloutCursor {
            before_at: last.created_at,
            before_id: last.id.clone(),
        }
    });
    let items = views
        .into_iter()
        .map(|view| RolloutSummary {
            id: view.id,
            package: view.plan.name,
            from_version: view.plan.from_version,
            target_version: view.plan.version,
            phase: view.phase,
            reason: view.reason,
            created_at: view.created_at,
            stopped_at: view.stopped_at,
        })
        .collect();
    RolloutPage { items, next }
}
pub(super) async fn list(
    actor: Actor,
    State(app): State<App>,
    axum::extract::Query(query): axum::extract::Query<RolloutListQuery>,
) -> Result<Json<RolloutPage>, ApiError> {
    actor.admin()?;
    let cursor = query.cursor()?;
    #[cfg(feature = "postgres-storage")]
    if let Some(db) = app.pg().await? {
        return Ok(Json(
            super::storage::postgres::list_rollouts(&db, cursor.as_ref()).await?,
        ));
    }
    let db = app.db()?;
    require_v2(&db)?;
    let before_at = cursor.as_ref().map(|c| c.before_at);
    let before_id = cursor.as_ref().map(|c| c.before_id.as_str());
    let mut stmt=db.prepare("SELECT id,plan,phase,reason,created_at,stopped_at FROM rollout_plans WHERE (?1 IS NULL OR created_at<?1 OR (created_at=?1 AND id COLLATE BINARY>?2)) ORDER BY created_at DESC,id COLLATE BINARY LIMIT 51")?;
    let views = stmt
        .query_map(params![before_at, before_id], |row| {
            Ok((
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
                row.get(5)?,
            ))
        })?
        .map(|row| {
            let (id, plan, phase, reason, created, stopped) = row?;
            RolloutView::decode(id, plan, phase, reason, created, stopped)
        })
        .collect::<Result<Vec<_>, ApiError>>()?;
    Ok(Json(page_from_views(views)))
}

pub(super) const UNAVAILABLE: ApiError = ApiError(
    StatusCode::SERVICE_UNAVAILABLE,
    "rollout registry requires explicit schema v2 upgrade",
);
pub(super) const DIFFERENT: &str = "rollout ID already has a different immutable plan";
pub(super) const ROSTER: &str = "group differs from frozen rollout devices";
pub(super) const CATALOG: &str = "group package list differs from rollout package";

impl RolloutView {
    pub(super) fn decode(
        id: String,
        data: String,
        phase: String,
        reason: Option<String>,
        created_at: i64,
        stopped_at: Option<i64>,
    ) -> Result<Self, ApiError> {
        let plan: RolloutPlan = serde_json::from_str(&data).map_err(ApiError::internal)?;
        let plan = plan.canonical().map_err(ApiError::internal)?;
        if !matches!(
            (phase.as_str(), reason.as_ref(), stopped_at),
            ("open", None, None) | ("stopped", Some(_), Some(_))
        ) {
            return Err(ApiError::internal("invalid rollout state"));
        }
        Ok(Self {
            id,
            plan,
            phase,
            reason,
            created_at,
            stopped_at,
        })
    }
}

fn require_v2(db: &Connection) -> Result<(), ApiError> {
    let version: i64 = db.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    if !matches!(version, 2..=5) {
        return Err(UNAVAILABLE);
    }
    Ok(())
}

fn load(db: &Connection, id: &str) -> Result<Option<RolloutView>, ApiError> {
    let row = db
        .query_row(
            "SELECT plan,phase,reason,created_at,stopped_at FROM rollout_plans WHERE id=?1",
            [id],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, Option<String>>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, Option<i64>>(4)?,
                ))
            },
        )
        .optional()?;
    row.map(|(plan, phase, reason, created_at, stopped_at)| {
        RolloutView::decode(id.into(), plan, phase, reason, created_at, stopped_at)
    })
    .transpose()
}

pub(super) async fn create(
    actor: Actor,
    State(app): State<App>,
    Json(input): Json<CreateInput>,
) -> Result<(StatusCode, Json<RolloutView>), ApiError> {
    actor.admin()?;
    if !crate::api::valid_id(&input.id) {
        return Err(ApiError::bad("invalid rollout ID"));
    }
    let plan = input.plan.canonical().map_err(ApiError::bad)?;
    #[cfg(feature = "postgres-storage")]
    if let Some(mut db) = app.pg().await? {
        let (created, view) =
            super::storage::postgres::create_rollout(&mut db, &input.id, &plan).await?;
        return Ok((
            if created {
                StatusCode::CREATED
            } else {
                StatusCode::OK
            },
            Json(view),
        ));
    }
    let mut db = app.db()?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    require_v2(&tx)?;
    if let Some(view) = load(&tx, &input.id)? {
        if view.plan != plan {
            return Err(ApiError::conflict(DIFFERENT));
        }
        return Ok((StatusCode::OK, Json(view)));
    }
    for stage in plan.stages() {
        require_group(&tx, &stage.group)?;
        let mut query = tx.prepare("SELECT id FROM devices WHERE group_id=?1 ORDER BY id")?;
        let devices = query
            .query_map([&stage.group], |row| row.get::<_, String>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        if devices
            .iter()
            .map(String::as_str)
            .ne(stage.targets.iter().map(|t| t.device_id.as_str()))
        {
            return Err(ApiError::conflict(ROSTER));
        }
        if catalog::read(&tx, &stage.group)? != [plan.name.clone()] {
            return Err(ApiError::conflict(CATALOG));
        }
    }
    let payload = serde_json::to_string(&plan).map_err(ApiError::internal)?;
    tx.execute(
        "INSERT INTO rollout_plans(id,plan) VALUES (?1,?2)",
        params![input.id, payload],
    )?;
    for stage in plan.stages() {
        event(
            &tx,
            &stage.group,
            &actor,
            "rollout.created",
            &input.id,
            None,
        )?;
    }
    let view = load(&tx, &input.id)?.ok_or_else(ApiError::missing)?;
    tx.commit()?;
    Ok((StatusCode::CREATED, Json(view)))
}

pub(super) async fn get(
    actor: Actor,
    State(app): State<App>,
    Path(id): Path<String>,
) -> Result<Json<RolloutView>, ApiError> {
    actor.admin()?;
    if !crate::api::valid_id(&id) {
        return Err(ApiError::bad("invalid rollout ID"));
    }
    #[cfg(feature = "postgres-storage")]
    if let Some(db) = app.pg().await? {
        return Ok(Json(super::storage::postgres::get_rollout(&db, &id).await?));
    }
    let db = app.db()?;
    require_v2(&db)?;
    Ok(Json(load(&db, &id)?.ok_or_else(ApiError::missing)?))
}

pub(super) async fn stop(
    actor: Actor,
    State(app): State<App>,
    Path(id): Path<String>,
    Json(input): Json<StopInput>,
) -> Result<Json<RolloutView>, ApiError> {
    actor.admin()?;
    let reason = input.reason.trim();
    if !crate::api::valid_id(&id)
        || reason.is_empty()
        || reason.len() > 256
        || reason.chars().any(char::is_control)
    {
        return Err(ApiError::bad("invalid rollout ID or stop reason"));
    }
    #[cfg(feature = "postgres-storage")]
    if let Some(mut db) = app.pg().await? {
        return Ok(Json(
            super::storage::postgres::stop_rollout(&mut db, &id, reason).await?,
        ));
    }
    let mut db = app.db()?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    require_v2(&tx)?;
    let view = load(&tx, &id)?.ok_or_else(ApiError::missing)?;
    if view.phase == "stopped" {
        return Ok(Json(view));
    }
    tx.execute(
        "UPDATE rollout_plans SET phase='stopped',reason=?1,stopped_at=unixepoch() WHERE id=?2",
        params![reason, id],
    )?;
    if sqlite_version(&tx)? >= 3 {
        tx.execute(
            "UPDATE tasks SET status='failed',detail=?1
            WHERE batch_id IN(SELECT batch_id FROM rollout_stages WHERE rollout_id=?2)
              AND status='queued' AND attempt=0 AND lease_until IS NULL",
            params![super::storage::CANCELLED_DETAIL, id],
        )?;
    }
    if sqlite_version(&tx)? >= 4 {
        tx.execute("UPDATE tasks SET status='failed',detail='rollout read-only probe stopped',lease_until=NULL
            WHERE batch_id IN(SELECT batch_id FROM rollout_probes WHERE rollout_id=?1) AND status IN('queued','leased')",[&id])?;
    }
    for stage in view.plan.stages() {
        event(&tx, &stage.group, &actor, "rollout.stopped", &id, None)?;
    }
    let view = load(&tx, &id)?.ok_or_else(ApiError::missing)?;
    tx.commit()?;
    Ok(Json(view))
}

// The stage receipt points at a batch created under the same writer lock.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ApproveInput {
    approve: String,
}
pub(super) const STAGE_UNAVAILABLE: ApiError = ApiError(
    StatusCode::SERVICE_UNAVAILABLE,
    "rollout stage requires explicit schema v3 upgrade",
);
pub(super) const FRESH_UNAVAILABLE: &str =
    "pilot and production require explicit schema v4 upgrade";
pub(super) const STOPPED: &str = "rollout is stopped";
pub(super) const OFFLINE: &str = "rollout target is offline or heartbeat is stale";
pub(super) const PRIOR_UNCONFIRMED: &str = "previous rollout stage has not confirmed exact version";
pub(super) const PROBE_UNCONFIRMED: &str = "fresh package version not confirmed";
pub(super) const PROBE_TTL: i64 = 120;

#[derive(Serialize)]
pub(super) struct ProbeReceipt {
    pub(super) prior_stage: String,
    pub(super) batch_id: i64,
    pub(super) task_ids: Vec<i64>,
    pub(super) created_at: i64,
}
pub(super) enum StageSubmit {
    Ready(bool, super::storage::DispatchResult),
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
pub(super) enum BatchCheck {
    Confirmed,
    Pending,
    Rejected,
}
pub(super) struct BatchRow {
    pub(super) device: String,
    pub(super) status: String,
    pub(super) attempt: i64,
    pub(super) detail: Option<String>,
}
pub(super) fn batch_check(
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
fn sqlite_version(db: &Connection) -> Result<i64, ApiError> {
    Ok(db.query_row("PRAGMA user_version", [], |row| row.get(0))?)
}
fn require_stage(db: &Connection, stage: &str) -> Result<(), ApiError> {
    let version = sqlite_version(db)?;
    if !matches!(version, 3..=5) {
        return Err(STAGE_UNAVAILABLE);
    }
    if stage != "test" && version < 4 {
        return Err(ApiError::conflict(FRESH_UNAVAILABLE));
    }
    Ok(())
}
pub(super) fn select_stage<'a>(plan: &'a RolloutPlan, stage: &str) -> Result<&'a Stage, ApiError> {
    match stage {
        "test" => Ok(&plan.test),
        "pilot" => Ok(&plan.pilot),
        "production" => Ok(&plan.production),
        _ => Err(ApiError::bad("invalid rollout stage")),
    }
}
pub(super) fn predecessors(stage: &str) -> &'static [&'static str] {
    match stage {
        "pilot" => &["test"],
        "production" => &["test", "pilot"],
        _ => &[],
    }
}
pub(super) fn dispatch_for(
    plan: &RolloutPlan,
    stage: &str,
    probe: bool,
) -> Result<super::storage::DispatchRequest, ApiError> {
    let target = select_stage(plan, stage)?;
    super::storage::DispatchRequest::new(super::storage::DispatchInput {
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
}
pub(super) fn stage_key() -> Result<String, ApiError> {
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
fn receipt_for(db: &Connection, batch_id: i64) -> Result<super::storage::DispatchResult, ApiError> {
    let mut query = db.prepare("SELECT id FROM tasks WHERE batch_id=?1 ORDER BY id")?;
    let task_ids = query
        .query_map([batch_id], |r| r.get::<_, i64>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    if task_ids.is_empty() {
        return Err(ApiError::internal("empty rollout stage receipt"));
    }
    Ok(super::storage::DispatchResult { batch_id, task_ids })
}
fn stage_receipt(
    db: &Connection,
    id: &str,
    stage: &str,
) -> Result<Option<super::storage::DispatchResult>, ApiError> {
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
    let (created, receipt) = super::storage::sqlite_tasks::dispatch_locked(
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
pub(super) async fn get_stage(
    actor: Actor,
    State(app): State<App>,
    Path((id, stage)): Path<(String, String)>,
) -> Result<Json<super::storage::DispatchResult>, ApiError> {
    actor.admin()?;
    check_stage(&id, &stage)?;
    #[cfg(feature = "postgres-storage")]
    if let Some(db) = app.pg().await? {
        return Ok(Json(
            super::storage::postgres::get_stage(&db, &id, &stage).await?,
        ));
    }
    let db = app.db()?;
    require_stage(&db, &stage)?;
    Ok(Json(
        stage_receipt(&db, &id, &stage)?.ok_or_else(ApiError::missing)?,
    ))
}
pub(super) async fn submit_stage(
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
        return super::storage::postgres::submit_stage(&mut db, &id, &stage)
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
    let (created, receipt) = super::storage::sqlite_tasks::dispatch_locked(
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

// Read-only: a visible fence is not a verified recovery authorization.
#[derive(Serialize)]
pub(super) struct RecoveryView {
    pub(super) id: String,
    pub(super) phase: String,
    pub(super) tasks: Vec<RecoveryTask>,
}
#[derive(Serialize)]
pub(super) struct RecoveryTask {
    pub(super) stage: String,
    pub(super) group: String,
    pub(super) task_id: i64,
    pub(super) device: String,
    pub(super) snapshot_id: String,
    pub(super) package: String,
    pub(super) from_version: String,
    pub(super) version: String,
    pub(super) status: String,
    pub(super) attempt: i64,
    pub(super) lease_until: Option<i64>,
    pub(super) disposition: &'static str,
}
pub(super) struct RecoveryRow {
    pub(super) id: i64,
    pub(super) device: String,
    pub(super) status: String,
    pub(super) attempt: i64,
    pub(super) lease_until: Option<i64>,
    pub(super) detail: Option<String>,
}
pub(super) fn recovery_rows(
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
                ("failed", 0, None)
                    if row.detail.as_deref() == Some(super::storage::CANCELLED_DETAIL) =>
                {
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
pub(super) async fn recovery(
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
        return Ok(Json(
            super::storage::postgres::recovery_view(&mut db, &id).await?,
        ));
    }
    let mut db = app.db()?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Deferred)?;
    let now: i64 = tx.query_row("SELECT unixepoch()", [], |r| r.get(0))?;
    let view = recovery_view_sqlite(&tx, &id, now)?;
    tx.commit()?;
    Ok(Json(view))
}
pub(super) fn recovery_view_sqlite(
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VersionReport {
    package: String,
    installed: bool,
    version: String,
}
fn confirmed_report(detail: Option<&str>, name: &str, version: &str) -> bool {
    let Some(detail) = detail else {
        return false;
    };
    let Ok(reports) = serde_json::from_str::<Vec<VersionReport>>(detail) else {
        return false;
    };
    matches!(reports.as_slice(),[report] if report.installed && report.package==name && report.version==version)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    fn value() -> serde_json::Value {
        json!({
            "name":"fixture","from_version":"1.0-alt1","version":"2.0-alt1",
            "test":{"group":"test","targets":[
                {"device_id":"t-z","snapshot_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
                {"device_id":"t-a","snapshot_id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}]},
            "pilot":{"group":"pilot","targets":[
                {"device_id":"p-a","snapshot_id":"cccccccccccccccccccccccccccccccc"}]},
            "production":{"group":"prod","targets":[
                {"device_id":"r-a","snapshot_id":"dddddddddddddddddddddddddddddddd"}]}
        })
    }
    fn canonical(v: serde_json::Value) -> Result<RolloutPlan, &'static str> {
        serde_json::from_value::<RolloutPlan>(v)
            .map_err(|_| "invalid shape")?
            .canonical()
    }
    #[test]
    fn package_version_confirmation_rejects_history_mismatch_and_malformed_reports() {
        assert!(confirmed_report(
            Some(r#"[{"package":"fixture","installed":true,"version":"2.0-alt1"}]"#),
            "fixture",
            "2.0-alt1"
        ));
        for detail in [
            None,
            Some(r#"[{"package":"fixture","installed":true,"version":"1.0-alt1"}]"#),
            Some(r#"[{"package":"fixture","installed":false,"version":"2.0-alt1"}]"#),
            Some(
                r#"[{"package":"fixture","installed":true,"version":"2.0-alt1","error":"failed"}]"#,
            ),
            Some(r#"[{"package":"other","installed":true,"version":"2.0-alt1"}]"#),
            Some(
                r#"[{"package":"fixture","installed":true,"version":"2.0-alt1","version":"2.0-alt1"}]"#,
            ),
            Some(
                r#"[{"package":"fixture","installed":true,"version":"2.0-alt1"},{"package":"fixture","installed":true,"version":"2.0-alt1"}]"#,
            ),
            Some(r#"{"package":"fixture","installed":true,"version":"2.0-alt1"}"#),
        ] {
            assert!(
                !confirmed_report(detail, "fixture", "2.0-alt1"),
                "{detail:?}"
            );
        }
    }
    #[test]
    fn immutable_rollout_plan_is_canonical_and_exact() {
        let plan = canonical(value()).unwrap();
        assert_eq!(plan.test.targets[0].device_id, "t-a");
        let mut reordered = value();
        reordered["test"]["targets"]
            .as_array_mut()
            .unwrap()
            .reverse();
        assert_eq!(canonical(reordered).unwrap(), plan);
        for (path, replacement) in [
            ("/pilot/group", json!("test")),
            ("/pilot/targets/0/device_id", json!("t-a")),
            (
                "/pilot/targets/0/snapshot_id",
                json!("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
            ),
            ("/pilot/targets/0/snapshot_id", json!("short")),
            ("/pilot/targets", json!([])),
            ("/production/group", json!("bad/group")),
            ("/version", json!("1.0-alt1")),
            ("/version", json!("2.0 alt1")),
            ("/name", json!("fixture;evil")),
        ] {
            let mut bad = value();
            *bad.pointer_mut(path).unwrap() = replacement;
            assert!(canonical(bad).is_err(), "{path}");
        }
        let mut bad = value();
        bad["extra"] = json!(true);
        assert!(canonical(bad).is_err());
        let mut bad = value();
        bad.as_object_mut().unwrap().remove("production");
        assert!(canonical(bad).is_err());
        assert!(
            serde_json::from_str::<RolloutPlan>(&value().to_string().replacen(
                "\"name\":",
                "\"name\":\"other\",\"name\":",
                1
            ))
            .is_err()
        );
    }
}
