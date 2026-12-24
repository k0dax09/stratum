//! PostgreSQL stage dispatch, freshness gates and read-only probes.
use super::{
    load, schema_version, ApiError, Client, Error, RolloutPlan, Transaction, CATALOG, ROSTER,
    WRITER_GATE,
};
use tokio_postgres::GenericClient;

use crate::api::{
    rollout_plan::{
        batch_check, dispatch_for, predecessors, select_stage, stage_key, BatchCheck, BatchRow,
        ProbeReceipt, StageSubmit, FRESH_UNAVAILABLE, OFFLINE, PRIOR_UNCONFIRMED, PROBE_TTL,
        PROBE_UNCONFIRMED, STAGE_UNAVAILABLE, STOPPED,
    },
    storage::DispatchResult,
};
pub(super) async fn require_stage(db: &impl GenericClient, stage: &str) -> Result<(), ApiError> {
    let version = schema_version(db).await?;
    if !matches!(version, Some(3..=7)) {
        return Err(STAGE_UNAVAILABLE);
    }
    if stage != "test" && !matches!(version, Some(4..=7)) {
        return Err(ApiError::conflict(FRESH_UNAVAILABLE));
    }
    Ok(())
}
async fn receipt_for(db: &impl GenericClient, batch_id: i64) -> Result<DispatchResult, ApiError> {
    let task_ids = db
        .query(
            "SELECT id FROM tasks WHERE batch_id=$1 ORDER BY id",
            &[&batch_id],
        )
        .await?
        .into_iter()
        .map(|r| r.try_get::<_, i64>(0))
        .collect::<Result<Vec<_>, _>>()?;
    if task_ids.is_empty() {
        return Err(ApiError::internal("empty rollout stage receipt"));
    }
    Ok(DispatchResult { batch_id, task_ids })
}
pub(super) async fn stage_receipt(
    db: &impl GenericClient,
    id: &str,
    stage: &str,
) -> Result<Option<DispatchResult>, ApiError> {
    let Some(row) = db
        .query_opt(
            "SELECT batch_id FROM rollout_stages WHERE rollout_id=$1 AND stage=$2",
            &[&id, &stage],
        )
        .await?
    else {
        return Ok(None);
    };
    Ok(Some(receipt_for(db, row.try_get(0)?).await?))
}
async fn check_current(
    db: &impl GenericClient,
    plan: &RolloutPlan,
    stage: &str,
) -> Result<(), ApiError> {
    let target = select_stage(plan, stage)?;
    let rows=db.query("SELECT id,last_seen_at BETWEEN floor(extract(epoch FROM clock_timestamp()))::bigint-120 AND floor(extract(epoch FROM clock_timestamp()))::bigint+5 FROM devices WHERE group_id=$1 ORDER BY id",&[&target.group]).await?.into_iter().map(|row|Ok((row.try_get::<_,String>(0)?,row.try_get::<_,Option<bool>>(1)?))).collect::<Result<Vec<_>,Error>>()?;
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
    if super::super::catalog::read_names(db, &target.group).await? != [plan.name.clone()] {
        return Err(ApiError::conflict(CATALOG));
    }
    Ok(())
}
async fn check_saved_batch(
    db: &impl GenericClient,
    plan: &RolloutPlan,
    stage: &str,
    probe: bool,
    id: i64,
) -> Result<BatchCheck, ApiError> {
    let row = db
        .query_one("SELECT group_id,action FROM batches WHERE id=$1", &[&id])
        .await?;
    let group: String = row.try_get(0)?;
    let action: String = row.try_get(1)?;
    let rows=db.query("SELECT device_id,status,attempt,detail FROM tasks WHERE batch_id=$1 ORDER BY device_id",&[&id]).await?.into_iter().map(|r|Ok(BatchRow{device:r.try_get(0)?,status:r.try_get(1)?,attempt:r.try_get(2)?,detail:r.try_get(3)?})).collect::<Result<Vec<_>,Error>>()?;
    batch_check(plan, stage, probe, &group, &action, &rows)
}
async fn pg_probe(
    tx: &Transaction<'_>,
    id: &str,
    plan: &RolloutPlan,
    stage: &str,
    prior: &str,
) -> Result<(ProbeReceipt, bool), ApiError> {
    let now: i64 = tx
        .query_one(
            "SELECT floor(extract(epoch FROM clock_timestamp()))::bigint",
            &[],
        )
        .await?
        .try_get(0)?;
    if let Some(row)=tx.query_opt("SELECT batch_id,created_at FROM rollout_probes WHERE rollout_id=$1 AND target_stage=$2 AND prior_stage=$3 ORDER BY batch_id DESC LIMIT 1",&[&id,&stage,&prior]).await?{
        let batch_id:i64=row.try_get(0)?;let created_at:i64=row.try_get(1)?;
        if now.checked_sub(created_at).is_some_and(|age|(0..=PROBE_TTL).contains(&age)){
            let receipt=receipt_for(tx,batch_id).await?;
            let state=check_saved_batch(tx,plan,prior,true,batch_id).await?;
            return match state{
                BatchCheck::Rejected=>Err(ApiError::conflict(PROBE_UNCONFIRMED)),
                BatchCheck::Pending|BatchCheck::Confirmed=>Ok((ProbeReceipt{prior_stage:prior.into(),batch_id,task_ids:receipt.task_ids,created_at},matches!(state,BatchCheck::Confirmed)))
            };
        }
        tx.execute("UPDATE tasks SET status='failed',detail='rollout read-only probe expired',lease_until=NULL WHERE batch_id=$1 AND status IN('queued','leased')",&[&batch_id]).await?;
    }
    let (created, receipt) = super::super::dispatch::dispatch_locked(
        tx,
        "admin",
        &stage_key()?,
        &dispatch_for(plan, prior, true)?,
    )
    .await?;
    if !created {
        return Err(ApiError::conflict("rollout probe key collision"));
    }
    tx.execute("INSERT INTO rollout_probes(rollout_id,target_stage,prior_stage,batch_id,created_at) VALUES ($1,$2,$3,$4,$5)",&[&id,&stage,&prior,&receipt.batch_id,&now]).await?;
    tx.execute(
        "INSERT INTO events(group_id,actor,event,object) VALUES ($1,'admin','rollout.probe',$2)",
        &[&select_stage(plan, prior)?.group, &id],
    )
    .await?;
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
    db: &Client,
    id: &str,
    stage: &str,
) -> Result<DispatchResult, ApiError> {
    require_stage(db, stage).await?;
    stage_receipt(db, id, stage)
        .await?
        .ok_or_else(ApiError::missing)
}
pub(in crate::api) async fn submit_stage(
    db: &mut Client,
    id: &str,
    stage: &str,
) -> Result<StageSubmit, ApiError> {
    let tx = db.transaction().await?;
    tx.query_one(WRITER_GATE, &[]).await?;
    require_stage(&tx, stage).await?;
    let view = load(&tx, id).await?.ok_or_else(ApiError::missing)?;
    if view.phase != "open" {
        return Err(ApiError::conflict(STOPPED));
    }
    if let Some(receipt) = stage_receipt(&tx, id, stage).await? {
        return Ok(StageSubmit::Ready(false, receipt));
    }
    check_current(&tx, &view.plan, stage).await?;
    for prior in predecessors(stage) {
        check_current(&tx, &view.plan, prior).await?;
        let receipt = stage_receipt(&tx, id, prior)
            .await?
            .ok_or_else(|| ApiError::conflict(PRIOR_UNCONFIRMED))?;
        if !matches!(
            check_saved_batch(&tx, &view.plan, prior, false, receipt.batch_id).await?,
            BatchCheck::Confirmed
        ) {
            return Err(ApiError::conflict(PRIOR_UNCONFIRMED));
        }
    }
    let mut probes = Vec::new();
    let mut pending = false;
    for prior in predecessors(stage) {
        let (receipt, confirmed) = pg_probe(&tx, id, &view.plan, stage, prior).await?;
        pending |= !confirmed;
        probes.push(receipt);
    }
    if pending {
        tx.commit().await?;
        return Ok(StageSubmit::Pending(probes));
    }
    let now: i64 = tx
        .query_one(
            "SELECT floor(extract(epoch FROM clock_timestamp()))::bigint",
            &[],
        )
        .await?
        .try_get(0)?;
    if probes.iter().any(|p| {
        !now.checked_sub(p.created_at)
            .is_some_and(|age| (0..=PROBE_TTL).contains(&age))
    }) {
        return Err(ApiError::conflict(
            "fresh verification expired; repeat submit",
        ));
    }
    check_current(&tx, &view.plan, stage).await?;
    let (created, receipt) = super::super::dispatch::dispatch_locked(
        &tx,
        "admin",
        &stage_key()?,
        &dispatch_for(&view.plan, stage, false)?,
    )
    .await?;
    if !created {
        return Err(ApiError::conflict("rollout batch key collision"));
    }
    tx.execute(
        "INSERT INTO rollout_stages(rollout_id,stage,batch_id) VALUES ($1,$2,$3)",
        &[&id, &stage, &receipt.batch_id],
    )
    .await?;
    tx.execute(
        "INSERT INTO events(group_id,actor,event,object) VALUES ($1,'admin',$2,$3)",
        &[
            &select_stage(&view.plan, stage)?.group,
            &format!("rollout.{stage}.submitted"),
            &id,
        ],
    )
    .await?;
    tx.commit().await?;
    Ok(StageSubmit::Ready(true, receipt))
}
