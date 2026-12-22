use super::*;
use crate::api::{
    rollout_plan::{RolloutPlan, RolloutView, CATALOG, DIFFERENT, ROSTER, UNAVAILABLE},
    ApiError,
};
use tokio_postgres::GenericClient;

async fn require_v2(db: &impl GenericClient) -> Result<(), ApiError> {
    let version: Option<i32> = db
        .query_one("SELECT max(version) FROM stratum_schema_migrations", &[])
        .await?
        .try_get(0)?;
    if !matches!(version, Some(2..=5)) {
        return Err(UNAVAILABLE);
    }
    Ok(())
}
async fn load(db: &impl GenericClient, id: &str) -> Result<Option<RolloutView>, ApiError> {
    db.query_opt(
        "SELECT plan,phase,reason,created_at,stopped_at FROM rollout_plans WHERE id=$1",
        &[&id],
    )
    .await?
    .map(|row| {
        RolloutView::decode(
            id.into(),
            row.try_get(0)?,
            row.try_get(1)?,
            row.try_get(2)?,
            row.try_get(3)?,
            row.try_get(4)?,
        )
    })
    .transpose()
}

pub(in crate::api) async fn list_rollouts(
    db: &Client,
    cursor: Option<&crate::api::rollout_plan::RolloutCursor>,
) -> Result<crate::api::rollout_plan::RolloutPage, ApiError> {
    require_v2(db).await?;
    let before_at = cursor.map(|c| c.before_at);
    let before_id = cursor.map(|c| c.before_id.as_str());
    let views=db.query("SELECT id,plan,phase,reason,created_at,stopped_at FROM rollout_plans WHERE ($1::bigint IS NULL OR created_at<$1 OR (created_at=$1 AND id COLLATE \"C\">$2)) ORDER BY created_at DESC,id COLLATE \"C\" LIMIT 51",&[&before_at,&before_id]).await?.into_iter().map(|row|RolloutView::decode(row.try_get(0)?,row.try_get(1)?,row.try_get(2)?,row.try_get(3)?,row.try_get(4)?,row.try_get(5)?)).collect::<Result<Vec<_>,ApiError>>()?;
    Ok(crate::api::rollout_plan::page_from_views(views))
}

pub(in crate::api) async fn create_rollout(
    db: &mut Client,
    id: &str,
    plan: &RolloutPlan,
) -> Result<(bool, RolloutView), ApiError> {
    let tx = db.transaction().await?;
    tx.query_one(WRITER_GATE, &[]).await?;
    require_v2(&tx).await?;
    if let Some(view) = load(&tx, id).await? {
        if &view.plan != plan {
            return Err(ApiError::conflict(DIFFERENT));
        }
        return Ok((false, view));
    }
    for stage in plan.stages() {
        if tx
            .query_opt("SELECT id FROM groups WHERE id=$1", &[&stage.group])
            .await?
            .is_none()
        {
            return Err(ApiError::missing());
        }
        let rows = tx
            .query(
                "SELECT id FROM devices WHERE group_id=$1 ORDER BY id",
                &[&stage.group],
            )
            .await?;
        let ids = rows
            .into_iter()
            .map(|r| r.try_get::<_, String>(0))
            .collect::<Result<Vec<_>, _>>()?;
        if ids
            .iter()
            .map(String::as_str)
            .ne(stage.targets.iter().map(|t| t.device_id.as_str()))
        {
            return Err(ApiError::conflict(ROSTER));
        }
        if super::catalog::read_names(&tx, &stage.group).await? != [plan.name.clone()] {
            return Err(ApiError::conflict(CATALOG));
        }
    }
    let payload = serde_json::to_string(plan).map_err(ApiError::internal)?;
    tx.execute(
        "INSERT INTO rollout_plans(id,plan) VALUES ($1,$2)",
        &[&id, &payload],
    )
    .await?;
    for stage in plan.stages() {
        tx.execute("INSERT INTO events(group_id,actor,event,object) VALUES ($1,'admin','rollout.created',$2)",&[&stage.group,&id]).await?;
    }
    let view = load(&tx, id).await?.ok_or_else(ApiError::missing)?;
    tx.commit().await?;
    Ok((true, view))
}

pub(in crate::api) async fn get_rollout(db: &Client, id: &str) -> Result<RolloutView, ApiError> {
    require_v2(db).await?;
    load(db, id).await?.ok_or_else(ApiError::missing)
}

pub(in crate::api) async fn stop_rollout(
    db: &mut Client,
    id: &str,
    reason: &str,
) -> Result<RolloutView, ApiError> {
    let tx = db.transaction().await?;
    tx.query_one(WRITER_GATE, &[]).await?;
    require_v2(&tx).await?;
    let view = load(&tx, id).await?.ok_or_else(ApiError::missing)?;
    if view.phase == "stopped" {
        return Ok(view);
    }
    tx.execute("UPDATE rollout_plans SET phase='stopped',reason=$1,stopped_at=floor(extract(epoch FROM clock_timestamp()))::bigint WHERE id=$2",&[&reason,&id]).await?;
    if matches!(schema_version(&tx).await?, Some(3..=5)) {
        tx.execute(
            "UPDATE tasks SET status='failed',detail=$1
            WHERE batch_id IN(SELECT batch_id FROM rollout_stages WHERE rollout_id=$2)
              AND status='queued' AND attempt=0 AND lease_until IS NULL",
            &[&crate::api::storage::CANCELLED_DETAIL, &id],
        )
        .await?;
    }
    if matches!(schema_version(&tx).await?, Some(4..=5)) {
        tx.execute("UPDATE tasks SET status='failed',detail='rollout read-only probe stopped',lease_until=NULL
            WHERE batch_id IN(SELECT batch_id FROM rollout_probes WHERE rollout_id=$1) AND status IN('queued','leased')",&[&id]).await?;
    }
    for stage in view.plan.stages() {
        tx.execute("INSERT INTO events(group_id,actor,event,object) VALUES ($1,'admin','rollout.stopped',$2)",&[&stage.group,&id]).await?;
    }
    let view = load(&tx, id).await?.ok_or_else(ApiError::missing)?;
    tx.commit().await?;
    Ok(view)
}

use crate::api::{
    rollout_plan::{
        batch_check, dispatch_for, predecessors, select_stage, stage_key, BatchCheck, BatchRow,
        ProbeReceipt, StageSubmit, FRESH_UNAVAILABLE, OFFLINE, PRIOR_UNCONFIRMED, PROBE_TTL,
        PROBE_UNCONFIRMED, STAGE_UNAVAILABLE, STOPPED,
    },
    storage::DispatchResult,
};
async fn schema_version(db: &impl GenericClient) -> Result<Option<i32>, ApiError> {
    Ok(db
        .query_one("SELECT max(version) FROM stratum_schema_migrations", &[])
        .await?
        .try_get(0)?)
}
async fn require_stage(db: &impl GenericClient, stage: &str) -> Result<(), ApiError> {
    let version = schema_version(db).await?;
    if !matches!(version, Some(3..=5)) {
        return Err(STAGE_UNAVAILABLE);
    }
    if stage != "test" && !matches!(version, Some(4..=5)) {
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
async fn stage_receipt(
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
    if super::catalog::read_names(db, &target.group).await? != [plan.name.clone()] {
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
    let (created, receipt) = super::dispatch::dispatch_locked(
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
    let (created, receipt) = super::dispatch::dispatch_locked(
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

pub(in crate::api) async fn recovery_view(
    db: &mut Client,
    id: &str,
) -> Result<crate::api::rollout_plan::RecoveryView, ApiError> {
    let tx = db
        .build_transaction()
        .isolation_level(tokio_postgres::IsolationLevel::RepeatableRead)
        .read_only(true)
        .start()
        .await?;
    let now: i64 = tx
        .query_one(
            "SELECT floor(extract(epoch FROM clock_timestamp()))::bigint",
            &[],
        )
        .await?
        .try_get(0)?;
    let view = recovery_view_pg(&tx, id, now).await?;
    tx.commit().await?;
    Ok(view)
}
pub(super) async fn recovery_view_pg(
    tx: &Transaction<'_>,
    id: &str,
    now: i64,
) -> Result<crate::api::rollout_plan::RecoveryView, ApiError> {
    use crate::api::rollout_plan::{recovery_rows, RecoveryRow, RecoveryView};
    require_stage(tx, "test").await?;
    let view = load(tx, id).await?.ok_or_else(ApiError::missing)?;
    if view.phase != "stopped" {
        return Err(ApiError::conflict(
            "stop rollout before inspecting recovery",
        ));
    }
    let mut tasks = Vec::new();
    for stage in ["test", "pilot", "production"] {
        let Some(receipt) = stage_receipt(tx, id, stage).await? else {
            continue;
        };
        let row = tx
            .query_one(
                "SELECT group_id,action FROM batches WHERE id=$1",
                &[&receipt.batch_id],
            )
            .await?;
        let group: String = row.try_get(0)?;
        let action: String = row.try_get(1)?;
        let rows=tx.query("SELECT id,device_id,status,attempt,lease_until,detail FROM tasks WHERE batch_id=$1 ORDER BY device_id",&[&receipt.batch_id]).await?.into_iter().map(|r|Ok(RecoveryRow{id:r.try_get(0)?,device:r.try_get(1)?,status:r.try_get(2)?,attempt:r.try_get(3)?,lease_until:r.try_get(4)?,detail:r.try_get(5)?})).collect::<Result<Vec<_>,Error>>()?;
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

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use serde_json::json;

    async fn submit_test(db: &mut Client, id: &str) -> Result<(bool, DispatchResult), ApiError> {
        match submit_stage(db, id, "test").await? {
            StageSubmit::Ready(created, receipt) => Ok((created, receipt)),
            _ => panic!("test cannot await predecessors"),
        }
    }
    pub(in crate::api) async fn verify(db: &mut Client) {
        assert!(matches!(
            get_rollout(db, "missing").await,
            Err(ApiError(axum::http::StatusCode::SERVICE_UNAVAILABLE, _))
        ));
        assert!(matches!(
            list_rollouts(db, None).await,
            Err(ApiError(axum::http::StatusCode::SERVICE_UNAVAILABLE, _))
        ));
        let tx = db.transaction().await.unwrap();
        tx.batch_execute(include_str!(
            "../../../../deploy/postgres/0002_rollout_body.sql"
        ))
        .await
        .unwrap();
        tx.commit().await.unwrap();
        db.batch_execute("INSERT INTO groups VALUES ('reg-test'),('reg-pilot'),('reg-prod');
          INSERT INTO devices(id,group_id) VALUES ('reg-a','reg-test'),('reg-b','reg-pilot'),('reg-c','reg-prod');
          INSERT INTO group_packages VALUES ('reg-test','fixture'),('reg-pilot','fixture'),('reg-prod','fixture');").await.unwrap();
        let plan=serde_json::from_value::<RolloutPlan>(json!({
            "name":"fixture","from_version":"1.0-alt1","version":"2.0-alt1",
            "test":{"group":"reg-test","targets":[{"device_id":"reg-a","snapshot_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}]},
            "pilot":{"group":"reg-pilot","targets":[{"device_id":"reg-b","snapshot_id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}]},
            "production":{"group":"reg-prod","targets":[{"device_id":"reg-c","snapshot_id":"cccccccccccccccccccccccccccccccc"}]}
        })).unwrap().canonical().unwrap();
        let mut wrong = plan.clone();
        wrong.test.targets[0].device_id = "missing".into();
        assert!(matches!(
            create_rollout(db, "one", &wrong).await,
            Err(ApiError(axum::http::StatusCode::CONFLICT, _))
        ));
        db.batch_execute("ALTER TABLE events ADD CONSTRAINT deny_rollout_audit CHECK(event <> 'rollout.created')").await.unwrap();
        assert!(create_rollout(db, "one", &plan).await.is_err());
        assert!(db
            .query_opt("SELECT id FROM rollout_plans WHERE id='one'", &[])
            .await
            .unwrap()
            .is_none());
        db.batch_execute("ALTER TABLE events DROP CONSTRAINT deny_rollout_audit")
            .await
            .unwrap();
        let (created, view) = create_rollout(db, "one", &plan).await.unwrap();
        assert!(created);
        assert_eq!(view.phase, "open");
        assert!(!create_rollout(db, "one", &plan).await.unwrap().0);
        let mut changed = plan.clone();
        changed.version = "3.0-alt1".into();
        assert!(matches!(
            create_rollout(db, "one", &changed).await,
            Err(ApiError(axum::http::StatusCode::CONFLICT, _))
        ));
        db.batch_execute(
            "ALTER TABLE events ADD CONSTRAINT deny_rollout_stop CHECK(event <> 'rollout.stopped')",
        )
        .await
        .unwrap();
        assert!(stop_rollout(db, "one", "test").await.is_err());
        assert_eq!(get_rollout(db, "one").await.unwrap().phase, "open");
        db.batch_execute("ALTER TABLE events DROP CONSTRAINT deny_rollout_stop")
            .await
            .unwrap();
        let stopped = stop_rollout(db, "one", "test").await.unwrap();
        assert_eq!(stopped.phase, "stopped");
        assert_eq!(
            stop_rollout(db, "one", "new")
                .await
                .unwrap()
                .reason
                .as_deref(),
            Some("test")
        );
        assert_eq!(db.query_one("SELECT count(*) FROM tasks t JOIN batches b ON t.batch_id=b.id WHERE b.group_id LIKE 'reg-%'",&[]).await.unwrap().get::<_,i64>(0),0);
        assert_eq!(db.query_one("SELECT count(*) FROM events WHERE event IN ('rollout.created','rollout.stopped') AND object='one'",&[]).await.unwrap().get::<_,i64>(0),6);
        println!("PASS: PG18 rollout registry opt-in, immutable plan, atomic audit rollback, persistent stop, no tasks");
        db.batch_execute("INSERT INTO rollout_plans(id,plan,created_at) SELECT 'page-'||lpad(n::text,2,'0'),plan,10 FROM generate_series(0,52) n,rollout_plans WHERE id='one'").await.unwrap();
        let page = list_rollouts(db, None).await.unwrap();
        assert_eq!(page.items.len(), 50);
        assert_eq!(page.items[0].id, "one");
        assert_eq!(page.items[0].phase, "stopped");
        assert_eq!(page.items[49].id, "page-48");
        let next = page.next.unwrap();
        assert_eq!(next.before_at, 10);
        assert_eq!(next.before_id, "page-48");
        let second = list_rollouts(db, Some(&next)).await.unwrap();
        assert_eq!(
            second
                .items
                .iter()
                .map(|item| item.id.as_str())
                .collect::<Vec<_>>(),
            ["page-49", "page-50", "page-51", "page-52"]
        );
        assert!(second.next.is_none());
        db.batch_execute("DELETE FROM rollout_plans WHERE id LIKE 'page-%'")
            .await
            .unwrap();
        println!("PASS: PG18 bounded rollout list and stable two-part cursor no writes");

        assert!(matches!(
            get_stage(db, "one", "test").await,
            Err(ApiError(axum::http::StatusCode::SERVICE_UNAVAILABLE, _))
        ));
        db.batch_execute(include_str!(
            "../../../../deploy/postgres/0003_rollout_stages_body.sql"
        ))
        .await
        .unwrap();
        db.batch_execute(
            "INSERT INTO devices(id,group_id) VALUES ('reg-d','reg-test'),('reg-e','reg-test');
            INSERT INTO identities(digest,id,role,group_id) VALUES
            (decode('44','hex'),'reg-a','agent','reg-test'),
            (decode('45','hex'),'reg-d','agent','reg-test'),
            (decode('46','hex'),'reg-e','agent','reg-test');",
        )
        .await
        .unwrap();
        let mut stage_plan = plan.clone();
        stage_plan.test.targets.extend([
            crate::contract::SnapshotTarget {
                device_id: "reg-d".into(),
                snapshot_id: "dddddddddddddddddddddddddddddddd".into(),
            },
            crate::contract::SnapshotTarget {
                device_id: "reg-e".into(),
                snapshot_id: "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee".into(),
            },
        ]);
        let stage_plan = stage_plan.canonical().unwrap();
        assert!(create_rollout(db, "stage", &stage_plan).await.unwrap().0);
        assert!(matches!(
            submit_test(db, "one").await,
            Err(ApiError(axum::http::StatusCode::CONFLICT, _))
        ));
        assert!(matches!(
            submit_test(db, "stage").await,
            Err(ApiError(axum::http::StatusCode::CONFLICT, _))
        ));
        let agent_a = || TaskAgent {
            device: "reg-a",
            group: "reg-test",
            credential: &[0x44],
            audit_actor: "agent/reg-a",
        };
        let agent_d = || TaskAgent {
            device: "reg-d",
            group: "reg-test",
            credential: &[0x45],
            audit_actor: "agent/reg-d",
        };
        let agent_e = || TaskAgent {
            device: "reg-e",
            group: "reg-test",
            credential: &[0x46],
            audit_actor: "agent/reg-e",
        };
        for agent in [agent_a(), agent_d(), agent_e()] {
            assert!(claim_task(db, agent).await.unwrap().is_none());
        }
        db.batch_execute(
            "ALTER TABLE rollout_stages ADD CONSTRAINT reject_stage_link CHECK(stage <> 'test')",
        )
        .await
        .unwrap();
        assert!(submit_test(db, "stage").await.is_err());
        assert_eq!(db.query_one("SELECT count(*) FROM tasks t JOIN batches b ON t.batch_id=b.id WHERE b.group_id='reg-test'",&[]).await.unwrap().get::<_,i64>(0),0);
        db.batch_execute("ALTER TABLE rollout_stages DROP CONSTRAINT reject_stage_link")
            .await
            .unwrap();
        let (created, receipt) = submit_test(db, "stage").await.unwrap();
        assert!(created);
        assert_eq!(receipt.task_ids.len(), 3);
        let (created_again, same_receipt) = submit_test(db, "stage").await.unwrap();
        assert!(!created_again);
        assert_eq!(same_receipt, receipt);
        assert_eq!(get_stage(db, "stage", "test").await.unwrap(), receipt);
        let a = claim_task(db, agent_a()).await.unwrap().unwrap();
        let d = claim_task(db, agent_d()).await.unwrap().unwrap();
        assert_eq!(a.id, receipt.task_ids[0]);
        assert_eq!(d.id, receipt.task_ids[1]);
        let stopped = stop_rollout(db, "stage", "freeze").await.unwrap();
        assert_eq!(stopped.phase, "stopped");
        assert!(claim_task(db, agent_e()).await.unwrap().is_none());
        assert!(matches!(
            submit_test(db, "stage").await,
            Err(ApiError(axum::http::StatusCode::CONFLICT, _))
        ));
        report_task(
            db,
            agent_d(),
            d.id,
            crate::contract::Report {
                attempt: d.attempt,
                outcome: crate::contract::Outcome::Applied,
                detail: "fixture report".into(),
            },
        )
        .await
        .unwrap();
        db.execute("UPDATE tasks SET lease_until=1 WHERE id=$1", &[&a.id])
            .await
            .unwrap();
        assert!(claim_task(db, agent_a()).await.unwrap().is_none());
        assert_eq!(
            db.query_one("SELECT status FROM tasks WHERE id=$1", &[&a.id])
                .await
                .unwrap()
                .get::<_, String>(0),
            "leased"
        );
        assert_eq!(
            db.query_one("SELECT status FROM tasks WHERE id=$1", &[&d.id])
                .await
                .unwrap()
                .get::<_, String>(0),
            "applied"
        );
        assert_eq!(
            db.query_one(
                "SELECT status FROM tasks WHERE id=$1",
                &[&receipt.task_ids[2]]
            )
            .await
            .unwrap()
            .get::<_, String>(0),
            "failed"
        );
        let recovery = recovery_view(db, "stage").await.unwrap();
        assert_eq!(recovery.phase, "stopped");
        assert_eq!(recovery.tasks.len(), 3);
        assert_eq!(recovery.tasks[0].disposition, "uncertain_fenced");
        assert_eq!(
            recovery.tasks[0].snapshot_id,
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        );
        assert_eq!(recovery.tasks[1].disposition, "reported_applied");
        assert_eq!(recovery.tasks[2].disposition, "not_issued");
        println!("PASS: PG18 stage atomic link, stopped plan fences queued/expired claims, live lease report accepted");
        db.batch_execute(include_str!(
            "../../../../deploy/postgres/0004_rollout_probes_body.sql"
        ))
        .await
        .unwrap();
        db.batch_execute("INSERT INTO groups VALUES ('f-test'),('f-pilot'),('f-prod');
            INSERT INTO devices(id,group_id) VALUES ('f-a','f-test'),('f-b','f-pilot'),('f-c','f-prod');
            INSERT INTO group_packages VALUES ('f-test','fixture'),('f-pilot','fixture'),('f-prod','fixture');
            INSERT INTO identities(digest,id,role,group_id) VALUES
            (decode('51','hex'),'f-a','agent','f-test'),(decode('52','hex'),'f-b','agent','f-pilot'),(decode('53','hex'),'f-c','agent','f-prod');").await.unwrap();
        let fresh=serde_json::from_value::<RolloutPlan>(json!({"name":"fixture","from_version":"1.0-alt1","version":"2.0-alt1",
            "test":{"group":"f-test","targets":[{"device_id":"f-a","snapshot_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}]},
            "pilot":{"group":"f-pilot","targets":[{"device_id":"f-b","snapshot_id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}]},
            "production":{"group":"f-prod","targets":[{"device_id":"f-c","snapshot_id":"cccccccccccccccccccccccccccccccc"}]}
        })).unwrap().canonical().unwrap();
        assert!(create_rollout(db, "fresh", &fresh).await.unwrap().0);
        let f_a = || TaskAgent {
            device: "f-a",
            group: "f-test",
            credential: &[0x51],
            audit_actor: "agent/f-a",
        };
        let f_b = || TaskAgent {
            device: "f-b",
            group: "f-pilot",
            credential: &[0x52],
            audit_actor: "agent/f-b",
        };
        let f_c = || TaskAgent {
            device: "f-c",
            group: "f-prod",
            credential: &[0x53],
            audit_actor: "agent/f-c",
        };
        for agent in [f_a(), f_b(), f_c()] {
            assert!(claim_task(db, agent).await.unwrap().is_none());
        }
        assert!(matches!(
            submit_stage(db, "fresh", "pilot").await,
            Err(ApiError(axum::http::StatusCode::CONFLICT, _))
        ));
        assert!(matches!(
            submit_stage(db, "fresh", "test").await.unwrap(),
            StageSubmit::Ready(true, _)
        ));
        let assignment = claim_task(db, f_a()).await.unwrap().unwrap();
        async fn version(
            db: &mut Client,
            agent: TaskAgent<'_>,
            assignment: Assignment,
            version: &str,
        ) {
            report_task(
                db,
                agent,
                assignment.id,
                Report {
                    attempt: assignment.attempt,
                    outcome: crate::contract::Outcome::Applied,
                    detail: json!([{"package":"fixture","installed":true,"version":version}])
                        .to_string(),
                },
            )
            .await
            .unwrap();
        }
        version(db, f_a(), assignment, "2.0-alt1").await;
        let StageSubmit::Pending(probes) = submit_stage(db, "fresh", "pilot").await.unwrap() else {
            panic!("historical result cannot authorize pilot")
        };
        let StageSubmit::Pending(replay) = submit_stage(db, "fresh", "pilot").await.unwrap() else {
            panic!("pending gate must replay")
        };
        assert_eq!(probes[0].batch_id, replay[0].batch_id);
        let probe = claim_task(db, f_a()).await.unwrap().unwrap();
        assert!(matches!(probe.action, Action::PackageListCheck { .. }));
        version(db, f_a(), probe, "1.0-alt1").await;
        assert!(matches!(
            submit_stage(db, "fresh", "pilot").await,
            Err(ApiError(axum::http::StatusCode::CONFLICT, _))
        ));
        db.batch_execute("UPDATE rollout_probes SET created_at=1 WHERE rollout_id='fresh'")
            .await
            .unwrap();
        let StageSubmit::Pending(new) = submit_stage(db, "fresh", "pilot").await.unwrap() else {
            panic!("expired probe must be replaced")
        };
        assert_ne!(new[0].batch_id, probes[0].batch_id);
        let probe = claim_task(db, f_a()).await.unwrap().unwrap();
        version(db, f_a(), probe, "2.0-alt1").await;
        assert!(matches!(
            submit_stage(db, "fresh", "pilot").await.unwrap(),
            StageSubmit::Ready(true, _)
        ));
        let assignment = claim_task(db, f_b()).await.unwrap().unwrap();
        version(db, f_b(), assignment, "2.0-alt1").await;
        let StageSubmit::Pending(probes) = submit_stage(db, "fresh", "production").await.unwrap()
        else {
            panic!("production requires both fresh probes")
        };
        assert_eq!(probes.len(), 2);
        let probe = claim_task(db, f_a()).await.unwrap().unwrap();
        version(db, f_a(), probe, "2.0-alt1").await;
        assert!(matches!(
            submit_stage(db, "fresh", "production").await.unwrap(),
            StageSubmit::Pending(_)
        ));
        let probe = claim_task(db, f_b()).await.unwrap().unwrap();
        version(db, f_b(), probe, "2.0-alt1").await;
        assert!(matches!(
            submit_stage(db, "fresh", "production").await.unwrap(),
            StageSubmit::Ready(true, _)
        ));
        assert_eq!(
            stop_rollout(db, "fresh", "freeze").await.unwrap().phase,
            "stopped"
        );
        assert!(claim_task(db, f_c()).await.unwrap().is_none());
        assert!(create_rollout(db, "fresh-stop", &fresh).await.unwrap().0);
        assert!(matches!(
            submit_stage(db, "fresh-stop", "test").await.unwrap(),
            StageSubmit::Ready(true, _)
        ));
        let assignment = claim_task(db, f_a()).await.unwrap().unwrap();
        version(db, f_a(), assignment, "2.0-alt1").await;
        assert!(matches!(
            submit_stage(db, "fresh-stop", "pilot").await.unwrap(),
            StageSubmit::Pending(_)
        ));
        let probe = claim_task(db, f_a()).await.unwrap().unwrap();
        assert!(matches!(probe.action, Action::PackageListCheck { .. }));
        assert_eq!(
            stop_rollout(db, "fresh-stop", "stop probe")
                .await
                .unwrap()
                .phase,
            "stopped"
        );
        assert!(matches!(
            report_task(
                db,
                f_a(),
                probe.id,
                Report {
                    attempt: probe.attempt,
                    outcome: crate::contract::Outcome::Applied,
                    detail: json!([{"package":"fixture","installed":true,"version":"2.0-alt1"}])
                        .to_string()
                }
            )
            .await,
            Err(TaskError::LeaseConflict)
        ));
        assert!(claim_task(db, f_a()).await.unwrap().is_none());
        assert!(matches!(
            submit_stage(db, "fresh-stop", "pilot").await,
            Err(ApiError(axum::http::StatusCode::CONFLICT, _))
        ));
        println!("PASS: PG18 fresh gates, historical success insufficient, wrong version refused, expiry refresh, two predecessor probes, stop");
        let provider_key = "ab".repeat(32);
        assert!(matches!(
            register_recovery_key(db, "f-a", &provider_key).await,
            Err(ApiError(axum::http::StatusCode::SERVICE_UNAVAILABLE, _))
        ));
        db.batch_execute(include_str!(
            "../../../../deploy/postgres/0005_recovery_body.sql"
        ))
        .await
        .unwrap();
        assert_eq!(get_rollout(db, "fresh").await.unwrap().phase, "stopped");
        assert!(create_rollout(db, "v5-fresh", &fresh).await.unwrap().0);
        assert!(matches!(
            submit_stage(db, "v5-fresh", "test").await.unwrap(),
            StageSubmit::Ready(true, _)
        ));
        let assignment = claim_task(db, f_a()).await.unwrap().unwrap();
        version(db, f_a(), assignment, "2.0-alt1").await;
        assert!(matches!(
            submit_stage(db, "v5-fresh", "pilot").await.unwrap(),
            StageSubmit::Pending(_)
        ));
        let probe = claim_task(db, f_a()).await.unwrap().unwrap();
        assert_eq!(
            stop_rollout(db, "v5-fresh", "freeze probe")
                .await
                .unwrap()
                .phase,
            "stopped"
        );
        assert!(matches!(
            report_task(
                db,
                f_a(),
                probe.id,
                Report {
                    attempt: probe.attempt,
                    outcome: crate::contract::Outcome::Applied,
                    detail: json!([{"package":"fixture","installed":true,"version":"2.0-alt1"}])
                        .to_string()
                }
            )
            .await,
            Err(TaskError::LeaseConflict)
        ));
        assert!(claim_task(db, f_a()).await.unwrap().is_none());
        let recovery = recovery_view(db, "stage").await.unwrap();
        assert_eq!(recovery.tasks[0].disposition, "uncertain_fenced");
        println!("PASS: PG18 v5 preserves fresh probes, stop and existing uncertain fence");
        assert!(matches!(
            register_recovery_key(db, "missing", &provider_key).await,
            Err(ApiError(axum::http::StatusCode::NOT_FOUND, _))
        ));
        db.batch_execute("ALTER TABLE events ADD CONSTRAINT deny_provider_audit CHECK(event <> 'recovery.key_registered')").await.unwrap();
        assert!(register_recovery_key(db, "f-a", &provider_key)
            .await
            .is_err());
        assert_eq!(
            db.query_one("SELECT count(*) FROM recovery_provider_keys", &[])
                .await
                .unwrap()
                .get::<_, i64>(0),
            0
        );
        db.batch_execute("ALTER TABLE events DROP CONSTRAINT deny_provider_audit")
            .await
            .unwrap();
        let (created, view) = register_recovery_key(db, "f-a", &provider_key)
            .await
            .unwrap();
        assert!(created);
        assert_eq!(
            register_recovery_key(db, "f-a", &provider_key)
                .await
                .unwrap(),
            (false, view)
        );
        assert!(matches!(
            register_recovery_key(db, "f-a", &"cd".repeat(32)).await,
            Err(ApiError(axum::http::StatusCode::CONFLICT, _))
        ));
        assert!(matches!(
            register_recovery_key(db, "f-b", &provider_key).await,
            Err(ApiError(axum::http::StatusCode::CONFLICT, _))
        ));
        db.batch_execute("INSERT INTO revoked_agent_keys SELECT digest FROM identities WHERE id='f-b' AND role='agent'").await.unwrap();
        assert!(matches!(
            register_recovery_key(db, "f-b", &"cd".repeat(32)).await,
            Err(ApiError(axum::http::StatusCode::CONFLICT, _))
        ));
        assert_eq!(
            db.query_one(
                "SELECT count(*) FROM events WHERE event='recovery.key_registered'",
                &[]
            )
            .await
            .unwrap()
            .get::<_, i64>(0),
            1
        );
        assert_eq!(
            recovery_view(db, "stage").await.unwrap().tasks[0].disposition,
            "uncertain_fenced"
        );
        println!("PASS: PG18 admin provider key pinning, reuse/rotation/revocation denial, atomic audit, fence unchanged");
        assert!(matches!(
            issue_recovery_challenge(db, "stage", a.id).await,
            Err(ApiError(axum::http::StatusCode::CONFLICT, _))
        ));
        assert!(
            register_recovery_key(db, "reg-a", &crate::recovery_proof::test_public_key(7))
                .await
                .unwrap()
                .0
        );
        for invalid_task in [d.id, receipt.task_ids[2]] {
            assert!(matches!(
                issue_recovery_challenge(db, "stage", invalid_task).await,
                Err(ApiError(axum::http::StatusCode::CONFLICT, _))
            ));
        }
        assert!(matches!(
            issue_recovery_challenge(db, "one", a.id).await,
            Err(ApiError(axum::http::StatusCode::NOT_FOUND, _))
        ));
        db.batch_execute("ALTER TABLE events ADD CONSTRAINT deny_challenge_audit CHECK(event <> 'recovery.challenge_issued')").await.unwrap();
        assert!(issue_recovery_challenge(db, "stage", a.id).await.is_err());
        assert_eq!(
            db.query_one("SELECT count(*) FROM recovery_challenges", &[])
                .await
                .unwrap()
                .get::<_, i64>(0),
            0
        );
        db.batch_execute("ALTER TABLE events DROP CONSTRAINT deny_challenge_audit")
            .await
            .unwrap();
        let (created, first) = issue_recovery_challenge(db, "stage", a.id).await.unwrap();
        assert!(created);
        assert_eq!(first.task_id, a.id);
        assert_eq!(first.attempt, a.attempt);
        assert_eq!(first.device, "reg-a");
        assert_eq!(first.snapshot_id, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        assert_eq!(first.expires_at - first.issued_at, 300);
        assert_eq!(
            issue_recovery_challenge(db, "stage", a.id).await.unwrap(),
            (false, first.clone())
        );
        let mut expired = first.clone();
        expired.issued_at = 1;
        expired.expires_at = 301;
        db.execute(
            "UPDATE recovery_challenges SET issued_at=1,expires_at=301,payload=$1 WHERE nonce=$2",
            &[&serde_json::to_string(&expired).unwrap(), &first.nonce],
        )
        .await
        .unwrap();
        let (created, new) = issue_recovery_challenge(db, "stage", a.id).await.unwrap();
        assert!(created);
        assert_ne!(new.nonce, first.nonce);
        let good = crate::recovery_proof::test_signed_proof(new.clone(), 7, false);
        assert!(matches!(
            accept_recovery_proof(db, agent_d(), &good).await,
            Err(ApiError(axum::http::StatusCode::FORBIDDEN, _))
        ));
        assert!(matches!(
            accept_recovery_proof(
                db,
                agent_a(),
                &crate::recovery_proof::test_signed_proof(expired, 7, false)
            )
            .await,
            Err(ApiError(axum::http::StatusCode::CONFLICT, _))
        ));
        for (seed, bad_version) in [(8, false), (7, true)] {
            assert!(matches!(
                accept_recovery_proof(
                    db,
                    agent_a(),
                    &crate::recovery_proof::test_signed_proof(new.clone(), seed, bad_version)
                )
                .await,
                Err(ApiError(axum::http::StatusCode::BAD_REQUEST, _))
            ));
        }
        db.batch_execute("INSERT INTO revoked_agent_keys VALUES(decode('44','hex'))")
            .await
            .unwrap();
        assert!(matches!(
            accept_recovery_proof(db, agent_a(), &good).await,
            Err(ApiError(axum::http::StatusCode::UNAUTHORIZED, _))
        ));
        db.batch_execute("DELETE FROM revoked_agent_keys WHERE digest=decode('44','hex')")
            .await
            .unwrap();
        db.batch_execute("ALTER TABLE events ADD CONSTRAINT deny_proof_audit CHECK(event <> 'recovery.proof_verified')").await.unwrap();
        assert!(accept_recovery_proof(db, agent_a(), &good).await.is_err());
        assert_eq!(
            db.query_one("SELECT count(*) FROM recovery_proofs", &[])
                .await
                .unwrap()
                .get::<_, i64>(0),
            0
        );
        db.batch_execute("ALTER TABLE events DROP CONSTRAINT deny_proof_audit")
            .await
            .unwrap();
        let accepted = accept_recovery_proof(db, agent_a(), &good).await.unwrap();
        assert_eq!(accepted.nonce, new.nonce);
        assert!(!accepted.fence_cleared);
        let viewed = inspect_recovery_proof(db, "stage", a.id).await.unwrap();
        assert_eq!(viewed.receipt, accepted);
        assert_eq!(viewed.device, "reg-a");
        assert_eq!(viewed.restored_version, "1.0-alt1");
        assert_eq!(viewed.disposition, "uncertain_fenced");
        db.execute(
            "UPDATE recovery_proofs SET proof='{}' WHERE nonce=$1",
            &[&new.nonce],
        )
        .await
        .unwrap();
        assert!(matches!(
            inspect_recovery_proof(db, "stage", a.id).await,
            Err(ApiError(axum::http::StatusCode::INTERNAL_SERVER_ERROR, _))
        ));
        println!(
            "PASS: PG18 verified recovery receipt read-only view and persisted tamper rejection"
        );

        assert!(matches!(
            accept_recovery_proof(db, agent_a(), &good).await,
            Err(ApiError(axum::http::StatusCode::CONFLICT, _))
        ));
        assert_eq!(
            db.query_one(
                "SELECT count(*) FROM events WHERE event='recovery.proof_verified'",
                &[]
            )
            .await
            .unwrap()
            .get::<_, i64>(0),
            1
        );
        println!("PASS: PG18 signed agent recovery proof, cross-device/revoked/expired/wrong key/wrong version denied, atomic audit and no fence clearance");

        assert!(matches!(
            issue_recovery_challenge(db, "stage", a.id).await,
            Err(ApiError(axum::http::StatusCode::CONFLICT, _))
        ));
        assert_eq!(
            db.query_one(
                "SELECT count(*) FROM events WHERE event='recovery.challenge_issued'",
                &[]
            )
            .await
            .unwrap()
            .get::<_, i64>(0),
            2
        );
        assert_eq!(
            recovery_view(db, "stage").await.unwrap().tasks[0].disposition,
            "uncertain_fenced"
        );
        assert!(claim_task(db, agent_a()).await.unwrap().is_none());
        println!("PASS: PG18 exact stopped challenge, nonissued/reported denied; expiry/retry, audit rollback and no fence clearance");
    }
}
