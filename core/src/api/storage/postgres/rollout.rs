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
    if !matches!(version, Some(2 | 3)) {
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
    if schema_version(&tx).await? == Some(3) {
        tx.execute(
            "UPDATE tasks SET status='failed',detail=$1
            WHERE batch_id IN(SELECT batch_id FROM rollout_stages WHERE rollout_id=$2)
              AND status='queued' AND attempt=0 AND lease_until IS NULL",
            &[&crate::api::storage::CANCELLED_DETAIL, &id],
        )
        .await?;
    }
    for stage in view.plan.stages() {
        tx.execute("INSERT INTO events(group_id,actor,event,object) VALUES ($1,'admin','rollout.stopped',$2)",&[&stage.group,&id]).await?;
    }
    let view = load(&tx, id).await?.ok_or_else(ApiError::missing)?;
    tx.commit().await?;
    Ok(view)
}

use crate::api::{
    rollout_plan::{stage_key, test_dispatch, OFFLINE, STAGE_UNAVAILABLE, STOPPED},
    storage::DispatchResult,
};

async fn schema_version(db: &impl GenericClient) -> Result<Option<i32>, ApiError> {
    Ok(db
        .query_one("SELECT max(version) FROM stratum_schema_migrations", &[])
        .await?
        .try_get(0)?)
}
async fn require_v3(db: &impl GenericClient) -> Result<(), ApiError> {
    if schema_version(db).await? != Some(3) {
        return Err(STAGE_UNAVAILABLE);
    }
    Ok(())
}
async fn stage_receipt(
    db: &impl GenericClient,
    id: &str,
) -> Result<Option<DispatchResult>, ApiError> {
    let Some(row) = db
        .query_opt(
            "SELECT batch_id FROM rollout_stages WHERE rollout_id=$1 AND stage='test'",
            &[&id],
        )
        .await?
    else {
        return Ok(None);
    };
    let batch_id: i64 = row.try_get(0)?;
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
    Ok(Some(DispatchResult { batch_id, task_ids }))
}
pub(in crate::api) async fn get_stage(db: &Client, id: &str) -> Result<DispatchResult, ApiError> {
    require_v3(db).await?;
    stage_receipt(db, id).await?.ok_or_else(ApiError::missing)
}
pub(in crate::api) async fn submit_stage(
    db: &mut Client,
    id: &str,
) -> Result<(bool, DispatchResult), ApiError> {
    let tx = db.transaction().await?;
    tx.query_one(WRITER_GATE, &[]).await?;
    require_v3(&tx).await?;
    let view = load(&tx, id).await?.ok_or_else(ApiError::missing)?;
    if view.phase != "open" {
        return Err(ApiError::conflict(STOPPED));
    }
    if let Some(receipt) = stage_receipt(&tx, id).await? {
        return Ok((false, receipt));
    }
    let recent:i64=tx.query_one("SELECT count(*) FROM devices WHERE group_id=$1 AND last_seen_at BETWEEN floor(extract(epoch FROM clock_timestamp()))::bigint-120 AND floor(extract(epoch FROM clock_timestamp()))::bigint+5",&[&view.plan.test.group]).await?.try_get(0)?;
    if recent != view.plan.test.targets.len() as i64 {
        return Err(ApiError::conflict(OFFLINE));
    }
    let (created, receipt) =
        super::dispatch::dispatch_locked(&tx, "admin", &stage_key()?, &test_dispatch(&view.plan)?)
            .await?;
    if !created {
        return Err(ApiError::conflict("rollout batch key collision"));
    }
    tx.execute(
        "INSERT INTO rollout_stages(rollout_id,stage,batch_id) VALUES ($1,'test',$2)",
        &[&id, &receipt.batch_id],
    )
    .await?;
    tx.execute("INSERT INTO events(group_id,actor,event,object) VALUES ($1,'admin','rollout.test.submitted',$2)",&[&view.plan.test.group,&id]).await?;
    tx.commit().await?;
    Ok((true, receipt))
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use serde_json::json;

    pub(in crate::api) async fn verify(db: &mut Client) {
        assert!(matches!(
            get_rollout(db, "missing").await,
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
        assert!(matches!(
            get_stage(db, "one").await,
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
            submit_stage(db, "one").await,
            Err(ApiError(axum::http::StatusCode::CONFLICT, _))
        ));
        assert!(matches!(
            submit_stage(db, "stage").await,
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
        assert!(submit_stage(db, "stage").await.is_err());
        assert_eq!(db.query_one("SELECT count(*) FROM tasks t JOIN batches b ON t.batch_id=b.id WHERE b.group_id='reg-test'",&[]).await.unwrap().get::<_,i64>(0),0);
        db.batch_execute("ALTER TABLE rollout_stages DROP CONSTRAINT reject_stage_link")
            .await
            .unwrap();
        let (created, receipt) = submit_stage(db, "stage").await.unwrap();
        assert!(created);
        assert_eq!(receipt.task_ids.len(), 3);
        let (created_again, same_receipt) = submit_stage(db, "stage").await.unwrap();
        assert!(!created_again);
        assert_eq!(same_receipt, receipt);
        assert_eq!(get_stage(db, "stage").await.unwrap(), receipt);
        let a = claim_task(db, agent_a()).await.unwrap().unwrap();
        let d = claim_task(db, agent_d()).await.unwrap().unwrap();
        assert_eq!(a.id, receipt.task_ids[0]);
        assert_eq!(d.id, receipt.task_ids[1]);
        let stopped = stop_rollout(db, "stage", "freeze").await.unwrap();
        assert_eq!(stopped.phase, "stopped");
        assert!(claim_task(db, agent_e()).await.unwrap().is_none());
        assert!(matches!(
            submit_stage(db, "stage").await,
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
        println!("PASS: PG18 stage atomic link, stopped plan fences queued/expired claims, live lease report accepted");
    }
}
