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
    if version != Some(2) {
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
    for stage in view.plan.stages() {
        tx.execute("INSERT INTO events(group_id,actor,event,object) VALUES ($1,'admin','rollout.stopped',$2)",&[&stage.group,&id]).await?;
    }
    let view = load(&tx, id).await?.ok_or_else(ApiError::missing)?;
    tx.commit().await?;
    Ok(view)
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
    }
}
