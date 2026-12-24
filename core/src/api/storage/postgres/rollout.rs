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
    if !matches!(version, Some(2..=7)) {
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
    if matches!(schema_version(&tx).await?, Some(3..=7)) {
        tx.execute(
            "UPDATE tasks SET status='failed',detail=$1
            WHERE batch_id IN(SELECT batch_id FROM rollout_stages WHERE rollout_id=$2)
              AND status='queued' AND attempt=0 AND lease_until IS NULL",
            &[&crate::api::storage::CANCELLED_DETAIL, &id],
        )
        .await?;
    }
    if matches!(schema_version(&tx).await?, Some(4..=7)) {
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

async fn schema_version(db: &impl GenericClient) -> Result<Option<i32>, ApiError> {
    Ok(db
        .query_one("SELECT max(version) FROM stratum_schema_migrations", &[])
        .await?
        .try_get(0)?)
}

mod recovery_view;
mod stages;
pub(in crate::api) use recovery_view::recovery_view;
pub(super) use recovery_view::recovery_view_pg;
pub(in crate::api) use stages::{get_stage, submit_stage};

#[cfg(test)]
pub(super) mod tests;
