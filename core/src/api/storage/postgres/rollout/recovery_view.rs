//! PostgreSQL stopped-rollout read model; never releases the recovery fence.
use super::stages::{require_stage, stage_receipt};
use super::{load, ApiError, Client, Error, Transaction};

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
pub(in crate::api::storage::postgres) async fn recovery_view_pg(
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
