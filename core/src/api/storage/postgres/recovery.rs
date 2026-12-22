use super::*;
use crate::api::{
    recovery::{KeyView, INACTIVE, PINNED, REUSED, UNAVAILABLE},
    ApiError,
};

pub(in crate::api) async fn register_recovery_key(
    db: &mut Client,
    device: &str,
    key: &str,
) -> Result<(bool, KeyView), ApiError> {
    let tx = db.transaction().await?;
    tx.query_one(WRITER_GATE, &[]).await?;
    if tx
        .query_one("SELECT max(version) FROM stratum_schema_migrations", &[])
        .await?
        .try_get::<_, Option<i32>>(0)?
        != Some(5)
    {
        return Err(UNAVAILABLE);
    }
    let group: String = tx
        .query_opt("SELECT group_id FROM devices WHERE id=$1", &[&device])
        .await?
        .ok_or_else(ApiError::missing)?
        .try_get(0)?;
    let active:bool=tx.query_one("SELECT EXISTS(SELECT 1 FROM identities i WHERE i.id=$1 AND i.group_id=$2 AND i.role='agent' AND NOT EXISTS(SELECT 1 FROM revoked_agent_keys r WHERE r.digest=i.digest))",&[&device,&group]).await?.try_get(0)?;
    if !active {
        return Err(INACTIVE);
    }
    if let Some(row) = tx
        .query_opt(
            "SELECT public_key,registered_at FROM recovery_provider_keys WHERE device_id=$1",
            &[&device],
        )
        .await?
    {
        let old: String = row.try_get(0)?;
        if old != key {
            return Err(PINNED);
        }
        let registered_at = row.try_get(1)?;
        tx.commit().await?;
        return Ok((
            false,
            KeyView {
                device: device.into(),
                public_key: old,
                registered_at,
            },
        ));
    }
    if tx
        .query_one(
            "SELECT EXISTS(SELECT 1 FROM recovery_provider_keys WHERE public_key=$1)",
            &[&key],
        )
        .await?
        .try_get::<_, bool>(0)?
    {
        return Err(REUSED);
    }
    let now: i64 = tx
        .query_one(
            "SELECT floor(extract(epoch FROM clock_timestamp()))::bigint",
            &[],
        )
        .await?
        .try_get(0)?;
    tx.execute(
        "INSERT INTO recovery_provider_keys(device_id,public_key,registered_at) VALUES($1,$2,$3)",
        &[&device, &key, &now],
    )
    .await?;
    tx.execute("INSERT INTO events(group_id,actor,event,object) VALUES($1,'admin','recovery.key_registered',$2)",&[&group,&device]).await?;
    tx.commit().await?;
    Ok((
        true,
        KeyView {
            device: device.into(),
            public_key: key.into(),
            registered_at: now,
        },
    ))
}
