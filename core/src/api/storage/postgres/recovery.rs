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
    if !matches!(
        tx.query_one("SELECT max(version) FROM stratum_schema_migrations", &[])
            .await?
            .try_get::<_, Option<i32>>(0)?,
        Some(5..=7)
    ) {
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

use crate::api::recovery::{new_challenge, reuse_challenge, select_uncertain, LiveChallenge};
use crate::recovery_proof::Challenge;

pub(in crate::api) async fn issue_recovery_challenge(
    db: &mut Client,
    rollout: &str,
    task_id: i64,
) -> Result<(bool, Challenge), ApiError> {
    let tx = db.transaction().await?;
    tx.query_one(WRITER_GATE, &[]).await?;
    if !matches!(
        tx.query_one("SELECT max(version) FROM stratum_schema_migrations", &[])
            .await?
            .try_get::<_, Option<i32>>(0)?,
        Some(5..=7)
    ) {
        return Err(UNAVAILABLE);
    }
    let now: i64 = tx
        .query_one(
            "SELECT floor(extract(epoch FROM clock_timestamp()))::bigint",
            &[],
        )
        .await?
        .try_get(0)?;
    let task = select_uncertain(
        super::rollout::recovery_view_pg(&tx, rollout, now).await?,
        task_id,
    )?;
    let ready:bool=tx.query_one("SELECT EXISTS(SELECT 1 FROM recovery_provider_keys k JOIN devices d ON d.id=k.device_id JOIN identities i ON i.id=d.id AND i.group_id=d.group_id WHERE k.device_id=$1 AND d.group_id=$2 AND i.role='agent' AND NOT EXISTS(SELECT 1 FROM revoked_agent_keys r WHERE r.digest=i.digest))",&[&task.device,&task.group]).await?.try_get(0)?;
    if !ready {
        return Err(ApiError::conflict(
            "active agent and registered provider key required",
        ));
    }
    if tx
        .query_one(
            "SELECT EXISTS(SELECT 1 FROM recovery_proofs WHERE task_id=$1 AND attempt=$2)",
            &[&task.task_id, &task.attempt],
        )
        .await?
        .try_get::<_, bool>(0)?
    {
        return Err(ApiError::conflict("recovery proof already recorded"));
    }
    let rows=tx.query("SELECT nonce,device_id,rollout_id,payload,issued_at,expires_at FROM recovery_challenges WHERE task_id=$1 AND attempt=$2 AND expires_at>=$3 LIMIT 2",&[&task.task_id,&task.attempt,&now]).await?.into_iter().map(|r|Ok(LiveChallenge{nonce:r.try_get(0)?,device:r.try_get(1)?,rollout:r.try_get(2)?,payload:r.try_get(3)?,issued_at:r.try_get(4)?,expires_at:r.try_get(5)?})).collect::<Result<Vec<_>,Error>>()?;
    if let Some(challenge) = reuse_challenge(rows, &task, rollout, now)? {
        tx.commit().await?;
        return Ok((false, challenge));
    }
    let challenge = new_challenge(&task, rollout, now)?;
    let payload = serde_json::to_string(&challenge).map_err(ApiError::internal)?;
    tx.execute("INSERT INTO recovery_challenges(nonce,task_id,attempt,device_id,rollout_id,payload,issued_at,expires_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8)",&[&challenge.nonce,&challenge.task_id,&challenge.attempt,&challenge.device,&challenge.rollout_id,&payload,&challenge.issued_at,&challenge.expires_at]).await?;
    tx.execute("INSERT INTO events(group_id,actor,event,object,attempt) VALUES($1,'admin','recovery.challenge_issued',$2,$3)",&[&task.group,&task.task_id.to_string(),&task.attempt]).await?;
    tx.commit().await?;
    Ok((true, challenge))
}

use crate::api::recovery::validate_proof;
use crate::recovery_proof::{Proof, ProofReceipt};

pub(in crate::api) async fn accept_recovery_proof(
    db: &mut Client,
    agent: TaskAgent<'_>,
    proof: &Proof,
) -> Result<ProofReceipt, ApiError> {
    let tx = db.transaction().await?;
    tx.query_one(WRITER_GATE, &[]).await?;
    if !matches!(
        tx.query_one("SELECT max(version) FROM stratum_schema_migrations", &[])
            .await?
            .try_get::<_, Option<i32>>(0)?,
        Some(5..=7)
    ) {
        return Err(UNAVAILABLE);
    }
    if !tx.query_one("SELECT EXISTS(SELECT 1 FROM devices d JOIN identities i ON i.id=d.id AND i.group_id=d.group_id WHERE d.id=$1 AND d.group_id=$2 AND i.role='agent' AND i.digest=$3 AND NOT EXISTS(SELECT 1 FROM revoked_agent_keys r WHERE r.digest=i.digest))",&[&agent.device,&agent.group,&agent.credential]).await?.try_get::<_,bool>(0)?{return Err(ApiError::unauthorized());}
    let now: i64 = tx
        .query_one(
            "SELECT floor(extract(epoch FROM clock_timestamp()))::bigint",
            &[],
        )
        .await?
        .try_get(0)?;
    let r=tx.query_opt("SELECT task_id,attempt,nonce,device_id,rollout_id,payload,issued_at,expires_at FROM recovery_challenges WHERE nonce=$1",&[&proof.challenge.nonce]).await?.ok_or_else(ApiError::missing)?;
    let task_id: i64 = r.try_get(0)?;
    let attempt: i64 = r.try_get(1)?;
    let row = LiveChallenge {
        nonce: r.try_get(2)?,
        device: r.try_get(3)?,
        rollout: r.try_get(4)?,
        payload: r.try_get(5)?,
        issued_at: r.try_get(6)?,
        expires_at: r.try_get(7)?,
    };
    if row.device != agent.device {
        return Err(ApiError::forbidden());
    }
    if tx
        .query_one(
            "SELECT EXISTS(SELECT 1 FROM recovery_proofs WHERE task_id=$1 AND attempt=$2)",
            &[&task_id, &attempt],
        )
        .await?
        .try_get::<_, bool>(0)?
    {
        return Err(ApiError::conflict("recovery proof already recorded"));
    }
    if now < row.issued_at || now > row.expires_at {
        return Err(ApiError::conflict(
            "recovery challenge expired or not yet valid",
        ));
    }
    let rollout = row.rollout.clone();
    let task = select_uncertain(
        super::rollout::recovery_view_pg(&tx, &rollout, now).await?,
        task_id,
    )?;
    if task.device != agent.device || task.group != agent.group || task.attempt != attempt {
        return Err(ApiError::conflict("recovery task binding changed"));
    }
    if tx.query_one("SELECT count(*) FROM recovery_challenges WHERE task_id=$1 AND attempt=$2 AND expires_at>=$3",&[&task_id,&attempt,&now]).await?.try_get::<_,i64>(0)?!=1{return Err(ApiError::conflict("ambiguous active recovery challenge"));}
    let key: String = tx
        .query_opt(
            "SELECT public_key FROM recovery_provider_keys WHERE device_id=$1",
            &[&agent.device],
        )
        .await?
        .ok_or_else(|| ApiError::conflict("registered provider key required"))?
        .try_get(0)?;
    let receipt = validate_proof(proof, row, &task, &rollout, &key, now)?;
    let payload = serde_json::to_string(proof).map_err(ApiError::internal)?;
    tx.execute("INSERT INTO recovery_proofs(nonce,task_id,attempt,proof,accepted_at) VALUES($1,$2,$3,$4,$5)",&[&receipt.nonce,&receipt.task_id,&receipt.attempt,&payload,&receipt.accepted_at]).await?;
    tx.execute("INSERT INTO events(group_id,actor,event,object,attempt) VALUES($1,$2,'recovery.proof_verified',$3,$4)",&[&agent.group,&agent.audit_actor,&task_id.to_string(),&attempt]).await?;
    tx.commit().await?;
    Ok(receipt)
}

use crate::api::recovery::{verified_view, VerifiedProofView};
pub(in crate::api) async fn inspect_recovery_proof(
    db: &mut Client,
    rollout: &str,
    task_id: i64,
) -> Result<VerifiedProofView, ApiError> {
    let tx = db
        .build_transaction()
        .isolation_level(tokio_postgres::IsolationLevel::RepeatableRead)
        .read_only(true)
        .start()
        .await?;
    if !matches!(
        tx.query_one("SELECT max(version) FROM stratum_schema_migrations", &[])
            .await?
            .try_get::<_, Option<i32>>(0)?,
        Some(5..=7)
    ) {
        return Err(UNAVAILABLE);
    }
    let now: i64 = tx
        .query_one(
            "SELECT floor(extract(epoch FROM clock_timestamp()))::bigint",
            &[],
        )
        .await?
        .try_get(0)?;
    let task = super::rollout::recovery_view_pg(&tx, rollout, now)
        .await?
        .tasks
        .into_iter()
        .find(|t| t.task_id == task_id)
        .ok_or_else(ApiError::missing)?;
    let r=tx.query_opt("SELECT p.proof,p.accepted_at,c.nonce,c.device_id,c.rollout_id,c.payload,c.issued_at,c.expires_at,k.public_key FROM recovery_proofs p JOIN recovery_challenges c ON c.nonce=p.nonce AND c.task_id=p.task_id AND c.attempt=p.attempt JOIN recovery_provider_keys k ON k.device_id=c.device_id WHERE p.task_id=$1 AND p.attempt=$2",&[&task.task_id,&task.attempt]).await?.ok_or_else(ApiError::missing)?;
    let proof: String = r.try_get(0)?;
    let accepted: i64 = r.try_get(1)?;
    let row = LiveChallenge {
        nonce: r.try_get(2)?,
        device: r.try_get(3)?,
        rollout: r.try_get(4)?,
        payload: r.try_get(5)?,
        issued_at: r.try_get(6)?,
        expires_at: r.try_get(7)?,
    };
    let key: String = r.try_get(8)?;
    let view = verified_view(&proof, row, &task, rollout, &key, accepted)?;
    tx.commit().await?;
    Ok(view)
}
