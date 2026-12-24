use super::*;
use crate::api::rollout_plan::RecoveryTask;
use crate::api::{
    recovery::{select_uncertain, LiveChallenge},
    recovery_health::{self as health, HealthRow, Prior, PriorRow},
    ApiError,
};
use crate::recovery::health::{HealthChallenge, HealthProof};
use crate::recovery_proof::ProofReceipt;

pub(in crate::api) async fn issue_health_challenge(
    db: &mut Client,
    rollout: &str,
    task_id: i64,
) -> Result<(bool, HealthChallenge), ApiError> {
    let tx = db.transaction().await?;
    tx.query_one(WRITER_GATE, &[]).await?;
    if !matches!(
        tx.query_one("SELECT max(version) FROM stratum_schema_migrations", &[])
            .await?
            .try_get::<_, Option<i32>>(0)?,
        Some(6..=7)
    ) {
        return Err(health::UNAVAILABLE);
    }
    let now = tx
        .query_one(
            "SELECT floor(extract(epoch FROM clock_timestamp()))::bigint",
            &[],
        )
        .await?
        .try_get::<_, i64>(0)?;
    let task = select_uncertain(
        super::rollout::recovery_view_pg(&tx, rollout, now).await?,
        task_id,
    )?;
    let rows = load_prior(&tx, &task).await?;
    let prior = health::prior(rows, &task, rollout, now)?;
    if tx.query_one("SELECT EXISTS(SELECT 1 FROM recovery_health_proofs p JOIN recovery_health_challenges c ON c.nonce=p.nonce WHERE c.recovery_nonce=$1)",&[&prior.receipt.nonce]).await?.try_get::<_,bool>(0)? {return Err(ApiError::conflict("health proof already recorded"));}
    let live = load_live(&tx, &prior, now).await?;
    if let Some(challenge) = health::reuse(live, &prior, now)? {
        tx.commit().await?;
        return Ok((false, challenge));
    }
    let (challenge, payload) = health::create(&prior, now)?;
    tx.execute("INSERT INTO recovery_health_challenges(nonce,recovery_nonce,prior_accepted_at,payload,issued_at,expires_at) VALUES($1,$2,$3,$4,$5,$6)",&[&challenge.nonce,&challenge.recovery_nonce,&prior.receipt.accepted_at,&payload,&challenge.issued_at,&challenge.expires_at]).await?;
    tx.execute("INSERT INTO events(group_id,actor,event,object,attempt) VALUES($1,'admin','recovery.health_challenge_issued',$2,$3)",&[&task.group,&task.task_id.to_string(),&task.attempt]).await?;
    tx.commit().await?;
    Ok((true, challenge))
}

async fn load_prior(tx: &Transaction<'_>, task: &RecoveryTask) -> Result<Vec<PriorRow>, ApiError> {
    Ok(tx.query("SELECT p.proof,p.accepted_at,c.nonce,c.device_id,c.rollout_id,c.payload,c.issued_at,c.expires_at,k.public_key,i.digest FROM recovery_proofs p JOIN recovery_challenges c ON c.nonce=p.nonce AND c.task_id=p.task_id AND c.attempt=p.attempt JOIN recovery_provider_keys k ON k.device_id=c.device_id JOIN devices d ON d.id=c.device_id JOIN identities i ON i.id=d.id AND i.group_id=d.group_id AND i.role='agent' WHERE p.task_id=$1 AND p.attempt=$2 AND d.group_id=$3 AND NOT EXISTS(SELECT 1 FROM revoked_agent_keys r WHERE r.digest=i.digest) LIMIT 2",&[&task.task_id,&task.attempt,&task.group]).await?.into_iter().map(|r|Ok(PriorRow{proof:r.try_get(0)?,accepted_at:r.try_get(1)?,challenge:LiveChallenge{nonce:r.try_get(2)?,device:r.try_get(3)?,rollout:r.try_get(4)?,payload:r.try_get(5)?,issued_at:r.try_get(6)?,expires_at:r.try_get(7)?},key:r.try_get(8)?,credential:r.try_get(9)?})).collect::<Result<Vec<_>,Error>>()?)
}
async fn load_live(
    tx: &Transaction<'_>,
    prior: &Prior,
    now: i64,
) -> Result<Vec<HealthRow>, ApiError> {
    Ok(tx.query("SELECT nonce,prior_accepted_at,payload,issued_at,expires_at FROM recovery_health_challenges WHERE recovery_nonce=$1 AND expires_at>=$2 LIMIT 2",&[&prior.receipt.nonce,&now]).await?.into_iter().map(|r|Ok(HealthRow{nonce:r.try_get(0)?,accepted_at:r.try_get(1)?,payload:r.try_get(2)?,issued_at:r.try_get(3)?,expires_at:r.try_get(4)?})).collect::<Result<Vec<_>,Error>>()?)
}

pub(in crate::api) async fn accept_health_proof(
    db: &mut Client,
    agent: TaskAgent<'_>,
    proof: &HealthProof,
) -> Result<ProofReceipt, ApiError> {
    let tx = db.transaction().await?;
    tx.query_one(WRITER_GATE, &[]).await?;
    if !matches!(
        tx.query_one("SELECT max(version) FROM stratum_schema_migrations", &[])
            .await?
            .try_get::<_, Option<i32>>(0)?,
        Some(6..=7)
    ) {
        return Err(health::UNAVAILABLE);
    }
    let now = tx
        .query_one(
            "SELECT floor(extract(epoch FROM clock_timestamp()))::bigint",
            &[],
        )
        .await?
        .try_get::<_, i64>(0)?;
    let bound=tx.query_opt("SELECT c.device_id,c.rollout_id,c.task_id,c.attempt FROM recovery_health_challenges h JOIN recovery_challenges c ON c.nonce=h.recovery_nonce WHERE h.nonce=$1",&[&proof.challenge.nonce]).await?.ok_or_else(ApiError::missing)?;
    let bound_device: String = bound.try_get(0)?;
    if bound_device != agent.device {
        return Err(ApiError::forbidden());
    }
    let rollout: String = bound.try_get(1)?;
    let task_id: i64 = bound.try_get(2)?;
    let attempt: i64 = bound.try_get(3)?;
    let task = select_uncertain(
        super::rollout::recovery_view_pg(&tx, &rollout, now).await?,
        task_id,
    )?;
    if task.attempt != attempt {
        return Err(ApiError::conflict("recovery task binding changed"));
    }
    if task.device != agent.device || task.group != agent.group {
        return Err(ApiError::forbidden());
    }
    let prior = health::prior(load_prior(&tx, &task).await?, &task, &rollout, now)?;
    if tx.query_one("SELECT EXISTS(SELECT 1 FROM recovery_health_proofs p JOIN recovery_health_challenges c ON c.nonce=p.nonce WHERE c.recovery_nonce=$1)",&[&prior.receipt.nonce]).await?.try_get::<_,bool>(0)? {return Err(ApiError::conflict("health proof already recorded"));}
    let receipt = health::verify_receipt(
        &prior,
        load_live(&tx, &prior, now).await?,
        proof,
        agent.credential,
        now,
    )?;
    let payload = serde_json::to_string(&proof).map_err(ApiError::internal)?;
    tx.execute("INSERT INTO recovery_health_proofs(nonce,issued_at,expires_at,proof,accepted_at) VALUES($1,$2,$3,$4,$5)",&[&receipt.nonce,&proof.challenge.issued_at,&proof.challenge.expires_at,&payload,&receipt.accepted_at]).await?;
    tx.execute("INSERT INTO events(group_id,actor,event,object,attempt) VALUES($1,$2,'recovery.health_proof_verified',$3,$4)",&[&agent.group,&agent.audit_actor,&receipt.task_id.to_string(),&receipt.attempt]).await?;
    tx.commit().await?;
    Ok(receipt)
}
