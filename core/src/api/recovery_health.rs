//! Experimental explicit health challenge, not an authorization to clear a device fence.
use super::*;
use crate::recovery::health::{verify_health, HealthChallenge, HealthProof};
use crate::recovery_proof::{Proof, ProofReceipt};
use recovery::{select_uncertain, validate_proof, ChallengeInput, LiveChallenge};
use rollout_plan::RecoveryTask;
use serde::Serialize;

pub(in crate::api) const UNAVAILABLE: ApiError = ApiError(
    StatusCode::SERVICE_UNAVAILABLE,
    "explicit recovery health storage schema v6 required",
);

pub(in crate::api) struct PriorRow {
    pub proof: String,
    pub accepted_at: i64,
    pub challenge: LiveChallenge,
    pub key: String,
    pub credential: Vec<u8>,
}

pub(in crate::api) struct Prior {
    pub proof: Proof,
    pub receipt: ProofReceipt,
    credential: String,
    key: [u8; 32],
}
pub(in crate::api) fn prior(
    mut rows: Vec<PriorRow>,
    task: &RecoveryTask,
    rollout: &str,
    now: i64,
) -> Result<Prior, ApiError> {
    if rows.is_empty() {
        return Err(ApiError::conflict(
            "verified recovery proof and enrolled agent required",
        ));
    }
    if rows.len() != 1 {
        return Err(ApiError::conflict("ambiguous active enrolled agent"));
    }
    let row = rows.pop().unwrap();
    if row.credential.len() != 32 || row.accepted_at > now {
        return Err(ApiError::internal("invalid prior recovery binding"));
    }
    let proof: Proof = serde_json::from_str(&row.proof)
        .map_err(|_| ApiError::internal("stored recovery proof malformed"))?;
    let receipt = validate_proof(
        &proof,
        row.challenge,
        task,
        rollout,
        &row.key,
        row.accepted_at,
    )
    .map_err(|_| ApiError::internal("stored recovery proof no longer verifies"))?;
    Ok(Prior {
        proof,
        receipt,
        credential: row.credential.iter().map(|b| format!("{b:02x}")).collect(),
        key: crate::recovery_proof::decode_hex::<32>(&row.key)
            .ok_or_else(|| ApiError::internal("invalid stored provider key"))?,
    })
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    challenge: HealthChallenge,
    credential: String,
}
pub(in crate::api) struct HealthRow {
    pub nonce: String,
    pub accepted_at: i64,
    pub payload: String,
    pub issued_at: i64,
    pub expires_at: i64,
}
fn expected(
    prior: &Prior,
    nonce: String,
    issued: i64,
    expires: i64,
    now: i64,
) -> Result<HealthChallenge, ApiError> {
    if !crate::recovery_proof::decode_hex::<32>(&nonce).is_some_and(|v| v != [0; 32])
        || nonce == prior.receipt.nonce
        || issued < prior.receipt.accepted_at
        || now < issued
        || now > expires
        || !expires
            .checked_sub(issued)
            .is_some_and(|v| (1..=120).contains(&v))
    {
        return Err(ApiError::conflict(
            "invalid health challenge interval or nonce",
        ));
    }
    Ok(HealthChallenge {
        recovery_nonce: prior.receipt.nonce.clone(),
        nonce,
        rollout_id: prior.proof.challenge.rollout_id.clone(),
        device: prior.proof.challenge.device.clone(),
        task_id: prior.receipt.task_id,
        attempt: prior.receipt.attempt,
        restored_uuid: prior.proof.observation.restored_uuid.clone(),
        issued_at: issued,
        expires_at: expires,
    })
}
pub(in crate::api) fn reuse(
    mut live: Vec<HealthRow>,
    prior: &Prior,
    now: i64,
) -> Result<Option<HealthChallenge>, ApiError> {
    if live.len() > 1 {
        return Err(ApiError::conflict("ambiguous active health challenge"));
    }
    let Some(row) = live.pop() else {
        return Ok(None);
    };
    let stored: Binding = serde_json::from_str(&row.payload)
        .map_err(|_| ApiError::internal("stored health binding malformed"))?;
    let expected = expected(prior, row.nonce, row.issued_at, row.expires_at, now)?;
    if row.accepted_at != prior.receipt.accepted_at
        || stored.challenge != expected
        || stored.credential != prior.credential
    {
        return Err(ApiError::conflict(
            "stored health challenge binding changed",
        ));
    }
    Ok(Some(expected))
}
pub(in crate::api) fn create(
    prior: &Prior,
    now: i64,
) -> Result<(HealthChallenge, String), ApiError> {
    let mut nonce = [0u8; 32];
    SystemRandom::new()
        .fill(&mut nonce)
        .map_err(|_| ApiError::internal("health nonce generation failed"))?;
    let challenge = expected(
        prior,
        nonce.iter().map(|b| format!("{b:02x}")).collect(),
        now,
        now.checked_add(120)
            .ok_or_else(|| ApiError::internal("challenge time overflow"))?,
        now,
    )?;
    let payload = serde_json::to_string(&Binding {
        challenge: challenge.clone(),
        credential: prior.credential.clone(),
    })
    .map_err(ApiError::internal)?;
    Ok((challenge, payload))
}

pub(super) async fn issue_challenge(
    actor: Actor,
    State(app): State<App>,
    Path(rollout): Path<String>,
    Json(input): Json<ChallengeInput>,
) -> Result<(StatusCode, Json<HealthChallenge>), ApiError> {
    actor.admin()?;
    if !valid_id(&rollout) || input.task_id <= 0 {
        return Err(ApiError::bad("invalid rollout or task ID"));
    }
    #[cfg(feature = "postgres-storage")]
    if let Some(mut db) = app.pg().await? {
        let (created, challenge) =
            storage::postgres::issue_health_challenge(&mut db, &rollout, input.task_id).await?;
        return Ok((
            if created {
                StatusCode::CREATED
            } else {
                StatusCode::OK
            },
            Json(challenge),
        ));
    }
    let mut db = app.db()?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if !matches!(
        tx.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))?,
        6..=7
    ) {
        return Err(UNAVAILABLE);
    }
    let now = tx.query_row("SELECT unixepoch()", [], |r| r.get::<_, i64>(0))?;
    let task = select_uncertain(
        rollout_plan::recovery_view_sqlite(&tx, &rollout, now)?,
        input.task_id,
    )?;
    let rows = load_prior(&tx, &task)?;
    let prior = prior(rows, &task, &rollout, now)?;
    if tx.query_row("SELECT EXISTS(SELECT 1 FROM recovery_health_proofs p JOIN recovery_health_challenges c ON c.nonce=p.nonce WHERE c.recovery_nonce=?1)",[&prior.receipt.nonce],|r|r.get::<_,bool>(0))? {
        return Err(ApiError::conflict("health proof already recorded"));
    }
    let live = load_live(&tx, &prior, now)?;
    if let Some(challenge) = reuse(live, &prior, now)? {
        tx.commit()?;
        return Ok((StatusCode::OK, Json(challenge)));
    }
    let (challenge, payload) = create(&prior, now)?;
    tx.execute("INSERT INTO recovery_health_challenges(nonce,recovery_nonce,prior_accepted_at,payload,issued_at,expires_at) VALUES(?1,?2,?3,?4,?5,?6)",params![challenge.nonce,challenge.recovery_nonce,prior.receipt.accepted_at,payload,challenge.issued_at,challenge.expires_at])?;
    event(
        &tx,
        &task.group,
        &actor,
        "recovery.health_challenge_issued",
        &task.task_id.to_string(),
        Some(task.attempt),
    )?;
    tx.commit()?;
    Ok((StatusCode::CREATED, Json(challenge)))
}

fn load_prior(tx: &Connection, task: &RecoveryTask) -> Result<Vec<PriorRow>, ApiError> {
    let mut stmt=tx.prepare("SELECT p.proof,p.accepted_at,c.nonce,c.device_id,c.rollout_id,c.payload,c.issued_at,c.expires_at,k.public_key,i.digest FROM recovery_proofs p JOIN recovery_challenges c ON c.nonce=p.nonce AND c.task_id=p.task_id AND c.attempt=p.attempt JOIN recovery_provider_keys k ON k.device_id=c.device_id JOIN devices d ON d.id=c.device_id JOIN identities i ON i.id=d.id AND i.group_id=d.group_id AND i.role='agent' WHERE p.task_id=?1 AND p.attempt=?2 AND d.group_id=?3 AND NOT EXISTS(SELECT 1 FROM revoked_agent_keys r WHERE r.digest=i.digest) LIMIT 2")?;
    let rows = stmt
        .query_map(params![task.task_id, task.attempt, task.group], |r| {
            Ok(PriorRow {
                proof: r.get(0)?,
                accepted_at: r.get(1)?,
                challenge: LiveChallenge {
                    nonce: r.get(2)?,
                    device: r.get(3)?,
                    rollout: r.get(4)?,
                    payload: r.get(5)?,
                    issued_at: r.get(6)?,
                    expires_at: r.get(7)?,
                },
                key: r.get(8)?,
                credential: r.get(9)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

fn load_live(tx: &Connection, prior: &Prior, now: i64) -> Result<Vec<HealthRow>, ApiError> {
    let mut stmt=tx.prepare("SELECT nonce,prior_accepted_at,payload,issued_at,expires_at FROM recovery_health_challenges WHERE recovery_nonce=?1 AND expires_at>=?2 LIMIT 2")?;
    let rows = stmt
        .query_map(params![prior.receipt.nonce, now], |r| {
            Ok(HealthRow {
                nonce: r.get(0)?,
                accepted_at: r.get(1)?,
                payload: r.get(2)?,
                issued_at: r.get(3)?,
                expires_at: r.get(4)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

pub(in crate::api) fn verify_receipt(
    prior: &Prior,
    live: Vec<HealthRow>,
    proof: &HealthProof,
    credential: &[u8],
    now: i64,
) -> Result<ProofReceipt, ApiError> {
    if crate::recovery_proof::decode_hex::<32>(&prior.credential)
        .as_ref()
        .map(|v| v.as_slice())
        != Some(credential)
    {
        return Err(ApiError::unauthorized());
    }
    let expected =
        reuse(live, prior, now)?.ok_or_else(|| ApiError::conflict("no active health challenge"))?;
    if proof.challenge.nonce != expected.nonce {
        return Err(ApiError::conflict("health challenge expired or unknown"));
    }
    verify_health(
        &prior.proof.challenge,
        &prior.proof,
        &prior.receipt,
        &expected,
        proof,
        &prior.key,
        now,
    )
    .map_err(ApiError::bad)?;
    Ok(ProofReceipt {
        nonce: expected.nonce,
        task_id: expected.task_id,
        attempt: expected.attempt,
        accepted_at: now,
        fence_cleared: false,
    })
}

pub(super) async fn accept_proof(
    actor: Actor,
    State(app): State<App>,
    Json(proof): Json<HealthProof>,
) -> Result<(StatusCode, Json<ProofReceipt>), ApiError> {
    let (device, group, credential) = actor.agent()?;
    if proof.challenge.device != device {
        return Err(ApiError::forbidden());
    }
    if !valid_id(&proof.challenge.rollout_id)
        || proof.challenge.task_id <= 0
        || !crate::recovery_proof::decode_hex::<32>(&proof.challenge.nonce)
            .is_some_and(|v| v != [0; 32])
    {
        return Err(ApiError::bad("invalid health proof binding"));
    }
    let audit_actor = actor.audit_id();
    #[cfg(feature = "postgres-storage")]
    if let Some(mut db) = app.pg().await? {
        let receipt = storage::postgres::accept_health_proof(
            &mut db,
            storage::TaskAgent {
                device,
                group,
                credential: credential.as_ref(),
                audit_actor: &audit_actor,
            },
            &proof,
        )
        .await?;
        return Ok((StatusCode::CREATED, Json(receipt)));
    }
    let mut db = app.db()?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if !matches!(
        tx.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))?,
        6..=7
    ) {
        return Err(UNAVAILABLE);
    }
    let now = tx.query_row("SELECT unixepoch()", [], |r| r.get::<_, i64>(0))?;
    // Resolve the nonce before considering any client-supplied rollout/task ID.
    let (bound_device,rollout,task_id,attempt):(String,String,i64,i64)=tx.query_row(
        "SELECT c.device_id,c.rollout_id,c.task_id,c.attempt FROM recovery_health_challenges h JOIN recovery_challenges c ON c.nonce=h.recovery_nonce WHERE h.nonce=?1",
        [&proof.challenge.nonce], |r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))
    ).optional()?.ok_or_else(ApiError::missing)?;
    if bound_device != device {
        return Err(ApiError::forbidden());
    }
    let task = select_uncertain(
        rollout_plan::recovery_view_sqlite(&tx, &rollout, now)?,
        task_id,
    )?;
    if task.attempt != attempt {
        return Err(ApiError::conflict("recovery task binding changed"));
    }
    if task.device != device || task.group != group {
        return Err(ApiError::forbidden());
    }
    let prior = prior(load_prior(&tx, &task)?, &task, &rollout, now)?;
    if tx.query_row("SELECT EXISTS(SELECT 1 FROM recovery_health_proofs p JOIN recovery_health_challenges c ON c.nonce=p.nonce WHERE c.recovery_nonce=?1)",[&prior.receipt.nonce],|r|r.get::<_,bool>(0))? {
        return Err(ApiError::conflict("health proof already recorded"));
    }
    let receipt = verify_receipt(
        &prior,
        load_live(&tx, &prior, now)?,
        &proof,
        credential.as_ref(),
        now,
    )?;
    let payload = serde_json::to_string(&proof).map_err(ApiError::internal)?;
    tx.execute("INSERT INTO recovery_health_proofs(nonce,issued_at,expires_at,proof,accepted_at) VALUES(?1,?2,?3,?4,?5)",params![receipt.nonce,proof.challenge.issued_at,proof.challenge.expires_at,payload,receipt.accepted_at])?;
    storage::write_event(
        &tx,
        group,
        &audit_actor,
        "recovery.health_proof_verified",
        &receipt.task_id.to_string(),
        Some(receipt.attempt),
    )?;
    tx.commit()?;
    Ok((StatusCode::CREATED, Json(receipt)))
}
