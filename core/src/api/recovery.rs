//! Administrator-controlled provider key enrollment; no fence mutation.
use super::*;
use serde::Serialize;

pub(super) const UNAVAILABLE: ApiError = ApiError(
    StatusCode::SERVICE_UNAVAILABLE,
    "explicit recovery schema v5 required",
);
pub(super) const INACTIVE: ApiError =
    ApiError(StatusCode::CONFLICT, "device has no active enrolled agent");
pub(super) const PINNED: ApiError = ApiError(StatusCode::CONFLICT, "provider key already pinned");
pub(super) const REUSED: ApiError = ApiError(
    StatusCode::CONFLICT,
    "provider key belongs to another device",
);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct KeyInput {
    public_key: String,
}
#[derive(Debug, PartialEq, Eq, Serialize)]
pub(super) struct KeyView {
    pub(super) device: String,
    pub(super) public_key: String,
    pub(super) registered_at: i64,
}

fn valid_key(raw: &str) -> bool {
    raw.len() == 64
        && raw
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
        && raw.bytes().any(|b| b != b'0')
}
pub(super) async fn register_key(
    actor: Actor,
    State(app): State<App>,
    Path(device): Path<String>,
    Json(input): Json<KeyInput>,
) -> Result<(StatusCode, Json<KeyView>), ApiError> {
    actor.admin()?;
    if !valid_id(&device) || !valid_key(&input.public_key) {
        return Err(ApiError::bad(
            "expected device ID and nonzero lowercase 64-hex public key",
        ));
    }
    #[cfg(feature = "postgres-storage")]
    if let Some(mut db) = app.pg().await? {
        let (created, view) =
            storage::postgres::register_recovery_key(&mut db, &device, &input.public_key).await?;
        return Ok((
            if created {
                StatusCode::CREATED
            } else {
                StatusCode::OK
            },
            Json(view),
        ));
    }
    let mut db = app.db()?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let version: i64 = tx.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    if !matches!(version, 5..=7) {
        return Err(UNAVAILABLE);
    }
    let group: String = tx
        .query_row("SELECT group_id FROM devices WHERE id=?1", [&device], |r| {
            r.get(0)
        })
        .optional()?
        .ok_or_else(ApiError::missing)?;
    let active: bool = tx.query_row("SELECT EXISTS(SELECT 1 FROM identities i WHERE i.id=?1 AND i.group_id=?2 AND i.role='agent' AND NOT EXISTS(SELECT 1 FROM revoked_agent_keys r WHERE r.digest=i.digest))",params![device,group],|r|r.get(0))?;
    if !active {
        return Err(INACTIVE);
    }
    if let Some((key, at)) = tx
        .query_row(
            "SELECT public_key,registered_at FROM recovery_provider_keys WHERE device_id=?1",
            [&device],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)),
        )
        .optional()?
    {
        if key != input.public_key {
            return Err(PINNED);
        }
        tx.commit()?;
        return Ok((
            StatusCode::OK,
            Json(KeyView {
                device,
                public_key: key,
                registered_at: at,
            }),
        ));
    }
    if tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM recovery_provider_keys WHERE public_key=?1)",
        [&input.public_key],
        |r| r.get::<_, bool>(0),
    )? {
        return Err(REUSED);
    }
    let now: i64 = tx.query_row("SELECT unixepoch()", [], |r| r.get(0))?;
    tx.execute(
        "INSERT INTO recovery_provider_keys(device_id,public_key,registered_at) VALUES(?1,?2,?3)",
        params![device, input.public_key, now],
    )?;
    event(
        &tx,
        &group,
        &actor,
        "recovery.key_registered",
        &device,
        None,
    )?;
    tx.commit()?;
    Ok((
        StatusCode::CREATED,
        Json(KeyView {
            device,
            public_key: input.public_key,
            registered_at: now,
        }),
    ))
}

use super::rollout_plan::{RecoveryTask, RecoveryView};
use crate::recovery_proof::Challenge;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ChallengeInput {
    pub(super) task_id: i64,
}

pub(super) fn select_uncertain(view: RecoveryView, task_id: i64) -> Result<RecoveryTask, ApiError> {
    let task = view
        .tasks
        .into_iter()
        .find(|task| task.task_id == task_id)
        .ok_or_else(ApiError::missing)?;
    if task.disposition != "uncertain_fenced" {
        return Err(ApiError::conflict(
            "task is not an uncertain stopped update",
        ));
    }
    Ok(task)
}

fn build_challenge(
    task: &RecoveryTask,
    rollout: &str,
    nonce: String,
    issued_at: i64,
    expires_at: i64,
    now: i64,
) -> Result<Challenge, ApiError> {
    let challenge = Challenge {
        rollout_id: rollout.into(),
        task_id: task.task_id,
        attempt: task.attempt,
        device: task.device.clone(),
        package: task.package.clone(),
        from_version: task.from_version.clone(),
        target_version: task.version.clone(),
        snapshot_id: task.snapshot_id.clone(),
        nonce,
        issued_at,
        expires_at,
    };
    if !challenge.valid_at(now) {
        return Err(ApiError::conflict(
            "invalid Btrfs recovery challenge binding",
        ));
    }
    Ok(challenge)
}

pub(super) fn new_challenge(
    task: &RecoveryTask,
    rollout: &str,
    now: i64,
) -> Result<Challenge, ApiError> {
    let mut nonce = [0u8; 32];
    SystemRandom::new()
        .fill(&mut nonce)
        .map_err(|_| ApiError::internal("recovery nonce generation failed"))?;
    let nonce = nonce
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    build_challenge(
        task,
        rollout,
        nonce,
        now,
        now.checked_add(300)
            .ok_or_else(|| ApiError::internal("challenge time overflow"))?,
        now,
    )
}

pub(super) struct LiveChallenge {
    pub(super) nonce: String,
    pub(super) device: String,
    pub(super) rollout: String,
    pub(super) payload: String,
    pub(super) issued_at: i64,
    pub(super) expires_at: i64,
}

pub(super) fn reuse_challenge(
    mut rows: Vec<LiveChallenge>,
    task: &RecoveryTask,
    rollout: &str,
    now: i64,
) -> Result<Option<Challenge>, ApiError> {
    if rows.len() > 1 {
        return Err(ApiError::internal("multiple live recovery challenges"));
    }
    let Some(row) = rows.pop() else {
        return Ok(None);
    };
    let expected = build_challenge(task, rollout, row.nonce, row.issued_at, row.expires_at, now)?;
    let stored: Challenge = serde_json::from_str(&row.payload).map_err(ApiError::internal)?;
    if row.device != task.device || row.rollout != rollout || stored != expected {
        return Err(ApiError::internal(
            "stored recovery challenge binding mismatch",
        ));
    }
    Ok(Some(stored))
}

pub(super) async fn issue_challenge(
    actor: Actor,
    State(app): State<App>,
    Path(rollout): Path<String>,
    Json(input): Json<ChallengeInput>,
) -> Result<(StatusCode, Json<Challenge>), ApiError> {
    actor.admin()?;
    if !valid_id(&rollout) || input.task_id <= 0 {
        return Err(ApiError::bad("invalid rollout or task ID"));
    }
    #[cfg(feature = "postgres-storage")]
    if let Some(mut db) = app.pg().await? {
        let (created, challenge) =
            storage::postgres::issue_recovery_challenge(&mut db, &rollout, input.task_id).await?;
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
        5..=7
    ) {
        return Err(UNAVAILABLE);
    }
    let now: i64 = tx.query_row("SELECT unixepoch()", [], |r| r.get(0))?;
    let task = select_uncertain(
        rollout_plan::recovery_view_sqlite(&tx, &rollout, now)?,
        input.task_id,
    )?;
    let ready:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM recovery_provider_keys k JOIN devices d ON d.id=k.device_id JOIN identities i ON i.id=d.id AND i.group_id=d.group_id WHERE k.device_id=?1 AND d.group_id=?2 AND i.role='agent' AND NOT EXISTS(SELECT 1 FROM revoked_agent_keys r WHERE r.digest=i.digest))",params![task.device,task.group],|r|r.get(0))?;
    if !ready {
        return Err(ApiError::conflict(
            "active agent and registered provider key required",
        ));
    }
    if tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM recovery_proofs WHERE task_id=?1 AND attempt=?2)",
        params![task.task_id, task.attempt],
        |r| r.get::<_, bool>(0),
    )? {
        return Err(ApiError::conflict("recovery proof already recorded"));
    }
    let rows = {
        let mut stmt=tx.prepare("SELECT nonce,device_id,rollout_id,payload,issued_at,expires_at FROM recovery_challenges WHERE task_id=?1 AND attempt=?2 AND expires_at>=?3 LIMIT 2")?;
        let rows = stmt
            .query_map(params![task.task_id, task.attempt, now], |r| {
                Ok(LiveChallenge {
                    nonce: r.get(0)?,
                    device: r.get(1)?,
                    rollout: r.get(2)?,
                    payload: r.get(3)?,
                    issued_at: r.get(4)?,
                    expires_at: r.get(5)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        rows
    };
    if let Some(challenge) = reuse_challenge(rows, &task, &rollout, now)? {
        tx.commit()?;
        return Ok((StatusCode::OK, Json(challenge)));
    }
    let challenge = new_challenge(&task, &rollout, now)?;
    let payload = serde_json::to_string(&challenge).map_err(ApiError::internal)?;
    tx.execute("INSERT INTO recovery_challenges(nonce,task_id,attempt,device_id,rollout_id,payload,issued_at,expires_at) VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",params![challenge.nonce,challenge.task_id,challenge.attempt,challenge.device,challenge.rollout_id,payload,challenge.issued_at,challenge.expires_at])?;
    event(
        &tx,
        &task.group,
        &actor,
        "recovery.challenge_issued",
        &task.task_id.to_string(),
        Some(task.attempt),
    )?;
    tx.commit()?;
    Ok((StatusCode::CREATED, Json(challenge)))
}

use crate::recovery_proof::{self, Proof, ProofReceipt};

pub(super) fn valid_proof_nonce(proof: &Proof) -> bool {
    recovery_proof::decode_hex::<32>(&proof.challenge.nonce).is_some_and(|bytes| bytes != [0; 32])
}
pub(super) fn validate_proof(
    proof: &Proof,
    row: LiveChallenge,
    task: &RecoveryTask,
    rollout: &str,
    key: &str,
    now: i64,
) -> Result<ProofReceipt, ApiError> {
    if now < row.issued_at || now > row.expires_at {
        return Err(ApiError::conflict(
            "recovery challenge expired or not yet valid",
        ));
    }
    let expected = reuse_challenge(vec![row], task, rollout, now)?
        .ok_or_else(|| ApiError::internal("missing recovery challenge"))?;
    let key = recovery_proof::decode_hex::<32>(key)
        .filter(|bytes| *bytes != [0; 32])
        .ok_or_else(|| ApiError::internal("invalid registered provider key"))?;
    recovery_proof::verify(&expected, proof, &key, now).map_err(ApiError::bad)?;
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
    Json(proof): Json<Proof>,
) -> Result<(StatusCode, Json<ProofReceipt>), ApiError> {
    let (device, group, credential) = actor.agent()?;
    if !valid_proof_nonce(&proof) {
        return Err(ApiError::bad("invalid recovery proof nonce"));
    }
    let audit_actor = actor.audit_id();
    #[cfg(feature = "postgres-storage")]
    if let Some(mut db) = app.pg().await? {
        let receipt = storage::postgres::accept_recovery_proof(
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
        5..=7
    ) {
        return Err(UNAVAILABLE);
    }
    let authorized:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM devices d JOIN identities i ON i.id=d.id AND i.group_id=d.group_id WHERE d.id=?1 AND d.group_id=?2 AND i.role='agent' AND i.digest=?3 AND NOT EXISTS(SELECT 1 FROM revoked_agent_keys r WHERE r.digest=i.digest))",params![device,group,credential.as_ref()],|r|r.get(0))?;
    if !authorized {
        return Err(ApiError::unauthorized());
    }
    let now: i64 = tx.query_row("SELECT unixepoch()", [], |r| r.get(0))?;
    let (task_id,attempt,row)=tx.query_row("SELECT task_id,attempt,nonce,device_id,rollout_id,payload,issued_at,expires_at FROM recovery_challenges WHERE nonce=?1",[&proof.challenge.nonce],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,i64>(1)?,LiveChallenge{nonce:r.get(2)?,device:r.get(3)?,rollout:r.get(4)?,payload:r.get(5)?,issued_at:r.get(6)?,expires_at:r.get(7)?}))).optional()?.ok_or_else(ApiError::missing)?;
    if row.device != device {
        return Err(ApiError::forbidden());
    }
    if tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM recovery_proofs WHERE task_id=?1 AND attempt=?2)",
        params![task_id, attempt],
        |r| r.get::<_, bool>(0),
    )? {
        return Err(ApiError::conflict("recovery proof already recorded"));
    }
    if now < row.issued_at || now > row.expires_at {
        return Err(ApiError::conflict(
            "recovery challenge expired or not yet valid",
        ));
    }
    let rollout = row.rollout.clone();
    let task = select_uncertain(
        rollout_plan::recovery_view_sqlite(&tx, &rollout, now)?,
        task_id,
    )?;
    if task.device != device || task.group != group || task.attempt != attempt {
        return Err(ApiError::conflict("recovery task binding changed"));
    }
    if tx.query_row("SELECT count(*) FROM recovery_challenges WHERE task_id=?1 AND attempt=?2 AND expires_at>=?3",params![task_id,attempt,now],|r|r.get::<_,i64>(0))?!=1 {return Err(ApiError::conflict("ambiguous active recovery challenge"));}
    let key: String = tx
        .query_row(
            "SELECT public_key FROM recovery_provider_keys WHERE device_id=?1",
            [device],
            |r| r.get(0),
        )
        .optional()?
        .ok_or_else(|| ApiError::conflict("registered provider key required"))?;
    let receipt = validate_proof(&proof, row, &task, &rollout, &key, now)?;
    let payload = serde_json::to_string(&proof).map_err(ApiError::internal)?;
    tx.execute("INSERT INTO recovery_proofs(nonce,task_id,attempt,proof,accepted_at) VALUES(?1,?2,?3,?4,?5)",params![receipt.nonce,receipt.task_id,receipt.attempt,payload,receipt.accepted_at])?;
    storage::write_event(
        &tx,
        group,
        &audit_actor,
        "recovery.proof_verified",
        &task_id.to_string(),
        Some(attempt),
    )?;
    tx.commit()?;
    Ok((StatusCode::CREATED, Json(receipt)))
}

#[derive(Serialize)]
pub(super) struct VerifiedProofView {
    pub(super) receipt: ProofReceipt,
    pub(super) device: String,
    pub(super) package: String,
    pub(super) snapshot_id: String,
    pub(super) restored_version: String,
    pub(super) restored_uuid: String,
    pub(super) boot_id: String,
    pub(super) disposition: &'static str,
}

pub(super) fn verified_view(
    payload: &str,
    row: LiveChallenge,
    task: &RecoveryTask,
    rollout: &str,
    key: &str,
    accepted: i64,
) -> Result<VerifiedProofView, ApiError> {
    let proof: Proof = serde_json::from_str(payload)
        .map_err(|_| ApiError::internal("stored recovery proof malformed"))?;
    let receipt = validate_proof(&proof, row, task, rollout, key, accepted)
        .map_err(|_| ApiError::internal("stored recovery proof no longer verifies"))?;
    Ok(VerifiedProofView {
        receipt,
        device: task.device.clone(),
        package: task.package.clone(),
        snapshot_id: task.snapshot_id.clone(),
        restored_version: proof.observation.version,
        restored_uuid: proof.observation.restored_uuid,
        boot_id: proof.observation.boot_id,
        disposition: task.disposition,
    })
}
pub(super) async fn inspect_proof(
    actor: Actor,
    State(app): State<App>,
    Path((rollout, task_id)): Path<(String, i64)>,
) -> Result<Json<VerifiedProofView>, ApiError> {
    actor.admin()?;
    if !valid_id(&rollout) || task_id <= 0 {
        return Err(ApiError::bad("invalid rollout or task ID"));
    }
    #[cfg(feature = "postgres-storage")]
    if let Some(mut db) = app.pg().await? {
        return Ok(Json(
            storage::postgres::inspect_recovery_proof(&mut db, &rollout, task_id).await?,
        ));
    }
    let mut db = app.db()?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Deferred)?;
    if !matches!(
        tx.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))?,
        5..=7
    ) {
        return Err(UNAVAILABLE);
    }
    let now: i64 = tx.query_row("SELECT unixepoch()", [], |r| r.get(0))?;
    let task = rollout_plan::recovery_view_sqlite(&tx, &rollout, now)?
        .tasks
        .into_iter()
        .find(|t| t.task_id == task_id)
        .ok_or_else(ApiError::missing)?;
    let (proof,accepted,row,key)=tx.query_row("SELECT p.proof,p.accepted_at,c.nonce,c.device_id,c.rollout_id,c.payload,c.issued_at,c.expires_at,k.public_key FROM recovery_proofs p JOIN recovery_challenges c ON c.nonce=p.nonce AND c.task_id=p.task_id AND c.attempt=p.attempt JOIN recovery_provider_keys k ON k.device_id=c.device_id WHERE p.task_id=?1 AND p.attempt=?2",
    params![task.task_id,task.attempt],|r|Ok((r.get::<_,String>(0)?,r.get::<_,i64>(1)?,LiveChallenge{nonce:r.get(2)?,device:r.get(3)?,rollout:r.get(4)?,payload:r.get(5)?,issued_at:r.get(6)?,expires_at:r.get(7)?},r.get::<_,String>(8)?))).optional()?.ok_or_else(ApiError::missing)?;
    let view = verified_view(&proof, row, &task, &rollout, &key, accepted)?;
    tx.commit()?;
    Ok(Json(view))
}
