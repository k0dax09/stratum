use axum::Extension;

use super::*;

const MAX_INVITATION_TTL: i64 = 24 * 60 * 60;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct InvitationInput {
    pub(super) device: String,
    pub(super) group: String,
    pub(super) ttl_seconds: i64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ReissueInput {
    pub(super) ttl_seconds: i64,
}

pub(super) async fn create_invitation(
    actor: Actor,
    State(app): State<App>,
    Json(input): Json<InvitationInput>,
) -> Result<Response, ApiError> {
    actor.admin()?;
    validate_invitation(&input)?;
    #[cfg(feature = "postgres-storage")]
    if let Some(mut db) = app.pg().await? {
        use super::storage::postgres::{issue_invitation, CredentialError};
        let token = issue_invitation(&mut db, input, |token| app.is_admin(token))
            .await
            .map_err(|error| match error {
                CredentialError::AlreadyRegistered => {
                    ApiError::conflict("device is already registered")
                }
                _ => error.into(),
            })?;
        return Ok(invitation_response(token));
    }
    let mut db = app.db()?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    require_group(&tx, &input.group)?;
    let device_exists: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM devices WHERE id = ?1)",
        [&input.device],
        |row| row.get(0),
    )?;
    if device_exists {
        return Err(ApiError::conflict("device is already registered"));
    }
    let token = issue_invitation(&tx, &app, &input.device, &input.group, input.ttl_seconds)?;
    event(
        &tx,
        &input.group,
        &actor,
        "invitation.created",
        &input.device,
        None,
    )?;
    tx.commit()?;
    Ok(invitation_response(token))
}

pub(super) async fn reissue(
    actor: Actor,
    State(app): State<App>,
    Path(device): Path<String>,
    Json(input): Json<ReissueInput>,
) -> Result<Response, ApiError> {
    actor.admin()?;
    if !valid_id(&device) {
        return Err(ApiError::bad("invalid device identifier"));
    }
    validate_ttl(input.ttl_seconds)?;
    #[cfg(feature = "postgres-storage")]
    if let Some(mut db) = app.pg().await? {
        let token =
            super::storage::postgres::reissue(&mut db, &device, input, |token| app.is_admin(token))
                .await?;
        return Ok(invitation_response(token));
    }
    let mut db = app.db()?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let group = require_revoked_device(&tx, &device)?;
    tx.execute(
        "UPDATE key_reissue_invitations SET superseded = 1
         WHERE digest IN (
             SELECT digest FROM invitations WHERE device_id = ?1 AND redeemed_digest IS NULL
         )",
        [&device],
    )?;
    let token = issue_invitation(&tx, &app, &device, &group, input.ttl_seconds)?;
    tx.execute(
        "INSERT INTO key_reissue_invitations (digest) VALUES (?1)",
        [fingerprint(&token).as_ref()],
    )?;
    event(
        &tx,
        &group,
        &actor,
        "device.key_reissue_invited",
        &device,
        None,
    )?;
    tx.commit()?;
    Ok(invitation_response(token))
}

pub(super) fn validate_invitation(input: &InvitationInput) -> Result<(), ApiError> {
    if !valid_id(&input.device) || !valid_id(&input.group) {
        return Err(ApiError::bad("invalid device or group identifier"));
    }
    validate_ttl(input.ttl_seconds)
}

pub(super) fn validate_ttl(ttl_seconds: i64) -> Result<(), ApiError> {
    if !(1..=MAX_INVITATION_TTL).contains(&ttl_seconds) {
        return Err(ApiError::bad(
            "invitation TTL must be between 1 and 86400 seconds",
        ));
    }
    Ok(())
}

pub(super) fn generate_invitation_token() -> Result<String, ApiError> {
    let mut random = [0; 32];
    SystemRandom::new()
        .fill(&mut random)
        .map_err(|_| ApiError::internal("failed to generate an invitation"))?;
    Ok(random.iter().map(|byte| format!("{byte:02x}")).collect())
}

fn issue_invitation(
    tx: &Connection,
    app: &App,
    device: &str,
    group: &str,
    ttl_seconds: i64,
) -> Result<String, ApiError> {
    let token = generate_invitation_token()?;
    let credential = fingerprint(&token);
    let key_exists: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM identities WHERE digest = ?1
                       UNION ALL SELECT 1 FROM invitations WHERE digest = ?1)",
        [credential.as_ref()],
        |row| row.get(0),
    )?;
    if key_exists || app.is_admin(&token) {
        return Err(ApiError::internal("invitation credential collision"));
    }
    tx.execute(
        "INSERT INTO invitations (digest, device_id, group_id, expires_at)
         VALUES (?1, ?2, ?3, unixepoch() + ?4)",
        params![credential.as_ref(), device, group, ttl_seconds],
    )?;
    Ok(token)
}

fn invitation_response(token: String) -> Response {
    (
        StatusCode::CREATED,
        [(header::CACHE_CONTROL, "no-store")],
        Json(json!({ "token": token })),
    )
        .into_response()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct EnrollInput {
    pub(super) token: String,
}

pub(super) async fn enroll(
    State(app): State<App>,
    secure: Option<Extension<SecureTransport>>,
    headers: HeaderMap,
    Json(input): Json<EnrollInput>,
) -> Result<StatusCode, ApiError> {
    if secure.is_none() {
        return Err(ApiError::forbidden());
    }
    let invitation = fingerprint(bearer_token(&headers)?);
    if !valid_token(&input.token) {
        return Err(ApiError::bad("invalid device credential format"));
    }
    #[cfg(feature = "postgres-storage")]
    if let Some(mut db) = app.pg().await? {
        let created = super::storage::postgres::enroll(&mut db, &invitation, input, |token| {
            app.is_admin(token)
        })
        .await?;
        return Ok(if created {
            StatusCode::CREATED
        } else {
            StatusCode::OK
        });
    }
    let credential = fingerprint(&input.token);
    let mut db = app.db()?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let (device, group, redeemed, reissue) = tx
        .query_row(
            "SELECT device_id, group_id, redeemed_digest, key_reissue_invitations.digest IS NOT NULL
             FROM invitations LEFT JOIN key_reissue_invitations USING (digest)
             WHERE invitations.digest = ?1 AND expires_at > unixepoch()
               AND COALESCE(superseded, 0) = 0",
            [invitation.as_ref()],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, Option<Vec<u8>>>(2)?,
                    row.get::<_, bool>(3)?,
                ))
            },
        )
        .optional()?
        .ok_or_else(ApiError::unauthorized)?;
    if let Some(redeemed) = redeemed {
        if redeemed != credential.as_ref() {
            return Err(ApiError::unauthorized());
        }
        require_active_key(&tx, &credential, &device, &group)?;
        return Ok(StatusCode::OK);
    }
    if app.is_admin(&input.token) {
        return Err(ApiError::conflict("credential is already assigned"));
    }
    require_unreserved_key(&tx, &credential)?;
    let kind = if reissue {
        if require_revoked_device(&tx, &device)? != group {
            return Err(ApiError::unauthorized());
        }
        // Retain the attempt so the next claim cannot accept a report for the old lease.
        tx.execute(
            "UPDATE tasks SET status = 'queued', lease_until = NULL
             WHERE device_id = ?1 AND status = 'leased'",
            [&device],
        )?;
        "device.key_reissued"
    } else {
        tx.execute(
            "INSERT INTO devices (id, group_id) VALUES (?1, ?2)",
            params![device, group],
        )
        .map_err(registration_error)?;
        "device.enrolled"
    };
    tx.execute(
        "INSERT INTO identities (digest, id, role, group_id) VALUES (?1, ?2, 'agent', ?3)",
        params![credential.as_ref(), device, group],
    )
    .map_err(registration_error)?;
    tx.execute(
        "UPDATE invitations SET redeemed_digest = ?1 WHERE digest = ?2",
        params![credential.as_ref(), invitation.as_ref()],
    )?;
    let agent = Actor::Scoped {
        id: device.clone(),
        group: group.clone(),
        role: "agent".into(),
        credential,
    };
    event(&tx, &group, &agent, kind, &device, None)?;
    tx.commit()?;
    Ok(StatusCode::CREATED)
}

fn require_revoked_device(db: &Connection, device: &str) -> Result<String, ApiError> {
    let (group, active_key) = db
        .query_row(
            "SELECT group_id, EXISTS(
                 SELECT 1 FROM identities
                 WHERE role = 'agent' AND id = devices.id AND NOT EXISTS (
                     SELECT 1 FROM revoked_agent_keys WHERE digest = identities.digest
                 )
             ) FROM devices WHERE id = ?1",
            [device],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, bool>(1)?)),
        )
        .optional()?
        .ok_or_else(ApiError::missing)?;
    if active_key {
        return Err(ApiError::conflict(
            "device key must be revoked before reissue",
        ));
    }
    Ok(group)
}

pub(super) async fn revoke(
    actor: Actor,
    State(app): State<App>,
    Path(device): Path<String>,
) -> Result<StatusCode, ApiError> {
    actor.admin()?;
    if !valid_id(&device) {
        return Err(ApiError::bad("invalid device identifier"));
    }
    #[cfg(feature = "postgres-storage")]
    if let Some(mut db) = app.pg().await? {
        super::storage::postgres::revoke(&mut db, &device).await?;
        return Ok(StatusCode::NO_CONTENT);
    }
    let mut db = app.db()?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let group: String = tx
        .query_row(
            "SELECT group_id FROM devices WHERE id = ?1",
            [&device],
            |row| row.get(0),
        )
        .optional()?
        .ok_or_else(ApiError::missing)?;
    let changed = tx.execute(
        "INSERT INTO revoked_agent_keys (digest)
         SELECT digest FROM identities WHERE role = 'agent' AND id = ?1
         ON CONFLICT(digest) DO NOTHING",
        [&device],
    )?;
    if changed != 0 {
        event(&tx, &group, &actor, "device.key_revoked", &device, None)?;
    }
    tx.commit()?;
    Ok(StatusCode::NO_CONTENT)
}

pub(super) fn require_unreserved_key(
    db: &Connection,
    credential: &digest::Digest,
) -> Result<(), ApiError> {
    let reserved: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM invitations WHERE digest = ?1)",
        [credential.as_ref()],
        |row| row.get(0),
    )?;
    if reserved {
        return Err(ApiError::conflict("credential is already assigned"));
    }
    Ok(())
}

fn require_active_key(
    db: &Connection,
    credential: &digest::Digest,
    device: &str,
    group: &str,
) -> Result<(), ApiError> {
    // A redeemed invitation is still bound to its original device and group.
    let active = super::storage::agent_key_active(db, credential.as_ref(), device, group)?;
    if !active {
        return Err(ApiError::unauthorized());
    }
    Ok(())
}
