use super::*;
use crate::api::{
    enrollment::{
        generate_invitation_token, validate_invitation, validate_ttl, EnrollInput, InvitationInput,
        ReissueInput,
    },
    fingerprint, valid_id, valid_token,
};
use ring::digest::Digest;

#[derive(Debug)]
pub(in crate::api) enum CredentialError {
    Database(Error),
    InvalidRequest,
    MissingGroup,
    MissingDevice,
    ActiveKey,
    AlreadyRegistered,
    Reserved,
    Unauthorized,
    RandomUnavailable,
    InvitationCollision,
}

impl From<Error> for CredentialError {
    fn from(error: Error) -> Self {
        Self::Database(error)
    }
}

pub(in crate::api) async fn credential_reserved(
    db: &impl tokio_postgres::GenericClient,
    digest: &Digest,
) -> Result<bool, Error> {
    db.query_one(
        "SELECT EXISTS(SELECT 1 FROM identities WHERE digest=$1
                       UNION ALL SELECT 1 FROM invitations WHERE digest=$1)",
        &[&digest.as_ref()],
    )
    .await?
    .try_get(0)
}

// The caller must authenticate the administrator before calling this internal
// operation. is_admin is the shared server's configured-admin key check.
pub(in crate::api) async fn issue_invitation(
    db: &mut Client,
    input: InvitationInput,
    is_admin: impl Fn(&str) -> bool,
) -> Result<String, CredentialError> {
    validate_invitation(&input).map_err(|_| CredentialError::InvalidRequest)?;
    let tx = db.transaction().await?;
    tx.query_one(WRITER_GATE, &[]).await?;
    if tx
        .query_opt("SELECT id FROM groups WHERE id=$1", &[&input.group])
        .await?
        .is_none()
    {
        return Err(CredentialError::MissingGroup);
    }
    if tx
        .query_opt("SELECT id FROM devices WHERE id=$1", &[&input.device])
        .await?
        .is_some()
    {
        return Err(CredentialError::AlreadyRegistered);
    }
    let token = insert_invitation(
        &tx,
        &input.device,
        &input.group,
        input.ttl_seconds,
        &is_admin,
    )
    .await?;
    tx.execute(
        "INSERT INTO events(group_id,actor,event,object) VALUES($1,'admin','invitation.created',$2)",
        &[&input.group,&input.device],
    ).await?;
    tx.commit().await?;
    Ok(token)
}

async fn insert_invitation(
    tx: &Transaction<'_>,
    device: &str,
    group: &str,
    ttl: i64,
    is_admin: impl Fn(&str) -> bool,
) -> Result<String, CredentialError> {
    let token = generate_invitation_token().map_err(|_| CredentialError::RandomUnavailable)?;
    let digest = fingerprint(&token);
    if is_admin(&token) || credential_reserved(tx, &digest).await? {
        return Err(CredentialError::InvitationCollision);
    }
    tx.execute(
        "INSERT INTO invitations(digest,device_id,group_id,expires_at)
         VALUES($1,$2,$3,floor(extract(epoch FROM clock_timestamp()))::bigint+$4)",
        &[&digest.as_ref(), &device, &group, &ttl],
    )
    .await?;
    Ok(token)
}

async fn device_key_state(
    tx: &Transaction<'_>,
    device: &str,
) -> Result<(String, bool), CredentialError> {
    let row = tx
        .query_opt(
            "SELECT group_id, EXISTS(SELECT 1 FROM identities i
          WHERE i.role='agent' AND i.id=d.id AND NOT EXISTS(
           SELECT 1 FROM revoked_agent_keys r WHERE r.digest=i.digest
          )) FROM devices d WHERE d.id=$1",
            &[&device],
        )
        .await?
        .ok_or(CredentialError::MissingDevice)?;
    Ok((row.try_get(0)?, row.try_get(1)?))
}

// Only the future authenticated admin route may call these operations.
pub(in crate::api) async fn revoke(db: &mut Client, device: &str) -> Result<(), CredentialError> {
    if !valid_id(device) {
        return Err(CredentialError::InvalidRequest);
    }
    let tx = db.transaction().await?;
    tx.query_one(WRITER_GATE, &[]).await?;
    let (group, _) = device_key_state(&tx, device).await?;
    let changed = tx
        .execute(
            "INSERT INTO revoked_agent_keys(digest) SELECT digest FROM identities
         WHERE role='agent' AND id=$1 ON CONFLICT(digest) DO NOTHING",
            &[&device],
        )
        .await?;
    if changed != 0 {
        tx.execute(
            "INSERT INTO events(group_id,actor,event,object) VALUES($1,'admin','device.key_revoked',$2)",
            &[&group,&device],
        ).await?;
    }
    tx.commit().await?;
    Ok(())
}

pub(in crate::api) async fn reissue(
    db: &mut Client,
    device: &str,
    input: ReissueInput,
    is_admin: impl Fn(&str) -> bool,
) -> Result<String, CredentialError> {
    if !valid_id(device) {
        return Err(CredentialError::InvalidRequest);
    }
    validate_ttl(input.ttl_seconds).map_err(|_| CredentialError::InvalidRequest)?;
    let tx = db.transaction().await?;
    tx.query_one(WRITER_GATE, &[]).await?;
    let (group, active) = device_key_state(&tx, device).await?;
    if active {
        return Err(CredentialError::ActiveKey);
    }
    tx.execute(
        "UPDATE key_reissue_invitations SET superseded=1 WHERE digest IN
         (SELECT digest FROM invitations WHERE device_id=$1 AND redeemed_digest IS NULL)",
        &[&device],
    )
    .await?;
    let token = insert_invitation(&tx, device, &group, input.ttl_seconds, is_admin).await?;
    tx.execute(
        "INSERT INTO key_reissue_invitations(digest) VALUES($1)",
        &[&fingerprint(&token).as_ref()],
    )
    .await?;
    tx.execute(
        "INSERT INTO events(group_id,actor,event,object) VALUES($1,'admin','device.key_reissue_invited',$2)",
        &[&group,&device],
    ).await?;
    tx.commit().await?;
    Ok(token)
}

// The future transport must enforce TLS and parse the invitation bearer
// exactly as the SQLite HTTP path does. No raw secrets are written by this layer.
pub(in crate::api) async fn enroll(
    db: &mut Client,
    invitation: &Digest,
    input: EnrollInput,
    is_admin: impl Fn(&str) -> bool,
) -> Result<bool, CredentialError> {
    if !valid_token(&input.token) {
        return Err(CredentialError::InvalidRequest);
    }
    let key = fingerprint(&input.token);
    let tx = db.transaction().await?;
    tx.query_one(WRITER_GATE, &[]).await?;
    let row = tx
        .query_opt(
            "SELECT i.device_id,i.group_id,i.redeemed_digest,r.digest IS NOT NULL
             FROM invitations i LEFT JOIN key_reissue_invitations r USING(digest)
             WHERE i.digest=$1 AND i.expires_at > floor(extract(epoch FROM clock_timestamp()))::bigint
             AND coalesce(r.superseded,0)=0",
            &[&invitation.as_ref()],
        )
        .await?
        .ok_or(CredentialError::Unauthorized)?;
    let device: &str = row.try_get(0)?;
    let group: &str = row.try_get(1)?;
    let redeemed: Option<&[u8]> = row.try_get(2)?;
    if let Some(redeemed) = redeemed {
        if redeemed != key.as_ref() {
            return Err(CredentialError::Unauthorized);
        }
        let active: bool = tx.query_one(
            "SELECT EXISTS(SELECT 1 FROM identities i JOIN devices d ON d.id=i.id AND d.group_id=i.group_id
             WHERE i.digest=$1 AND i.role='agent' AND i.id=$2 AND i.group_id=$3
             AND NOT EXISTS(SELECT 1 FROM revoked_agent_keys r WHERE r.digest=i.digest))",
            &[&key.as_ref(),&device,&group],
        ).await?.try_get(0)?;
        if !active {
            return Err(CredentialError::Unauthorized);
        }
        tx.rollback().await?;
        return Ok(false);
    }
    if is_admin(&input.token) || credential_reserved(&tx, &key).await? {
        return Err(CredentialError::Reserved);
    }
    let reissue: bool = row.try_get(3)?;
    let kind = if reissue {
        let (registered_group, active) = device_key_state(&tx, device).await?;
        if active {
            return Err(CredentialError::ActiveKey);
        }
        if registered_group != group {
            return Err(CredentialError::Unauthorized);
        }
        // Preserve attempts so a stale report cannot satisfy the replacement lease.
        tx.execute(
            "UPDATE tasks SET status='queued',lease_until=NULL WHERE device_id=$1 AND status='leased'",
            &[&device],
        ).await?;
        "device.key_reissued"
    } else {
        let inserted = tx
            .execute(
                "INSERT INTO devices(id,group_id) VALUES($1,$2) ON CONFLICT(id) DO NOTHING",
                &[&device, &group],
            )
            .await?;
        if inserted != 1 {
            return Err(CredentialError::AlreadyRegistered);
        }
        "device.enrolled"
    };
    tx.execute(
        "INSERT INTO identities(digest,id,role,group_id) VALUES($1,$2,'agent',$3)",
        &[&key.as_ref(), &device, &group],
    )
    .await?;
    tx.execute(
        "UPDATE invitations SET redeemed_digest=$1 WHERE digest=$2",
        &[&key.as_ref(), &invitation.as_ref()],
    )
    .await?;
    tx.execute(
        "INSERT INTO events(group_id,actor,event,object) VALUES($1,$2,$3,$4)",
        &[&group, &format!("agent/{device}"), &kind, &device],
    )
    .await?;
    tx.commit().await?;
    Ok(true)
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    fn invitation(device: &str, ttl_seconds: i64) -> InvitationInput {
        InvitationInput {
            device: device.into(),
            group: "enroll-lab".into(),
            ttl_seconds,
        }
    }
    fn key(token: &str) -> EnrollInput {
        EnrollInput {
            token: token.into(),
        }
    }
    fn not_admin(_: &str) -> bool {
        false
    }

    pub(in crate::api) async fn verify(db: &mut Client) {
        db.batch_execute("INSERT INTO groups VALUES ('enroll-lab')")
            .await
            .unwrap();
        let admin = "a".repeat(64);
        let actor = |candidate: &str| candidate == admin;
        let agent_key = "b".repeat(64);
        let wrong_key = "c".repeat(64);
        assert!(matches!(
            issue_invitation(db, invitation("pc-invalid", 0), not_admin).await,
            Err(CredentialError::InvalidRequest)
        ));
        assert!(matches!(
            issue_invitation(db, invitation("pc-collision", 60), |_| true).await,
            Err(CredentialError::InvitationCollision)
        ));
        let token = issue_invitation(db, invitation("pc-new", 60), actor)
            .await
            .unwrap();
        let digest = fingerprint(&token);
        assert!(credential_reserved(db, &digest).await.unwrap());
        assert!(matches!(
            enroll(db, &fingerprint(&wrong_key), key(&agent_key), actor).await,
            Err(CredentialError::Unauthorized)
        ));
        assert!(matches!(
            enroll(db, &digest, key(&admin), actor).await,
            Err(CredentialError::Reserved)
        ));
        assert!(matches!(
            enroll(db, &digest, key(&token), actor).await,
            Err(CredentialError::Reserved)
        ));
        db.execute(
            "INSERT INTO identities VALUES($1,'fixture-operator','operator','enroll-lab')",
            &[&fingerprint(&wrong_key).as_ref()],
        )
        .await
        .unwrap();
        assert!(matches!(
            enroll(db, &digest, key(&wrong_key), actor).await,
            Err(CredentialError::Reserved)
        ));
        db.batch_execute("ALTER TABLE events ADD CONSTRAINT enrollment_audit_failure CHECK(object <> 'pc-new' OR event <> 'device.enrolled');")
            .await.unwrap();
        assert!(matches!(
            enroll(db, &digest, key(&agent_key), actor).await,
            Err(CredentialError::Database(_))
        ));
        assert!(!credential_reserved(db, &fingerprint(&agent_key))
            .await
            .unwrap());
        assert!(device_card(db, "pc-new", "enroll-lab")
            .await
            .unwrap()
            .is_none());
        assert!(db
            .query_one(
                "SELECT redeemed_digest IS NULL FROM invitations WHERE digest=$1",
                &[&digest.as_ref()]
            )
            .await
            .unwrap()
            .get::<_, bool>(0));
        db.batch_execute("ALTER TABLE events DROP CONSTRAINT enrollment_audit_failure;")
            .await
            .unwrap();
        assert!(enroll(db, &digest, key(&agent_key), actor).await.unwrap());
        assert!(!enroll(db, &digest, key(&agent_key), actor).await.unwrap());
        assert!(matches!(
            enroll(db, &digest, key(&wrong_key), actor).await,
            Err(CredentialError::Unauthorized)
        ));
        assert!(matches!(
            issue_invitation(db, invitation("pc-new", 60), actor).await,
            Err(CredentialError::AlreadyRegistered)
        ));
        assert_eq!(
            active_identity(db, fingerprint(&agent_key).as_ref())
                .await
                .unwrap(),
            Some(ScopedIdentity {
                id: "pc-new".into(),
                role: "agent".into(),
                group: "enroll-lab".into()
            })
        );
        let expired = issue_invitation(db, invitation("pc-expired", 60), actor)
            .await
            .unwrap();
        let expired = fingerprint(&expired);
        db.execute(
            "UPDATE invitations SET expires_at=0 WHERE digest=$1",
            &[&expired.as_ref()],
        )
        .await
        .unwrap();
        assert!(matches!(
            enroll(db, &expired, key(&wrong_key), actor).await,
            Err(CredentialError::Unauthorized)
        ));
        db.execute(
            "INSERT INTO revoked_agent_keys VALUES ($1)",
            &[&fingerprint(&agent_key).as_ref()],
        )
        .await
        .unwrap();
        assert!(matches!(
            enroll(db, &digest, key(&agent_key), actor).await,
            Err(CredentialError::Unauthorized)
        ));
        let event_rows: Vec<_> = db
            .query(
                "SELECT actor,event FROM events WHERE object='pc-new' ORDER BY id",
                &[],
            )
            .await
            .unwrap()
            .into_iter()
            .map(|r| (r.get::<_, String>(0), r.get::<_, String>(1)))
            .collect();
        assert_eq!(
            event_rows,
            [
                ("admin".into(), "invitation.created".into()),
                ("agent/pc-new".into(), "device.enrolled".into())
            ]
        );
        verify_reissue(db).await;
        println!("PASS: PG18 issue/enroll, admin and reserved-key collisions, expiry, exact retry, revocation, audit and atomic rollback");
    }
    async fn verify_reissue(db: &mut Client) {
        use crate::contract::{Outcome, Report};
        let old_key = "d".repeat(64);
        let new_key = "e".repeat(64);
        let old_digest = fingerprint(&old_key);
        let new_digest = fingerprint(&new_key);
        let device = "pc-replace";
        let old_agent = || TaskAgent {
            device,
            group: "enroll-lab",
            credential: old_digest.as_ref(),
            audit_actor: "agent/pc-replace",
        };
        let new_agent = || TaskAgent {
            device,
            group: "enroll-lab",
            credential: new_digest.as_ref(),
            audit_actor: "agent/pc-replace",
        };
        let ttl = || ReissueInput { ttl_seconds: 60 };
        let report = |attempt| Report {
            attempt,
            outcome: Outcome::Applied,
            detail: "fixture".into(),
        };
        let first = issue_invitation(db, invitation(device, 60), not_admin)
            .await
            .unwrap();
        assert!(enroll(db, &fingerprint(&first), key(&old_key), not_admin)
            .await
            .unwrap());
        assert!(matches!(
            reissue(db, device, ttl(), not_admin).await,
            Err(CredentialError::ActiveKey)
        ));
        assert!(matches!(
            revoke(db, "missing-device").await,
            Err(CredentialError::MissingDevice)
        ));
        db.batch_execute(
            "INSERT INTO batches(actor,request_key,group_id,action)
              VALUES('admin','enroll-test','enroll-lab','{\"type\":\"package_check\",\"package\":\"bash\"}');
             INSERT INTO tasks(batch_id,device_id)
              SELECT id,'pc-replace' FROM batches WHERE request_key='enroll-test';
             ALTER TABLE events ADD CONSTRAINT revoke_rollback CHECK (event <> 'device.key_revoked');"
        ).await.unwrap();
        let leased = claim_task(db, old_agent()).await.unwrap().unwrap();
        assert!(matches!(
            revoke(db, device).await,
            Err(CredentialError::Database(_))
        ));
        assert!(active_identity(db, old_digest.as_ref())
            .await
            .unwrap()
            .is_some());
        db.batch_execute("ALTER TABLE events DROP CONSTRAINT revoke_rollback")
            .await
            .unwrap();
        revoke(db, device).await.unwrap();
        revoke(db, device).await.unwrap();
        assert!(credential_reserved(db, &old_digest).await.unwrap());
        assert!(matches!(
            claim_task(db, old_agent()).await,
            Err(TaskError::InactiveKey)
        ));
        assert!(matches!(
            report_task(db, old_agent(), leased.id, report(leased.attempt)).await,
            Err(TaskError::InactiveKey)
        ));
        let outdated = reissue(db, device, ttl(), not_admin).await.unwrap();
        // A failed replacement must not supersede the already-issued invitation.
        db.batch_execute("ALTER TABLE events ADD CONSTRAINT replace_rollback CHECK(event <> 'device.key_reissue_invited') NOT VALID").await.unwrap();
        assert!(matches!(
            reissue(db, device, ttl(), not_admin).await,
            Err(CredentialError::Database(_))
        ));
        let outdated = fingerprint(&outdated);
        assert_eq!(
            db.query_one(
                "SELECT superseded FROM key_reissue_invitations WHERE digest=$1",
                &[&outdated.as_ref()]
            )
            .await
            .unwrap()
            .get::<_, i16>(0),
            0
        );
        db.batch_execute("ALTER TABLE events DROP CONSTRAINT replace_rollback")
            .await
            .unwrap();
        let current = reissue(db, device, ttl(), not_admin).await.unwrap();
        assert!(matches!(
            enroll(db, &outdated, key(&new_key), not_admin).await,
            Err(CredentialError::Unauthorized)
        ));
        let current = fingerprint(&current);
        assert!(matches!(
            enroll(db, &current, key(&old_key), not_admin).await,
            Err(CredentialError::Reserved)
        ));
        db.execute(
            "UPDATE invitations SET group_id='A-other' WHERE digest=$1",
            &[&current.as_ref()],
        )
        .await
        .unwrap();
        assert!(matches!(
            enroll(db, &current, key(&new_key), not_admin).await,
            Err(CredentialError::Unauthorized)
        ));
        db.execute(
            "UPDATE invitations SET group_id='enroll-lab' WHERE digest=$1",
            &[&current.as_ref()],
        )
        .await
        .unwrap();
        db.batch_execute("ALTER TABLE events ADD CONSTRAINT enroll_replace_rollback CHECK(event <> 'device.key_reissued')").await.unwrap();
        assert!(matches!(
            enroll(db, &current, key(&new_key), not_admin).await,
            Err(CredentialError::Database(_))
        ));
        assert_eq!(
            db.query_one("SELECT status FROM tasks WHERE id=$1", &[&leased.id])
                .await
                .unwrap()
                .get::<_, &str>(0),
            "leased"
        );
        assert!(!credential_reserved(db, &new_digest).await.unwrap());
        db.batch_execute("ALTER TABLE events DROP CONSTRAINT enroll_replace_rollback")
            .await
            .unwrap();
        assert!(enroll(db, &current, key(&new_key), not_admin)
            .await
            .unwrap());
        assert!(!enroll(db, &current, key(&new_key), not_admin)
            .await
            .unwrap());
        assert_eq!(
            db.query_one("SELECT status FROM tasks WHERE id=$1", &[&leased.id])
                .await
                .unwrap()
                .get::<_, &str>(0),
            "queued"
        );
        assert!(matches!(
            claim_task(db, old_agent()).await,
            Err(TaskError::InactiveKey)
        ));
        let replacement = claim_task(db, new_agent()).await.unwrap().unwrap();
        assert_eq!(
            (replacement.id, replacement.attempt),
            (leased.id, leased.attempt + 1)
        );
        assert!(matches!(
            report_task(db, new_agent(), leased.id, report(leased.attempt)).await,
            Err(TaskError::LeaseConflict)
        ));
        report_task(db, new_agent(), replacement.id, report(replacement.attempt))
            .await
            .unwrap();
        let audit: Vec<String> = db
            .query(
                "SELECT event FROM events WHERE object='pc-replace' ORDER BY id",
                &[],
            )
            .await
            .unwrap()
            .into_iter()
            .map(|r| r.get(0))
            .collect();
        assert_eq!(
            audit,
            [
                "invitation.created",
                "device.enrolled",
                "device.key_revoked",
                "device.key_reissue_invited",
                "device.key_reissue_invited",
                "device.key_reissued"
            ]
        );
        println!("PASS: PG18 revoke/reissue, no-op retry, pending replacement invalidation, group binding, audit rollback, old-key deny and attempt fencing");
    }
}
