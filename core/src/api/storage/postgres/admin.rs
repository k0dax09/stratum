use super::*;
use crate::api::{
    fingerprint,
    registry::{DeviceInput, GroupInput, GroupQuery, OperatorInput},
    storage::{AuditRecord, HistoryActionCache, TaskSummary},
    task_routes::TaskQuery,
    valid_id, valid_token,
};
use tokio_postgres::{error::SqlState, GenericClient};

#[derive(Debug)]
pub(in crate::api) enum AdminStorageError {
    Database(Error),
    Invalid,
    Missing,
    Reserved,
    AlreadyExists,
    InvalidAction(serde_json::Error),
    MissingSnapshotTarget,
}

impl From<Error> for AdminStorageError {
    fn from(error: Error) -> Self {
        Self::Database(error)
    }
}

fn insertion_error(error: Error) -> AdminStorageError {
    if error.code() == Some(&SqlState::UNIQUE_VIOLATION) {
        AdminStorageError::AlreadyExists
    } else {
        error.into()
    }
}

async fn require_group(db: &impl GenericClient, group: &str) -> Result<(), AdminStorageError> {
    if db
        .query_opt("SELECT id FROM groups WHERE id=$1", &[&group])
        .await?
        .is_none()
    {
        return Err(AdminStorageError::Missing);
    }
    Ok(())
}

async fn admin_event(
    tx: &Transaction<'_>,
    group: &str,
    event: &str,
    object: &str,
) -> Result<(), Error> {
    tx.execute(
        "INSERT INTO events(group_id,actor,event,object) VALUES($1,'admin',$2,$3)",
        &[&group, &event, &object],
    )
    .await?;
    Ok(())
}

// The normal HTTP layer must authorize the configured administrator first.
pub(in crate::api) async fn create_group(
    db: &mut Client,
    input: GroupInput,
) -> Result<(), AdminStorageError> {
    if !valid_id(&input.id) {
        return Err(AdminStorageError::Invalid);
    }
    let tx = db.transaction().await?;
    tx.query_one(WRITER_GATE, &[]).await?;
    tx.execute("INSERT INTO groups(id) VALUES($1)", &[&input.id])
        .await
        .map_err(insertion_error)?;
    admin_event(&tx, &input.id, "group.created", &input.id).await?;
    tx.commit().await?;
    Ok(())
}

pub(in crate::api) async fn register_device(
    db: &mut Client,
    input: DeviceInput,
    is_admin: impl Fn(&str) -> bool,
) -> Result<(), AdminStorageError> {
    register(db, &input.id, &input.group, &input.token, "agent", is_admin).await
}

pub(in crate::api) async fn register_operator(
    db: &mut Client,
    input: OperatorInput,
    is_admin: impl Fn(&str) -> bool,
) -> Result<(), AdminStorageError> {
    register(
        db,
        &input.id,
        &input.group,
        &input.token,
        input.role.as_str(),
        is_admin,
    )
    .await
}

async fn register(
    db: &mut Client,
    id: &str,
    group: &str,
    token: &str,
    role: &str,
    is_admin: impl Fn(&str) -> bool,
) -> Result<(), AdminStorageError> {
    if !valid_id(id) || !valid_id(group) || !valid_token(token) {
        return Err(AdminStorageError::Invalid);
    }
    if is_admin(token) {
        return Err(AdminStorageError::Reserved);
    }
    let digest = fingerprint(token);
    let tx = db.transaction().await?;
    tx.query_one(WRITER_GATE, &[]).await?;
    require_group(&tx, group).await?;
    // Match SQLite's precedence: explicit invitation reservation, then the
    // identities uniqueness constraint (including revoked/old identities).
    if tx
        .query_opt(
            "SELECT 1 FROM invitations WHERE digest=$1",
            &[&digest.as_ref()],
        )
        .await?
        .is_some()
    {
        return Err(AdminStorageError::Reserved);
    }
    let kind = if role == "agent" {
        tx.execute(
            "INSERT INTO devices(id,group_id) VALUES($1,$2)",
            &[&id, &group],
        )
        .await
        .map_err(insertion_error)?;
        "device.registered"
    } else {
        "operator.registered"
    };
    tx.execute(
        "INSERT INTO identities(digest,id,role,group_id) VALUES($1,$2,$3,$4)",
        &[&digest.as_ref(), &id, &role, &group],
    )
    .await
    .map_err(insertion_error)?;
    admin_event(&tx, group, kind, id).await?;
    tx.commit().await?;
    Ok(())
}

// The shared API authorizes group scope before calling these operations, just
// as for device/group reads. No transport or public route is added here.
pub(in crate::api) async fn list_tasks(
    db: &Client,
    scope: TaskQuery,
) -> Result<Vec<TaskSummary>, AdminStorageError> {
    if scope.device.as_deref().is_some_and(|id| !valid_id(id))
        || scope.batch_id.is_some_and(|id| id <= 0)
    {
        return Err(AdminStorageError::Invalid);
    }
    require_group(db, &scope.group).await?;
    let order = if scope.recent {
        "DESC LIMIT 5"
    } else {
        "ASC LIMIT 200"
    };
    let mut history = HistoryActionCache::default();
    db.query(
        &format!(
            "SELECT t.id,t.batch_id,t.device_id,b.action,t.status,t.attempt,t.lease_until,t.detail
         FROM tasks t JOIN batches b ON b.id=t.batch_id
         WHERE b.group_id=$1 AND t.id>$2 AND ($3::text IS NULL OR t.device_id=$3) AND ($4::bigint IS NULL OR t.batch_id=$4)
         ORDER BY t.id {order}"
        ),
        &[&scope.group, &scope.after, &scope.device, &scope.batch_id],
    )
    .await?
    .into_iter()
    .map(|row| {
        let stored: &str = row.try_get(3)?;
        let device: String = row.try_get(2)?;
        let batch_id: i64 = row.try_get(1)?;
        let action=history.project(batch_id,std::borrow::Cow::Borrowed(stored),&device)
            .map_err(AdminStorageError::InvalidAction)?
            .ok_or(AdminStorageError::MissingSnapshotTarget)?;
        Ok(TaskSummary {
            id: row.try_get(0)?,
            batch_id,
            device,
            action,
            status: row.try_get(4)?,
            attempt: row.try_get(5)?,
            lease_until: row.try_get(6)?,
            detail: row.try_get(7)?,
        })
    })
    .collect()
}

pub(in crate::api) async fn list_events(
    db: &Client,
    scope: GroupQuery,
) -> Result<Vec<AuditRecord>, AdminStorageError> {
    require_group(db, &scope.group).await?;
    db.query(
        "SELECT id,actor,event,object,attempt,at FROM events
        WHERE group_id=$1 AND id>$2 ORDER BY id LIMIT 200",
        &[&scope.group, &scope.after],
    )
    .await?
    .into_iter()
    .map(|row| {
        Ok(AuditRecord {
            id: row.try_get(0)?,
            actor: row.try_get(1)?,
            event: row.try_get(2)?,
            object: row.try_get(3)?,
            attempt: row.try_get(4)?,
            at: row.try_get(5)?,
        })
    })
    .collect()
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::api::enrollment::InvitationInput;
    use crate::api::storage::{DispatchInput, DispatchRequest};
    use crate::contract::Role;

    const GROUP: &str = "admin-test";
    fn group(id: &str) -> GroupInput {
        GroupInput { id: id.into() }
    }
    fn device(id: &str, token: &str) -> DeviceInput {
        DeviceInput {
            id: id.into(),
            group: GROUP.into(),
            token: token.into(),
        }
    }
    fn tasks(group: &str, after: i64, device: Option<&str>, recent: bool) -> TaskQuery {
        TaskQuery {
            group: group.into(),
            after,
            device: device.map(str::to_owned),
            batch_id: None,
            recent,
        }
    }
    fn audit(group: &str, after: i64) -> GroupQuery {
        GroupQuery {
            group: group.into(),
            after,
        }
    }
    fn not_admin(_: &str) -> bool {
        false
    }

    pub(in crate::api) async fn verify(db: &mut Client) {
        let agent_token = "1".repeat(64);
        let op_token = "2".repeat(64);
        let viewer_token = "3".repeat(64);
        assert!(matches!(
            create_group(db, group("bad.id")).await,
            Err(AdminStorageError::Invalid)
        ));
        db.batch_execute(
            "ALTER TABLE events ADD CONSTRAINT group_audit_rollback CHECK(object <> 'admin-test')",
        )
        .await
        .unwrap();
        assert!(matches!(
            create_group(db, group(GROUP)).await,
            Err(AdminStorageError::Database(_))
        ));
        assert!(!list_groups(db).await.unwrap().iter().any(|id| id == GROUP));
        db.batch_execute("ALTER TABLE events DROP CONSTRAINT group_audit_rollback")
            .await
            .unwrap();
        create_group(db, group(GROUP)).await.unwrap();
        assert!(matches!(
            create_group(db, group(GROUP)).await,
            Err(AdminStorageError::AlreadyExists)
        ));
        assert!(matches!(
            register_device(db, device("direct-pc", &agent_token), |_| true).await,
            Err(AdminStorageError::Reserved)
        ));
        let invite = issue_invitation(
            db,
            InvitationInput {
                device: "invited-pc".into(),
                group: GROUP.into(),
                ttl_seconds: 60,
            },
            not_admin,
        )
        .await
        .unwrap();
        assert!(matches!(
            register_device(db, device("direct-pc", &invite), not_admin).await,
            Err(AdminStorageError::Reserved)
        ));
        db.batch_execute("ALTER TABLE events ADD CONSTRAINT registration_audit_rollback CHECK(object <> 'direct-pc')").await.unwrap();
        assert!(matches!(
            register_device(db, device("direct-pc", &agent_token), not_admin).await,
            Err(AdminStorageError::Database(_))
        ));
        assert!(device_card(db, "direct-pc", GROUP).await.unwrap().is_none());
        assert!(active_identity(db, fingerprint(&agent_token).as_ref())
            .await
            .unwrap()
            .is_none());
        db.batch_execute("ALTER TABLE events DROP CONSTRAINT registration_audit_rollback")
            .await
            .unwrap();
        register_device(db, device("direct-pc", &agent_token), not_admin)
            .await
            .unwrap();
        assert!(matches!(
            register_device(db, device("duplicate-key", &agent_token), not_admin).await,
            Err(AdminStorageError::AlreadyExists)
        ));
        assert!(device_card(db, "duplicate-key", GROUP)
            .await
            .unwrap()
            .is_none());
        for (id, token, role, expected) in [
            ("direct-op", &op_token, Role::Operator, "operator"),
            ("direct-view", &viewer_token, Role::Viewer, "viewer"),
        ] {
            register_operator(
                db,
                OperatorInput {
                    id: id.into(),
                    group: GROUP.into(),
                    token: token.into(),
                    role,
                },
                not_admin,
            )
            .await
            .unwrap();
            let identity = active_identity(db, fingerprint(token).as_ref())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                (
                    identity.id.as_str(),
                    identity.role.as_str(),
                    identity.group.as_str()
                ),
                (id, expected, GROUP)
            );
        }
        let op = fingerprint(&op_token);
        let req = DispatchRequest::new(DispatchInput {
            group: GROUP.into(),
            action: Action::PackageCheck {
                package: "bash".into(),
            },
            expected_devices: None,
        })
        .ok()
        .unwrap();
        for n in 0..6 {
            dispatch(
                db,
                DispatchActor::Operator {
                    id: "direct-op",
                    digest: op.as_ref(),
                },
                &format!("hist-{n}"),
                &req,
            )
            .await
            .unwrap();
        }
        assert!(matches!(
            list_tasks(db, tasks("never-group", 0, None, false)).await,
            Err(AdminStorageError::Missing)
        ));
        assert!(matches!(
            list_tasks(db, tasks(GROUP, 0, Some("bad.id"), false)).await,
            Err(AdminStorageError::Invalid)
        ));
        assert!(list_tasks(db, tasks(GROUP, 0, Some("z-pc"), false))
            .await
            .unwrap()
            .is_empty());
        let history = list_tasks(db, tasks(GROUP, 0, Some("direct-pc"), false))
            .await
            .unwrap();
        assert_eq!(history.len(), 6);
        assert!(history.windows(2).all(|pair| pair[0].id < pair[1].id));
        let latest = list_tasks(db, tasks(GROUP, history[0].id, None, true))
            .await
            .unwrap();
        assert_eq!(
            latest.iter().map(|row| row.id).collect::<Vec<_>>(),
            history
                .iter()
                .rev()
                .take(5)
                .map(|row| row.id)
                .collect::<Vec<_>>()
        );
        let row = serde_json::to_value(&history[0]).unwrap();
        assert_eq!(
            row,
            serde_json::json!({"id":history[0].id,"batch_id":history[0].batch_id,"device":"direct-pc","action":{"type":"package_check","package":"bash"},"status":"queued","attempt":0,"lease_until":null,"detail":null})
        );
        let events = list_events(db, audit(GROUP, 0)).await.unwrap();
        assert_eq!(events[0].event, "group.created");
        assert_eq!(events[2].event, "device.registered");
        assert_eq!(events[3].event, "operator.registered");
        assert_eq!(events[4].event, "operator.registered");
        assert_eq!(events[5].actor, "operator/direct-op");
        let paged = list_events(db, audit(GROUP, events[4].id)).await.unwrap();
        assert_eq!(paged.len(), 6);
        assert!(paged
            .iter()
            .all(|row| row.event == "batch.dispatched" && row.attempt.is_none()));
        assert!(list_events(db, audit("empty", 0)).await.unwrap().is_empty());
        println!("PASS: PG18 group and direct registration, audit rollback, shared task/history rows, cursor/order/filter/null");
    }
}
