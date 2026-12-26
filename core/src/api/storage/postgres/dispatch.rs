use super::*;
use crate::api::storage::{DispatchRequest, DispatchResult};

// The future shared router will supply Admin only after authenticating its
// configured admin key. Scoped operators are rechecked inside the writer gate.
pub(in crate::api) enum DispatchActor<'a> {
    Admin,
    Operator { id: &'a str, digest: &'a [u8] },
}

impl DispatchActor<'_> {
    // Called only while holding the shared writer gate.
    pub(super) async fn authorize(
        self,
        tx: &Transaction<'_>,
        group: &str,
    ) -> Result<Option<String>, Error> {
        match self {
            Self::Admin => Ok(Some("admin".into())),
            Self::Operator { id, digest } => {
                let active = tx
                    .query_one(
                        "SELECT EXISTS(SELECT 1 FROM identities i WHERE i.digest=$1 AND i.id=$2
                 AND i.group_id=$3 AND i.role='operator'
                 AND NOT EXISTS (SELECT 1 FROM revoked_agent_keys r WHERE r.digest=i.digest))",
                        &[&digest, &id, &group],
                    )
                    .await?
                    .try_get::<_, bool>(0)?;
                Ok(active.then(|| format!("operator/{id}")))
            }
        }
    }
}

#[derive(Debug)]
pub(in crate::api) enum DispatchError {
    Database(Error),
    Forbidden,
    Missing,
    InvalidKey,
    Conflict(&'static str),
}

impl From<Error> for DispatchError {
    fn from(error: Error) -> Self {
        Self::Database(error)
    }
}

pub(in crate::api) async fn dispatch(
    db: &mut Client,
    actor: DispatchActor<'_>,
    key: &str,
    request: &DispatchRequest,
) -> Result<(bool, DispatchResult), DispatchError> {
    if !crate::identity::valid_id(key) {
        return Err(DispatchError::InvalidKey);
    }
    let tx = db.transaction().await?;
    tx.query_one(WRITER_GATE, &[]).await?;
    let audit_actor = actor
        .authorize(&tx, &request.input.group)
        .await?
        .ok_or(DispatchError::Forbidden)?;
    let result = dispatch_locked(&tx, &audit_actor, key, request).await?;
    tx.commit().await?;
    Ok(result)
}

pub(super) async fn dispatch_locked(
    tx: &Transaction<'_>,
    audit_actor: &str,
    key: &str,
    request: &DispatchRequest,
) -> Result<(bool, DispatchResult), DispatchError> {
    let input = &request.input;
    let group = input.group.as_str();
    let packages = input.action.catalog_packages();
    let action = &request.canonical_action;
    if tx
        .query_opt("SELECT id FROM groups WHERE id=$1", &[&group])
        .await?
        .is_none()
    {
        return Err(DispatchError::Missing);
    }
    let existing = tx
        .query_opt(
            "SELECT id,group_id,action FROM batches WHERE actor=$1 AND request_key=$2",
            &[&audit_actor, &key],
        )
        .await?;
    let (created, batch_id) = if let Some(row) = existing {
        let id: i64 = row.try_get(0)?;
        if row.try_get::<_, &str>(1)? != group || row.try_get::<_, &str>(2)? != action {
            return Err(DispatchError::Conflict(
                "idempotency key was used with a different request",
            ));
        }
        if let Some(expected) = &input.expected_devices {
            let ids = tx
                .query(
                    "SELECT device_id FROM tasks WHERE batch_id=$1 ORDER BY device_id",
                    &[&id],
                )
                .await?
                .into_iter()
                .map(|r| r.try_get::<_, String>(0))
                .collect::<Result<Vec<_>, _>>()?;
            if &ids != expected {
                return Err(DispatchError::Conflict(
                    "existing batch differs from expected devices",
                ));
            }
        }
        (false, id)
    } else {
        let ids = check_new_roster(tx, request).await?;
        if let Some(packages) = packages {
            let stored = super::catalog::read_names(tx, group).await?;
            if stored != packages {
                return Err(DispatchError::Conflict(
                    "group package list changed; refresh it before assigning",
                ));
            }
        }
        if ids.is_empty() {
            return Err(DispatchError::Conflict("group has no registered devices"));
        }
        let id: i64 = tx.query_one(
            "INSERT INTO batches(actor,request_key,group_id,action) VALUES ($1,$2,$3,$4) RETURNING id",
            &[&audit_actor,&key,&group,&action],
        ).await?.try_get(0)?;
        tx.execute(
            "INSERT INTO tasks(batch_id,device_id)
             SELECT $1,device_id FROM unnest($2::text[]) WITH ORDINALITY AS targets(device_id,ordinal)
             ORDER BY ordinal",
            &[&id,&ids],
        ).await?;
        tx.execute(
            "INSERT INTO events(group_id,actor,event,object) VALUES ($1,$2,'batch.dispatched',$3)",
            &[&group, &audit_actor, &id.to_string()],
        )
        .await?;
        (true, id)
    };
    let task_ids = tx
        .query(
            "SELECT id FROM tasks WHERE batch_id=$1 ORDER BY id",
            &[&batch_id],
        )
        .await?
        .into_iter()
        .map(|r| r.try_get::<_, i64>(0))
        .collect::<Result<Vec<_>, _>>()?;
    Ok((created, DispatchResult { batch_id, task_ids }))
}

async fn check_new_roster(
    tx: &Transaction<'_>,
    request: &DispatchRequest,
) -> Result<Vec<String>, DispatchError> {
    let input = &request.input;
    let group = input.group.as_str();
    let ids = tx
        .query(
            "SELECT id FROM devices WHERE group_id=$1 ORDER BY id",
            &[&group],
        )
        .await?
        .into_iter()
        .map(|r| r.try_get::<_, String>(0))
        .collect::<Result<Vec<_>, _>>()?;
    if let Some(expected) = &input.expected_devices {
        if expected != &ids {
            return Err(DispatchError::Conflict(
                "group differs from expected devices",
            ));
        }
    }
    let compatibility =
        crate::api::storage::compatibility::Compatibility::for_action(&input.action);
    if compatibility.roster_requirement().is_some() && !ids.is_empty() {
        // One query for the already verified roster, not a device-card
        // request per member. Preserve latest applied inventory by task id.
        let inventories = tx
            .query(
                include_str!("../sql/dispatch_inventory.postgres.sql"),
                &[&group],
            )
            .await?
            .into_iter()
            .map(|row| {
                Ok((
                    row.try_get::<_, String>(0)?,
                    row.try_get::<_, Option<String>>(1)?,
                ))
            })
            .collect::<Result<Vec<_>, Error>>()?;
        if inventories.iter().map(|(id, _)| id).ne(ids.iter()) {
            return Err(DispatchError::Conflict(
                "group differs from expected devices",
            ));
        }
        for (_, detail) in inventories {
            compatibility
                .check(detail.as_deref())
                .map_err(DispatchError::Conflict)?;
            if request.artifact_retry_required
                && !crate::api::storage::compatibility::artifact_retry_compatible(detail.as_deref())
            {
                return Err(DispatchError::Conflict(
                    crate::api::storage::compatibility::ARTIFACT_RETRY_INCOMPATIBLE,
                ));
            }
        }
    }
    Ok(ids)
}

pub(in crate::api) async fn preview_install(
    db: &mut Client,
    request: &DispatchRequest,
) -> Result<(), DispatchError> {
    let tx = db
        .build_transaction()
        .isolation_level(tokio_postgres::IsolationLevel::RepeatableRead)
        .read_only(true)
        .start()
        .await?;
    if tx
        .query_opt("SELECT id FROM groups WHERE id=$1", &[&request.input.group])
        .await?
        .is_none()
    {
        return Err(DispatchError::Missing);
    }
    let count: i64 = tx
        .query_one(
            "SELECT count(*) FROM (SELECT id FROM devices WHERE group_id=$1 LIMIT 65) AS bounded",
            &[&request.input.group],
        )
        .await?
        .try_get(0)?;
    if count > 64 {
        return Err(DispatchError::Conflict(
            "group differs from expected devices",
        ));
    }
    check_new_roster(&tx, request).await?;
    tx.commit().await?;
    Ok(())
}

pub(in crate::api) async fn cancel_batch(
    db: &mut Client,
    actor: DispatchActor<'_>,
    group: &str,
    id: i64,
) -> Result<DispatchResult, DispatchError> {
    use crate::api::storage::{
        cancel_state, CancelState, CancelTask, CANCELLED_DETAIL, CANCEL_CONFLICT,
    };
    let tx = db.transaction().await?;
    tx.query_one(WRITER_GATE, &[]).await?;
    let audit_actor = actor
        .authorize(&tx, group)
        .await?
        .ok_or(DispatchError::Forbidden)?;
    if tx
        .query_opt(
            "SELECT id FROM batches WHERE id=$1 AND group_id=$2",
            &[&id, &group],
        )
        .await?
        .is_none()
    {
        return Err(DispatchError::Missing);
    }
    let rows = tx
        .query(
            "SELECT id,status,attempt,lease_until,detail FROM tasks WHERE batch_id=$1 ORDER BY id",
            &[&id],
        )
        .await?
        .into_iter()
        .map(|row| {
            Ok(CancelTask {
                id: row.try_get(0)?,
                status: row.try_get(1)?,
                attempt: row.try_get(2)?,
                lease_until: row.try_get(3)?,
                detail: row.try_get(4)?,
            })
        })
        .collect::<Result<Vec<_>, Error>>()?;
    match cancel_state(&rows) {
        CancelState::Ready => {
            tx.execute(
                "UPDATE tasks SET status='failed',detail=$1 WHERE batch_id=$2",
                &[&CANCELLED_DETAIL, &id],
            )
            .await?;
            tx.execute("INSERT INTO events(group_id,actor,event,object) VALUES ($1,$2,'batch.cancelled',$3)",
                &[&group,&audit_actor,&id.to_string()]).await?;
        }
        CancelState::AlreadyCancelled => {}
        CancelState::Conflict => return Err(DispatchError::Conflict(CANCEL_CONFLICT)),
    }
    let task_ids = rows.into_iter().map(|row| row.id).collect();
    tx.commit().await?;
    Ok(DispatchResult {
        batch_id: id,
        task_ids,
    })
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::api::storage::DispatchInput;

    fn operator(id: &'static str, digest: &'static [u8]) -> DispatchActor<'static> {
        DispatchActor::Operator { id, digest }
    }

    fn request(group: &str, action: Action, expected: &[&str]) -> DispatchRequest {
        DispatchRequest::new(DispatchInput {
            group: group.into(),
            action,
            expected_devices: (!expected.is_empty())
                .then(|| expected.iter().map(|x| x.to_string()).collect()),
        })
        .ok()
        .unwrap()
    }

    fn check(name: &str) -> Action {
        Action::PackageCheck {
            package: name.into(),
        }
    }

    pub(in crate::api) async fn verify(db: &mut Client) {
        db.batch_execute(
           "INSERT INTO groups VALUES ('dispatch-lab'),('dispatch-empty');
            INSERT INTO devices(id,group_id) VALUES ('d-z','dispatch-lab'),('d-a','dispatch-lab');
            INSERT INTO group_packages VALUES ('dispatch-lab','bash'),('dispatch-lab','coreutils');
            INSERT INTO identities VALUES (decode('11','hex'),'dispatch-op','operator','dispatch-lab'),
                 (decode('12','hex'),'dispatch-view','viewer','dispatch-lab'),
                 (decode('13','hex'),'d-a','agent','dispatch-lab');"
        ).await.unwrap();
        let op = || operator("dispatch-op", &[0x11]);
        let lab = "dispatch-lab";
        let single = request(lab, check("bash"), &["d-z", "d-a"]);
        assert!(matches!(
            dispatch(db, operator("dispatch-view", &[0x12]), "denied", &single).await,
            Err(DispatchError::Forbidden)
        ));
        assert!(matches!(
            dispatch(db, op(), "scope", &request("A-other", check("bash"), &[])).await,
            Err(DispatchError::Forbidden)
        ));
        assert!(matches!(
            dispatch(
                db,
                DispatchActor::Admin,
                "missing",
                &request("unknown", check("bash"), &[])
            )
            .await,
            Err(DispatchError::Missing)
        ));
        assert!(matches!(
            dispatch(
                db,
                DispatchActor::Admin,
                "empty",
                &request("dispatch-empty", check("bash"), &[])
            )
            .await,
            Err(DispatchError::Conflict("group has no registered devices"))
        ));
        let wrong = request(lab, check("bash"), &["d-z"]);
        assert!(matches!(
            dispatch(db, op(), "first", &wrong).await,
            Err(DispatchError::Conflict(
                "group differs from expected devices"
            ))
        ));
        let (created, first) = dispatch(db, op(), "first", &single).await.unwrap();
        assert!(created);
        assert_eq!(first.task_ids.len(), 2);
        let devices: Vec<String> = db
            .query(
                "SELECT device_id FROM tasks WHERE batch_id=$1 ORDER BY id",
                &[&first.batch_id],
            )
            .await
            .unwrap()
            .into_iter()
            .map(|r| r.get(0))
            .collect();
        assert_eq!(devices, ["d-a", "d-z"]);
        assert_eq!(
            dispatch(db, op(), "first", &single).await.unwrap(),
            (false, first)
        );
        assert!(matches!(
            dispatch(db, op(), "first", &wrong).await,
            Err(DispatchError::Conflict(
                "existing batch differs from expected devices"
            ))
        ));
        assert!(matches!(
            dispatch(db, op(), "first", &request(lab, check("coreutils"), &[])).await,
            Err(DispatchError::Conflict(
                "idempotency key was used with a different request"
            ))
        ));
        let grouped = request(
            lab,
            Action::PackageListCheck {
                packages: vec!["bash".into(), "coreutils".into()],
            },
            &[],
        );
        let stale = request(
            lab,
            Action::PackageListCheck {
                packages: vec!["bash".into()],
            },
            &[],
        );
        assert!(matches!(
            dispatch(db, op(), "grouped", &stale).await,
            Err(DispatchError::Conflict(
                "group package list changed; refresh it before assigning"
            ))
        ));
        let (created, batch) = dispatch(db, op(), "grouped", &grouped).await.unwrap();
        assert!(created);
        db.execute(
            "DELETE FROM group_packages WHERE group_id=$1 AND name='coreutils'",
            &[&lab],
        )
        .await
        .unwrap();
        assert_eq!(
            dispatch(db, op(), "grouped", &grouped).await.unwrap(),
            (false, batch)
        );
        db.batch_execute(
            "ALTER TABLE events ADD CONSTRAINT test_dispatch_rollback CHECK (actor <> 'admin');",
        )
        .await
        .unwrap();
        assert!(matches!(
            dispatch(db, DispatchActor::Admin, "rollback", &single).await,
            Err(DispatchError::Database(_))
        ));
        assert!(db
            .query_opt("SELECT id FROM batches WHERE request_key='rollback'", &[])
            .await
            .unwrap()
            .is_none());
        assert_eq!(
            db.query_one(
                "SELECT count(*) FROM tasks WHERE device_id IN ('d-a','d-z')",
                &[]
            )
            .await
            .unwrap()
            .get::<_, i64>(0),
            4
        );
        assert_eq!(
            db.query_one(
                "SELECT count(*) FROM events WHERE group_id=$1 AND event='batch.dispatched'",
                &[&lab]
            )
            .await
            .unwrap()
            .get::<_, i64>(0),
            2
        );
        db.batch_execute("ALTER TABLE events DROP CONSTRAINT test_dispatch_rollback;")
            .await
            .unwrap();
        let agent = TaskAgent {
            device: "d-a",
            group: lab,
            credential: &[0x13],
            audit_actor: "agent/d-a",
        };
        let assignment = claim_task(db, agent).await.unwrap().unwrap();
        assert_eq!(assignment.action, check("bash"));
        // Only the untouched second batch may be cancelled; the first now has
        // an issued lease. Writer gate and audit share the cancellation transaction.
        let first_id: i64 = db
            .query_one("SELECT id FROM batches WHERE request_key='first'", &[])
            .await
            .unwrap()
            .get(0);
        let grouped_id: i64 = db
            .query_one("SELECT id FROM batches WHERE request_key='grouped'", &[])
            .await
            .unwrap()
            .get(0);
        assert!(matches!(
            cancel_batch(db, op(), lab, first_id).await,
            Err(DispatchError::Conflict(_))
        ));
        assert!(matches!(
            cancel_batch(db, operator("dispatch-view", &[0x12]), lab, grouped_id).await,
            Err(DispatchError::Forbidden)
        ));
        assert!(matches!(
            cancel_batch(db, DispatchActor::Admin, "A-other", grouped_id).await,
            Err(DispatchError::Missing)
        ));
        db.batch_execute("ALTER TABLE events ADD CONSTRAINT test_cancel_rollback CHECK(event <> 'batch.cancelled');").await.unwrap();
        assert!(matches!(
            cancel_batch(db, op(), lab, grouped_id).await,
            Err(DispatchError::Database(_))
        ));
        assert_eq!(
            db.query_one(
                "SELECT count(*) FROM tasks WHERE batch_id=$1 AND status='queued' AND attempt=0",
                &[&grouped_id]
            )
            .await
            .unwrap()
            .get::<_, i64>(0),
            2
        );
        db.batch_execute("ALTER TABLE events DROP CONSTRAINT test_cancel_rollback;")
            .await
            .unwrap();
        let cancelled = cancel_batch(db, op(), lab, grouped_id).await.unwrap();
        assert_eq!(cancelled.task_ids.len(), 2);
        assert_eq!(
            cancel_batch(db, op(), lab, grouped_id).await.unwrap(),
            cancelled
        );
        assert_eq!(db.query_one("SELECT count(*) FROM tasks WHERE batch_id=$1 AND status='failed' AND attempt=0 AND detail='cancelled before first claim'", &[&grouped_id]).await.unwrap().get::<_,i64>(0),2);
        assert_eq!(
            db.query_one(
                "SELECT count(*) FROM events WHERE group_id=$1 AND event='batch.cancelled'",
                &[&lab]
            )
            .await
            .unwrap()
            .get::<_, i64>(0),
            1
        );
        println!("PASS: PG18 dispatch and atomic pre-claim cancellation, role boundaries, rollback and idempotency");
    }
}
