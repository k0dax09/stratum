use super::*;

impl From<Error> for TaskError {
    fn from(error: Error) -> Self {
        Self::Pg(error)
    }
}

const DB_TIME: &str = "SELECT floor(extract(epoch FROM clock_timestamp()))::bigint";

async fn begin_task<'a>(
    db: &'a mut Client,
    agent: &TaskAgent<'_>,
) -> Result<Transaction<'a>, TaskError> {
    let tx = db.transaction().await?;
    tx.query_one(WRITER_GATE, &[]).await?;
    let active = tx
        .query_one(
            "SELECT EXISTS(
                SELECT 1 FROM identities i JOIN devices d ON d.id=i.id AND d.group_id=i.group_id
                WHERE i.digest=$1 AND i.role='agent' AND i.id=$2 AND i.group_id=$3
                  AND NOT EXISTS (SELECT 1 FROM revoked_agent_keys r WHERE r.digest=i.digest)
             )",
            &[&agent.credential, &agent.device, &agent.group],
        )
        .await?
        .try_get::<_, bool>(0)?;
    if !active {
        return Err(TaskError::InactiveKey);
    }
    Ok(tx)
}

async fn heartbeat(tx: &Transaction<'_>, agent: &TaskAgent<'_>, now: i64) -> Result<(), Error> {
    tx.execute(
        "UPDATE devices SET last_seen_at=$1 WHERE id=$2 AND group_id=$3",
        &[&now, &agent.device, &agent.group],
    )
    .await?;
    Ok(())
}

async fn audit(
    tx: &Transaction<'_>,
    agent: &TaskAgent<'_>,
    kind: &str,
    id: i64,
    attempt: i64,
) -> Result<(), Error> {
    tx.execute(
        "INSERT INTO events(group_id,actor,event,object,attempt) VALUES ($1,$2,$3,$4,$5)",
        &[
            &agent.group,
            &agent.audit_actor,
            &kind,
            &id.to_string(),
            &attempt,
        ],
    )
    .await?;
    Ok(())
}

#[cfg(test)]
pub(in crate::api) async fn claim_task(
    db: &mut Client,
    agent: TaskAgent<'_>,
) -> Result<Option<Assignment>, TaskError> {
    claim_task_capable(
        db,
        agent,
        false,
        false,
        false,
        false,
        &ModuleClaimPolicy::new(None),
    )
    .await
}
pub(in crate::api) async fn claim_task_capable(
    db: &mut Client,
    agent: TaskAgent<'_>,
    module_install_capable: bool,
    script_capable: bool,
    lifecycle_capable: bool,
    report_capable: bool,
    policy: &ModuleClaimPolicy<'_>,
) -> Result<Option<Assignment>, TaskError> {
    let tx = begin_task(db, &agent).await?;
    let now: i64 = tx.query_one(DB_TIME, &[]).await?.try_get(0)?;
    heartbeat(&tx, &agent, now).await?;
    let next = tx
        .query_opt(
            "SELECT t.id,t.attempt,t.lease_until,b.action
         FROM tasks t JOIN batches b ON b.id=t.batch_id
         WHERE t.device_id=$1 AND b.group_id=$2 AND t.status IN ('queued','leased')
         ORDER BY t.id LIMIT 1",
            &[&agent.device, &agent.group],
        )
        .await?;
    let Some(row) = next else {
        tx.commit().await?;
        return Ok(None);
    };
    let previous_lease: Option<i64> = row.try_get(2)?;
    if previous_lease.is_some_and(|until| until > now) {
        tx.commit().await?;
        return Ok(None);
    }
    let id: i64 = row.try_get(0)?;
    let previous_attempt: i64 = row.try_get(1)?;
    if previous_attempt>0 && tx.query_one("SELECT max(version)>=3 FROM stratum_schema_migrations",&[]).await?.try_get::<_,bool>(0)?
        && tx.query_one("SELECT EXISTS(SELECT 1 FROM rollout_stages s JOIN rollout_plans p ON p.id=s.rollout_id JOIN tasks t ON t.batch_id=s.batch_id WHERE t.id=$1 AND p.phase='stopped')",&[&id]).await?.try_get::<_,bool>(0)? {
        tx.commit().await?;
        return Ok(None);
    }

    let action: Action = serde_json::from_str(row.try_get(3)?)?;
    if !policy.permits(&action) {
        tx.execute(
            "UPDATE tasks SET status='failed',detail=$1,lease_until=NULL WHERE id=$2",
            &[&MODULE_TRUST_DENIED, &id],
        )
        .await?;
        tx.execute(
            "INSERT INTO events(group_id,actor,event,object,attempt) VALUES ($1,$2,$3,$4,$5)",
            &[
                &agent.group,
                &MODULE_TRUST_ACTOR,
                &MODULE_TRUST_EVENT,
                &id.to_string(),
                &previous_attempt,
            ],
        )
        .await?;
        tx.commit().await?;
        return Ok(None);
    }
    if (action.requires_read_report() && !report_capable)
        || (matches!(&action, Action::ModuleInstall { .. }) && !module_install_capable)
        || (matches!(&action, Action::ScriptRun { .. }) && !script_capable)
        || (matches!(
            &action,
            Action::ModuleReplace { .. }
                | Action::ModuleRemove { .. }
                | Action::ModuleStatus { .. }
                | Action::ModuleInvoke { .. }
        ) && !lifecycle_capable)
    {
        tx.commit().await?;
        return Ok(None);
    }

    let action = action
        .for_device(agent.device)
        .ok_or(TaskError::MissingSnapshotTarget)?;
    let attempt = row
        .try_get::<_, i64>(1)?
        .checked_add(1)
        .ok_or(TaskError::AttemptOverflow)?;
    let lease_until = now + lease_seconds(&action);
    tx.execute(
        "UPDATE tasks SET status='leased',attempt=$1,lease_until=$2 WHERE id=$3",
        &[&attempt, &lease_until, &id],
    )
    .await?;
    audit(&tx, &agent, "task.leased", id, attempt).await?;
    tx.commit().await?;
    Ok(Some(Assignment {
        id,
        attempt,
        lease_until,
        action,
    }))
}

pub(in crate::api) async fn report_task(
    db: &mut Client,
    agent: TaskAgent<'_>,
    id: i64,
    input: Report,
) -> Result<(), TaskError> {
    let tx = begin_task(db, &agent).await?;
    let now: i64 = tx.query_one(DB_TIME, &[]).await?.try_get(0)?;
    let row = tx
        .query_opt(
            "SELECT t.status,t.attempt,t.detail,t.lease_until,b.action FROM tasks t
         JOIN batches b ON b.id=t.batch_id
         WHERE t.id=$1 AND t.device_id=$2 AND b.group_id=$3",
            &[&id, &agent.device, &agent.group],
        )
        .await?
        .ok_or(TaskError::Missing)?;
    let status: &str = row.try_get(0)?;
    let attempt: i64 = row.try_get(1)?;
    let detail: Option<&str> = row.try_get(2)?;
    let expiry: Option<i64> = row.try_get(3)?;
    let outcome = input.outcome.as_str();
    if attempt == input.attempt && status == outcome && detail == Some(input.detail.as_str()) {
        tx.rollback().await?;
        return Ok(());
    }
    if status != "leased" || attempt != input.attempt || !expiry.is_some_and(|until| until > now) {
        return Err(TaskError::LeaseConflict);
    }
    super::super::validate_module_report(row.try_get::<_, &str>(4)?, &input)?;
    tx.execute(
        "UPDATE tasks SET status=$1,detail=$2,lease_until=NULL WHERE id=$3",
        &[&outcome, &input.detail, &id],
    )
    .await?;
    heartbeat(&tx, &agent, now).await?;
    let kind = if outcome == "applied" {
        "task.applied"
    } else {
        "task.failed"
    };
    audit(&tx, &agent, kind, id, attempt).await?;
    tx.commit().await?;
    Ok(())
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::contract::Outcome;

    fn agent() -> TaskAgent<'static> {
        TaskAgent {
            device: "z-pc",
            group: "z-lab",
            credential: &[1],
            audit_actor: "agent/z-pc",
        }
    }

    fn report(attempt: i64, outcome: Outcome, detail: &str) -> Report {
        Report {
            attempt,
            outcome,
            detail: detail.into(),
        }
    }

    pub(in crate::api) async fn verify(db: &mut Client) {
        db.batch_execute(
            "UPDATE devices SET last_seen_at=NULL WHERE id='z-pc';
             INSERT INTO batches(actor,request_key,group_id,action) VALUES
               ('op','queue','z-lab','{\"type\":\"package_list_check\",\"packages\":[\"bash\"]}'),
               ('op','queue2','z-lab','{\"type\":\"package_check\",\"package\":\"bash\"}');
             INSERT INTO tasks(batch_id,device_id) SELECT id,'z-pc' FROM batches WHERE request_key LIKE 'queue%' ORDER BY id;"
        ).await.unwrap();
        assert!(matches!(
            claim_task(db, agent()).await,
            Err(TaskError::InactiveKey)
        ));
        db.batch_execute(
            "DELETE FROM revoked_agent_keys WHERE digest=decode('01','hex');
             ALTER TABLE events ADD CONSTRAINT rollback_test CHECK(event <> 'task.leased');",
        )
        .await
        .unwrap();
        let outside = TaskAgent {
            group: "A-other",
            ..agent()
        };
        assert!(matches!(
            claim_task(db, outside).await,
            Err(TaskError::InactiveKey)
        ));
        assert!(matches!(
            claim_task(db, agent()).await,
            Err(TaskError::Pg(_))
        ));
        assert!(device_card(db, "z-pc", "z-lab")
            .await
            .unwrap()
            .unwrap()
            .last_seen_at
            .is_none());
        assert_eq!(
            db.query_one(
                "SELECT count(*) FROM tasks WHERE status='queued' AND attempt=0",
                &[]
            )
            .await
            .unwrap()
            .get::<_, i64>(0),
            2
        );
        db.batch_execute("ALTER TABLE events DROP CONSTRAINT rollback_test")
            .await
            .unwrap();
        let first = claim_task(db, agent()).await.unwrap().unwrap();
        assert_eq!(first.attempt, 1);
        let seen = device_card(db, "z-pc", "z-lab")
            .await
            .unwrap()
            .unwrap()
            .last_seen_at
            .unwrap();
        assert_eq!(first.lease_until - seen, 150);
        assert!(claim_task(db, agent()).await.unwrap().is_none()); // oldest live lease blocks later work
        db.execute("UPDATE tasks SET lease_until=0 WHERE id=$1", &[&first.id])
            .await
            .unwrap();
        assert!(matches!(
            report_task(
                db,
                agent(),
                first.id,
                report(1, Outcome::Applied, "expired")
            )
            .await,
            Err(TaskError::LeaseConflict)
        ));
        let reclaimed = claim_task(db, agent()).await.unwrap().unwrap();
        assert_eq!((reclaimed.id, reclaimed.attempt), (first.id, 2));
        assert!(matches!(
            report_task(db, agent(), first.id, report(1, Outcome::Applied, "stale")).await,
            Err(TaskError::LeaseConflict)
        ));
        db.batch_execute("INSERT INTO revoked_agent_keys VALUES(decode('01','hex'))")
            .await
            .unwrap();
        assert!(matches!(
            report_task(db, agent(), first.id, report(2, Outcome::Applied, "ok")).await,
            Err(TaskError::InactiveKey)
        ));
        db.batch_execute("DELETE FROM revoked_agent_keys")
            .await
            .unwrap();
        let foreign: i64 = db.query_one("SELECT t.id FROM tasks t JOIN batches b ON b.id=t.batch_id WHERE b.request_key='foreign'", &[]).await.unwrap().get(0);
        assert!(matches!(
            report_task(db, agent(), foreign, report(2, Outcome::Applied, "foreign")).await,
            Err(TaskError::Missing)
        ));
        for _ in 0..2 {
            report_task(db, agent(), first.id, report(2, Outcome::Applied, "ok"))
                .await
                .unwrap();
        }
        assert!(matches!(
            report_task(
                db,
                agent(),
                first.id,
                report(2, Outcome::Applied, "changed")
            )
            .await,
            Err(TaskError::LeaseConflict)
        ));
        let second = claim_task(db, agent()).await.unwrap().unwrap();
        assert_ne!(second.id, first.id);
        report_task(
            db,
            agent(),
            second.id,
            report(1, Outcome::Failed, "not granted"),
        )
        .await
        .unwrap();
        assert!(claim_task(db, agent()).await.unwrap().is_none());
        let audit: Vec<_> = db
            .query("SELECT event,attempt FROM events ORDER BY id", &[])
            .await
            .unwrap()
            .into_iter()
            .map(|row| (row.get::<_, String>(0), row.get::<_, i64>(1)))
            .collect();
        assert_eq!(
            audit
                .iter()
                .map(|(s, a)| (s.as_str(), *a))
                .collect::<Vec<_>>(),
            [
                ("task.leased", 1),
                ("task.leased", 2),
                ("task.applied", 2),
                ("task.leased", 1),
                ("task.failed", 1)
            ]
        );
        println!("PASS: PG18 claim/report, ordered leases, expiry, idempotency, rollback, audit, scope and revocation");
    }
    pub(in crate::api) async fn verify_catalog_fence(db: &mut Client) {
        db.batch_execute("INSERT INTO groups VALUES ('fence-lab');
            INSERT INTO devices(id,group_id) VALUES ('fence-pc','fence-lab');
            INSERT INTO identities(digest,id,role,group_id) VALUES (decode('4f','hex'),'fence-pc','agent','fence-lab');").await.unwrap();
        let agent = || TaskAgent {
            device: "fence-pc",
            group: "fence-lab",
            credential: &[0x4f],
            audit_actor: "agent/fence-pc",
        };
        use crate::module_bundle::{Release, SignedRelease};
        let release = SignedRelease {
            release: Release {
                id: "probe".into(),
                version: "1.0.0".into(),
                protocol: 1,
                schema: "ping".into(),
                platform: "linux-x86_64-python3".into(),
                publisher: "lab".into(),
                author: "Lab".into(),
                license: "Apache-2.0".into(),
                permissions: vec![],
                size: 16,
                sha256: "a".repeat(64),
            },
            signature: "b".repeat(128),
        };
        let action =
            serde_json::json!({"type":"module_invoke","release":release,"input":{"kind":"ping"}})
                .to_string();
        let first: i64=db.query_one("INSERT INTO batches(actor,request_key,group_id,action) VALUES ('admin','fence-first','fence-lab',$1) RETURNING id",&[&action]).await.unwrap().get(0);
        let second: i64=db.query_one("INSERT INTO batches(actor,request_key,group_id,action) VALUES ('admin','fence-expired','fence-lab',$1) RETURNING id",&[&action]).await.unwrap().get(0);
        let ordinary: i64=db.query_one("INSERT INTO batches(actor,request_key,group_id,action) VALUES ('admin','fence-ordinary','fence-lab',$1) RETURNING id",&[&"{\"type\":\"inventory\"}"]).await.unwrap().get(0);
        let pending: i64 = db
            .query_one(
                "INSERT INTO tasks(batch_id,device_id) VALUES ($1,'fence-pc') RETURNING id",
                &[&first],
            )
            .await
            .unwrap()
            .get(0);
        let expired: i64=db.query_one("INSERT INTO tasks(batch_id,device_id,status,attempt,lease_until) VALUES ($1,'fence-pc','leased',2,0) RETURNING id",&[&second]).await.unwrap().get(0);
        db.execute(
            "INSERT INTO tasks(batch_id,device_id) VALUES ($1,'fence-pc')",
            &[&ordinary],
        )
        .await
        .unwrap();
        let policy = ModuleClaimPolicy::new(None);
        db.batch_execute("ALTER TABLE events ADD CONSTRAINT trust_fence_rollback CHECK(event <> 'task.module_not_trusted')").await.unwrap();
        assert!(matches!(
            claim_task_capable(db, agent(), false, false, true, false, &policy).await,
            Err(TaskError::Pg(_))
        ));
        assert_eq!(
            db.query_one("SELECT status FROM tasks WHERE id=$1", &[&pending])
                .await
                .unwrap()
                .get::<_, String>(0),
            "queued"
        );
        db.batch_execute("ALTER TABLE events DROP CONSTRAINT trust_fence_rollback")
            .await
            .unwrap();
        for (id, expected) in [(pending, 0i64), (expired, 2i64)] {
            assert!(
                claim_task_capable(db, agent(), false, false, true, false, &policy)
                    .await
                    .unwrap()
                    .is_none()
            );
            let r = db
                .query_one(
                    "SELECT status,attempt,detail,lease_until FROM tasks WHERE id=$1",
                    &[&id],
                )
                .await
                .unwrap();
            assert_eq!(r.get::<_, String>(0), "failed");
            assert_eq!(r.get::<_, i64>(1), expected);
            assert_eq!(r.get::<_, String>(2), MODULE_TRUST_DENIED);
            assert_eq!(r.get::<_, Option<i64>>(3), None);
            let event = db
                .query_one(
                    "SELECT actor,event FROM events WHERE group_id='fence-lab' AND object=$1",
                    &[&id.to_string()],
                )
                .await
                .unwrap();
            assert_eq!(event.get::<_, String>(0), MODULE_TRUST_ACTOR);
            assert_eq!(event.get::<_, String>(1), MODULE_TRUST_EVENT);
        }
        let assignment = claim_task_capable(db, agent(), false, false, true, false, &policy)
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(assignment.action, Action::Inventory {}));
        println!("PASS: PG18 module trust fence, queued and expired, atomic audit rollback, next ordinary assignment");
    }
}
