//! SQLite agent claim/report transactions and heartbeat persistence.
//! Policy decisions live in the task domain; this adapter owns transactions.
use super::{
    agent_key_active, write_event, ClaimCapabilities, ModuleClaimPolicy, TaskAgent, TaskError,
    ARTIFACT_RETRY_LEASE_EVENT, IDLE_HEARTBEAT_SECONDS, MODULE_TRUST_ACTOR, MODULE_TRUST_DENIED,
    MODULE_TRUST_EVENT,
};
use crate::contract::{Action, Assignment, Report};
use crate::tasks::claim::{prepare_claim, ClaimBlock};
use crate::tasks::report::{decide, Decision, ReportSnapshot};
use rusqlite::{params, Connection, OptionalExtension, Result, TransactionBehavior};

// The existing (device_id,status,id) index can return the first task for
// each exact status without sorting every active task. Merge at most two
// heads by ID; keep group checks in both branches and never skip a live lease.
const CLAIM_HEAD_SQL: &str = "WITH queued AS (
    SELECT tasks.id, attempt, lease_until
    FROM tasks JOIN batches ON batches.id = tasks.batch_id
    WHERE tasks.device_id = ?1 AND batches.group_id = ?2
      AND tasks.status = 'queued' ORDER BY tasks.id LIMIT 1
), leased AS (
    SELECT tasks.id, attempt, lease_until
    FROM tasks JOIN batches ON batches.id = tasks.batch_id
    WHERE tasks.device_id = ?1 AND batches.group_id = ?2
      AND tasks.status = 'leased' ORDER BY tasks.id LIMIT 1
)
SELECT id, attempt, lease_until FROM (
    SELECT * FROM queued UNION ALL SELECT * FROM leased
) ORDER BY id LIMIT 1";

impl TaskAgent<'_> {
    fn require_active(&self, db: &Connection) -> Result<(), TaskError> {
        // Recheck inside the same write transaction as the agent operation.
        if !agent_key_active(db, self.credential, self.device, self.group)? {
            return Err(TaskError::InactiveKey);
        }
        Ok(())
    }
}

fn persist_heartbeat(db: &Connection, agent: &TaskAgent<'_>, now: i64, force: bool) -> Result<()> {
    db.prepare_cached(
        "UPDATE devices SET last_seen_at=?1 WHERE id=?2 AND group_id=?3
         AND (?4 OR last_seen_at IS NULL OR last_seen_at<=?5 OR last_seen_at>?1)",
    )?
    .execute(params![
        now,
        agent.device,
        agent.group,
        force,
        now.saturating_sub(IDLE_HEARTBEAT_SECONDS)
    ])?;
    Ok(())
}

fn finish_idle_claim(
    tx: rusqlite::Transaction<'_>,
    agent: &TaskAgent<'_>,
    now: i64,
) -> std::result::Result<Option<Assignment>, TaskError> {
    persist_heartbeat(&tx, agent, now, false)?;
    tx.commit()?;
    Ok(None)
}

pub(in crate::api) fn claim_task_verified(
    db: &mut Connection,
    agent: TaskAgent<'_>,
    capabilities: ClaimCapabilities,
    policy: &ModuleClaimPolicy<'_>,
) -> Result<Option<Assignment>, TaskError> {
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    agent.require_active(&tx)?;
    let now: i64 = tx
        .prepare_cached("SELECT unixepoch()")?
        .query_row([], |row| row.get(0))?;
    let next = tx
        .prepare_cached(CLAIM_HEAD_SQL)?
        .query_row(params![agent.device, agent.group], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, Option<i64>>(2)?,
            ))
        })
        .optional()?;
    let Some((id, previous_attempt, previous_lease)) = next else {
        return finish_idle_claim(tx, &agent, now);
    };
    if previous_lease.is_some_and(|until| until > now) {
        return finish_idle_claim(tx, &agent, now);
    }

    // An expired issued task on a stopped rollout is uncertain, not retriable.
    // Retain it at the front of this device queue until explicit recovery.
    if previous_attempt > 0 && tx.query_row("PRAGMA user_version",[],|r|r.get::<_,i64>(0))? >= 3
        && tx.query_row("SELECT EXISTS(SELECT 1 FROM rollout_stages s JOIN rollout_plans p ON p.id=s.rollout_id JOIN tasks t ON t.batch_id=s.batch_id WHERE t.id=?1 AND p.phase='stopped')",[id],|r|r.get::<_,bool>(0))? {
        return finish_idle_claim(tx, &agent, now);
    }
    // Avoid copying large signed task payloads on every idle poll. Only the
    // selected, eligible head is materialized, in the same write transaction
    // and with the same group/device scope.
    let payload: String = tx
        .prepare_cached(
            "SELECT b.action FROM tasks t JOIN batches b ON b.id=t.batch_id
         WHERE t.id=?1 AND t.device_id=?2 AND b.group_id=?3",
        )?
        .query_row(params![id, agent.device, agent.group], |row| row.get(0))?;
    let action: Action = serde_json::from_str(&payload)?;
    let prepared = match prepare_claim(
        id,
        previous_attempt,
        now,
        agent.device,
        action,
        capabilities,
        policy,
    ) {
        Ok(prepared) => prepared,
        Err(ClaimBlock::Idle) => return finish_idle_claim(tx, &agent, now),
        Err(ClaimBlock::TrustDenied) => {
            // Do not allocate a lease or disclose the signed action. An expired
            // previous attempt remains in the audit and is never reissued here.
            tx.execute(
                "UPDATE tasks SET status='failed', detail=?1, lease_until=NULL WHERE id=?2",
                params![MODULE_TRUST_DENIED, id],
            )?;
            write_event(
                &tx,
                agent.group,
                MODULE_TRUST_ACTOR,
                MODULE_TRUST_EVENT,
                &id.to_string(),
                Some(previous_attempt),
            )?;
            persist_heartbeat(&tx, &agent, now, true)?;
            tx.commit()?;
            return Ok(None);
        }
        Err(ClaimBlock::MissingSnapshotTarget) => return Err(TaskError::MissingSnapshotTarget),
        Err(ClaimBlock::AttemptOverflow) => return Err(TaskError::AttemptOverflow),
    };
    let assignment = prepared.assignment;
    let attempt = assignment.attempt;
    let lease_until = assignment.lease_until;
    persist_heartbeat(&tx, &agent, now, true)?;
    tx.prepare_cached(
        "UPDATE tasks SET status = 'leased', attempt = ?1, lease_until = ?2 WHERE id = ?3",
    )?
    .execute(params![attempt, lease_until, id])?;
    write_event(
        &tx,
        agent.group,
        agent.audit_actor,
        "task.leased",
        &id.to_string(),
        Some(attempt),
    )?;
    if prepared.artifact_retry_audit {
        write_event(
            &tx,
            agent.group,
            agent.audit_actor,
            ARTIFACT_RETRY_LEASE_EVENT,
            &id.to_string(),
            Some(attempt),
        )?;
    }
    tx.commit()?;
    Ok(Some(assignment))
}

pub(in crate::api) fn report_task(
    db: &mut Connection,
    agent: TaskAgent<'_>,
    id: i64,
    input: Report,
    secure_transport: bool,
) -> Result<(), TaskError> {
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    agent.require_active(&tx)?;
    let row = tx.prepare_cached(
        "SELECT t.status,t.attempt,t.detail,t.lease_until > unixepoch(),b.action FROM tasks t JOIN batches b ON b.id=t.batch_id WHERE t.id=?1 AND t.device_id=?2 AND b.group_id=?3",
    )?.query_row(
        params![id, agent.device, agent.group],
        |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?, row.get::<_, Option<String>>(2)?, row.get::<_, Option<bool>>(3)?,row.get::<_,String>(4)?)),
    ).optional()?.ok_or(TaskError::Missing)?;
    let (status, attempt, detail, lease_live, payload) = row;
    let kind = match decide(
        ReportSnapshot {
            status: &status,
            attempt,
            detail: detail.as_deref(),
            lease_live: lease_live == Some(true),
            payload: &payload,
        },
        &input,
        secure_transport,
    )? {
        Decision::Replay => return Ok(()),
        Decision::Commit { audit_event } => audit_event,
    };
    let outcome = input.outcome.as_str();
    tx.prepare_cached(
        "UPDATE tasks SET status = ?1, detail = ?2, lease_until = NULL WHERE id = ?3",
    )?
    .execute(params![outcome, input.detail, id])?;
    tx.prepare_cached(
        "UPDATE devices SET last_seen_at = unixepoch() WHERE id = ?1 AND group_id = ?2",
    )?
    .execute(params![agent.device, agent.group])?;
    write_event(
        &tx,
        agent.group,
        agent.audit_actor,
        kind,
        &id.to_string(),
        Some(attempt),
    )?;
    tx.commit()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    use rusqlite::{types::Value, StatementStatus};

    const BASELINE_CLAIM_HEAD: &str = "SELECT tasks.id, attempt, lease_until, action
         FROM tasks JOIN batches ON batches.id = tasks.batch_id
         WHERE tasks.device_id = ?1 AND batches.group_id = ?2
           AND tasks.status IN ('queued', 'leased') ORDER BY tasks.id LIMIT 1";

    fn claim_head(
        db: &Connection,
        sql: &str,
        device: &str,
        group: &str,
    ) -> (Option<Vec<Value>>, i32) {
        let mut statement = db.prepare(sql).unwrap();
        let columns = statement.column_count();
        let row = statement
            .query_row(params![device, group], |row| {
                (0..columns)
                    .map(|i| row.get(i))
                    .collect::<rusqlite::Result<Vec<Value>>>()
            })
            .optional()
            .unwrap();
        (row, statement.get_status(StatementStatus::VmStep))
    }

    #[test]
    fn recovery_optimization_fifo_head_only_projects_lease_metadata() {
        let db = scoped_fixture();
        db.execute_batch(
            "INSERT INTO batches(actor,request_key,group_id,action)
             VALUES ('fixture','large','lab',hex(zeroblob(16384)));
             INSERT INTO tasks(batch_id,device_id,status,attempt,lease_until)
             VALUES (1,'pc','leased',1,9999999999);",
        )
        .unwrap();
        let mut stmt = db.prepare(CLAIM_HEAD_SQL).unwrap();
        assert_eq!(
            stmt.column_count(),
            3,
            "idle FIFO head must not materialize the action payload"
        );
        let (id, attempt, expires): (i64, i64, Option<i64>) = stmt
            .query_row(params!["pc", "lab"], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?))
            })
            .unwrap();
        assert_eq!((id, attempt, expires), (1, 1, Some(9999999999)));
    }

    #[test]
    fn claim_head_uses_two_indexed_status_heads_without_changing_fifo_scope() {
        let db = scoped_fixture();
        db.execute_batch(
            r#"INSERT INTO devices(id,group_id) VALUES ('leased-first','lab'),('terminal','lab');
               WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<20000)
               INSERT INTO batches(actor,request_key,group_id,action)
               SELECT 'fixture',printf('job-%d',i),'lab','{"type":"inventory"}' FROM n;
               INSERT INTO tasks(batch_id,device_id,status,attempt,lease_until)
               SELECT id,'pc',CASE WHEN id%2=0 THEN 'leased' ELSE 'queued' END,
               CASE WHEN id%2=0 THEN 1 ELSE 0 END,CASE WHEN id%2=0 THEN 1 ELSE NULL END FROM batches;
               INSERT INTO tasks(batch_id,device_id,status,attempt,lease_until)
               VALUES (1,'leased-first','leased',2,9999999999),(2,'leased-first','queued',0,NULL),
                      (1,'terminal','applied',1,NULL),(2,'terminal','failed',1,NULL);
               INSERT INTO batches(actor,request_key,group_id,action)
               VALUES ('fixture','foreign','other','{"type":"inventory"}');
               INSERT INTO tasks(batch_id,device_id,status) VALUES (20001,'peer','queued');
               PRAGMA query_only=ON;"#,
        ).unwrap();
        // Includes live/expired leases, terminal-only and missing devices,
        // foreign groups and empty matches. No filtering by lease deadline
        // belongs in the query: the oldest live lease must block later work.
        for device in ["pc", "leased-first", "terminal", "peer", "missing"] {
            for group in ["lab", "other", "missing"] {
                assert_eq!(
                    claim_head(&db, CLAIM_HEAD_SQL, device, group).0,
                    claim_head(&db, BASELINE_CLAIM_HEAD, device, group)
                        .0
                        .map(|mut row| {
                            row.truncate(3);
                            row
                        }),
                    "{device}/{group}"
                );
            }
        }
        let old = claim_head(&db, BASELINE_CLAIM_HEAD, "pc", "lab");
        let new = claim_head(&db, CLAIM_HEAD_SQL, "pc", "lab");
        eprintln!(
            "SQLite {} active backlog VM steps {} -> {}",
            rusqlite::version(),
            old.1,
            new.1
        );
        assert_eq!(new.0.unwrap()[0], Value::Integer(1));
        assert!(
            new.1 < old.1 / 20,
            "FIFO selection must avoid scanning the active backlog: {} -> {}",
            old.1,
            new.1
        );
    }

    fn scoped_fixture() -> Connection {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(crate::db::SQLITE_SCHEMA).unwrap();
        db.execute_batch(
            "INSERT INTO groups VALUES ('lab'),('other');
             INSERT INTO devices(id,group_id) VALUES ('pc','lab'),('peer','other');
             INSERT INTO identities(digest,id,role,group_id)
             VALUES (x'01','pc','agent','lab'),(x'02','peer','agent','other');",
        )
        .unwrap();
        db
    }

    fn scoped_agent<'a>(device: &'a str, group: &'a str, credential: &'a [u8]) -> TaskAgent<'a> {
        TaskAgent {
            device,
            group,
            credential,
            audit_actor: "agent/pc",
        }
    }

    #[test]
    fn sqlite_agent_claim_and_report_require_exact_transaction_identity() {
        let mut db = scoped_fixture();
        db.execute_batch(
            r#"INSERT INTO batches(actor,request_key,group_id,action)
               VALUES ('admin','job','lab','{"type":"inventory"}');
               INSERT INTO tasks(batch_id,device_id) VALUES(1,'pc');"#,
        )
        .unwrap();
        let policy = ModuleClaimPolicy::new(None);
        for mismatched in [
            scoped_agent("pc", "lab", &[2]),
            scoped_agent("pc", "other", &[1]),
            scoped_agent("peer", "lab", &[1]),
        ] {
            assert!(matches!(
                claim_task_verified(&mut db, mismatched, ClaimCapabilities::default(), &policy),
                Err(TaskError::InactiveKey)
            ));
        }
        assert!(db
            .query_row(
                "SELECT last_seen_at IS NULL FROM devices WHERE id='pc'",
                [],
                |r| r.get::<_, bool>(0)
            )
            .unwrap());
        assert_eq!(
            db.query_row("SELECT count(*) FROM events", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            0
        );
        let correct = scoped_agent("pc", "lab", &[1]);
        let assignment =
            claim_task_verified(&mut db, correct, ClaimCapabilities::default(), &policy)
                .unwrap()
                .unwrap();
        let report = || Report {
            attempt: assignment.attempt,
            outcome: crate::contract::Outcome::Applied,
            detail: "{}".into(),
        };
        assert!(matches!(
            report_task(
                &mut db,
                scoped_agent("pc", "lab", &[2]),
                assignment.id,
                report(),
                true
            ),
            Err(TaskError::InactiveKey)
        ));
        assert_eq!(
            db.query_row(
                "SELECT status FROM tasks WHERE id=?1",
                [assignment.id],
                |r| r.get::<_, String>(0)
            )
            .unwrap(),
            "leased"
        );
        report_task(
            &mut db,
            scoped_agent("pc", "lab", &[1]),
            assignment.id,
            report(),
            true,
        )
        .unwrap();
        assert_eq!(
            db.query_row("SELECT count(*) FROM events", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            2
        );
    }

    #[test]
    fn sqlite_agent_never_claims_mismatched_batch_group() {
        let mut db = scoped_fixture();
        // The API cannot create this mismatched relation, but the storage
        // schema allows it. A damaged/imported row must not be disclosed.
        db.execute_batch(
            r#"INSERT INTO batches(actor,request_key,group_id,action)
               VALUES ('admin','wrong','other','{"type":"inventory"}'),
                      ('admin','right','lab','{"type":"inventory"}');
               INSERT INTO tasks(batch_id,device_id) VALUES(1,'pc'),(2,'pc');"#,
        )
        .unwrap();
        let policy = ModuleClaimPolicy::new(None);
        let assignment = claim_task_verified(
            &mut db,
            scoped_agent("pc", "lab", &[1]),
            ClaimCapabilities::default(),
            &policy,
        )
        .unwrap()
        .unwrap();
        assert_eq!(assignment.id, 2, "wrong-group batch must not be leased");
        assert_eq!(
            db.query_row("SELECT status FROM tasks WHERE id=1", [], |r| r
                .get::<_, String>(0))
                .unwrap(),
            "queued"
        );
        assert_eq!(
            db.query_row(
                "SELECT group_id FROM events WHERE event='task.leased'",
                [],
                |r| r.get::<_, String>(0)
            )
            .unwrap(),
            "lab"
        );
    }

    #[test]
    fn idle_heartbeat_coalesces_but_assignment_and_report_persist_exact_time() {
        let mut db = Connection::open_in_memory().unwrap();
        db.execute_batch(crate::db::SQLITE_SCHEMA).unwrap();
        db.execute_batch(
            "INSERT INTO groups VALUES ('heartbeat');
             INSERT INTO devices(id,group_id) VALUES ('pc','heartbeat');
             INSERT INTO identities(digest,id,role,group_id) VALUES (x'01','pc','agent','heartbeat');
             CREATE TEMP TABLE heartbeat_writes(device TEXT);
             CREATE TEMP TRIGGER count_heartbeat AFTER UPDATE OF last_seen_at ON main.devices
             BEGIN INSERT INTO heartbeat_writes VALUES(NEW.id); END;",
        ).unwrap();
        let agent = || TaskAgent {
            device: "pc",
            group: "heartbeat",
            credential: &[1],
            audit_actor: "agent/pc",
        };
        let policy = ModuleClaimPolicy::new(None);
        let count = |db: &Connection| {
            db.query_row("SELECT count(*) FROM heartbeat_writes", [], |row| {
                row.get::<_, i64>(0)
            })
            .unwrap()
        };
        let claim = |db: &mut Connection| {
            claim_task_verified(db, agent(), ClaimCapabilities::default(), &policy)
        };
        assert!(claim(&mut db).unwrap().is_none());
        assert_eq!(count(&db), 1);
        assert!(claim(&mut db).unwrap().is_none());
        assert_eq!(count(&db), 1, "idle poll wrote a second recent heartbeat");

        for time in ["unixepoch()-11", "unixepoch()+60"] {
            db.execute_batch(&format!(
                "UPDATE devices SET last_seen_at={time} WHERE id='pc';
                 DELETE FROM heartbeat_writes;"
            ))
            .unwrap();
            assert!(claim(&mut db).unwrap().is_none());
            assert_eq!(count(&db), 1);
            assert!(db.query_row("SELECT last_seen_at BETWEEN unixepoch()-5 AND unixepoch() FROM devices WHERE id='pc'", [], |r| r.get::<_, bool>(0)).unwrap());
        }

        db.execute_batch(
            r#"INSERT INTO batches(actor,request_key,group_id,action)
               VALUES ('admin','job','heartbeat','{"type":"inventory"}');
               INSERT INTO tasks(batch_id,device_id) VALUES(1,'pc');
               DELETE FROM heartbeat_writes;"#,
        )
        .unwrap();
        let assignment = claim(&mut db).unwrap().unwrap();
        assert_eq!(count(&db), 1);
        let seen: i64 = db
            .query_row("SELECT last_seen_at FROM devices WHERE id='pc'", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(assignment.lease_until - seen, 30);
        let report = || Report {
            attempt: assignment.attempt,
            outcome: crate::contract::Outcome::Applied,
            detail: "{}".into(),
        };
        report_task(&mut db, agent(), assignment.id, report(), true).unwrap();
        assert_eq!(count(&db), 2);
        report_task(&mut db, agent(), assignment.id, report(), true).unwrap();
        assert_eq!(count(&db), 2, "identical report replay wrote heartbeat");
        assert!(claim(&mut db).unwrap().is_none());
        assert_eq!(count(&db), 2);
        db.execute("INSERT INTO revoked_agent_keys(digest) VALUES(x'01')", [])
            .unwrap();
        assert!(matches!(claim(&mut db), Err(TaskError::InactiveKey)));
        assert_eq!(count(&db), 2);
    }

    #[test]
    fn repeated_idle_claim_reuses_bounded_statements_without_reusing_authorization() {
        let mut db = Connection::open_in_memory().unwrap();
        db.execute_batch(crate::db::SQLITE_SCHEMA).unwrap();
        db.execute("INSERT INTO groups VALUES ('cache-lab')", [])
            .unwrap();
        let devices: Vec<_> = (1..=16u8).map(|i| (format!("pc{i:02}"), [i])).collect();
        for (device, digest) in &devices {
            db.execute(
                "INSERT INTO devices(id,group_id) VALUES (?1,'cache-lab')",
                [device],
            )
            .unwrap();
            db.execute("INSERT INTO identities(digest,id,role,group_id) VALUES (?1,?2,'agent','cache-lab')", params![digest, device]).unwrap();
        }
        let policy = ModuleClaimPolicy::new(None);
        let claim = |db: &mut Connection, device: &str, digest: &[u8]| {
            claim_task_verified(
                db,
                TaskAgent {
                    device,
                    group: "cache-lab",
                    credential: digest,
                    audit_actor: "agent/test",
                },
                ClaimCapabilities::default(),
                &policy,
            )
        };
        let bench = std::env::var_os("STRATUM_BENCH_IDLE_CLAIM").is_some();
        let rounds = if bench { 500 } else { 2 };
        let start = std::time::Instant::now();
        for _ in 0..rounds {
            for (device, digest) in &devices {
                assert!(claim(&mut db, device, digest).unwrap().is_none());
            }
        }
        if bench {
            eprintln!(
                "SQLite {} idle claims {} elapsed_ms={:.3}",
                rusqlite::version(),
                rounds * devices.len(),
                start.elapsed().as_secs_f64() * 1000.0
            );
        }
        let count = live_statements(&db);
        assert!(
            (4..=16).contains(&count),
            "expected bounded hot statements, got {count}"
        );
        db.execute(
            "INSERT INTO revoked_agent_keys(digest) VALUES (?1)",
            [&devices[0].1],
        )
        .unwrap();
        assert!(matches!(
            claim(&mut db, &devices[0].0, &devices[0].1),
            Err(TaskError::InactiveKey)
        ));
        assert!(matches!(
            claim(&mut db, &devices[1].0, &devices[0].1),
            Err(TaskError::InactiveKey)
        ));
        assert!(claim(&mut db, &devices[1].0, &devices[1].1)
            .unwrap()
            .is_none());
    }

    // Prepared statements are SQLite VM programs, not cached rows or trust.
    // SQLite's own iterator counts only currently live statements.
    fn live_statements(db: &Connection) -> usize {
        let mut count = 0;
        unsafe {
            let handle = db.handle();
            let mut statement = std::ptr::null_mut();
            loop {
                statement = rusqlite::ffi::sqlite3_next_stmt(handle, statement);
                if statement.is_null() {
                    break;
                }
                count += 1;
            }
        }
        count
    }

    #[test]
    fn complete_agent_cycle_reuses_sql_and_preserves_receipts() {
        let mut db = Connection::open_in_memory().unwrap();
        db.execute_batch(crate::db::SQLITE_SCHEMA).unwrap();
        db.execute("INSERT INTO groups VALUES ('cycle')", [])
            .unwrap();
        let devices: Vec<_> = (1..=16u8).map(|i| (format!("pc{i:02}"), [i])).collect();
        for (device, digest) in &devices {
            db.execute(
                "INSERT INTO devices(id,group_id) VALUES (?1,'cycle')",
                [device],
            )
            .unwrap();
            db.execute(
                "INSERT INTO identities(digest,id,role,group_id) VALUES (?1,?2,'agent','cycle')",
                params![digest, device],
            )
            .unwrap();
        }
        let bench = std::env::var_os("STRATUM_BENCH_AGENT_CYCLE").is_some();
        let rounds = if bench { 100 } else { 2 };
        for n in 0..rounds {
            db.execute("INSERT INTO batches(actor,request_key,group_id,action) VALUES ('admin',?1,'cycle','{\"type\":\"inventory\"}')", [format!("cycle-{n}")]).unwrap();
            let batch_id = db.last_insert_rowid();
            for (device, _) in &devices {
                db.execute(
                    "INSERT INTO tasks(batch_id,device_id) VALUES (?1,?2)",
                    params![batch_id, device],
                )
                .unwrap();
            }
        }
        let policy = ModuleClaimPolicy::new(None);
        let start = std::time::Instant::now();
        for _ in 0..rounds {
            for (device, digest) in &devices {
                let agent = || TaskAgent {
                    device,
                    group: "cycle",
                    credential: digest,
                    audit_actor: "agent/test",
                };
                for_report_identity(&db, device, digest);
                let assignment =
                    claim_task_verified(&mut db, agent(), ClaimCapabilities::default(), &policy)
                        .unwrap()
                        .unwrap();
                for_report_identity(&db, device, digest);
                let report = || Report {
                    attempt: assignment.attempt,
                    outcome: crate::contract::Outcome::Applied,
                    detail: "{}".into(),
                };
                report_task(&mut db, agent(), assignment.id, report(), true).unwrap();
                report_task(&mut db, agent(), assignment.id, report(), true).unwrap();
            }
        }
        let tasks = rounds * devices.len();
        if bench {
            eprintln!(
                "SQLite {} complete cycles {} elapsed_ms={:.3}",
                rusqlite::version(),
                tasks,
                start.elapsed().as_secs_f64() * 1000.0
            );
        }
        let applied: i64 = db.query_row("SELECT count(*) FROM tasks WHERE status='applied' AND attempt=1 AND lease_until IS NULL", [], |r| r.get(0)).unwrap();
        let events: i64 = db
            .query_row("SELECT count(*) FROM events", [], |r| r.get(0))
            .unwrap();
        assert_eq!(applied, tasks as i64);
        assert_eq!(
            events,
            (2 * tasks) as i64,
            "replaying reports must not duplicate audit events"
        );
        let count = live_statements(&db);
        assert!(
            (10..=16).contains(&count),
            "expected bounded complete-cycle statements, got {count}"
        );
        db.execute(
            "INSERT INTO revoked_agent_keys(digest) VALUES (?1)",
            [&devices[0].1],
        )
        .unwrap();
        assert!(super::super::active_identity(&db, &devices[0].1)
            .unwrap()
            .is_none());
        for_report_identity(&db, &devices[1].0, &devices[1].1);
    }

    fn for_report_identity(db: &Connection, device: &str, digest: &[u8]) {
        let identity = super::super::active_identity(db, digest).unwrap().unwrap();
        assert_eq!(
            (
                identity.id.as_str(),
                identity.role.as_str(),
                identity.group.as_str()
            ),
            (device, "agent", "cycle")
        );
    }
}
