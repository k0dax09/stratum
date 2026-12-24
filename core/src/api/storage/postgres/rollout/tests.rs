//! Existing gated PostgreSQL rollout integration fixture.
use super::*;
use crate::api::{rollout_plan::StageSubmit, storage::DispatchResult};
use serde_json::json;

async fn submit_test(db: &mut Client, id: &str) -> Result<(bool, DispatchResult), ApiError> {
    match submit_stage(db, id, "test").await? {
        StageSubmit::Ready(created, receipt) => Ok((created, receipt)),
        _ => panic!("test cannot await predecessors"),
    }
}
pub(in crate::api) async fn verify(db: &mut Client) {
    assert!(matches!(
        get_rollout(db, "missing").await,
        Err(ApiError(axum::http::StatusCode::SERVICE_UNAVAILABLE, _))
    ));
    assert!(matches!(
        list_rollouts(db, None).await,
        Err(ApiError(axum::http::StatusCode::SERVICE_UNAVAILABLE, _))
    ));
    let tx = db.transaction().await.unwrap();
    tx.batch_execute(include_str!(
        "../../../../../deploy/postgres/0002_rollout_body.sql"
    ))
    .await
    .unwrap();
    tx.commit().await.unwrap();
    db.batch_execute("INSERT INTO groups VALUES ('reg-test'),('reg-pilot'),('reg-prod');
          INSERT INTO devices(id,group_id) VALUES ('reg-a','reg-test'),('reg-b','reg-pilot'),('reg-c','reg-prod');
          INSERT INTO group_packages VALUES ('reg-test','fixture'),('reg-pilot','fixture'),('reg-prod','fixture');").await.unwrap();
    let plan=serde_json::from_value::<RolloutPlan>(json!({
            "name":"fixture","from_version":"1.0-alt1","version":"2.0-alt1",
            "test":{"group":"reg-test","targets":[{"device_id":"reg-a","snapshot_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}]},
            "pilot":{"group":"reg-pilot","targets":[{"device_id":"reg-b","snapshot_id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}]},
            "production":{"group":"reg-prod","targets":[{"device_id":"reg-c","snapshot_id":"cccccccccccccccccccccccccccccccc"}]}
        })).unwrap().canonical().unwrap();
    let mut wrong = plan.clone();
    wrong.test.targets[0].device_id = "missing".into();
    assert!(matches!(
        create_rollout(db, "one", &wrong).await,
        Err(ApiError(axum::http::StatusCode::CONFLICT, _))
    ));
    db.batch_execute(
        "ALTER TABLE events ADD CONSTRAINT deny_rollout_audit CHECK(event <> 'rollout.created')",
    )
    .await
    .unwrap();
    assert!(create_rollout(db, "one", &plan).await.is_err());
    assert!(db
        .query_opt("SELECT id FROM rollout_plans WHERE id='one'", &[])
        .await
        .unwrap()
        .is_none());
    db.batch_execute("ALTER TABLE events DROP CONSTRAINT deny_rollout_audit")
        .await
        .unwrap();
    let (created, view) = create_rollout(db, "one", &plan).await.unwrap();
    assert!(created);
    assert_eq!(view.phase, "open");
    assert!(!create_rollout(db, "one", &plan).await.unwrap().0);
    let mut changed = plan.clone();
    changed.version = "3.0-alt1".into();
    assert!(matches!(
        create_rollout(db, "one", &changed).await,
        Err(ApiError(axum::http::StatusCode::CONFLICT, _))
    ));
    db.batch_execute(
        "ALTER TABLE events ADD CONSTRAINT deny_rollout_stop CHECK(event <> 'rollout.stopped')",
    )
    .await
    .unwrap();
    assert!(stop_rollout(db, "one", "test").await.is_err());
    assert_eq!(get_rollout(db, "one").await.unwrap().phase, "open");
    db.batch_execute("ALTER TABLE events DROP CONSTRAINT deny_rollout_stop")
        .await
        .unwrap();
    let stopped = stop_rollout(db, "one", "test").await.unwrap();
    assert_eq!(stopped.phase, "stopped");
    assert_eq!(
        stop_rollout(db, "one", "new")
            .await
            .unwrap()
            .reason
            .as_deref(),
        Some("test")
    );
    assert_eq!(db.query_one("SELECT count(*) FROM tasks t JOIN batches b ON t.batch_id=b.id WHERE b.group_id LIKE 'reg-%'",&[]).await.unwrap().get::<_,i64>(0),0);
    assert_eq!(db.query_one("SELECT count(*) FROM events WHERE event IN ('rollout.created','rollout.stopped') AND object='one'",&[]).await.unwrap().get::<_,i64>(0),6);
    println!("PASS: PG18 rollout registry opt-in, immutable plan, atomic audit rollback, persistent stop, no tasks");
    db.batch_execute("INSERT INTO rollout_plans(id,plan,created_at) SELECT 'page-'||lpad(n::text,2,'0'),plan,10 FROM generate_series(0,52) n,rollout_plans WHERE id='one'").await.unwrap();
    let page = list_rollouts(db, None).await.unwrap();
    assert_eq!(page.items.len(), 50);
    assert_eq!(page.items[0].id, "one");
    assert_eq!(page.items[0].phase, "stopped");
    assert_eq!(page.items[49].id, "page-48");
    let next = page.next.unwrap();
    assert_eq!(next.before_at, 10);
    assert_eq!(next.before_id, "page-48");
    let second = list_rollouts(db, Some(&next)).await.unwrap();
    assert_eq!(
        second
            .items
            .iter()
            .map(|item| item.id.as_str())
            .collect::<Vec<_>>(),
        ["page-49", "page-50", "page-51", "page-52"]
    );
    assert!(second.next.is_none());
    db.batch_execute("DELETE FROM rollout_plans WHERE id LIKE 'page-%'")
        .await
        .unwrap();
    println!("PASS: PG18 bounded rollout list and stable two-part cursor no writes");

    assert!(matches!(
        get_stage(db, "one", "test").await,
        Err(ApiError(axum::http::StatusCode::SERVICE_UNAVAILABLE, _))
    ));
    db.batch_execute(include_str!(
        "../../../../../deploy/postgres/0003_rollout_stages_body.sql"
    ))
    .await
    .unwrap();
    db.batch_execute(
        "INSERT INTO devices(id,group_id) VALUES ('reg-d','reg-test'),('reg-e','reg-test');
            INSERT INTO identities(digest,id,role,group_id) VALUES
            (decode(repeat('44',32),'hex'),'reg-a','agent','reg-test'),
            (decode('45','hex'),'reg-d','agent','reg-test'),
            (decode('46','hex'),'reg-e','agent','reg-test');",
    )
    .await
    .unwrap();
    let mut stage_plan = plan.clone();
    stage_plan.test.targets.extend([
        crate::contract::SnapshotTarget {
            device_id: "reg-d".into(),
            snapshot_id: "dddddddddddddddddddddddddddddddd".into(),
        },
        crate::contract::SnapshotTarget {
            device_id: "reg-e".into(),
            snapshot_id: "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee".into(),
        },
    ]);
    let stage_plan = stage_plan.canonical().unwrap();
    assert!(create_rollout(db, "stage", &stage_plan).await.unwrap().0);
    assert!(matches!(
        submit_test(db, "one").await,
        Err(ApiError(axum::http::StatusCode::CONFLICT, _))
    ));
    assert!(matches!(
        submit_test(db, "stage").await,
        Err(ApiError(axum::http::StatusCode::CONFLICT, _))
    ));
    let agent_a = || TaskAgent {
        device: "reg-a",
        group: "reg-test",
        credential: &[0x44; 32],
        audit_actor: "agent/reg-a",
    };
    let agent_d = || TaskAgent {
        device: "reg-d",
        group: "reg-test",
        credential: &[0x45],
        audit_actor: "agent/reg-d",
    };
    let agent_e = || TaskAgent {
        device: "reg-e",
        group: "reg-test",
        credential: &[0x46],
        audit_actor: "agent/reg-e",
    };
    for agent in [agent_a(), agent_d(), agent_e()] {
        assert!(claim_task(db, agent).await.unwrap().is_none());
    }
    db.batch_execute(
        "ALTER TABLE rollout_stages ADD CONSTRAINT reject_stage_link CHECK(stage <> 'test')",
    )
    .await
    .unwrap();
    assert!(submit_test(db, "stage").await.is_err());
    assert_eq!(db.query_one("SELECT count(*) FROM tasks t JOIN batches b ON t.batch_id=b.id WHERE b.group_id='reg-test'",&[]).await.unwrap().get::<_,i64>(0),0);
    db.batch_execute("ALTER TABLE rollout_stages DROP CONSTRAINT reject_stage_link")
        .await
        .unwrap();
    let (created, receipt) = submit_test(db, "stage").await.unwrap();
    assert!(created);
    assert_eq!(receipt.task_ids.len(), 3);
    let (created_again, same_receipt) = submit_test(db, "stage").await.unwrap();
    assert!(!created_again);
    assert_eq!(same_receipt, receipt);
    assert_eq!(get_stage(db, "stage", "test").await.unwrap(), receipt);
    let a = claim_task(db, agent_a()).await.unwrap().unwrap();
    let d = claim_task(db, agent_d()).await.unwrap().unwrap();
    assert_eq!(a.id, receipt.task_ids[0]);
    assert_eq!(d.id, receipt.task_ids[1]);
    let stopped = stop_rollout(db, "stage", "freeze").await.unwrap();
    assert_eq!(stopped.phase, "stopped");
    assert!(claim_task(db, agent_e()).await.unwrap().is_none());
    assert!(matches!(
        submit_test(db, "stage").await,
        Err(ApiError(axum::http::StatusCode::CONFLICT, _))
    ));
    report_task(
        db,
        agent_d(),
        d.id,
        crate::contract::Report {
            attempt: d.attempt,
            outcome: crate::contract::Outcome::Applied,
            detail: "fixture report".into(),
        },
    )
    .await
    .unwrap();
    db.execute("UPDATE tasks SET lease_until=1 WHERE id=$1", &[&a.id])
        .await
        .unwrap();
    assert!(claim_task(db, agent_a()).await.unwrap().is_none());
    assert_eq!(
        db.query_one("SELECT status FROM tasks WHERE id=$1", &[&a.id])
            .await
            .unwrap()
            .get::<_, String>(0),
        "leased"
    );
    assert_eq!(
        db.query_one("SELECT status FROM tasks WHERE id=$1", &[&d.id])
            .await
            .unwrap()
            .get::<_, String>(0),
        "applied"
    );
    assert_eq!(
        db.query_one(
            "SELECT status FROM tasks WHERE id=$1",
            &[&receipt.task_ids[2]]
        )
        .await
        .unwrap()
        .get::<_, String>(0),
        "failed"
    );
    let recovery = recovery_view(db, "stage").await.unwrap();
    assert_eq!(recovery.phase, "stopped");
    assert_eq!(recovery.tasks.len(), 3);
    assert_eq!(recovery.tasks[0].disposition, "uncertain_fenced");
    assert_eq!(
        recovery.tasks[0].snapshot_id,
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    );
    assert_eq!(recovery.tasks[1].disposition, "reported_applied");
    assert_eq!(recovery.tasks[2].disposition, "not_issued");
    println!("PASS: PG18 stage atomic link, stopped plan fences queued/expired claims, live lease report accepted");
    db.batch_execute(include_str!(
        "../../../../../deploy/postgres/0004_rollout_probes_body.sql"
    ))
    .await
    .unwrap();
    db.batch_execute("INSERT INTO groups VALUES ('f-test'),('f-pilot'),('f-prod');
            INSERT INTO devices(id,group_id) VALUES ('f-a','f-test'),('f-b','f-pilot'),('f-c','f-prod');
            INSERT INTO group_packages VALUES ('f-test','fixture'),('f-pilot','fixture'),('f-prod','fixture');
            INSERT INTO identities(digest,id,role,group_id) VALUES
            (decode('51','hex'),'f-a','agent','f-test'),(decode('52','hex'),'f-b','agent','f-pilot'),(decode('53','hex'),'f-c','agent','f-prod');").await.unwrap();
    let fresh=serde_json::from_value::<RolloutPlan>(json!({"name":"fixture","from_version":"1.0-alt1","version":"2.0-alt1",
            "test":{"group":"f-test","targets":[{"device_id":"f-a","snapshot_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}]},
            "pilot":{"group":"f-pilot","targets":[{"device_id":"f-b","snapshot_id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}]},
            "production":{"group":"f-prod","targets":[{"device_id":"f-c","snapshot_id":"cccccccccccccccccccccccccccccccc"}]}
        })).unwrap().canonical().unwrap();
    assert!(create_rollout(db, "fresh", &fresh).await.unwrap().0);
    let f_a = || TaskAgent {
        device: "f-a",
        group: "f-test",
        credential: &[0x51],
        audit_actor: "agent/f-a",
    };
    let f_b = || TaskAgent {
        device: "f-b",
        group: "f-pilot",
        credential: &[0x52],
        audit_actor: "agent/f-b",
    };
    let f_c = || TaskAgent {
        device: "f-c",
        group: "f-prod",
        credential: &[0x53],
        audit_actor: "agent/f-c",
    };
    for agent in [f_a(), f_b(), f_c()] {
        assert!(claim_task(db, agent).await.unwrap().is_none());
    }
    assert!(matches!(
        submit_stage(db, "fresh", "pilot").await,
        Err(ApiError(axum::http::StatusCode::CONFLICT, _))
    ));
    assert!(matches!(
        submit_stage(db, "fresh", "test").await.unwrap(),
        StageSubmit::Ready(true, _)
    ));
    let assignment = claim_task(db, f_a()).await.unwrap().unwrap();
    async fn version(db: &mut Client, agent: TaskAgent<'_>, assignment: Assignment, version: &str) {
        report_task(
            db,
            agent,
            assignment.id,
            Report {
                attempt: assignment.attempt,
                outcome: crate::contract::Outcome::Applied,
                detail: json!([{"package":"fixture","installed":true,"version":version}])
                    .to_string(),
            },
        )
        .await
        .unwrap();
    }
    version(db, f_a(), assignment, "2.0-alt1").await;
    let StageSubmit::Pending(probes) = submit_stage(db, "fresh", "pilot").await.unwrap() else {
        panic!("historical result cannot authorize pilot")
    };
    let StageSubmit::Pending(replay) = submit_stage(db, "fresh", "pilot").await.unwrap() else {
        panic!("pending gate must replay")
    };
    assert_eq!(probes[0].batch_id, replay[0].batch_id);
    let probe = claim_task(db, f_a()).await.unwrap().unwrap();
    assert!(matches!(probe.action, Action::PackageListCheck { .. }));
    version(db, f_a(), probe, "1.0-alt1").await;
    assert!(matches!(
        submit_stage(db, "fresh", "pilot").await,
        Err(ApiError(axum::http::StatusCode::CONFLICT, _))
    ));
    db.batch_execute("UPDATE rollout_probes SET created_at=1 WHERE rollout_id='fresh'")
        .await
        .unwrap();
    let StageSubmit::Pending(new) = submit_stage(db, "fresh", "pilot").await.unwrap() else {
        panic!("expired probe must be replaced")
    };
    assert_ne!(new[0].batch_id, probes[0].batch_id);
    let probe = claim_task(db, f_a()).await.unwrap().unwrap();
    version(db, f_a(), probe, "2.0-alt1").await;
    assert!(matches!(
        submit_stage(db, "fresh", "pilot").await.unwrap(),
        StageSubmit::Ready(true, _)
    ));
    let assignment = claim_task(db, f_b()).await.unwrap().unwrap();
    version(db, f_b(), assignment, "2.0-alt1").await;
    let StageSubmit::Pending(probes) = submit_stage(db, "fresh", "production").await.unwrap()
    else {
        panic!("production requires both fresh probes")
    };
    assert_eq!(probes.len(), 2);
    let probe = claim_task(db, f_a()).await.unwrap().unwrap();
    version(db, f_a(), probe, "2.0-alt1").await;
    assert!(matches!(
        submit_stage(db, "fresh", "production").await.unwrap(),
        StageSubmit::Pending(_)
    ));
    let probe = claim_task(db, f_b()).await.unwrap().unwrap();
    version(db, f_b(), probe, "2.0-alt1").await;
    assert!(matches!(
        submit_stage(db, "fresh", "production").await.unwrap(),
        StageSubmit::Ready(true, _)
    ));
    assert_eq!(
        stop_rollout(db, "fresh", "freeze").await.unwrap().phase,
        "stopped"
    );
    assert!(claim_task(db, f_c()).await.unwrap().is_none());
    assert!(create_rollout(db, "fresh-stop", &fresh).await.unwrap().0);
    assert!(matches!(
        submit_stage(db, "fresh-stop", "test").await.unwrap(),
        StageSubmit::Ready(true, _)
    ));
    let assignment = claim_task(db, f_a()).await.unwrap().unwrap();
    version(db, f_a(), assignment, "2.0-alt1").await;
    assert!(matches!(
        submit_stage(db, "fresh-stop", "pilot").await.unwrap(),
        StageSubmit::Pending(_)
    ));
    let probe = claim_task(db, f_a()).await.unwrap().unwrap();
    assert!(matches!(probe.action, Action::PackageListCheck { .. }));
    assert_eq!(
        stop_rollout(db, "fresh-stop", "stop probe")
            .await
            .unwrap()
            .phase,
        "stopped"
    );
    assert!(matches!(
        report_task(
            db,
            f_a(),
            probe.id,
            Report {
                attempt: probe.attempt,
                outcome: crate::contract::Outcome::Applied,
                detail: json!([{"package":"fixture","installed":true,"version":"2.0-alt1"}])
                    .to_string()
            }
        )
        .await,
        Err(TaskError::LeaseConflict)
    ));
    assert!(claim_task(db, f_a()).await.unwrap().is_none());
    assert!(matches!(
        submit_stage(db, "fresh-stop", "pilot").await,
        Err(ApiError(axum::http::StatusCode::CONFLICT, _))
    ));
    println!("PASS: PG18 fresh gates, historical success insufficient, wrong version refused, expiry refresh, two predecessor probes, stop");
    let provider_key = "ab".repeat(32);
    assert!(matches!(
        register_recovery_key(db, "f-a", &provider_key).await,
        Err(ApiError(axum::http::StatusCode::SERVICE_UNAVAILABLE, _))
    ));
    db.batch_execute(include_str!(
        "../../../../../deploy/postgres/0005_recovery_body.sql"
    ))
    .await
    .unwrap();
    assert_eq!(get_rollout(db, "fresh").await.unwrap().phase, "stopped");
    assert!(create_rollout(db, "v5-fresh", &fresh).await.unwrap().0);
    assert!(matches!(
        submit_stage(db, "v5-fresh", "test").await.unwrap(),
        StageSubmit::Ready(true, _)
    ));
    let assignment = claim_task(db, f_a()).await.unwrap().unwrap();
    version(db, f_a(), assignment, "2.0-alt1").await;
    assert!(matches!(
        submit_stage(db, "v5-fresh", "pilot").await.unwrap(),
        StageSubmit::Pending(_)
    ));
    let probe = claim_task(db, f_a()).await.unwrap().unwrap();
    assert_eq!(
        stop_rollout(db, "v5-fresh", "freeze probe")
            .await
            .unwrap()
            .phase,
        "stopped"
    );
    assert!(matches!(
        report_task(
            db,
            f_a(),
            probe.id,
            Report {
                attempt: probe.attempt,
                outcome: crate::contract::Outcome::Applied,
                detail: json!([{"package":"fixture","installed":true,"version":"2.0-alt1"}])
                    .to_string()
            }
        )
        .await,
        Err(TaskError::LeaseConflict)
    ));
    assert!(claim_task(db, f_a()).await.unwrap().is_none());
    let recovery = recovery_view(db, "stage").await.unwrap();
    assert_eq!(recovery.tasks[0].disposition, "uncertain_fenced");
    println!("PASS: PG18 v5 preserves fresh probes, stop and existing uncertain fence");
    assert!(matches!(
        register_recovery_key(db, "missing", &provider_key).await,
        Err(ApiError(axum::http::StatusCode::NOT_FOUND, _))
    ));
    db.batch_execute("ALTER TABLE events ADD CONSTRAINT deny_provider_audit CHECK(event <> 'recovery.key_registered')").await.unwrap();
    assert!(register_recovery_key(db, "f-a", &provider_key)
        .await
        .is_err());
    assert_eq!(
        db.query_one("SELECT count(*) FROM recovery_provider_keys", &[])
            .await
            .unwrap()
            .get::<_, i64>(0),
        0
    );
    db.batch_execute("ALTER TABLE events DROP CONSTRAINT deny_provider_audit")
        .await
        .unwrap();
    let (created, view) = register_recovery_key(db, "f-a", &provider_key)
        .await
        .unwrap();
    assert!(created);
    assert_eq!(
        register_recovery_key(db, "f-a", &provider_key)
            .await
            .unwrap(),
        (false, view)
    );
    assert!(matches!(
        register_recovery_key(db, "f-a", &"cd".repeat(32)).await,
        Err(ApiError(axum::http::StatusCode::CONFLICT, _))
    ));
    assert!(matches!(
        register_recovery_key(db, "f-b", &provider_key).await,
        Err(ApiError(axum::http::StatusCode::CONFLICT, _))
    ));
    db.batch_execute("INSERT INTO revoked_agent_keys SELECT digest FROM identities WHERE id='f-b' AND role='agent'").await.unwrap();
    assert!(matches!(
        register_recovery_key(db, "f-b", &"cd".repeat(32)).await,
        Err(ApiError(axum::http::StatusCode::CONFLICT, _))
    ));
    assert_eq!(
        db.query_one(
            "SELECT count(*) FROM events WHERE event='recovery.key_registered'",
            &[]
        )
        .await
        .unwrap()
        .get::<_, i64>(0),
        1
    );
    assert_eq!(
        recovery_view(db, "stage").await.unwrap().tasks[0].disposition,
        "uncertain_fenced"
    );
    println!("PASS: PG18 admin provider key pinning, reuse/rotation/revocation denial, atomic audit, fence unchanged");
    assert!(matches!(
        issue_recovery_challenge(db, "stage", a.id).await,
        Err(ApiError(axum::http::StatusCode::CONFLICT, _))
    ));
    assert!(
        register_recovery_key(db, "reg-a", &crate::recovery_proof::test_public_key(7))
            .await
            .unwrap()
            .0
    );
    for invalid_task in [d.id, receipt.task_ids[2]] {
        assert!(matches!(
            issue_recovery_challenge(db, "stage", invalid_task).await,
            Err(ApiError(axum::http::StatusCode::CONFLICT, _))
        ));
    }
    assert!(matches!(
        issue_recovery_challenge(db, "one", a.id).await,
        Err(ApiError(axum::http::StatusCode::NOT_FOUND, _))
    ));
    db.batch_execute("ALTER TABLE events ADD CONSTRAINT deny_challenge_audit CHECK(event <> 'recovery.challenge_issued')").await.unwrap();
    assert!(issue_recovery_challenge(db, "stage", a.id).await.is_err());
    assert_eq!(
        db.query_one("SELECT count(*) FROM recovery_challenges", &[])
            .await
            .unwrap()
            .get::<_, i64>(0),
        0
    );
    db.batch_execute("ALTER TABLE events DROP CONSTRAINT deny_challenge_audit")
        .await
        .unwrap();
    let (created, first) = issue_recovery_challenge(db, "stage", a.id).await.unwrap();
    assert!(created);
    assert_eq!(first.task_id, a.id);
    assert_eq!(first.attempt, a.attempt);
    assert_eq!(first.device, "reg-a");
    assert_eq!(first.snapshot_id, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    assert_eq!(first.expires_at - first.issued_at, 300);
    assert_eq!(
        issue_recovery_challenge(db, "stage", a.id).await.unwrap(),
        (false, first.clone())
    );
    let mut expired = first.clone();
    expired.issued_at = 1;
    expired.expires_at = 301;
    db.execute(
        "UPDATE recovery_challenges SET issued_at=1,expires_at=301,payload=$1 WHERE nonce=$2",
        &[&serde_json::to_string(&expired).unwrap(), &first.nonce],
    )
    .await
    .unwrap();
    let (created, new) = issue_recovery_challenge(db, "stage", a.id).await.unwrap();
    assert!(created);
    assert_ne!(new.nonce, first.nonce);
    let good = crate::recovery_proof::test_signed_proof(new.clone(), 7, false);
    assert!(matches!(
        accept_recovery_proof(db, agent_d(), &good).await,
        Err(ApiError(axum::http::StatusCode::FORBIDDEN, _))
    ));
    assert!(matches!(
        accept_recovery_proof(
            db,
            agent_a(),
            &crate::recovery_proof::test_signed_proof(expired, 7, false)
        )
        .await,
        Err(ApiError(axum::http::StatusCode::CONFLICT, _))
    ));
    for (seed, bad_version) in [(8, false), (7, true)] {
        assert!(matches!(
            accept_recovery_proof(
                db,
                agent_a(),
                &crate::recovery_proof::test_signed_proof(new.clone(), seed, bad_version)
            )
            .await,
            Err(ApiError(axum::http::StatusCode::BAD_REQUEST, _))
        ));
    }
    db.batch_execute("INSERT INTO revoked_agent_keys VALUES(decode(repeat('44',32),'hex'))")
        .await
        .unwrap();
    assert!(matches!(
        accept_recovery_proof(db, agent_a(), &good).await,
        Err(ApiError(axum::http::StatusCode::UNAUTHORIZED, _))
    ));
    db.batch_execute("DELETE FROM revoked_agent_keys WHERE digest=decode(repeat('44',32),'hex')")
        .await
        .unwrap();
    db.batch_execute("ALTER TABLE events ADD CONSTRAINT deny_proof_audit CHECK(event <> 'recovery.proof_verified')").await.unwrap();
    assert!(accept_recovery_proof(db, agent_a(), &good).await.is_err());
    assert_eq!(
        db.query_one("SELECT count(*) FROM recovery_proofs", &[])
            .await
            .unwrap()
            .get::<_, i64>(0),
        0
    );
    db.batch_execute("ALTER TABLE events DROP CONSTRAINT deny_proof_audit")
        .await
        .unwrap();
    let accepted = accept_recovery_proof(db, agent_a(), &good).await.unwrap();
    assert_eq!(accepted.nonce, new.nonce);
    assert!(!accepted.fence_cleared);
    let viewed = inspect_recovery_proof(db, "stage", a.id).await.unwrap();
    assert_eq!(viewed.receipt, accepted);
    assert_eq!(viewed.device, "reg-a");
    assert_eq!(viewed.restored_version, "1.0-alt1");
    assert_eq!(viewed.disposition, "uncertain_fenced");
    use crate::api::storage::postgres::{accept_health_proof, issue_health_challenge};
    use crate::recovery::health::{signing_bytes, HealthChallenge, HealthProof};
    assert!(matches!(
        issue_health_challenge(db, "stage", a.id).await,
        Err(ApiError(axum::http::StatusCode::SERVICE_UNAVAILABLE, _))
    ));
    db.batch_execute(include_str!(
        "../../../../../deploy/postgres/0006_recovery_health_body.sql"
    ))
    .await
    .unwrap();
    let (created, health) = issue_health_challenge(db, "stage", a.id).await.unwrap();
    assert!(created);
    assert_eq!(health.recovery_nonce, accepted.nonce);
    assert_eq!(health.expires_at - health.issued_at, 120);
    assert_eq!(
        issue_health_challenge(db, "stage", a.id).await.unwrap(),
        (false, health.clone())
    );
    let sign_health = |challenge: HealthChallenge, seed: u8, wrong_version: bool| {
        let mut observation = good.observation.clone();
        observation.boot_id = "66".repeat(16);
        if wrong_version {
            observation.version = "2.0-alt1".into();
        }
        let key = ring::signature::Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap();
        let signature = key
            .sign(&signing_bytes(&challenge, &observation))
            .as_ref()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        HealthProof {
            challenge,
            observation,
            signature,
        }
    };
    let stale_health = sign_health(health.clone(), 7, false);
    db.execute(
        "UPDATE recovery_health_challenges SET expires_at=issued_at+1 WHERE nonce=$1",
        &[&health.nonce],
    )
    .await
    .unwrap();
    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    assert!(matches!(
        accept_health_proof(db, agent_a(), &stale_health).await,
        Err(ApiError(axum::http::StatusCode::CONFLICT, _))
    ));
    let (created, health) = issue_health_challenge(db, "stage", a.id).await.unwrap();
    assert!(created);
    assert_ne!(health.nonce, stale_health.challenge.nonce);
    let signed = sign_health(health.clone(), 7, false);
    assert!(matches!(
        accept_health_proof(db, agent_d(), &signed).await,
        Err(ApiError(axum::http::StatusCode::FORBIDDEN, _))
    ));
    assert!(matches!(
        accept_health_proof(db, agent_a(), &sign_health(health.clone(), 8, false)).await,
        Err(ApiError(axum::http::StatusCode::BAD_REQUEST, _))
    ));
    assert!(matches!(
        accept_health_proof(db, agent_a(), &sign_health(health.clone(), 7, true)).await,
        Err(ApiError(axum::http::StatusCode::BAD_REQUEST, _))
    ));
    db.batch_execute("ALTER TABLE events ADD CONSTRAINT deny_health_audit CHECK(event <> 'recovery.health_proof_verified')").await.unwrap();
    assert!(accept_health_proof(db, agent_a(), &signed).await.is_err());
    assert_eq!(
        db.query_one("SELECT count(*) FROM recovery_health_proofs", &[])
            .await
            .unwrap()
            .get::<_, i64>(0),
        0
    );
    db.batch_execute("ALTER TABLE events DROP CONSTRAINT deny_health_audit")
        .await
        .unwrap();
    let receipt = accept_health_proof(db, agent_a(), &signed).await.unwrap();
    assert_eq!(receipt.nonce, health.nonce);
    assert!(!receipt.fence_cleared);
    assert!(matches!(
        accept_health_proof(db, agent_a(), &signed).await,
        Err(ApiError(axum::http::StatusCode::CONFLICT, _))
    ));
    assert!(matches!(
        issue_health_challenge(db, "stage", a.id).await,
        Err(ApiError(axum::http::StatusCode::CONFLICT, _))
    ));
    assert_eq!(
        recovery_view(db, "stage").await.unwrap().tasks[0].disposition,
        "uncertain_fenced"
    );
    println!("PASS: PG18 v6 fresh recovery health proof, expiry/reissue, signatures, active identity, audit rollback, no fence clearance");

    db.execute(
        "UPDATE recovery_proofs SET proof='{}' WHERE nonce=$1",
        &[&new.nonce],
    )
    .await
    .unwrap();
    assert!(matches!(
        inspect_recovery_proof(db, "stage", a.id).await,
        Err(ApiError(axum::http::StatusCode::INTERNAL_SERVER_ERROR, _))
    ));
    println!("PASS: PG18 verified recovery receipt read-only view and persisted tamper rejection");

    assert!(matches!(
        accept_recovery_proof(db, agent_a(), &good).await,
        Err(ApiError(axum::http::StatusCode::CONFLICT, _))
    ));
    assert_eq!(
        db.query_one(
            "SELECT count(*) FROM events WHERE event='recovery.proof_verified'",
            &[]
        )
        .await
        .unwrap()
        .get::<_, i64>(0),
        1
    );
    println!("PASS: PG18 signed agent recovery proof, cross-device/revoked/expired/wrong key/wrong version denied, atomic audit and no fence clearance");

    assert!(matches!(
        issue_recovery_challenge(db, "stage", a.id).await,
        Err(ApiError(axum::http::StatusCode::CONFLICT, _))
    ));
    assert_eq!(
        db.query_one(
            "SELECT count(*) FROM events WHERE event='recovery.challenge_issued'",
            &[]
        )
        .await
        .unwrap()
        .get::<_, i64>(0),
        2
    );
    assert_eq!(
        recovery_view(db, "stage").await.unwrap().tasks[0].disposition,
        "uncertain_fenced"
    );
    assert!(claim_task(db, agent_a()).await.unwrap().is_none());
    println!("PASS: PG18 exact stopped challenge, nonissued/reported denied; expiry/retry, audit rollback and no fence clearance");
}
