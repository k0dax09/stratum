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
               ('op','foreign-queue-first','A-other','{\"type\":\"package_check\",\"package\":\"bash\"}'),
               ('op','foreign-lease-first','A-other','{\"type\":\"package_check\",\"package\":\"bash\"}');
             INSERT INTO tasks(batch_id,device_id,status,attempt,lease_until)
               SELECT id,'z-pc',CASE WHEN request_key='foreign-lease-first' THEN 'leased' ELSE 'queued' END,
                      CASE WHEN request_key='foreign-lease-first' THEN 1 ELSE 0 END,
                      CASE WHEN request_key='foreign-lease-first' THEN 4000000000 ELSE NULL END
                FROM batches WHERE request_key IN ('foreign-queue-first','foreign-lease-first') ORDER BY id;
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
            "SELECT count(*) FROM tasks t JOIN batches b ON b.id=t.batch_id WHERE b.group_id='z-lab' AND t.status='queued' AND t.attempt=0",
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
    // Even though the schema permits malformed task/batch group bindings,
    // neither queued nor leased foreign candidate may hide valid work or
    // be returned when this device's authorized queue is empty.
    assert!(claim_task(db, agent()).await.unwrap().is_none());
    let foreign_rows = db.query("SELECT t.id,t.status,t.attempt,t.lease_until FROM tasks t JOIN batches b ON b.id=t.batch_id WHERE b.request_key IN('foreign-queue-first','foreign-lease-first') ORDER BY b.request_key", &[]).await.unwrap();
    assert_eq!(foreign_rows.len(), 2);
    assert_eq!(
        foreign_rows
            .iter()
            .map(|r| (
                r.get::<_, String>(1),
                r.get::<_, i64>(2),
                r.get::<_, Option<i64>>(3)
            ))
            .collect::<Vec<_>>(),
        vec![
            ("leased".into(), 1, Some(4000000000)),
            ("queued".into(), 0, None)
        ]
    );
    for row in foreign_rows {
        assert!(matches!(
            report_task(
                db,
                agent(),
                row.get(0),
                report(1, Outcome::Applied, "foreign")
            )
            .await,
            Err(TaskError::Missing)
        ));
    }
    db.batch_execute("DELETE FROM tasks WHERE batch_id IN (SELECT id FROM batches WHERE request_key IN('foreign-queue-first','foreign-lease-first')); DELETE FROM batches WHERE request_key IN('foreign-queue-first','foreign-lease-first');").await.unwrap();
    let recent: i64 = db
        .query_one(
            "SELECT floor(extract(epoch FROM clock_timestamp()))::bigint-1",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    db.execute(
        "UPDATE devices SET last_seen_at=$1 WHERE id='z-pc'",
        &[&recent],
    )
    .await
    .unwrap();
    assert!(claim_task(db, agent()).await.unwrap().is_none());
    assert_eq!(
        device_card(db, "z-pc", "z-lab")
            .await
            .unwrap()
            .unwrap()
            .last_seen_at,
        Some(recent)
    );
    for expression in ["-11", "+60"] {
        db.batch_execute(&format!("UPDATE devices SET last_seen_at=floor(extract(epoch FROM clock_timestamp()))::bigint{expression} WHERE id='z-pc'")).await.unwrap();
        assert!(claim_task(db, agent()).await.unwrap().is_none());
        assert!(db.query_one("SELECT last_seen_at BETWEEN floor(extract(epoch FROM clock_timestamp()))::bigint-5 AND floor(extract(epoch FROM clock_timestamp()))::bigint FROM devices WHERE id='z-pc'", &[]).await.unwrap().get::<_, bool>(0));
    }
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
        claim_task_capable(
            db,
            agent(),
            ClaimCapabilities {
                secure_transport: true,
                lifecycle: true,
                ..ClaimCapabilities::default()
            },
            &policy
        )
        .await,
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
        assert!(claim_task_capable(
            db,
            agent(),
            ClaimCapabilities {
                secure_transport: true,
                lifecycle: true,
                ..ClaimCapabilities::default()
            },
            &policy
        )
        .await
        .unwrap()
        .is_none());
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
    let assignment = claim_task_capable(
        db,
        agent(),
        ClaimCapabilities {
            secure_transport: true,
            lifecycle: true,
            ..ClaimCapabilities::default()
        },
        &policy,
    )
    .await
    .unwrap()
    .unwrap();
    assert!(matches!(assignment.action, Action::Inventory {}));
    println!("PASS: PG18 module trust fence, queued and expired, atomic audit rollback, next ordinary assignment");
}
pub(in crate::api) async fn verify_service_capability_fence(db: &mut Client) {
    use crate::{
        api::storage::{DispatchInput, DispatchRequest},
        module_bundle::{signing_bytes, Release, SignedRelease},
    };
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use serde_json::json;
    db.batch_execute("INSERT INTO groups VALUES ('service-fence-lab');
            INSERT INTO devices(id,group_id) VALUES ('service-fence-pc','service-fence-lab');
            INSERT INTO identities(digest,id,role,group_id) VALUES (decode('50','hex'),'service-fence-pc','agent','service-fence-lab');").await.unwrap();
    let agent = || TaskAgent {
        device: "service-fence-pc",
        group: "service-fence-lab",
        credential: &[0x50],
        audit_actor: "agent/service-fence-pc",
    };
    let inventory: i64=db.query_one("INSERT INTO batches(actor,request_key,group_id,action) VALUES ('admin','service-fence-inv','service-fence-lab',$1) RETURNING id",&[&"{\"type\":\"inventory\"}"]).await.unwrap().get(0);
    let mut detail = json!({"architecture":"x86_64","module_install_protocol":1,"module_install_platforms":["linux-x86_64-python3"],"module_lifecycle_protocol":1,"module_read_report_protocol":1});
    db.execute("INSERT INTO tasks(batch_id,device_id,status,attempt,detail) VALUES ($1,'service-fence-pc','applied',1,$2)",&[&inventory,&detail.to_string()]).await.unwrap();
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path().join("service-report/1.0.0");
    std::fs::create_dir_all(&dir).unwrap();
    let bytes = b"print('fixture')\n";
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let key = Ed25519KeyPair::from_seed_unchecked(&[38; 32]).unwrap();
    let release = Release {
        id: "service-report".into(),
        version: "1.0.0".into(),
        protocol: 1,
        schema: "read_report".into(),
        platform: "linux-x86_64-python3".into(),
        publisher: "lab".into(),
        author: "Lab".into(),
        license: "Apache-2.0".into(),
        permissions: vec!["service.read".into()],
        size: bytes.len() as u64,
        sha256: hex(ring::digest::digest(&ring::digest::SHA256, bytes).as_ref()),
    };
    let signed = SignedRelease {
        signature: hex(key.sign(&signing_bytes(&release)).as_ref()),
        release: release.clone(),
    };
    std::fs::write(
        dir.join("release.json"),
        serde_json::to_vec(&signed).unwrap(),
    )
    .unwrap();
    std::fs::write(dir.join("module"), bytes).unwrap();
    let catalog = crate::module_catalog::Catalog::open(
        temp.path(),
        "lab".into(),
        key.public_key().as_ref().try_into().unwrap(),
    )
    .unwrap();
    let policy = ModuleClaimPolicy::new(Some(&catalog));
    let request = DispatchRequest::new(DispatchInput {
        group: "service-fence-lab".into(),
        action: Action::ModuleInstall {
            release: signed.clone(),
        },
        expected_devices: Some(vec!["service-fence-pc".into()]),
    })
    .ok()
    .unwrap();
    assert!(matches!(
        dispatch(db, DispatchActor::Admin, "service-fence-install", &request).await,
        Err(DispatchError::Conflict(_))
    ));
    detail["module_service_report_protocol"] = json!(1);
    db.execute(
        "UPDATE tasks SET detail=$1 WHERE batch_id=$2",
        &[&detail.to_string(), &inventory],
    )
    .await
    .unwrap();
    let (_, batch) = dispatch(db, DispatchActor::Admin, "service-fence-install", &request)
        .await
        .unwrap();
    let id = batch.task_ids[0];
    let old = ClaimCapabilities {
        secure_transport: true,
        module_install: true,
        read_report: true,
        ..ClaimCapabilities::default()
    };
    let new = ClaimCapabilities {
        service_report: true,
        ..old
    };
    let insecure = ClaimCapabilities {
        secure_transport: false,
        ..new
    };
    assert!(claim_task_capable(db, agent(), insecure, &policy)
        .await
        .unwrap()
        .is_none());
    assert!(claim_task_capable(db, agent(), old, &policy)
        .await
        .unwrap()
        .is_none());
    assert_eq!(
        db.query_one("SELECT attempt FROM tasks WHERE id=$1", &[&id])
            .await
            .unwrap()
            .get::<_, i64>(0),
        0
    );
    let task = claim_task_capable(db, agent(), new, &policy)
        .await
        .unwrap()
        .unwrap();
    assert_eq!((task.id, task.attempt), (id, 1));
    db.execute("UPDATE tasks SET lease_until=0 WHERE id=$1", &[&id])
        .await
        .unwrap();
    assert!(claim_task_capable(db, agent(), old, &policy)
        .await
        .unwrap()
        .is_none());
    let next = claim_task_capable(db, agent(), new, &policy)
        .await
        .unwrap()
        .unwrap();
    assert_eq!((next.id, next.attempt), (id, 2));
    assert_eq!(next.action, Action::ModuleInstall { release: signed });
    let detail=json!({"module":release.id,"version":release.version,"sha256":release.sha256,"installed":true,"result":"installed"}).to_string();
    assert!(matches!(
        report_task_verified(
            db,
            agent(),
            id,
            Report {
                attempt: 2,
                outcome: crate::contract::Outcome::Applied,
                detail: detail.clone()
            },
            false
        )
        .await,
        Err(TaskError::InsecureTransport)
    ));
    report_task(
        db,
        agent(),
        id,
        Report {
            attempt: 2,
            outcome: crate::contract::Outcome::Applied,
            detail,
        },
    )
    .await
    .unwrap();
    println!("PASS: PG18 service manifest inventory, fresh capability and HTTPS gates, queued/expired lease and secure report");

    // Negotiated bounded transfer must check inventory and the fresh
    // header, and record an exact lease marker atomically with the claim.
    let mut bounded = request;
    bounded.artifact_retry_required = true;
    assert!(matches!(
        dispatch(db, DispatchActor::Admin, "artifact-cap", &bounded).await,
        Err(DispatchError::Conflict(_))
    ));
    let modern_detail = json!({
        "architecture":"x86_64", "module_install_protocol":1,
        "module_install_platforms":["linux-x86_64-python3"], "module_lifecycle_protocol":1,
        "module_read_report_protocol":1, "module_service_report_protocol":1,
        "artifact_retry_protocol":1
    })
    .to_string();
    db.execute(
        "UPDATE tasks SET detail=$1 WHERE batch_id=$2",
        &[&modern_detail, &inventory],
    )
    .await
    .unwrap();
    let (_, bounded_batch) = dispatch(db, DispatchActor::Admin, "artifact-cap", &bounded)
        .await
        .unwrap();
    let bounded_id = bounded_batch.task_ids[0];
    let without_retry = ClaimCapabilities {
        artifact_retry_required: true,
        ..new
    };
    assert!(claim_task_capable(db, agent(), without_retry, &policy)
        .await
        .unwrap()
        .is_none());
    let negotiated = ClaimCapabilities {
        artifact_retry: true,
        ..without_retry
    };
    db.batch_execute("ALTER TABLE events ADD CONSTRAINT artifact_retry_rollback CHECK(event <> 'task.artifact_retry_claimed')").await.unwrap();
    assert!(matches!(
        claim_task_capable(db, agent(), negotiated, &policy).await,
        Err(TaskError::Pg(_))
    ));
    assert_eq!(
        db.query_one("SELECT attempt FROM tasks WHERE id=$1", &[&bounded_id])
            .await
            .unwrap()
            .get::<_, i64>(0),
        0
    );
    db.batch_execute("ALTER TABLE events DROP CONSTRAINT artifact_retry_rollback")
        .await
        .unwrap();
    let bounded_task = claim_task_capable(db, agent(), negotiated, &policy)
        .await
        .unwrap()
        .unwrap();
    assert_eq!((bounded_task.id, bounded_task.attempt), (bounded_id, 1));
    assert_eq!(db.query_one("SELECT count(*) FROM events WHERE group_id='service-fence-lab' AND actor='agent/service-fence-pc' AND object=$1 AND event='task.artifact_retry_claimed' AND attempt=1", &[&bounded_id.to_string()]).await.unwrap().get::<_, i64>(0), 1);
    report_task(
        db,
        agent(),
        bounded_id,
        Report {
            attempt: 1,
            outcome: crate::contract::Outcome::Failed,
            detail: "synthetic fixture".into(),
        },
    )
    .await
    .unwrap();
    println!(
        "PASS: PG18 bounded artifact inventory/fresh capability and transactional lease marker"
    );
}
