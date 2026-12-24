use super::*;
use axum::http::StatusCode;
use rusqlite::Connection;

const EPOCH: &str = "11111111111111111111111111111111";
const NEXT: &str = "22222222222222222222222222222222";
const A: [u8; 32] = [1; 32];
const B: [u8; 32] = [2; 32];
const C: [u8; 32] = [3; 32];
const D: [u8; 32] = [4; 32];
fn id(n: u8) -> String {
    format!("{n:02x}").repeat(16)
}
fn command() -> Command {
    Command {
        unit: UNIT.into(),
        verb: Verb::Restart,
        before: Observation {
            boot: id(99),
            state: State::Active,
            invocation: Some(id(11)),
            changed: 10,
        },
    }
}
fn agent<'a>(device: &'a str, key: &'a [u8]) -> TaskAgent<'a> {
    TaskAgent {
        device,
        group: "lab",
        credential: key,
        audit_actor: "agent/fixture",
    }
}
fn report(assignment: &Assignment) -> ReceiptInput {
    let mut after = assignment.command.before.clone();
    after.invocation = Some(id(12));
    after.changed += 10;
    ReceiptInput {
        id: assignment.id.clone(),
        epoch: assignment.epoch.clone(),
        issued_at: assignment.issue.issued_at,
        deadline: assignment.issue.deadline,
        report: Report::Applied { after },
    }
}
fn schema_sqlite(db: &Connection, v7: bool) {
    db.execute_batch(crate::db::SQLITE_SCHEMA).unwrap();
    for migration in [
        include_str!("../../../../deploy/rollout-schema-sqlite.sql"),
        include_str!("../../../../deploy/rollout-stage-schema-sqlite.sql"),
        include_str!("../../../../deploy/rollout-probe-schema-sqlite.sql"),
        include_str!("../../../../deploy/recovery-schema-sqlite.sql"),
        include_str!("../../../../deploy/recovery-health-schema-sqlite.sql"),
    ] {
        db.execute_batch(migration).unwrap();
    }
    if v7 {
        db.execute_batch(include_str!(
            "../../../../deploy/service-operations-schema-sqlite.sql"
        ))
        .unwrap();
    }
}
fn devices_sqlite(db: &Connection) {
    db.execute("INSERT INTO groups VALUES('lab')", []).unwrap();
    for (device, key) in [("a", &A), ("b", &B), ("c", &C), ("d", &D)] {
        db.execute(
            "INSERT INTO devices(id,group_id) VALUES(?1,'lab')",
            [device],
        )
        .unwrap();
        db.execute(
            "INSERT INTO identities(digest,id,role,group_id) VALUES(?1,?2,'agent','lab')",
            rusqlite::params![key.as_slice(), device],
        )
        .unwrap();
    }
}
fn sqlite_db() -> Connection {
    let db = Connection::open_in_memory().unwrap();
    schema_sqlite(&db, true);
    devices_sqlite(&db);
    db
}

#[tokio::test]
async fn sqlite_one_shot_operation_expiry_replay_and_fence() {
    use sqlite::*;
    let mut db = sqlite_db();
    let cmd = command();
    assert!(matches!(
        enqueue_operation(&mut db, &id(1), "a", "lab", &cmd).await,
        Err(ApiError(StatusCode::SERVICE_UNAVAILABLE, _))
    ));
    activate_epoch(&mut db, EPOCH).await.unwrap();
    let queued = enqueue_operation(&mut db, &id(1), "a", "lab", &cmd)
        .await
        .unwrap();
    assert_eq!(queued.phase(), Phase::Queued);
    assert_eq!(
        enqueue_operation(&mut db, &id(1), "a", "lab", &cmd)
            .await
            .unwrap(),
        queued
    );
    let mut changed = cmd.clone();
    changed.before.changed += 1;
    assert!(enqueue_operation(&mut db, &id(1), "a", "lab", &changed)
        .await
        .is_err());
    assert!(enqueue_operation(&mut db, &id(2), "a", "lab", &cmd)
        .await
        .is_err());
    assert!(issue_operation(&mut db, &id(1), &agent("b", &B))
        .await
        .is_err());
    let assignment = issue_operation(&mut db, &id(1), &agent("a", &A))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(assignment.issue.deadline - assignment.issue.issued_at, 90);
    assert!(issue_operation(&mut db, &id(1), &agent("a", &A))
        .await
        .unwrap()
        .is_none());
    let exact = report(&assignment);
    let mut bad = exact.clone();
    bad.epoch = NEXT.into();
    assert!(accept_receipt(&mut db, &agent("a", &A), &bad)
        .await
        .is_err());
    let mut bad = exact.clone();
    bad.deadline += 1;
    assert!(accept_receipt(&mut db, &agent("a", &A), &bad)
        .await
        .is_err());
    let mut bad = exact.clone();
    bad.report = Report::Applied {
        after: cmd.before.clone(),
    };
    assert!(accept_receipt(&mut db, &agent("a", &A), &bad)
        .await
        .is_err());
    let result = accept_receipt(&mut db, &agent("a", &A), &exact)
        .await
        .unwrap();
    assert_eq!(result.phase(), Phase::Applied);
    assert_eq!(
        accept_receipt(&mut db, &agent("a", &A), &exact)
            .await
            .unwrap(),
        result
    );
    let mut bad = exact.clone();
    bad.report = Report::Uncertain;
    assert!(accept_receipt(&mut db, &agent("a", &A), &bad)
        .await
        .is_err());
    assert!(issue_operation(&mut db, &id(1), &agent("a", &A))
        .await
        .unwrap()
        .is_none());
    let second = enqueue_operation(&mut db, &id(2), "a", "lab", &cmd)
        .await
        .unwrap();
    assert_eq!(second.phase(), Phase::Queued);
    let second = issue_operation(&mut db, &id(2), &agent("a", &A))
        .await
        .unwrap()
        .unwrap();
    let stale = report(&second);
    // Simulate an elapsed lease on disposable data; use the repository's
    // actual DB clock to fence it. A late valid-looking report is refused.
    db.execute(
        "UPDATE service_operation_issues SET deadline=issued_at+1 WHERE operation_id=?1",
        [id(2)],
    )
    .unwrap();
    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    assert!(accept_receipt(&mut db, &agent("a", &A), &stale)
        .await
        .is_err());
    assert_eq!(
        inspect_operation(&mut db, &id(2)).await.unwrap().phase(),
        Phase::Uncertain
    );
    assert!(issue_operation(&mut db, &id(2), &agent("a", &A))
        .await
        .unwrap()
        .is_none());
    assert!(enqueue_operation(&mut db, &id(3), "a", "lab", &cmd)
        .await
        .is_err());
    assert_eq!(
        db.query_row(
            "SELECT count(*) FROM service_operation_issues WHERE operation_id=?1",
            [id(2)],
            |r| r.get::<_, i64>(0)
        )
        .unwrap(),
        1
    );
    assert_eq!(
        db.query_row("SELECT count(*) FROM tasks", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        0
    );
    assert_eq!(
        db.query_row(
            "SELECT count(*) FROM events WHERE event='service.applied'",
            [],
            |r| r.get::<_, i64>(0)
        )
        .unwrap(),
        1
    );
}

#[tokio::test]
async fn sqlite_epoch_rotation_revocation_ambiguity_and_atomic_audit() {
    use sqlite::*;
    let mut db = sqlite_db();
    let cmd = command();
    activate_epoch(&mut db, EPOCH).await.unwrap();
    enqueue_operation(&mut db, &id(1), "a", "lab", &cmd)
        .await
        .unwrap();
    enqueue_operation(&mut db, &id(2), "b", "lab", &cmd)
        .await
        .unwrap();
    let issued = issue_operation(&mut db, &id(2), &agent("b", &B))
        .await
        .unwrap()
        .unwrap();
    db.execute("INSERT INTO revoked_agent_keys VALUES(?1)", [A.as_slice()])
        .unwrap();
    assert!(issue_operation(&mut db, &id(1), &agent("a", &A))
        .await
        .is_err());
    assert_eq!(
        inspect_operation(&mut db, &id(1)).await.unwrap().phase(),
        Phase::Denied
    );
    // Rotation closes unissued and issued entries differently.
    enqueue_operation(&mut db, &id(3), "c", "lab", &cmd)
        .await
        .unwrap();
    activate_epoch(&mut db, NEXT).await.unwrap();
    assert_eq!(
        inspect_operation(&mut db, &id(2)).await.unwrap().phase(),
        Phase::Uncertain
    );
    assert_eq!(
        inspect_operation(&mut db, &id(3)).await.unwrap().phase(),
        Phase::Denied
    );
    assert!(accept_receipt(&mut db, &agent("b", &B), &report(&issued))
        .await
        .is_err());
    assert!(activate_epoch(&mut db, EPOCH).await.is_err());
    assert!(enqueue_operation(&mut db, &id(2), "b", "lab", &cmd)
        .await
        .is_err());
    assert!(enqueue_operation(&mut db, &id(4), "b", "lab", &cmd)
        .await
        .is_err());
    // New device credential after revoked queued operation can use new ID
    // (there was never an issuance).
    let rotated = [9u8; 32];
    db.execute(
        "INSERT INTO identities(digest,id,role,group_id) VALUES(?1,'a','agent','lab')",
        [rotated.as_slice()],
    )
    .unwrap();
    enqueue_operation(&mut db, &id(5), "a", "lab", &cmd)
        .await
        .unwrap();
    assert!(issue_operation(&mut db, &id(5), &agent("a", &A))
        .await
        .is_err());
    let _ = issue_operation(&mut db, &id(5), &agent("a", &rotated))
        .await
        .unwrap()
        .unwrap();
    db.execute(
        "INSERT INTO revoked_agent_keys VALUES(?1)",
        [rotated.as_slice()],
    )
    .unwrap();
    assert!(issue_operation(&mut db, &id(5), &agent("a", &rotated))
        .await
        .is_err());
    assert_eq!(
        inspect_operation(&mut db, &id(5)).await.unwrap().phase(),
        Phase::Uncertain
    );
    // Storage error must roll back before any issuance is visible.
    enqueue_operation(&mut db, &id(6), "d", "lab", &cmd)
        .await
        .unwrap();
    db.execute_batch("CREATE TRIGGER deny_issue_audit BEFORE INSERT ON events WHEN NEW.event='service.issued' BEGIN SELECT RAISE(ABORT,'fixture audit failure'); END;").unwrap();
    assert!(issue_operation(&mut db, &id(6), &agent("d", &D))
        .await
        .is_err());
    assert_eq!(
        inspect_operation(&mut db, &id(6)).await.unwrap().phase(),
        Phase::Queued
    );
    db.execute_batch("DROP TRIGGER deny_issue_audit").unwrap();
    assert!(issue_operation(&mut db, &id(6), &agent("d", &D))
        .await
        .unwrap()
        .is_some());
}

#[tokio::test]
async fn sqlite_version_six_has_no_service_operation_storage() {
    let mut db = Connection::open_in_memory().unwrap();
    schema_sqlite(&db, false);
    assert!(matches!(
        sqlite::activate_epoch(&mut db, EPOCH).await,
        Err(ApiError(StatusCode::SERVICE_UNAVAILABLE, _))
    ));
    assert_eq!(
        db.query_row(
            "SELECT count(*) FROM sqlite_schema WHERE name LIKE 'service_operation%'",
            [],
            |r| r.get::<_, i64>(0)
        )
        .unwrap(),
        0
    );
}

#[cfg(feature = "postgres-storage")]
#[tokio::test]
#[ignore = "requires isolated official ALT p11 PostgreSQL 18 socket fixture"]
async fn service_operations_v7_postgres_native() {
    use pg::*;
    use std::{
        fs,
        os::unix::fs::{FileTypeExt, PermissionsExt},
        path::PathBuf,
    };
    use tokio_postgres::{Config, NoTls};
    let root = PathBuf::from(std::env::var_os("STRATUM_PG_FIXTURE_DIR").expect("private fixture"));
    assert!(root.starts_with("/work") && root.join("stratum-experiment.fixture").is_file());
    assert_eq!(
        fs::read_to_string(root.join("data/PG_VERSION"))
            .unwrap()
            .trim(),
        "18"
    );
    let socket = root.join("socket");
    assert_eq!(
        socket.metadata().unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert!(socket
        .join(".s.PGSQL.5432")
        .metadata()
        .unwrap()
        .file_type()
        .is_socket());
    let (mut db, io) = Config::new()
        .host_path(socket)
        .port(5432)
        .user("stratum_experiment")
        .dbname("stratum_experiment")
        .password(std::env::var("STRATUM_PG_TEST_PASSWORD").expect("fixture password"))
        .connect(NoTls)
        .await
        .unwrap();
    let io = tokio::spawn(io);
    assert_eq!(
        db.query_one("SHOW listen_addresses", &[])
            .await
            .unwrap()
            .get::<_, String>(0),
        ""
    );
    db.batch_execute(include_str!("../../../../deploy/postgres/0001_server.sql"))
        .await
        .unwrap();
    for migration in [
        include_str!("../../../../deploy/postgres/0002_rollout_body.sql"),
        include_str!("../../../../deploy/postgres/0003_rollout_stages_body.sql"),
        include_str!("../../../../deploy/postgres/0004_rollout_probes_body.sql"),
        include_str!("../../../../deploy/postgres/0005_recovery_body.sql"),
        include_str!("../../../../deploy/postgres/0006_recovery_health_body.sql"),
    ] {
        db.batch_execute(migration).await.unwrap();
    }
    assert!(matches!(
        activate_epoch(&mut db, EPOCH).await,
        Err(ApiError(StatusCode::SERVICE_UNAVAILABLE, _))
    ));
    db.batch_execute(include_str!(
        "../../../../deploy/postgres/0007_service_operations_body.sql"
    ))
    .await
    .unwrap();
    db.batch_execute("SET stratum.schema_target TO '7'")
        .await
        .unwrap();
    db.batch_execute(include_str!("../../../../deploy/postgres/schema-check.sql"))
        .await
        .unwrap();
    db.batch_execute(include_str!(
        "../../../../deploy/postgres/rollout-schema-check.sql"
    ))
    .await
    .unwrap();
    db.execute("INSERT INTO groups VALUES('lab')", &[])
        .await
        .unwrap();
    for (device, key) in [("a", &A), ("b", &B), ("c", &C), ("d", &D)] {
        db.execute(
            "INSERT INTO devices(id,group_id) VALUES($1,'lab')",
            &[&device],
        )
        .await
        .unwrap();
        db.execute(
            "INSERT INTO identities(digest,id,role,group_id) VALUES($1,$2,'agent','lab')",
            &[&key.as_slice(), &device],
        )
        .await
        .unwrap();
    }
    let cmd = command();
    activate_epoch(&mut db, EPOCH).await.unwrap();
    let queued = enqueue_operation(&mut db, &id(1), "a", "lab", &cmd)
        .await
        .unwrap();
    assert_eq!(
        enqueue_operation(&mut db, &id(1), "a", "lab", &cmd)
            .await
            .unwrap(),
        queued
    );
    assert!(issue_operation(&mut db, &id(1), &agent("b", &B))
        .await
        .is_err());
    let assigned = issue_operation(&mut db, &id(1), &agent("a", &A))
        .await
        .unwrap()
        .unwrap();
    assert!(issue_operation(&mut db, &id(1), &agent("a", &A))
        .await
        .unwrap()
        .is_none());
    let exact = report(&assigned);
    let mut bad = exact.clone();
    bad.report = Report::Applied {
        after: cmd.before.clone(),
    };
    assert!(accept_receipt(&mut db, &agent("a", &A), &bad)
        .await
        .is_err());
    let applied = accept_receipt(&mut db, &agent("a", &A), &exact)
        .await
        .unwrap();
    assert_eq!(applied.phase(), Phase::Applied);
    assert_eq!(
        accept_receipt(&mut db, &agent("a", &A), &exact)
            .await
            .unwrap(),
        applied
    );
    enqueue_operation(&mut db, &id(2), "a", "lab", &cmd)
        .await
        .unwrap();
    let expired = issue_operation(&mut db, &id(2), &agent("a", &A))
        .await
        .unwrap()
        .unwrap();
    db.execute(
        "UPDATE service_operation_issues SET deadline=issued_at+1 WHERE operation_id=$1",
        &[&id(2)],
    )
    .await
    .unwrap();
    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    assert!(accept_receipt(&mut db, &agent("a", &A), &report(&expired))
        .await
        .is_err());
    assert_eq!(
        inspect_operation(&mut db, &id(2)).await.unwrap().phase(),
        Phase::Uncertain
    );
    assert!(issue_operation(&mut db, &id(2), &agent("a", &A))
        .await
        .unwrap()
        .is_none());
    assert!(enqueue_operation(&mut db, &id(5), "a", "lab", &cmd)
        .await
        .is_err());
    enqueue_operation(&mut db, &id(3), "b", "lab", &cmd)
        .await
        .unwrap();
    db.execute(
        "INSERT INTO revoked_agent_keys VALUES($1)",
        &[&B.as_slice()],
    )
    .await
    .unwrap();
    assert!(issue_operation(&mut db, &id(3), &agent("b", &B))
        .await
        .is_err());
    assert_eq!(
        inspect_operation(&mut db, &id(3)).await.unwrap().phase(),
        Phase::Denied
    );
    enqueue_operation(&mut db, &id(4), "c", "lab", &cmd)
        .await
        .unwrap();
    let old = issue_operation(&mut db, &id(4), &agent("c", &C))
        .await
        .unwrap()
        .unwrap();
    activate_epoch(&mut db, NEXT).await.unwrap();
    assert_eq!(
        inspect_operation(&mut db, &id(4)).await.unwrap().phase(),
        Phase::Uncertain
    );
    assert!(accept_receipt(&mut db, &agent("c", &C), &report(&old))
        .await
        .is_err());
    assert!(activate_epoch(&mut db, EPOCH).await.is_err());
    enqueue_operation(&mut db, &id(6), "d", "lab", &cmd)
        .await
        .unwrap();
    db.batch_execute("ALTER TABLE events ADD CONSTRAINT deny_service_issue CHECK(event <> 'service.issued') NOT VALID").await.unwrap();
    assert!(issue_operation(&mut db, &id(6), &agent("d", &D))
        .await
        .is_err());
    assert_eq!(
        inspect_operation(&mut db, &id(6)).await.unwrap().phase(),
        Phase::Queued
    );
    db.batch_execute("ALTER TABLE events DROP CONSTRAINT deny_service_issue")
        .await
        .unwrap();
    assert!(issue_operation(&mut db, &id(6), &agent("d", &D))
        .await
        .unwrap()
        .is_some());
    assert_eq!(
        db.query_one("SELECT count(*) FROM tasks", &[])
            .await
            .unwrap()
            .get::<_, i64>(0),
        0
    );
    assert_eq!(
        db.query_one(
            "SELECT count(*) FROM events WHERE event='service.applied'",
            &[]
        )
        .await
        .unwrap()
        .get::<_, i64>(0),
        1
    );
    println!("PASS: native PG18 V7 service one-shot exact admission, duplicate receipt, no reissue after expiry, durable device fence, credential and epoch invalidation, audit rollback, ordinary queue unchanged");
    drop(db);
    io.abort();
}
