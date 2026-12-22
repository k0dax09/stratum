use super::*;
use postgres::Config;
use std::{
    env, fs,
    os::unix::fs::{FileTypeExt, PermissionsExt},
    path::PathBuf,
    process::Command,
    sync::{Arc, Barrier},
    thread,
};

const OP: &[u8] = &[1; 32];
const AGENT: &[u8] = &[2; 32];
const OTHER: &[u8] = &[3; 32];

fn fixture() -> (Config, PathBuf, PathBuf) {
    let dir = PathBuf::from(env::var_os("STRATUM_PG_FIXTURE_DIR").expect("use run-alt.sh"));
    assert!(dir.starts_with("/work") && dir.join("stratum-experiment.fixture").is_file());
    assert_eq!(
        fs::read_to_string(dir.join("data/PG_VERSION"))
            .unwrap()
            .trim(),
        "18"
    );
    let socket = dir.join("socket");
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
    let pgbin =
        PathBuf::from(env::var_os("STRATUM_PG_BINDIR").expect("fixture PostgreSQL directory"));
    assert!(pgbin.is_absolute());
    let mut config = Config::new();
    config
        .host_path(socket)
        .port(5432)
        .user("stratum_experiment")
        .dbname("stratum_experiment")
        .password(env::var("STRATUM_PG_TEST_PASSWORD").expect("fixture password"))
        .connect_timeout(std::time::Duration::from_secs(5));
    (config, dir, pgbin)
}

#[test]
#[ignore = "needs a fresh isolated ALT PostgreSQL fixture; use run-alt.sh"]
fn real_postgres_queue_lifecycle_survives_restart() {
    let (config, work, pgbin) = fixture();
    let mut store = Store::connect(&config).unwrap();
    let actual: String = store
        .db
        .query_one("SHOW listen_addresses", &[])
        .unwrap()
        .get(0);
    assert!(actual.is_empty());
    assert_eq!(
        store
            .db
            .query_one("SELECT current_user", &[])
            .unwrap()
            .get::<_, String>(0),
        "stratum_experiment"
    );
    println!(
        "PostgreSQL {}, socket only, dedicated SCRAM fixture",
        store
            .db
            .query_one("SHOW server_version", &[])
            .unwrap()
            .get::<_, String>(0)
    );
    store
        .db
        .batch_execute(include_str!("../../../deploy/postgres/0001_server.sql"))
        .unwrap();
    store
        .db
        .execute("INSERT INTO groups VALUES ('lab')", &[])
        .unwrap();
    store
        .db
        .execute(
            "INSERT INTO identities VALUES ($1,'panel-op','operator','lab')",
            &[&OP],
        )
        .unwrap();
    assert!(matches!(
        store.enqueue(OP, "lab", "key-1", "bash"),
        Err(Error::Conflict)
    ));
    assert_eq!(
        store
            .db
            .query_one("SELECT count(*) FROM batches", &[])
            .unwrap()
            .get::<_, i64>(0),
        0
    );
    store
        .db
        .execute(
            "INSERT INTO devices(id,group_id) VALUES ('lab-pc','lab')",
            &[],
        )
        .unwrap();
    store
        .db
        .execute(
            "INSERT INTO identities VALUES ($1,'lab-pc','agent','lab')",
            &[&AGENT],
        )
        .unwrap();
    assert!(matches!(
        store.enqueue(OTHER, "lab", "key-1", "bash"),
        Err(Error::Denied)
    ));
    assert!(matches!(
        store.enqueue(OP, "other", "key-1", "bash"),
        Err(Error::Denied)
    ));

    let ready = Arc::new(Barrier::new(2));
    let threads: Vec<_> = (0..2)
        .map(|_| {
            let ready = ready.clone();
            let cfg = config.clone();
            thread::spawn(move || {
                let mut client = Store::connect(&cfg).unwrap();
                ready.wait();
                client.enqueue(OP, "lab", "key-1", "bash").unwrap()
            })
        })
        .collect();
    let rows: Vec<_> = threads.into_iter().map(|t| t.join().unwrap()).collect();
    assert_eq!(rows[0].batch, rows[1].batch);
    assert_eq!(rows[0].task, rows[1].task);
    assert_ne!(rows[0].created, rows[1].created);
    assert!(matches!(
        store.enqueue(OP, "lab", "key-1", "coreutils"),
        Err(Error::Conflict)
    ));
    assert!(matches!(store.claim(OTHER), Err(Error::Denied)));

    let lease = store.claim(AGENT).unwrap().unwrap();
    assert_eq!(lease.task, rows[0].task);
    assert_eq!(lease.package, "bash");
    assert_eq!(lease.attempt, 1);
    assert!(store.claim(AGENT).unwrap().is_none());
    let detail = r#"{"package":"bash","installed":true,"version":"5.2.15-alt1"}"#;
    assert!(matches!(
        store.report(AGENT, lease.task, 2, Outcome::Applied, detail),
        Err(Error::Conflict)
    ));
    assert!(matches!(
        store.report(OTHER, lease.task, lease.attempt, Outcome::Applied, detail),
        Err(Error::Denied)
    ));
    assert!(store
        .report(AGENT, lease.task, lease.attempt, Outcome::Applied, detail)
        .unwrap());
    assert!(!store
        .report(AGENT, lease.task, lease.attempt, Outcome::Applied, detail)
        .unwrap());
    drop(store);

    let restart = Command::new(pgbin.join("pg_ctl"))
        .arg("-D")
        .arg(work.join("data"))
        .args(["-m", "fast", "-w", "restart"])
        .arg("-l")
        .arg(work.join("postgres.log"))
        .output()
        .unwrap();
    assert!(
        restart.status.success(),
        "fixture postmaster restart failed"
    );
    let mut reopened = Store::connect(&config).unwrap();
    assert_eq!(
        reopened.history(OP, "lab", 0).unwrap(),
        vec![HistoryRow {
            task: lease.task,
            batch: rows[0].batch,
            status: "applied".into(),
            attempt: 1,
            detail: Some(detail.into())
        }]
    );
    assert!(reopened.history(OP, "lab", lease.task).unwrap().is_empty());
    assert!(matches!(
        reopened.history(OTHER, "lab", 0),
        Err(Error::Denied)
    ));
    let events: Vec<String> = reopened
        .db
        .query(
            "SELECT event FROM events WHERE group_id='lab' ORDER BY id",
            &[],
        )
        .unwrap()
        .into_iter()
        .map(|r| r.get(0))
        .collect();
    assert_eq!(events, ["batch.dispatched", "task.leased", "task.applied"]);
    println!("PASS: atomic dispatch rollback, concurrent idempotency, scoped claim, applied replay, and persisted task/audit after PostgreSQL restart");
}

#[test]
fn rejects_tcp_and_ordinary_unix_socket_without_connecting() {
    let mut config = Config::new();
    config.host("127.0.0.1");
    assert!(matches!(Store::connect(&config), Err(Error::Invalid)));
    let mut config = Config::new();
    config.host_path("/run/postgresql");
    assert!(matches!(Store::connect(&config), Err(Error::Invalid)));
}

#[test]
#[ignore = "needs a fresh isolated ALT PostgreSQL fixture"]
fn redeemed_invitation_retries_only_for_same_active_key() {
    let (config, _, _) = fixture();
    let mut store = Store::connect(&config).unwrap();
    store
        .db
        .batch_execute(include_str!("../../../deploy/postgres/0001_server.sql"))
        .unwrap();
    store
        .db
        .execute("INSERT INTO groups VALUES ('lab')", &[])
        .unwrap();
    let invitation: &[u8] = &[4; 32];
    store.db.execute("INSERT INTO invitations VALUES ($1,'lab-pc','lab',floor(extract(epoch FROM clock_timestamp()))::bigint+60,NULL)", &[&invitation]).unwrap();
    assert!(store.enroll(invitation, AGENT).unwrap());
    assert!(!store.enroll(invitation, AGENT).unwrap());
    assert!(matches!(
        store.enroll(invitation, OTHER),
        Err(Error::Unauthorized)
    ));
    store
        .db
        .execute("INSERT INTO revoked_agent_keys VALUES ($1)", &[&AGENT])
        .unwrap();
    assert!(matches!(
        store.enroll(invitation, AGENT),
        Err(Error::Unauthorized)
    ));
    assert_eq!(
        store
            .db
            .query_one(
                "SELECT count(*) FROM events WHERE event='device.enrolled'",
                &[]
            )
            .unwrap()
            .get::<_, i64>(0),
        1
    );
}
