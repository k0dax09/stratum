use super::*;

const PLAN: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/deploy/rollout-schema-sqlite.sql"
));
const STAGE: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/deploy/rollout-stage-schema-sqlite.sql"
));
const PROBE: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/deploy/rollout-probe-schema-sqlite.sql"
));
const RECOVERY: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/deploy/recovery-schema-sqlite.sql"
));

const HEALTH: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/deploy/recovery-health-schema-sqlite.sql"
));

type SchemaEntry = (String, String, Option<String>);

fn schema_snapshot(db: &Connection) -> (i64, Vec<SchemaEntry>) {
    let version = db
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .unwrap();
    let mut stmt = db
        .prepare("SELECT name,type,sql FROM sqlite_schema ORDER BY name")
        .unwrap();
    let names = stmt
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    (version, names)
}

#[test]
fn sqlite_rollout_version_gate_rejects_missing_unversioned_or_malformed_tables_before_writes() {
    let cases: &[(&str, &[&str], &str)] = &[
        ("missing v2 plan", &[], "PRAGMA user_version=2;"),
        (
            "declared v2 missing base tasks",
            &[crate::db::SQLITE_SCHEMA, PLAN],
            "PRAGMA foreign_keys=OFF; DROP TABLE tasks;",
        ),
        (
            "missing v3 stage",
            &[crate::db::SQLITE_SCHEMA, PLAN],
            "PRAGMA user_version=3;",
        ),
        (
            "missing v4 probe",
            &[crate::db::SQLITE_SCHEMA, PLAN, STAGE],
            "PRAGMA user_version=4;",
        ),
        (
            "missing v6 tables",
            &[crate::db::SQLITE_SCHEMA, PLAN, STAGE, PROBE, RECOVERY],
            "PRAGMA user_version=6;",
        ),
        (
            "unversioned health tables",
            &[crate::db::SQLITE_SCHEMA, PLAN, STAGE, PROBE, RECOVERY, HEALTH],
            "PRAGMA user_version=5;",
        ),
        (
            "unversioned health index",
            &[crate::db::SQLITE_SCHEMA, PLAN, STAGE, PROBE, RECOVERY],
            "CREATE UNIQUE INDEX recovery_proofs_nonce_accepted_at ON recovery_proofs(nonce,accepted_at);",
        ),
        (
            "v6 missing parent index",
            &[crate::db::SQLITE_SCHEMA, PLAN, STAGE, PROBE, RECOVERY, HEALTH],
            "DROP INDEX recovery_proofs_nonce_accepted_at;",
        ),
        (
            "v6 unbound health proof",
            &[crate::db::SQLITE_SCHEMA, PLAN, STAGE, PROBE, RECOVERY, HEALTH],
            "DROP TABLE recovery_health_proofs; CREATE TABLE recovery_health_proofs(nonce TEXT PRIMARY KEY NOT NULL,issued_at INTEGER NOT NULL,expires_at INTEGER NOT NULL,proof TEXT NOT NULL,accepted_at INTEGER NOT NULL);",
        ),
        (
            "v6 generated health column",
            &[crate::db::SQLITE_SCHEMA, PLAN, STAGE, PROBE, RECOVERY, HEALTH],
            "ALTER TABLE recovery_health_proofs ADD COLUMN generated TEXT GENERATED ALWAYS AS (nonce) VIRTUAL;",
        ),
        (
            "unversioned plan",
            &[crate::db::SQLITE_SCHEMA, PLAN],
            "PRAGMA user_version=0;",
        ),
        (
            "malformed plan",
            &[crate::db::SQLITE_SCHEMA],
            "CREATE TABLE rollout_plans(id TEXT); PRAGMA user_version=2;",
        ),
        (
            "plan is view",
            &[crate::db::SQLITE_SCHEMA],
            "CREATE VIEW rollout_plans AS SELECT 1; PRAGMA user_version=2;",
        ),
        (
            "unversioned stage",
            &[crate::db::SQLITE_SCHEMA, PLAN, STAGE],
            "PRAGMA user_version=2;",
        ),
        (
            "unversioned probe",
            &[crate::db::SQLITE_SCHEMA, PLAN, STAGE, PROBE],
            "PRAGMA user_version=3;",
        ),
    ];
    for (case, migrations, damage) in cases {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("server.sqlite");
        let name = path.to_str().unwrap();
        let db = Connection::open(name).unwrap();
        for migration in *migrations {
            db.execute_batch(migration).unwrap();
        }
        if !migrations.is_empty() {
            db.execute("INSERT INTO groups(id) VALUES('preserve')", [])
                .unwrap();
        }
        db.execute_batch(damage).unwrap();
        let before = schema_snapshot(&db);
        drop(db);
        assert!(App::open(name, ADMIN).is_err(), "accepted {case}");
        let after = Connection::open(name).unwrap();
        assert_eq!(
            schema_snapshot(&after),
            before,
            "startup modified schema for {case}"
        );
        if !migrations.is_empty() {
            assert_eq!(
                after
                    .query_row("SELECT id FROM groups", [], |r| r.get::<_, String>(0))
                    .unwrap(),
                "preserve"
            );
        }
    }
}

#[test]
fn sqlite_server_open_does_not_initialize_an_agent_or_unrelated_database() {
    for (ddl, query) in [
        ("CREATE TABLE enrollment(singleton INTEGER,token TEXT); INSERT INTO enrollment VALUES(1,'fixture'); CREATE TABLE pending_reissue(singleton INTEGER);","SELECT token FROM enrollment"),
        ("CREATE TABLE todo(value TEXT); INSERT INTO todo VALUES('fixture');","SELECT value FROM todo"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("not-server.sqlite");
        let name = path.to_str().unwrap();
        let db = Connection::open(name).unwrap();
        db.execute_batch(ddl).unwrap();
        let before = schema_snapshot(&db);
        drop(db);
        assert!(App::open(name, ADMIN).is_err(), "opened unrelated database");
        let after = Connection::open(name).unwrap();
        assert_eq!(schema_snapshot(&after), before);
        assert_eq!(after.query_row(query, [], |r| r.get::<_,String>(0)).unwrap(), "fixture");
    }
}

#[test]
fn sqlite_rollout_version_gate_accepts_each_explicit_migration_without_data_loss() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("server.sqlite");
    let name = path.to_str().unwrap();
    drop(App::open(name, ADMIN).unwrap());
    let db = Connection::open(name).unwrap();
    db.execute("INSERT INTO groups(id) VALUES('preserve')", [])
        .unwrap();
    // Legacy pre-rollout version 1 remains readable, but no implicit upgrade.
    db.execute_batch("PRAGMA user_version=1;").unwrap();
    assert!(App::open(name, ADMIN).is_ok());
    db.execute_batch("PRAGMA user_version=0;").unwrap();
    for (version, migration) in [
        (2, PLAN),
        (3, STAGE),
        (4, PROBE),
        (5, RECOVERY),
        (6, HEALTH),
    ] {
        db.execute_batch(migration).unwrap();
        assert!(App::open(name, ADMIN).is_ok(), "valid v{version} failed");
        assert_eq!(
            db.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            version
        );
        assert_eq!(
            db.query_row("SELECT id FROM groups", [], |r| r.get::<_, String>(0))
                .unwrap(),
            "preserve"
        );
    }
}

#[test]
fn sqlite_server_refuses_existing_incompatible_base_columns_before_schema_changes() {
    let cases = [
        (
            "legacy extra groups column",
            Vec::<&str>::new(),
            "CREATE TABLE groups(id TEXT PRIMARY KEY,extra TEXT); CREATE TABLE devices(id TEXT PRIMARY KEY,group_id TEXT,last_seen_at INTEGER); INSERT INTO groups(id) VALUES('preserve');",
        ),
        (
            "legacy missing devices column",
            vec![],
            "CREATE TABLE groups(id TEXT PRIMARY KEY); CREATE TABLE devices(id TEXT PRIMARY KEY,group_id TEXT); INSERT INTO groups(id) VALUES('preserve');",
        ),
        (
            "v2 extra base column",
            vec![crate::db::SQLITE_SCHEMA, PLAN],
            "ALTER TABLE devices ADD COLUMN extra TEXT; INSERT INTO groups(id) VALUES('preserve');",
        ),
        (
            "v5 hidden generated base column",
            vec![crate::db::SQLITE_SCHEMA, PLAN, STAGE, PROBE, RECOVERY],
            "ALTER TABLE groups ADD COLUMN generated TEXT GENERATED ALWAYS AS (id || 'x') VIRTUAL; INSERT INTO groups(id) VALUES('preserve');",
        ),
    ];
    let mut failures = Vec::new();
    for (case, migrations, damage) in cases {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("server.sqlite");
        let name = path.to_str().unwrap();
        let db = Connection::open(name).unwrap();
        for migration in migrations {
            db.execute_batch(migration).unwrap();
        }
        db.execute_batch(damage).unwrap();
        let before = schema_snapshot(&db);
        drop(db);
        let original_bytes = std::fs::read(&path).unwrap();
        let result = App::open(name, ADMIN);
        let accepted = result.is_ok();
        drop(result);
        let after = Connection::open(name).unwrap();
        if accepted
            || schema_snapshot(&after) != before
            || std::fs::read(&path).unwrap() != original_bytes
        {
            failures.push((case, accepted, schema_snapshot(&after) != before));
        }
        assert_eq!(
            after
                .query_row("SELECT id FROM groups", [], |r| r.get::<_, String>(0))
                .unwrap(),
            "preserve"
        );
    }
    assert!(
        failures.is_empty(),
        "accepted or mutated incompatible base schema: {failures:?}"
    );
}

#[test]
fn sqlite_server_refuses_foreign_application_marker_before_initialization() {
    for schema in ["", crate::db::SQLITE_SCHEMA] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("foreign.sqlite");
        let name = path.to_str().unwrap();
        let db = Connection::open(name).unwrap();
        db.execute_batch(schema).unwrap();
        db.execute_batch("PRAGMA application_id=305419896;")
            .unwrap();
        drop(db);
        let original_bytes = std::fs::read(&path).unwrap();
        assert!(
            App::open(name, ADMIN).is_err(),
            "opened foreign application DB"
        );
        assert_eq!(std::fs::read(&path).unwrap(), original_bytes);
    }
}

#[test]
fn sqlite_recognizable_legacy_base_retains_forward_creation() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("legacy.sqlite");
    let name = path.to_str().unwrap();
    let db = Connection::open(name).unwrap();
    db.execute_batch("CREATE TABLE groups(id TEXT PRIMARY KEY NOT NULL);
        CREATE TABLE devices(id TEXT PRIMARY KEY NOT NULL,group_id TEXT NOT NULL,last_seen_at INTEGER);
        INSERT INTO groups VALUES('preserve'); INSERT INTO devices(id,group_id) VALUES('pc','preserve');").unwrap();
    drop(db);
    drop(App::open(name, ADMIN).unwrap());
    let db = Connection::open(name).unwrap();
    assert_eq!(
        db.query_row("SELECT group_id FROM devices WHERE id='pc'", [], |r| r
            .get::<_, String>(
            0
        ))
        .unwrap(),
        "preserve"
    );
    assert_eq!(
        db.query_row("SELECT count(*) FROM identities", [], |r| r
            .get::<_, i64>(0))
            .unwrap(),
        0
    );
    assert_eq!(
        db.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        0
    );
}

fn group_index_exists(db: &Connection) -> bool {
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_index_list('devices') WHERE name='devices_by_group')",
        [],
        |row| row.get(0),
    )
    .unwrap()
}

#[test]
fn device_group_index_is_created_on_fresh_and_legacy_open_without_version_bump() {
    let dir = tempfile::tempdir().unwrap();
    let fresh = dir.path().join("fresh.sqlite");
    drop(crate::api::App::open(fresh.to_str().unwrap(), &"a".repeat(64)).unwrap());
    assert!(group_index_exists(&Connection::open(fresh).unwrap()));

    for version in 0..=7 {
        let file = dir.path().join(format!("legacy-{version}.sqlite"));
        let db = Connection::open(&file).unwrap();
        db.execute_batch(crate::db::SQLITE_SCHEMA).unwrap();
        // Represent the pre-index schema from before this optimization.
        db.execute_batch("DROP INDEX IF EXISTS devices_by_group;")
            .unwrap();
        if version == 1 {
            db.execute_batch("PRAGMA user_version=1;").unwrap();
        }
        for (introduced, sql) in (2..=6).zip([PLAN, STAGE, PROBE, RECOVERY, HEALTH].iter()) {
            if version >= introduced {
                db.execute_batch(sql).unwrap();
            }
        }
        if version == 7 {
            db.execute_batch(include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/deploy/service-operations-schema-sqlite.sql"
            )))
            .unwrap();
        }
        db.execute_batch(
            "INSERT INTO groups(id) VALUES('preserve');
             INSERT INTO devices(id,group_id,last_seen_at) VALUES('pc','preserve',123);
             INSERT INTO batches(actor,request_key,group_id,action) VALUES('admin','req','preserve','{}');
             INSERT INTO tasks(batch_id,device_id,status,attempt,detail) VALUES(1,'pc','applied',1,'receipt');
             INSERT INTO events(group_id,actor,event,object,attempt,at) VALUES('preserve','agent/pc','task.applied','1',1,124);",
        ).unwrap();
        assert!(!group_index_exists(&db));
        crate::db::sqlite_version::validate(&db).unwrap();
        let snapshot = |db: &Connection| {
            db.query_row(
                "SELECT g.id,d.id,d.last_seen_at,t.id,t.detail,e.at
                 FROM groups g JOIN devices d ON d.group_id=g.id
                 JOIN tasks t ON t.device_id=d.id JOIN events e ON e.object=CAST(t.id AS TEXT)",
                [],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, i64>(3)?,
                        row.get::<_, String>(4)?,
                        row.get::<_, i64>(5)?,
                    ))
                },
            )
            .unwrap()
        };
        let before = snapshot(&db);
        drop(db);
        for _ in 0..2 {
            drop(crate::api::App::open(file.to_str().unwrap(), &"a".repeat(64)).unwrap());
            let reopened = Connection::open(&file).unwrap();
            assert!(group_index_exists(&reopened), "v{version}");
            assert_eq!(snapshot(&reopened), before);
            assert_eq!(
                reopened
                    .query_row("PRAGMA user_version", [], |row| row.get::<_, i64>(0))
                    .unwrap(),
                version
            );
            assert_eq!(
                reopened
                    .query_row("PRAGMA integrity_check", [], |row| row.get::<_, String>(0))
                    .unwrap(),
                "ok"
            );
            assert_eq!(
                reopened
                    .query_row("SELECT count(*) FROM pragma_foreign_key_check", [], |row| {
                        row.get::<_, i64>(0)
                    })
                    .unwrap(),
                0
            );
        }
        // Manual rollback removes only the optional physical structure.
        let db = Connection::open(&file).unwrap();
        db.execute_batch("BEGIN IMMEDIATE; DROP INDEX devices_by_group; ROLLBACK;")
            .unwrap();
        assert!(group_index_exists(&db));
        db.execute_batch("BEGIN IMMEDIATE; DROP INDEX devices_by_group; COMMIT;")
            .unwrap();
        assert!(!group_index_exists(&db));
        crate::db::sqlite_version::validate(&db).unwrap();
        assert_eq!(snapshot(&db), before);
    }
}

#[test]
fn device_group_index_conflicts_are_refused_before_schema_writes() {
    for ddl in [
        "CREATE INDEX devices_by_group ON devices(id,group_id);",
        "CREATE INDEX devices_by_group ON devices(group_id,id) WHERE last_seen_at IS NOT NULL;",
        "CREATE UNIQUE INDEX devices_by_group ON devices(group_id,id);",
        "CREATE INDEX devices_by_group ON devices(group_id,id DESC);",
        "CREATE INDEX devices_by_group ON devices(group_id,lower(id));",
        "CREATE INDEX devices_by_group ON devices(group_id COLLATE NOCASE,id);",
        "CREATE INDEX devices_by_group ON groups(id);",
        "CREATE TABLE devices_by_group (keep TEXT);",
        "CREATE VIEW devices_by_group AS SELECT 1;",
    ] {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("conflict.sqlite");
        let db = Connection::open(&file).unwrap();
        db.execute_batch(crate::db::SQLITE_SCHEMA).unwrap();
        db.execute_batch("DROP INDEX IF EXISTS devices_by_group; DROP TABLE events;")
            .unwrap();
        db.execute_batch(ddl).unwrap();
        // A valid v0 legacy database may omit events. An index conflict
        // must be refused before even the normal base initializer runs.
        let before: Vec<(String, String, Option<String>)> = db
            .prepare("SELECT name,type,sql FROM sqlite_schema ORDER BY name")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        drop(db);
        let result = crate::api::App::open(file.to_str().unwrap(), &"a".repeat(64));
        assert!(result.is_err(), "accepted {ddl}");
        let db = Connection::open(file).unwrap();
        let after: Vec<(String, String, Option<String>)> = db
            .prepare("SELECT name,type,sql FROM sqlite_schema ORDER BY name")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(before, after, "modified schema for {ddl}");
    }
}

#[test]
fn device_group_index_bounds_sparse_roster_work_and_preserves_exact_observations() {
    use rusqlite::{params, types::Value, StatementStatus};
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("perf.sqlite");
    let db = Connection::open(&file).unwrap();
    db.execute_batch(crate::db::SQLITE_SCHEMA).unwrap();
    db.execute_batch("DROP INDEX IF EXISTS devices_by_group;
        INSERT INTO groups(id) VALUES ('empty'),('target'),('oversize'),('unrelated');
        WITH RECURSIVE n(i) AS (VALUES(0) UNION ALL SELECT i+1 FROM n WHERE i<19999)
           INSERT INTO devices(id,group_id) SELECT printf('x%06d',i),'unrelated' FROM n;
        WITH RECURSIVE n(i) AS (VALUES(0) UNION ALL SELECT i+1 FROM n WHERE i<63)
           INSERT INTO devices(id,group_id,last_seen_at) SELECT printf('t%02d',i),'target',100+i FROM n;
        WITH RECURSIVE n(i) AS (VALUES(0) UNION ALL SELECT i+1 FROM n WHERE i<64)
           INSERT INTO devices(id,group_id) SELECT printf('z%02d',i),'oversize' FROM n;
        INSERT INTO batches(actor,request_key,group_id,action) VALUES ('admin','target','target','{\"type\":\"module_status\",\"id\":\"probe\"}');
        INSERT INTO tasks(batch_id,device_id,status,attempt,detail)
           SELECT 1,id,'applied',1,'{\"module\":\"probe\",\"state\":\"missing\",\"release\":null}' FROM devices WHERE group_id='target';
        INSERT INTO events(group_id,actor,event,object,attempt,at)
           SELECT 'target','agent/'||device_id,'task.applied',CAST(id AS TEXT),1,200 FROM tasks;
        INSERT INTO batches(actor,request_key,group_id,action) VALUES ('admin','unrelated','unrelated','{\"type\":\"module_status\",\"id\":\"probe\"}');
        INSERT INTO tasks(batch_id,device_id,status,attempt,detail)
           SELECT 2,id,'applied',1,'{\"module\":\"probe\",\"state\":\"missing\",\"release\":null}' FROM devices WHERE group_id='unrelated' LIMIT 500;
        INSERT INTO events(group_id,actor,event,object,attempt,at)
           SELECT 'unrelated','agent/'||device_id,'task.applied',CAST(id AS TEXT),1,200 FROM tasks WHERE batch_id=2;").unwrap();
    let evaluate = |db: &Connection, sql: &str, args: &[&dyn rusqlite::ToSql]| {
        let mut stmt = db.prepare(sql).unwrap();
        let columns = stmt.column_count();
        let rows: Vec<Vec<Value>> = stmt
            .query_map(args, |row| {
                (0..columns)
                    .map(|idx| row.get(idx))
                    .collect::<Result<_, _>>()
            })
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        let steps = stmt.get_status(StatementStatus::VmStep);
        (rows, steps)
    };
    let count = "SELECT count(*) FROM (SELECT id FROM devices WHERE group_id=?1 LIMIT ?2)";
    let observe = include_str!("../../storage/sql/module_observations.sqlite.sql");
    let list = "SELECT id,last_seen_at FROM devices WHERE group_id=?1 ORDER BY id";
    let collect = |db: &Connection| {
        let mut result = Vec::new();
        for group in ["empty", "target", "oversize"] {
            result.push(evaluate(db, count, params![group, 65_i64]));
            if group != "oversize" {
                result.push(evaluate(
                    db,
                    observe,
                    params![group, "probe", Option::<&str>::None],
                ));
                result.push(evaluate(db, list, params![group]));
            }
        }
        result
    };
    let before = collect(&db);
    drop(db);
    // The actual deployed server open applies the optional optimization.
    drop(App::open(file.to_str().unwrap(), ADMIN).unwrap());
    let db = Connection::open(file).unwrap();
    let after = collect(&db);
    assert_eq!(after[0].0, vec![vec![Value::Integer(0)]]);
    assert_eq!(after[3].0, vec![vec![Value::Integer(64)]]);
    assert_eq!(after[6].0, vec![vec![Value::Integer(65)]]);
    assert_eq!(after[4].0.len(), 64);
    for ((before_rows, before_steps), (after_rows, after_steps)) in before.iter().zip(&after) {
        assert_eq!(before_rows, after_rows);
        // VM instruction counts on the same bundled engine, not wall time.
        assert!(
            after_steps * 5 < *before_steps,
            "query still scans unrelated devices: {before_steps} -> {after_steps}"
        );
    }
}
