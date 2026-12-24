//! Offline staged SQLite snapshot to PostgreSQL v1. No runtime fallback.
use super::sqlite_snapshot;
use rusqlite::{types::ValueRef, Connection};
use serde_json::{Map, Value};
use std::{fmt, path::Path};

pub(crate) use crate::db::BASE_FIELDS as TABLES;
pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

const PAYLOAD_LIMIT: usize = 32 * 1024 * 1024;
pub(crate) const GATES: &str =
    "SELECT pg_advisory_xact_lock(821243,2); SELECT pg_advisory_xact_lock(821243,1);";
pub(crate) const TEMP: &str = "CREATE TEMP TABLE import_payload (doc jsonb) ON COMMIT DROP;";

#[derive(Debug)]
pub(crate) struct PlanError(&'static str);
impl fmt::Display for PlanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for PlanError {}
impl From<rusqlite::Error> for PlanError {
    fn from(_: rusqlite::Error) -> Self {
        Self("SQLite source query failed or source schema is inconsistent")
    }
}
impl From<std::io::Error> for PlanError {
    fn from(_: std::io::Error) -> Self {
        Self("could not open the private SQLite snapshot")
    }
}
impl From<sqlite_snapshot::SnapshotError> for PlanError {
    fn from(error: sqlite_snapshot::SnapshotError) -> Self {
        Self(error.message())
    }
}

pub(crate) struct Plan {
    pub(crate) data: Map<String, Value>,
    restart: Vec<(&'static str, i64)>,
}

impl Plan {
    pub(crate) fn read(path: &Path) -> Result<Self, PlanError> {
        let (mut db, identity) = sqlite_snapshot::open_private(path)?;
        let tx = db.transaction()?;
        validate_schema(&tx)?;
        sqlite_snapshot::validate_integrity(&tx)?;
        if sqlite_snapshot::outstanding_leases(&tx)? > 0 {
            return Err(PlanError("live leases not supported"));
        }
        sqlite_snapshot::validate_base_bindings(&tx)?;
        let high: i64 = tx.query_row(
            "SELECT coalesce((SELECT seq FROM sqlite_sequence WHERE name='tasks'),0)",
            [],
            |r| r.get(0),
        )?;
        let mut data = Map::new();
        let mut restart = Vec::new();
        for (table, fields) in TABLES {
            let mut max_id = if table == "tasks" { high } else { 0 };
            let mut stmt = tx.prepare(&format!("SELECT {fields} FROM {table}"))?;
            let mut rows = stmt.query([])?;
            let mut values = Vec::new();
            while let Some(row) = rows.next()? {
                let mut value = Map::new();
                for (i, name) in fields.split(',').enumerate() {
                    let item = match row.get_ref(i)? {
                        ValueRef::Null => Value::Null,
                        ValueRef::Integer(n) => {
                            if name == "id" {
                                if n <= 0 {
                                    return Err(PlanError(
                                        "non-positive SQLite history or task ID",
                                    ));
                                }
                                max_id = max_id.max(n);
                            }
                            n.into()
                        }
                        ValueRef::Text(s) => {
                            let raw = std::str::from_utf8(s)
                                .map_err(|_| PlanError("source contains invalid UTF-8"))?;
                            if raw.contains('\0') {
                                return Err(PlanError(
                                    "source text contains an unsupported NUL character",
                                ));
                            }
                            if table == "batches" && name == "action" {
                                let action = serde_json::from_str::<crate::contract::Action>(raw)
                                    .map_err(|_| {
                                    PlanError("source contains an invalid task action")
                                })?;
                                if !action.validate() {
                                    return Err(PlanError(
                                        "source contains an invalid task action",
                                    ));
                                }
                            }
                            raw.into()
                        }
                        ValueRef::Blob(b) if matches!(name, "digest" | "redeemed_digest") => {
                            Value::String(format!("\\x{}", hex(b)))
                        }
                        _ => return Err(PlanError("source contains an unsupported column value")),
                    };
                    value.insert(name.into(), item);
                }
                values.push(Value::Object(value));
            }
            data.insert(table.into(), Value::Array(values));
            if matches!(table, "batches" | "tasks" | "events") {
                restart.push((
                    table,
                    max_id
                        .checked_add(1)
                        .ok_or(PlanError("identity range exhausted"))?,
                ));
            }
        }
        tx.commit()?;
        sqlite_snapshot::ensure_unchanged(path, &identity)?;
        let plan = Self { data, restart };
        plan.payload()?;
        Ok(plan)
    }

    pub(crate) fn payload(&self) -> Result<String, PlanError> {
        let text = serde_json::to_string(&self.data)
            .map_err(|_| PlanError("could not serialize validated snapshot"))?;
        if text.len() > PAYLOAD_LIMIT {
            return Err(PlanError(
                "snapshot exceeds the 32 MiB migration payload limit",
            ));
        }
        Ok(text)
    }

    pub(crate) fn guard_sql(&self) -> String {
        let names = TABLES.map(|(t, _)| t);
        let mut sql = format!("LOCK TABLE {} IN ACCESS EXCLUSIVE MODE;", names.join(","));
        for table in names {
            sql.push_str(&format!("DO $$ BEGIN IF EXISTS (SELECT 1 FROM {table}) THEN RAISE EXCEPTION 'target is occupied'; END IF; END $$;"));
        }
        sql
    }

    pub(crate) fn import_sql(&self) -> String {
        let mut sql = String::new();
        for (table, fields) in TABLES {
            let clause = if matches!(table, "batches" | "tasks" | "events") {
                " OVERRIDING SYSTEM VALUE"
            } else {
                ""
            };
            sql.push_str(&format!("INSERT INTO {table} ({fields}){clause} SELECT {fields} FROM import_payload, LATERAL jsonb_populate_recordset(NULL::{table}, doc->'{table}');
            DO $$ BEGIN IF EXISTS (
              (SELECT to_jsonb(t) FROM {table} t EXCEPT ALL SELECT jsonb_array_elements(doc->'{table}') FROM import_payload)
              UNION ALL
              (SELECT jsonb_array_elements(doc->'{table}') FROM import_payload EXCEPT ALL SELECT to_jsonb(t) FROM {table} t)
            ) THEN RAISE EXCEPTION 'import verification failed: {table}'; END IF; END $$;"));
        }
        for (table, next) in &self.restart {
            sql.push_str(&format!(
                "ALTER TABLE {table} ALTER COLUMN id RESTART WITH {next};"
            ));
        }
        sql
    }
}

fn validate_schema(db: &Connection) -> Result<(), PlanError> {
    let reference = Connection::open_in_memory()?;
    reference.execute_batch(include_str!("schema.sql"))?;
    fn structure(
        db: &Connection,
    ) -> Result<Vec<(String, String, Option<String>)>, rusqlite::Error> {
        // SQLite normalizes old IF NOT EXISTS; compare table/columns rather
        // than formatting of CREATE statements. Reject unknown objects.
        let mut stmt=db.prepare("SELECT type,name,sql FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%' ORDER BY type,name")?;
        let items = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
        items.collect()
    }
    // Legacy and optimized snapshots have the same logical schema. Never
    // ignore an unknown object simply because its name matches our index.
    if !super::sqlite_version::valid_optional_device_group_index(db)? {
        return Err(PlanError(
            "inconsistent optional SQLite devices_by_group index",
        ));
    }
    let mut source = structure(db)?;
    source.retain(|(kind, name, _)| {
        !(kind == "index" && name == super::sqlite_version::DEVICE_GROUP_INDEX)
    });
    let expected = structure(&reference)?;
    if source
        .iter()
        .map(|(t, n, _)| (t, n))
        .ne(expected.iter().map(|(t, n, _)| (t, n)))
    {
        return Err(PlanError(
            "SQLite schema contains missing or unknown objects",
        ));
    }
    type ColumnShape = (String, String, i64, i64, i64);
    for (table, _) in TABLES {
        let sql=format!("SELECT name,type,\"notnull\",pk,hidden FROM pragma_table_xinfo('{table}') ORDER BY cid");
        fn cols(db: &Connection, sql: &str) -> Result<Vec<ColumnShape>, rusqlite::Error> {
            let mut stmt = db.prepare(sql)?;
            let rows = stmt.query_map([], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
            })?;
            rows.collect()
        }
        if cols(db, &sql)? != cols(&reference, &sql)? {
            return Err(PlanError("SQLite schema columns are not compatible"));
        }
    }
    if db.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))? != 0 {
        return Err(PlanError("unknown SQLite schema version"));
    }
    Ok(())
}

// The standalone example includes this module but doesn't run the real CLI.
#[allow(dead_code)]
pub(crate) fn fixture_sql(plan: &Plan) {
    let payload = hex(plan.payload().expect("bounded plan").as_bytes());
    println!(r"\set ON_ERROR_STOP on");
    println!(r"\set VERBOSITY terse");
    println!(
        "BEGIN; SET LOCAL search_path=pg_catalog,public; SET LOCAL bytea_output='hex'; {GATES}"
    );
    println!("DO $$ BEGIN IF (SELECT array_agg(version) FROM stratum_schema_migrations) IS DISTINCT FROM ARRAY[1] THEN RAISE EXCEPTION 'target requires schema v1'; END IF; END $$;");
    println!("{} {TEMP}", plan.guard_sql());
    println!("INSERT INTO import_payload VALUES (convert_from(decode('{payload}','hex'),'UTF8')::jsonb);");
    println!("{}", plan.import_sql());
    println!("COMMIT;");
}

#[cfg(test)]
mod rollout_schema_tests {
    use super::*;
    use rusqlite::OpenFlags;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn sqlite_import_accepts_optional_group_index_but_refuses_other_objects() {
        let fixture = tempfile::tempdir().unwrap();
        let payload = |suffix: &str, extra: &str| {
            let path = fixture.path().join(format!("{suffix}.sqlite"));
            let db = Connection::open(&path).unwrap();
            db.execute_batch(include_str!("schema.sql")).unwrap();
            db.execute_batch(
                "INSERT INTO groups VALUES('lab'); INSERT INTO devices VALUES('pc','lab',NULL);",
            )
            .unwrap();
            db.execute_batch(extra).unwrap();
            db.execute_batch("PRAGMA journal_mode=DELETE;").unwrap();
            drop(db);
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400)).unwrap();
            let before = std::fs::read(&path).unwrap();
            let plan = Plan::read(&path).map(|plan| plan.payload().unwrap());
            assert_eq!(std::fs::read(&path).unwrap(), before);
            plan
        };
        let legacy = payload("legacy", "").unwrap();
        let optimized = payload(
            "indexed",
            "CREATE INDEX devices_by_group ON devices(group_id COLLATE BINARY,id COLLATE BINARY);",
        )
        .unwrap();
        assert_eq!(legacy, optimized);
        assert!(payload(
            "wrong",
            "CREATE INDEX devices_by_group ON devices(id,group_id);"
        )
        .is_err());
        assert!(payload(
            "extra",
            "CREATE INDEX other_device_idx ON devices(group_id);"
        )
        .is_err());
        assert!(payload("missing", "DROP INDEX tasks_by_device;").is_err());
    }

    #[test]
    fn old_sqlite_import_still_reads_v1_but_never_silently_drops_v2_registry() {
        let fixture = tempfile::tempdir().unwrap();
        let path = fixture.path().join("migration.sqlite");
        let db = Connection::open(&path).unwrap();
        db.execute_batch(include_str!("schema.sql")).unwrap();
        db.execute_batch("PRAGMA journal_mode=DELETE;").unwrap();
        drop(db);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400)).unwrap();
        assert!(Plan::read(&path).is_ok());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let db = Connection::open(&path).unwrap();
        db.execute_batch(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/deploy/rollout-schema-sqlite.sql"
        )))
        .unwrap();
        db.execute(
            "INSERT INTO rollout_plans(id,plan) VALUES ('preserve','{}')",
            [],
        )
        .unwrap();
        drop(db);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400)).unwrap();
        assert!(Plan::read(&path).is_err());
        let db = Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        assert_eq!(
            db.query_row("SELECT id FROM rollout_plans", [], |row| row
                .get::<_, String>(0))
                .unwrap(),
            "preserve"
        );
    }
}
