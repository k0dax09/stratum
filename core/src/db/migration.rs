//! Offline staged SQLite snapshot to PostgreSQL v1. No runtime fallback.
use rusqlite::{types::ValueRef, Connection, OpenFlags};
use serde_json::{Map, Value};
use std::{fmt, os::unix::fs::MetadataExt, path::Path};

pub(crate) const TABLES: [(&str, &str); 10] = [
    ("groups", "id"),
    ("group_packages", "group_id,name"),
    ("devices", "id,group_id,last_seen_at"),
    ("batches", "id,actor,request_key,group_id,action"),
    (
        "tasks",
        "id,batch_id,device_id,status,attempt,lease_until,detail",
    ),
    ("events", "id,group_id,actor,event,object,attempt,at"),
    ("identities", "digest,id,role,group_id"),
    (
        "invitations",
        "digest,device_id,group_id,expires_at,redeemed_digest",
    ),
    ("revoked_agent_keys", "digest"),
    ("key_reissue_invitations", "digest,superseded"),
];
pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

const FILE_LIMIT: u64 = 64 * 1024 * 1024;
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

pub(crate) struct Plan {
    pub(crate) data: Map<String, Value>,
    restart: Vec<(&'static str, i64)>,
}

fn has_sidecar(path: &Path) -> bool {
    ["-wal", "-shm", "-journal"].iter().any(|suffix| {
        let mut side = path.as_os_str().to_owned();
        side.push(suffix);
        // Reject even inaccessible or dangling sidecars.
        !matches!(std::fs::symlink_metadata(side),Err(e) if e.kind()==std::io::ErrorKind::NotFound)
    })
}

impl Plan {
    pub(crate) fn read(path: &Path) -> Result<Self, PlanError> {
        let meta = std::fs::symlink_metadata(path)?;
        if !path.is_absolute()
            || path.canonicalize()? != path
            || !meta.is_file()
            || meta.nlink() != 1
            || meta.mode() & 0o377 != 0
            || meta.len() > FILE_LIMIT
            || has_sidecar(path)
        {
            return Err(PlanError("use a detached, read-only private SQLite backup (0400), without WAL/SHM/journal files, at most 64 MiB"));
        }
        let mut uri =
            reqwest::Url::from_file_path(path).map_err(|_| PlanError("invalid snapshot path"))?;
        uri.query_pairs_mut()
            .append_pair("mode", "ro")
            .append_pair("immutable", "1");
        let mut db = Connection::open_with_flags(
            uri.as_str(),
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI,
        )?;
        db.execute_batch("PRAGMA query_only=ON; PRAGMA trusted_schema=OFF;")?;
        let tx = db.transaction()?;
        validate_schema(&tx)?;
        let integrity: String = tx.query_row("PRAGMA quick_check", [], |r| r.get(0))?;
        if integrity != "ok" || tx.prepare("PRAGMA foreign_key_check")?.exists([])? {
            return Err(PlanError("SQLite integrity or foreign-key check failed"));
        }
        for (sql,message) in [
            ("SELECT EXISTS(SELECT 1 FROM tasks WHERE status='leased' OR lease_until IS NOT NULL)","live leases not supported"),
            ("SELECT EXISTS(SELECT 1 FROM tasks t JOIN devices d ON d.id=t.device_id JOIN batches b ON b.id=t.batch_id WHERE d.group_id<>b.group_id OR t.attempt<0)","inconsistent task binding or attempt"),
            ("SELECT EXISTS(SELECT 1 FROM identities i WHERE length(i.digest)<>32 OR (i.role='agent' AND NOT EXISTS(SELECT 1 FROM devices d WHERE d.id=i.id AND d.group_id=i.group_id)))","inconsistent identity binding or digest"),
            ("SELECT EXISTS(SELECT 1 FROM invitations v WHERE length(v.digest)<>32 OR EXISTS(SELECT 1 FROM identities i WHERE i.digest=v.digest) OR (v.redeemed_digest IS NOT NULL AND NOT EXISTS(SELECT 1 FROM identities i WHERE i.digest=v.redeemed_digest AND i.id=v.device_id AND i.group_id=v.group_id AND i.role='agent')))","inconsistent invitation binding or reservation"),
            ("SELECT EXISTS(SELECT 1 FROM key_reissue_invitations r JOIN invitations v USING(digest) WHERE NOT EXISTS(SELECT 1 FROM devices d WHERE d.id=v.device_id AND d.group_id=v.group_id))","inconsistent replacement invitation binding"),
            ("SELECT EXISTS(SELECT 1 FROM revoked_agent_keys r JOIN identities i ON i.digest=r.digest WHERE i.role<>'agent')","revocation does not reference an agent"),
            ("SELECT EXISTS(SELECT 1 FROM identities i WHERE i.role='agent' AND NOT EXISTS(SELECT 1 FROM revoked_agent_keys r WHERE r.digest=i.digest) GROUP BY i.id HAVING count(*)>1)","multiple active keys for a device"),
        ] {
            if tx.query_row(sql,[],|r|r.get::<_,bool>(0))? {return Err(PlanError(message));}
        }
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
        let after = std::fs::symlink_metadata(path)?;
        if (
            meta.dev(),
            meta.ino(),
            meta.len(),
            meta.mtime(),
            meta.mtime_nsec(),
        ) != (
            after.dev(),
            after.ino(),
            after.len(),
            after.mtime(),
            after.mtime_nsec(),
        ) || has_sidecar(path)
        {
            return Err(PlanError("SQLite snapshot changed during read"));
        }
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
    let source = structure(db)?;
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
    use std::os::unix::fs::PermissionsExt;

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
