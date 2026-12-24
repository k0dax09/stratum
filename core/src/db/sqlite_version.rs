//! Fail-closed startup checks before the base schema can create tables.
//! Versioned rollout storage is migrated explicitly on a stopped server.
use rusqlite::Connection;

pub(super) const VERSIONED_TABLES: &[(i64, &str, &[&str])] = &[
    (
        2,
        "rollout_plans",
        &["id", "plan", "phase", "reason", "created_at", "stopped_at"],
    ),
    (
        3,
        "rollout_stages",
        &["rollout_id", "stage", "batch_id", "approved_at"],
    ),
    (
        4,
        "rollout_probes",
        &[
            "rollout_id",
            "target_stage",
            "prior_stage",
            "batch_id",
            "created_at",
        ],
    ),
    (
        5,
        "recovery_provider_keys",
        &["device_id", "public_key", "registered_at"],
    ),
    (
        5,
        "recovery_challenges",
        &[
            "nonce",
            "task_id",
            "attempt",
            "device_id",
            "rollout_id",
            "payload",
            "issued_at",
            "expires_at",
        ],
    ),
    (
        5,
        "recovery_proofs",
        &["nonce", "task_id", "attempt", "proof", "accepted_at"],
    ),
    (
        6,
        "recovery_health_challenges",
        &[
            "nonce",
            "recovery_nonce",
            "prior_accepted_at",
            "payload",
            "issued_at",
            "expires_at",
        ],
    ),
    (
        6,
        "recovery_health_proofs",
        &["nonce", "issued_at", "expires_at", "proof", "accepted_at"],
    ),
    (
        7,
        "service_operation_epochs",
        &["id", "started_at", "closed_at"],
    ),
    (
        7,
        "service_operations",
        &[
            "id",
            "epoch",
            "device_id",
            "group_id",
            "credential",
            "request",
            "created_at",
        ],
    ),
    (
        7,
        "service_operation_issues",
        &["operation_id", "issued_at", "deadline"],
    ),
    (
        7,
        "service_operation_results",
        &[
            "operation_id",
            "issued_at",
            "deadline",
            "terminal_at",
            "outcome",
            "receipt",
        ],
    ),
];

pub(super) const DEVICE_GROUP_INDEX: &str = "devices_by_group";

/// This physical acceleration is optional for all logical versions. Accept
/// the legacy absence or the exact ordinary two-column nonunique index only.
pub(super) fn valid_optional_device_group_index(db: &Connection) -> rusqlite::Result<bool> {
    db.query_row(
        r#"SELECT NOT EXISTS(SELECT 1 FROM sqlite_schema WHERE lower(name)=?1)
           OR (EXISTS(SELECT 1 FROM pragma_index_list('devices') WHERE name=?1
                      AND "unique"=0 AND origin='c' AND partial=0)
               AND (SELECT count(*) FROM pragma_index_xinfo(?1) WHERE "key"=1)=2
               AND EXISTS(SELECT 1 FROM pragma_index_xinfo(?1) WHERE seqno=0
                          AND name='group_id' AND "key"=1 AND "desc"=0 AND coll='BINARY')
               AND EXISTS(SELECT 1 FROM pragma_index_xinfo(?1) WHERE seqno=1
                          AND name='id' AND "key"=1 AND "desc"=0 AND coll='BINARY'))"#,
        [DEVICE_GROUP_INDEX],
        |row| row.get(0),
    )
}

pub(crate) fn validate(db: &Connection) -> Result<(), Box<dyn std::error::Error>> {
    if !super::unmarked_application(db)? {
        return Err("unsupported SQLite server application marker".into());
    }
    let version: i64 = db.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    if !matches!(version, 0..=7) {
        return Err("unsupported SQLite server schema version".into());
    }

    let mut stmt =
        db.prepare("SELECT name,type FROM sqlite_schema WHERE substr(lower(name),1,7)<>'sqlite_'")?;
    let objects = stmt
        .query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    let exists = |name: &str| {
        objects
            .iter()
            .any(|(stored, _)| stored.eq_ignore_ascii_case(name))
    };
    let is_table = |name: &str| {
        objects
            .iter()
            .any(|(stored, kind)| stored == name && kind == "table")
    };

    // A fresh empty DB is allowed. Never initialize an agent's enrollment
    // database or an unrelated SQLite application by adding server tables.
    if exists("enrollment") || exists("pending_reissue") {
        return Err("agent-local SQLite database cannot be opened as a server".into());
    }
    if !objects.is_empty() && (!is_table("groups") || !is_table("devices")) {
        return Err("not a recognizable Stratum server SQLite database".into());
    }
    // Pre-rollout v0/v1 servers retain the historical base create-if-missing
    // behavior. Explicit v2+ migrations require all base tables, so missing
    // ones must not be silently recreated as empty tables.
    for (table, fields) in super::BASE_FIELDS {
        if !exists(table) {
            if version >= 2 {
                return Err("incomplete base tables in versioned SQLite server schema".into());
            }
            continue;
        }
        let expected: Vec<_> = fields.split(',').collect();
        if !is_table(table) || !super::columns_match(db, table, &expected)? {
            return Err("inconsistent SQLite server base columns or table type".into());
        }
    }

    if !valid_optional_device_group_index(db)? {
        return Err("inconsistent optional SQLite devices_by_group index".into());
    }

    for &(introduced, table, fields) in VERSIONED_TABLES {
        if version < introduced {
            if exists(table) {
                return Err(if introduced == 7 {
                    "unversioned SQLite service operation registry"
                } else if introduced >= 5 {
                    "unversioned SQLite recovery registry"
                } else {
                    "unversioned SQLite rollout registry"
                }
                .into());
            }
            continue;
        }
        if !is_table(table) {
            return Err(if introduced == 5 {
                "missing SQLite v5 recovery table".into()
            } else if introduced == 7 {
                format!("inconsistent SQLite v7 service operation table {table}")
            } else if introduced == 6 {
                format!("missing SQLite v{introduced} recovery table {table}")
            } else {
                format!("missing SQLite v{introduced} rollout table {table}")
            }
            .into());
        }
        if !super::columns_match(db, table, fields)? {
            return Err(if introduced == 5 {
                "inconsistent SQLite v5 recovery registry".into()
            } else if introduced == 7 {
                format!("inconsistent SQLite v7 service operation table {table}")
            } else if introduced == 6 {
                format!("inconsistent SQLite v{introduced} recovery registry")
            } else {
                format!("inconsistent SQLite v{introduced} rollout table {table}")
            }
            .into());
        }
    }
    let parent_index = "recovery_proofs_nonce_accepted_at";
    if version < 6 {
        if exists(parent_index) {
            return Err("unversioned SQLite recovery health registry".into());
        }
    } else {
        let valid_index: bool = db.query_row(
            r#"SELECT EXISTS(SELECT 1 FROM pragma_index_list('recovery_proofs') WHERE name=?1 AND "unique"=1 AND partial=0) AND (SELECT group_concat(name,',') FROM (SELECT name FROM pragma_index_info(?1) ORDER BY seqno))='nonce,accepted_at'"#,
            [parent_index], |r| r.get(0),
        )?;
        if !valid_index {
            return Err("missing or inconsistent SQLite v6 parent proof index".into());
        }
        let valid_links: bool = db.query_row(
            r#"SELECT
              (SELECT group_concat(name||':'||type||':'||pk,',') FROM (SELECT * FROM pragma_table_xinfo('recovery_health_challenges') ORDER BY cid))='nonce:TEXT:1,recovery_nonce:TEXT:0,prior_accepted_at:INTEGER:0,payload:TEXT:0,issued_at:INTEGER:0,expires_at:INTEGER:0'
              AND (SELECT count(*) FROM pragma_table_xinfo('recovery_health_challenges') WHERE "notnull"=1 AND hidden=0)=6
              AND (SELECT group_concat(name||':'||type||':'||pk,',') FROM (SELECT * FROM pragma_table_xinfo('recovery_health_proofs') ORDER BY cid))='nonce:TEXT:1,issued_at:INTEGER:0,expires_at:INTEGER:0,proof:TEXT:0,accepted_at:INTEGER:0'
              AND (SELECT count(*) FROM pragma_table_xinfo('recovery_health_proofs') WHERE "notnull"=1 AND hidden=0)=5
              AND (SELECT group_concat("table"||':'||"from"||':'||"to",',') FROM (SELECT * FROM pragma_foreign_key_list('recovery_health_challenges') ORDER BY id,seq))='recovery_proofs:recovery_nonce:nonce,recovery_proofs:prior_accepted_at:accepted_at'
              AND (SELECT group_concat("table"||':'||"from"||':'||"to",',') FROM (SELECT * FROM pragma_foreign_key_list('recovery_health_proofs') ORDER BY id,seq))='recovery_health_challenges:nonce:nonce,recovery_health_challenges:issued_at:issued_at,recovery_health_challenges:expires_at:expires_at'
              AND EXISTS(SELECT 1 FROM pragma_index_list('recovery_health_challenges') AS i WHERE i."unique"=1 AND i.partial=0 AND (SELECT group_concat(name,',') FROM (SELECT name FROM pragma_index_info(i.name) ORDER BY seqno))='nonce,issued_at,expires_at')"#,
            [], |r| r.get(0),
        )?;
        if !valid_links {
            return Err("inconsistent SQLite v6 health registry binding or receipt key".into());
        }
    }

    const V7_INDEX: &str = "service_operation_one_active_epoch";
    if version < 7 {
        if exists(V7_INDEX) {
            return Err("unversioned SQLite service operation registry".into());
        }
    } else {
        let ddl = include_str!("../../../deploy/service-operations-schema-sqlite.sql")
            .split_once("-- BEGIN V7 DEFINITIONS\n")
            .unwrap()
            .1
            .split_once("-- END V7 DEFINITIONS")
            .unwrap()
            .0;
        // SQLite preserves these exact CREATE statements in sqlite_schema.
        // Reject mismatched types, checks, keys, actions, and partial index predicates.
        let names = VERSIONED_TABLES
            .iter()
            .filter(|row| row.0 == 7)
            .map(|row| row.1)
            .chain([V7_INDEX]);
        let mut actual = db.prepare_cached("SELECT sql FROM sqlite_schema WHERE name=?1")?;
        for name in names {
            let actual: String = actual.query_row([name], |row| row.get(0))?;
            if !ddl.split(';').any(|expected| expected.trim() == actual) {
                return Err(
                    format!("inconsistent SQLite v7 service operation definition {name}").into(),
                );
            }
        }
        if db.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='trigger' AND lower(tbl_name) IN ('service_operation_epochs','service_operations','service_operation_issues','service_operation_results'))",
            [], |row| row.get::<_,bool>(0),
        )? {
            return Err("unexpected SQLite service operation trigger".into());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::validate;
    use rusqlite::Connection;
    const V6: &[&str] = &[
        include_str!("schema.sql"),
        include_str!("../../../deploy/rollout-schema-sqlite.sql"),
        include_str!("../../../deploy/rollout-stage-schema-sqlite.sql"),
        include_str!("../../../deploy/rollout-probe-schema-sqlite.sql"),
        include_str!("../../../deploy/recovery-schema-sqlite.sql"),
        include_str!("../../../deploy/recovery-health-schema-sqlite.sql"),
    ];
    const V7: &str = include_str!("../../../deploy/service-operations-schema-sqlite.sql");

    fn previous() -> Connection {
        let db = Connection::open_in_memory().unwrap();
        for sql in V6 {
            db.execute_batch(sql).unwrap();
        }
        validate(&db).unwrap();
        db
    }

    #[test]
    fn service_operation_migration_validates_markers_and_exact_index() {
        let db = previous();
        db.execute_batch(V7).unwrap();
        validate(&db).unwrap();
        db.execute_batch("PRAGMA user_version=6;").unwrap();
        assert!(validate(&db).is_err());
        db.execute_batch("PRAGMA user_version=7; DROP INDEX service_operation_one_active_epoch;
            CREATE UNIQUE INDEX service_operation_one_active_epoch ON service_operation_epochs((1)) WHERE closed_at IS NOT NULL;").unwrap();
        assert!(validate(&db).is_err());

        let old = previous();
        old.execute_batch("PRAGMA user_version=5;").unwrap();
        assert!(old.execute_batch(V7).is_err());
        old.execute_batch("ROLLBACK;").unwrap();
        assert_eq!(
            old.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            5
        );

        let db = previous();
        db.execute_batch(V7).unwrap();
        assert!(db.execute_batch(V6[V6.len() - 1]).is_err());
        db.execute_batch("ROLLBACK;").unwrap();
        validate(&db).unwrap();
    }

    #[test]
    fn service_operation_schema_guards_exact_issue_and_terminal_window() {
        let db = previous();
        db.execute_batch(V7).unwrap();
        let id = "12".repeat(16);
        let id2 = "23".repeat(16);
        let epoch = "34".repeat(16);
        db.execute(
            "INSERT INTO service_operation_epochs VALUES (?1,0,NULL)",
            [&epoch],
        )
        .unwrap();
        assert!(db
            .execute(
                "INSERT INTO service_operation_epochs VALUES (?1,0,NULL)",
                [&id]
            )
            .is_err());
        assert!(db
            .execute(
                "INSERT INTO service_operation_epochs VALUES (?1,5,4)",
                [&id]
            )
            .is_err());
        assert!(db
            .execute(
                "INSERT INTO service_operation_epochs VALUES (?1,0,1)",
                ["0".repeat(32)]
            )
            .is_err());
        db.execute_batch(
            "
            INSERT INTO groups(id) VALUES('g'); INSERT INTO devices(id,group_id) VALUES('d','g');
            INSERT INTO identities(digest,id,role,group_id) VALUES(zeroblob(32),'d','agent','g');
        ",
        )
        .unwrap();
        for operation in [&id, &id2] {
            db.execute(
                "INSERT INTO service_operations VALUES (?1,?2,'d','g',zeroblob(32),'{}',0)",
                [operation, &epoch],
            )
            .unwrap();
        }
        assert!(db
            .execute(
                "INSERT INTO service_operation_issues VALUES (?1,4,125)",
                [&id]
            )
            .is_err());
        db.execute(
            "INSERT INTO service_operation_issues VALUES (?1,4,124)",
            [&id],
        )
        .unwrap();
        for bad in [
            "4,123,5,'applied'",
            "4,124,3,'applied'",
            "4,124,124,'applied'",
            "4,124,124,'denied'",
            "NULL,124,5,'denied'",
            "NULL,NULL,5,'uncertain'",
            "NULL,NULL,-1,'denied'",
        ] {
            assert!(db
                .execute(
                    &format!("INSERT INTO service_operation_results VALUES (?1,{bad},'{{}}')"),
                    [&id]
                )
                .is_err());
        }
        db.execute(
            "INSERT INTO service_operation_results VALUES (?1,4,124,124,'uncertain','{}')",
            [&id],
        )
        .unwrap();
        db.execute(
            "INSERT INTO service_operation_results VALUES (?1,NULL,NULL,2,'denied','{}')",
            [&id2],
        )
        .unwrap();
    }
}
