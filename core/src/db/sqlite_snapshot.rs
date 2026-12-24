//! Detached, private SQLite backup reading shared by diagnostics and migration.
//! No server process, writes, PostgreSQL connection or automatic repair.
use super::{sqlite_version, BASE_FIELDS};
use ring::digest;
use rusqlite::{Connection, OpenFlags};
use serde::Serialize;
use std::{
    collections::BTreeMap,
    fmt,
    fs::{self, Metadata, OpenOptions},
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};

const FILE_LIMIT: u64 = 64 * 1024 * 1024;

#[derive(Debug)]
pub(crate) struct SnapshotError(&'static str);
impl SnapshotError {
    #[allow(dead_code)] // Default binary has no migration; the standalone fixture still uses it.
    pub(crate) fn message(&self) -> &'static str {
        self.0
    }
}
impl fmt::Display for SnapshotError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for SnapshotError {}
impl From<rusqlite::Error> for SnapshotError {
    fn from(_: rusqlite::Error) -> Self {
        Self("SQLite source query failed or source schema is inconsistent")
    }
}
impl From<std::io::Error> for SnapshotError {
    fn from(_: std::io::Error) -> Self {
        Self("could not open the private SQLite snapshot")
    }
}

#[derive(PartialEq, Eq)]
pub(crate) struct SnapshotIdentity {
    dev: u64,
    ino: u64,
    size: u64,
    mtime: i64,
    mtime_nsec: i64,
    ctime: i64,
    ctime_nsec: i64,
}
impl From<&Metadata> for SnapshotIdentity {
    fn from(meta: &Metadata) -> Self {
        Self {
            dev: meta.dev(),
            ino: meta.ino(),
            size: meta.len(),
            mtime: meta.mtime(),
            mtime_nsec: meta.mtime_nsec(),
            ctime: meta.ctime(),
            ctime_nsec: meta.ctime_nsec(),
        }
    }
}
fn has_sidecar(path: &Path) -> bool {
    ["-wal", "-shm", "-journal"].iter().any(|suffix| {
        let mut side = path.as_os_str().to_owned();
        side.push(suffix);
        // Reject even inaccessible or dangling sidecars.
        !matches!(fs::symlink_metadata(side), Err(e) if e.kind()==std::io::ErrorKind::NotFound)
    })
}
fn private_identity(path: &Path) -> Result<SnapshotIdentity, SnapshotError> {
    let meta = fs::symlink_metadata(path)?;
    if !path.is_absolute()
        || path.canonicalize()? != path
        || !meta.is_file()
        || meta.nlink() != 1
        || meta.mode() & 0o7777 != 0o400
        || meta.len() > FILE_LIMIT
        || has_sidecar(path)
    {
        return Err(SnapshotError("use a detached, read-only private SQLite backup (0400), without WAL/SHM/journal files, at most 64 MiB"));
    }
    Ok(SnapshotIdentity::from(&meta))
}
pub(crate) fn open_private(path: &Path) -> Result<(Connection, SnapshotIdentity), SnapshotError> {
    let identity = private_identity(path)?;
    let mut uri =
        reqwest::Url::from_file_path(path).map_err(|_| SnapshotError("invalid snapshot path"))?;
    uri.query_pairs_mut()
        .append_pair("mode", "ro")
        .append_pair("immutable", "1");
    let db = Connection::open_with_flags(
        uri.as_str(),
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI,
    )?;
    db.execute_batch("PRAGMA query_only=ON; PRAGMA trusted_schema=OFF;")?;
    Ok((db, identity))
}
pub(crate) fn ensure_unchanged(
    path: &Path,
    before: &SnapshotIdentity,
) -> Result<(), SnapshotError> {
    if &private_identity(path).map_err(|_| SnapshotError("SQLite snapshot changed during read"))?
        != before
    {
        return Err(SnapshotError("SQLite snapshot changed during read"));
    }
    Ok(())
}

fn fingerprint(path: &Path, identity: &SnapshotIdentity) -> Result<String, SnapshotError> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    if &SnapshotIdentity::from(&file.metadata()?) != identity {
        return Err(SnapshotError("SQLite snapshot changed during read"));
    }
    let mut context = digest::Context::new(&digest::SHA256);
    let mut buffer = [0u8; 65536];
    let mut total = 0u64;
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        total += read as u64;
        if total > FILE_LIMIT {
            return Err(SnapshotError("SQLite snapshot exceeds size limit"));
        }
        context.update(&buffer[..read]);
    }
    if total != identity.size || &SnapshotIdentity::from(&file.metadata()?) != identity {
        return Err(SnapshotError("SQLite snapshot changed during read"));
    }
    ensure_unchanged(path, identity)?;
    Ok(context
        .finish()
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect())
}

pub(crate) fn validate_integrity(db: &Connection) -> Result<(), SnapshotError> {
    let integrity: String = db.query_row("PRAGMA quick_check", [], |row| row.get(0))?;
    if integrity != "ok" || db.prepare("PRAGMA foreign_key_check")?.exists([])? {
        return Err(SnapshotError(
            "SQLite integrity or foreign-key check failed",
        ));
    }
    Ok(())
}

pub(crate) fn outstanding_leases(db: &Connection) -> Result<i64, SnapshotError> {
    Ok(db.query_row(
        "SELECT count(*) FROM tasks WHERE status='leased' OR lease_until IS NOT NULL",
        [],
        |row| row.get(0),
    )?)
}

pub(crate) fn validate_base_bindings(db: &Connection) -> Result<(), SnapshotError> {
    for (sql,message) in [
            ("SELECT EXISTS(SELECT 1 FROM tasks t JOIN devices d ON d.id=t.device_id JOIN batches b ON b.id=t.batch_id WHERE d.group_id<>b.group_id OR t.attempt<0)","inconsistent task binding or attempt"),
            ("SELECT EXISTS(SELECT 1 FROM identities i WHERE length(i.digest)<>32 OR (i.role='agent' AND NOT EXISTS(SELECT 1 FROM devices d WHERE d.id=i.id AND d.group_id=i.group_id)))","inconsistent identity binding or digest"),
            ("SELECT EXISTS(SELECT 1 FROM invitations v WHERE length(v.digest)<>32 OR EXISTS(SELECT 1 FROM identities i WHERE i.digest=v.digest) OR (v.redeemed_digest IS NOT NULL AND NOT EXISTS(SELECT 1 FROM identities i WHERE i.digest=v.redeemed_digest AND i.id=v.device_id AND i.group_id=v.group_id AND i.role='agent')))","inconsistent invitation binding or reservation"),
            ("SELECT EXISTS(SELECT 1 FROM key_reissue_invitations r JOIN invitations v USING(digest) WHERE NOT EXISTS(SELECT 1 FROM devices d WHERE d.id=v.device_id AND d.group_id=v.group_id))","inconsistent replacement invitation binding"),
            ("SELECT EXISTS(SELECT 1 FROM revoked_agent_keys r JOIN identities i ON i.digest=r.digest WHERE i.role<>'agent')","revocation does not reference an agent"),
            ("SELECT EXISTS(SELECT 1 FROM identities i WHERE i.role='agent' AND NOT EXISTS(SELECT 1 FROM revoked_agent_keys r WHERE r.digest=i.digest) GROUP BY i.id HAVING count(*)>1)","multiple active keys for a device"),
        ] {
            if db.query_row(sql,[],|r|r.get::<_,bool>(0))? {return Err(SnapshotError(message));}
        }
    Ok(())
}

fn validate_base_schema(db: &Connection) -> Result<(), SnapshotError> {
    for (table, fields) in BASE_FIELDS {
        let table_exists: bool = db.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name=?1 AND type='table')",
            [table],
            |row| row.get(0),
        )?;
        if !table_exists {
            return Err(SnapshotError(
                "SQLite snapshot is missing a server base table",
            ));
        }
        let expected: Vec<_> = fields.split(',').collect();
        if !super::columns_match(db, table, &expected)? {
            return Err(SnapshotError(
                "SQLite snapshot base columns differ from the server contract",
            ));
        }
    }
    Ok(())
}

#[derive(Serialize)]
pub(crate) struct SnapshotReport {
    schema_version: i64,
    source_sha256: String,
    size_bytes: u64,
    table_rows: BTreeMap<String, i64>,
    outstanding_leases: i64,
    quick_check: &'static str,
    foreign_key_check: &'static str,
    binding_check: &'static str,
}

pub(crate) fn check(path: &Path) -> Result<SnapshotReport, SnapshotError> {
    let (mut db, identity) = open_private(path)?;
    let source_sha256 = fingerprint(path, &identity)?;
    let tx = db.transaction()?;
    sqlite_version::validate(&tx)
        .map_err(|_| SnapshotError("SQLite snapshot version or server schema is inconsistent"))?;
    validate_base_schema(&tx)?;
    validate_integrity(&tx)?;
    validate_base_bindings(&tx)?;
    let version: i64 = tx.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    let leases = outstanding_leases(&tx)?;
    let mut table_rows = BTreeMap::new();
    for table in BASE_FIELDS.iter().map(|(table, _)| *table).chain(
        sqlite_version::VERSIONED_TABLES
            .iter()
            .filter(|(introduced, _, _)| *introduced <= version)
            .map(|(_, table, _)| *table),
    ) {
        // Only names from the static known schema enter SQL.
        let rows = tx.query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
            row.get(0)
        })?;
        table_rows.insert(table.into(), rows);
    }
    tx.rollback()?;
    drop(db);
    if fingerprint(path, &identity)? != source_sha256 {
        return Err(SnapshotError("SQLite snapshot changed during read"));
    }
    Ok(SnapshotReport {
        schema_version: version,
        source_sha256,
        size_bytes: identity.size,
        table_rows,
        outstanding_leases: leases,
        quick_check: "ok",
        foreign_key_check: "ok",
        binding_check: "ok",
    })
}
