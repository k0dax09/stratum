//! Identity and file checks for the agent's small, unversioned SQLite state.
//! Never initialize storage inside a server or another application's database.
use rusqlite::{Connection, OpenFlags};
use std::{
    error::Error,
    fs::{self, OpenOptions},
    io::ErrorKind,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
    time::Duration,
};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

const AGENT_FIELDS: &[(&str, &[&str])] = &[
    ("device_label", &["singleton", "task_id", "label"]),
    ("enrollment", &["singleton", "server", "token", "confirmed"]),
    (
        "pending_reissue",
        &["singleton", "invitation_digest", "token"],
    ),
];

fn path_metadata(path: &Path) -> Result<fs::Metadata> {
    if path.as_os_str().is_empty() || path == Path::new(":memory:") {
        return Err("agent database requires a filesystem path".into());
    }
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_file() || metadata.nlink() != 1 || metadata.mode() & 0o022 != 0 {
        return Err("agent database must be a regular file without shared write access".into());
    }
    Ok(metadata)
}

fn file_mode(path: &Path) -> Result<u32> {
    Ok(path_metadata(path)?.mode())
}

fn connect(path: &Path, writable: bool) -> Result<Connection> {
    let access = if writable {
        OpenFlags::SQLITE_OPEN_READ_WRITE
    } else {
        OpenFlags::SQLITE_OPEN_READ_ONLY
    };
    // Explicit filesystem flags: no implicit CREATE or URI database mode.
    let db = Connection::open_with_flags(
        path,
        access | OpenFlags::SQLITE_OPEN_NO_MUTEX | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    db.busy_timeout(Duration::from_secs(5))?;
    Ok(db)
}

/// Validate the current local schema and report whether credentials may exist.
/// Empty and historical label-only/enrollment-only databases are recognized.
fn contains_credentials(db: &Connection) -> Result<bool> {
    if !crate::db::unmarked_application(db)? {
        return Err("unsupported agent SQLite application marker".into());
    }
    let version: i64 = db.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    if version != 0 {
        return Err("unsupported agent SQLite schema version".into());
    }
    let mut tables =
        db.prepare("SELECT name,type FROM sqlite_schema WHERE substr(lower(name),1,7)<>'sqlite_'")?;
    let mut enrollment = false;
    let mut pending = false;
    let entries = tables.query_map([], |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
    })?;
    for entry in entries {
        let (name, kind) = entry?;
        let Some((_, fields)) = AGENT_FIELDS.iter().find(|(table, _)| *table == name) else {
            return Err("not a recognizable Stratum agent SQLite database".into());
        };
        if kind != "table" {
            return Err("invalid agent SQLite schema object".into());
        }
        if !crate::db::columns_match(db, &name, fields)? {
            return Err("inconsistent agent SQLite table".into());
        }
        enrollment |= name == "enrollment";
        pending |= name == "pending_reissue";
    }
    if pending && !enrollment {
        return Err("agent SQLite reissue table without enrollment".into());
    }
    Ok(enrollment)
}

/// Require private credentials even if an explicit-token label action is used.
/// Existing label-only files may be readable (legacy SQLite default 0644),
/// but newly created files are private and no existing mode is silently changed.
pub(super) fn validate_for_write(path: &Path, db: &Connection, private: bool) -> Result<()> {
    let mode = file_mode(path)?;
    if private && mode & 0o077 != 0 {
        return Err("agent credential database must be private (mode 0600)".into());
    }
    if contains_credentials(db)? && mode & 0o077 != 0 {
        return Err("agent credential database must be private (mode 0600)".into());
    }
    Ok(())
}

pub(super) fn open_write(path: &Path, private: bool) -> Result<Connection> {
    if path.as_os_str().is_empty() || path == Path::new(":memory:") {
        return Err("agent database requires a filesystem path".into());
    }
    match OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
    {
        Ok(_) => {}
        Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error.into()),
    }
    // Check an existing wrong file read-only before requesting write access.
    let mode = file_mode(path)?;
    if private && mode & 0o077 != 0 {
        return Err("agent credential database must be private (mode 0600)".into());
    }
    let check = connect(path, false)?;
    validate_for_write(path, &check, private)?;
    drop(check);
    // Writers recheck under their immediate transaction before changing state.
    connect(path, true)
}

/// Coordinate local credential-changing commands across the HTTP exchange.
/// flock on the existing private DB inode is separate from SQLite's POSIX
/// transactions; normal read-only claims/label operations do not take it.
/// The pending credential is still committed before sending, so a crash
/// releases this guard without losing the token used for an exact retry.
pub(super) fn lock_credentials(path: &Path) -> Result<fs::File> {
    let before = path_metadata(path)?;
    if before.mode() & 0o077 != 0 {
        return Err("agent credential database must be private (mode 0600)".into());
    }
    let guard = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let opened = guard.metadata()?;
    if !opened.is_file()
        || opened.nlink() != 1
        || opened.mode() & 0o077 != 0
        || opened.dev() != before.dev()
        || opened.ino() != before.ino()
    {
        return Err("unsafe agent credential database lock".into());
    }
    guard
        .try_lock()
        .map_err(|_| "agent credential update is already in progress")?;
    Ok(guard)
}

pub(super) fn open_read(path: &Path) -> Result<Connection> {
    if file_mode(path)? & 0o077 != 0 {
        return Err("agent credential database must be private (mode 0600)".into());
    }
    let db = connect(path, false)?;
    contains_credentials(&db)?;
    Ok(db)
}
