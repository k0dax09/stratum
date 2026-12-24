//! Synthetic migration smoke helper; never opens a user-supplied database.
#[allow(dead_code)]
#[path = "../src/scripts/contract.rs"]
mod script_contract;
use ring::{
    digest,
    rand::{SecureRandom, SystemRandom},
};
use rusqlite::{params, Connection, OpenFlags};
use std::{error::Error, io::Write, os::unix::fs::OpenOptionsExt, path::Path};

const SOURCE: &str = "/work";
#[path = "../src/contract.rs"]
#[allow(dead_code)]
mod contract;
#[path = "support/sqlite_import_db.rs"]
#[allow(dead_code)]
mod db;
use db::migration;
#[allow(dead_code)]
#[path = "../src/modules/bundle/mod.rs"]
mod module_bundle;

fn token() -> Result<String, Box<dyn Error>> {
    let mut bytes = [0; 32];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| "fixture randomness unavailable")?;
    Ok(migration::hex(&bytes))
}

fn private_file(path: &Path) -> Result<std::fs::File, Box<dyn Error>> {
    Ok(std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?)
}

fn seed_credentials(db: &Connection, work: &Path) -> Result<(), Box<dyn Error>> {
    for (name, id, role) in [
        ("active", "pc", "agent"),
        ("revoked", "revoked-pc", "agent"),
        ("operator", "lab", "operator"),
    ] {
        let key = token()?;
        let sha = digest::digest(&digest::SHA256, key.as_bytes());
        if name == "revoked" {
            db.execute("INSERT INTO devices VALUES('revoked-pc','lab',NULL)", [])?;
        }
        db.execute(
            "INSERT INTO identities VALUES(?1,?2,?3,'lab')",
            params![sha.as_ref(), id, role],
        )?;
        if name == "operator" {
            writeln!(private_file(&work.join("operator.key"))?, "{key}")?;
            continue;
        }
        let local = work.join(format!("{name}-agent.sqlite"));
        private_file(&local)?;
        let agent = Connection::open(&local)?;
        agent.execute_batch("CREATE TABLE enrollment (singleton INTEGER PRIMARY KEY CHECK(singleton=1),
             server TEXT NOT NULL,token TEXT NOT NULL,confirmed INTEGER NOT NULL CHECK(confirmed IN (0,1)));")?;
        agent.execute(
            "INSERT INTO enrollment VALUES(1,'https://127.0.0.1:4987/',?1,1)",
            [&key],
        )?;
        if name == "revoked" {
            db.execute("INSERT INTO revoked_agent_keys VALUES(?1)", [sha.as_ref()])?;
        } else {
            // Preserve a consumed invite whose original active key may retry.
            writeln!(private_file(&work.join("active.key"))?, "{key}")?;
            let invite = token()?;
            writeln!(private_file(&work.join("consumed.key"))?, "{invite}")?;
            let invitation = digest::digest(&digest::SHA256, invite.as_bytes());
            db.execute(
                "INSERT INTO invitations VALUES(?1,'pc','lab',unixepoch()+300,?2)",
                params![invitation.as_ref(), sha.as_ref()],
            )?;
        }
    }
    for (name, device) in [("pending", "pending-pc"), ("superseded", "revoked-pc")] {
        let key = token()?;
        writeln!(private_file(&work.join(format!("{name}.key")))?, "{key}")?;
        let sha = digest::digest(&digest::SHA256, key.as_bytes());
        db.execute(
            "INSERT INTO invitations VALUES(?1,?2,'lab',unixepoch()+300,NULL)",
            params![sha.as_ref(), device],
        )?;
        if name == "superseded" {
            db.execute(
                "INSERT INTO key_reissue_invitations VALUES(?1,1)",
                [sha.as_ref()],
            )?;
        }
    }
    Ok(())
}

fn main() -> Result<(), Box<dyn Error>> {
    let given = std::env::args_os()
        .nth(1)
        .ok_or("missing scratch directory")?;
    let work = Path::new(&given).canonicalize()?;
    if work.parent() != Some(Path::new(SOURCE)) || !work.join(".sqlite-import-fixture").is_file() {
        return Err("requires guarded fixture directory created by schema-smoke.sh".into());
    }
    let mode = std::env::args().nth(2);
    if !matches!(
        mode.as_deref(),
        None | Some("--credentials") | Some("--lease-rejection")
    ) {
        return Err("unknown disposable fixture mode".into());
    }
    let source = work.join("source.sqlite");
    if source.symlink_metadata().is_ok() {
        return Err("synthetic SQLite source path is occupied".into());
    }
    {
        let db = Connection::open_with_flags(
            &source,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE,
        )?;
        db.execute_batch(include_str!("../src/db/schema.sql"))?;
        db.execute_batch(r#"BEGIN;
          INSERT INTO groups VALUES ('lab'),('other');
          INSERT INTO group_packages VALUES ('lab','bash');
          INSERT INTO devices VALUES ('pc','lab',12345),('off','other',NULL);
          INSERT INTO batches VALUES (10,'operator/lab','once','lab','{"type":"package_check","package":"bash"}');
          INSERT INTO tasks VALUES (30,10,'pc','applied',1,NULL,'{"installed":true}');
          UPDATE sqlite_sequence SET seq=50 WHERE name='tasks';
          INSERT INTO events VALUES (40,'lab','agent/pc','task.applied','30',1,12345);
          COMMIT;"#)?;
        if mode.as_deref() == Some("--credentials") {
            seed_credentials(&db, &work)?;
        }
        if mode.as_deref() == Some("--lease-rejection") {
            db.execute(
                "UPDATE tasks SET status='leased',lease_until=unixepoch()+60",
                [],
            )?;
        }
    }
    let before = std::fs::read(&source)?;
    // Treat the generated source exactly like a detached offline snapshot.
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&source, std::fs::Permissions::from_mode(0o400))?;
    let plan = migration::Plan::read(&source)?;
    if std::fs::read(&source)? != before {
        return Err("SQLite source changed".into());
    }
    migration::fixture_sql(&plan);
    Ok(())
}
