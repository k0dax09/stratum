use std::{
    error::Error,
    fmt::Write,
    fs::{self, OpenOptions},
    io::{self, Read},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};

use reqwest::StatusCode;
use ring::{
    digest::{digest, SHA256},
    rand::{SecureRandom, SystemRandom},
};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};

use crate::{agent::server_client, api::valid_token};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

fn database(path: &Path) -> Result<Connection> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_file() || metadata.nlink() != 1 || metadata.mode() & 0o077 != 0 {
        return Err("agent database must be a private regular file (mode 0600)".into());
    }
    let db = Connection::open(path)?;
    db.busy_timeout(std::time::Duration::from_secs(5))?;
    Ok(db)
}

fn generate_token() -> Result<String> {
    let mut random = [0; 32];
    SystemRandom::new()
        .fill(&mut random)
        .map_err(|_| "failed to generate key")?;
    let mut token = String::with_capacity(64);
    for byte in random {
        write!(token, "{byte:02x}")?;
    }
    Ok(token)
}

pub fn enroll(base: &str, ca: &Path, path: &Path, input: impl Read, reissue: bool) -> Result<()> {
    let (base, client) = server_client(base, Some(ca))?;
    let mut invitation = String::new();
    input.take(129).read_to_string(&mut invitation)?;
    let invitation = invitation.trim();
    if !valid_token(invitation) {
        return Err("provide a 64-character hexadecimal invitation on stdin".into());
    }
    match OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
    {
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error.into()),
    }
    let mut db = database(path)?;
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS enrollment (
            singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
            server TEXT NOT NULL, token TEXT NOT NULL,
            confirmed INTEGER NOT NULL CHECK (confirmed IN (0,1))
        );
        CREATE TABLE IF NOT EXISTS pending_reissue (
            singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
            invitation_digest BLOB NOT NULL,
            token TEXT NOT NULL
        )",
    )?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let saved = tx
        .query_row(
            "SELECT server, token, confirmed FROM enrollment WHERE singleton=1",
            [],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, bool>(2)?,
                ))
            },
        )
        .optional()?;
    let token = match saved {
        Some((server, _, _)) if server != base.as_str() => {
            return Err("agent database belongs to another server".into());
        }
        Some((_, _, true)) if reissue => {
            let invitation_digest = digest(&SHA256, invitation.as_bytes());
            let invitation_digest = invitation_digest.as_ref();
            if let Some(token) = tx
                .query_row(
                    "SELECT token FROM pending_reissue WHERE singleton=1 AND invitation_digest=?1",
                    [invitation_digest],
                    |row| row.get::<_, String>(0),
                )
                .optional()?
            {
                token
            } else {
                let token = generate_token()?;
                tx.execute(
                    "INSERT INTO pending_reissue VALUES (1,?1,?2)
                     ON CONFLICT(singleton) DO UPDATE SET invitation_digest=?1, token=?2",
                    params![invitation_digest, token],
                )?;
                token
            }
        }
        _ if reissue => return Err("agent-reissue requires a previously enrolled database".into()),
        Some((_, _, true)) => return Err("agent already has an active local credential".into()),
        Some((_, token, false)) => token,
        None => {
            let token = generate_token()?;
            tx.execute(
                "INSERT INTO enrollment VALUES (1,?1,?2,0)",
                params![base.as_str(), token],
            )?;
            token
        }
    };
    tx.commit()?;

    let status = client
        .post(base.join("v1/agent/enroll")?)
        .bearer_auth(invitation)
        .json(&serde_json::json!({ "token": &token }))
        .send()?
        .status();
    if !matches!(
        status,
        StatusCode::CREATED | StatusCode::OK | StatusCode::NO_CONTENT
    ) {
        return Err(format!("enrollment rejected: {status}").into());
    }
    if reissue {
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "UPDATE enrollment SET token=?1 WHERE singleton=1 AND
             EXISTS (SELECT 1 FROM pending_reissue WHERE singleton=1 AND token=?1)",
            [&token],
        )?;
        tx.execute(
            "DELETE FROM pending_reissue WHERE singleton=1 AND token=?1",
            [&token],
        )?;
        tx.commit()?;
        println!("agent key replaced");
    } else {
        db.execute(
            "UPDATE enrollment SET confirmed=1 WHERE singleton=1 AND token=?1",
            [&token],
        )?;
        println!("agent enrolled");
    }
    Ok(())
}

pub fn token(path: &Path, base: &str) -> Result<String> {
    let url = reqwest::Url::parse(base)?;
    if url.scheme() != "https" {
        return Err("enrolled credentials require HTTPS".into());
    }
    let db = database(path)?;
    Ok(db
        .query_row(
            "SELECT token FROM enrollment WHERE singleton=1 AND server=?1 AND confirmed=1",
            [url.as_str()],
            |row| row.get(0),
        )
        .optional()?
        .ok_or("no enrolled credential for this HTTPS server")?)
}
