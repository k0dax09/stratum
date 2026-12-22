use postgres::{Client, Config, NoTls, Transaction};
use serde_json::{json, Value};

#[derive(Debug)]
pub enum Error {
    Database(postgres::Error),
    Denied,
    Unauthorized,
    Invalid,
    Conflict,
    Missing,
}

impl From<postgres::Error> for Error {
    fn from(error: postgres::Error) -> Self {
        Self::Database(error)
    }
}

#[derive(Clone, Copy, Debug, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Applied,
    Failed,
}
impl Outcome {
    fn wire(self) -> (&'static str, &'static str) {
        match self {
            Self::Applied => ("applied", "task.applied"),
            Self::Failed => ("failed", "task.failed"),
        }
    }
}

#[derive(Debug, Eq, PartialEq)]
pub struct Batch {
    pub batch: i64,
    pub task: i64,
    pub created: bool,
}

#[derive(Debug, Eq, PartialEq)]
pub struct Lease {
    pub task: i64,
    pub package: String,
    pub lease_until: i64,
    pub attempt: i64,
}

#[derive(Debug, Eq, PartialEq)]
pub struct HistoryRow {
    pub task: i64,
    pub batch: i64,
    pub status: String,
    pub attempt: i64,
    pub detail: Option<String>,
}

/// Isolated one-device experiment, deliberately not wired into the server.
pub struct Store {
    pub(crate) db: Client,
}

const LOCK: &str = "SELECT pg_advisory_xact_lock(821243, 1)";
const DB_TIME: &str = "SELECT floor(extract(epoch FROM clock_timestamp()))::bigint";

fn atom(value: &str, limit: usize, extras: &[u8], alpha_first: bool) -> bool {
    !value.is_empty()
        && value.len() <= limit
        && (!alpha_first || value.as_bytes()[0].is_ascii_alphanumeric())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || extras.contains(&b))
}

fn operator(tx: &mut Transaction<'_>, digest: &[u8], group: &str) -> Result<String, Error> {
    tx.query_opt(
        "SELECT id FROM identities WHERE digest=$1 AND group_id=$2 AND role='operator'",
        &[&digest, &group],
    )?
    .map(|row| row.get(0))
    .ok_or(Error::Denied)
}

fn device(tx: &mut Transaction<'_>, digest: &[u8]) -> Result<(String, String), Error> {
    tx.query_opt(
        "SELECT d.id,d.group_id FROM identities i JOIN devices d ON d.id=i.id AND d.group_id=i.group_id
         WHERE i.digest=$1 AND i.role='agent'
           AND NOT EXISTS (SELECT 1 FROM revoked_agent_keys r WHERE r.digest=i.digest)",
        &[&digest],
    )?.map(|row| (row.get(0), row.get(1))).ok_or(Error::Denied)
}

fn event(
    tx: &mut Transaction<'_>,
    group: &str,
    actor: &str,
    kind: &str,
    id: i64,
    attempt: Option<i64>,
) -> Result<(), Error> {
    tx.execute(
        "INSERT INTO events(group_id,actor,event,object,attempt) VALUES ($1,$2,$3,$4,$5)",
        &[&group, &actor, &kind, &id.to_string(), &attempt],
    )?;
    Ok(())
}

impl Store {
    /// Supply a test-created Config bound to its private Unix socket.
    pub fn connect(config: &Config) -> Result<Self, Error> {
        let [postgres::config::Host::Unix(socket)] = config.get_hosts() else {
            return Err(Error::Invalid);
        };
        let root = socket.parent().ok_or(Error::Invalid)?;
        if !root.starts_with("/work")
            || socket.file_name().and_then(|f| f.to_str()) != Some("socket")
            || config.get_user() != Some("stratum_experiment")
            || config.get_dbname() != Some("stratum_experiment")
            || !root.join("stratum-experiment.fixture").is_file()
        {
            return Err(Error::Invalid);
        }
        let db = config.connect(NoTls)?;
        Ok(Self { db })
    }

    pub fn credential_known(&mut self, digest: &[u8]) -> Result<bool, Error> {
        Ok(self.db.query_one("SELECT EXISTS (SELECT 1 FROM identities i WHERE i.digest=$1 AND NOT EXISTS (SELECT 1 FROM revoked_agent_keys r WHERE r.digest=i.digest))", &[&digest])?.get(0))
    }

    /// Redeem an ordinary invitation, or acknowledge the same active key's retry.
    /// Key reissue is deliberately unsupported in this fixture.
    pub fn enroll(&mut self, invitation: &[u8], key: &[u8]) -> Result<bool, Error> {
        if invitation.len() != 32 || key.len() != 32 {
            return Err(Error::Invalid);
        }
        let mut tx = self.db.transaction()?;
        tx.query_one(LOCK, &[])?;
        let row = tx.query_opt(
            "SELECT i.device_id,i.group_id,i.redeemed_digest FROM invitations i
             WHERE i.digest=$1 AND i.expires_at > floor(extract(epoch FROM clock_timestamp()))::bigint
             AND NOT EXISTS (SELECT 1 FROM key_reissue_invitations r WHERE r.digest=i.digest)",
            &[&invitation],
        )?.ok_or(Error::Unauthorized)?;
        let id: String = row.get(0);
        let group: String = row.get(1);
        if let Some(redeemed) = row.get::<_, Option<Vec<u8>>>(2) {
            if redeemed != key {
                return Err(Error::Unauthorized);
            }
            match device(&mut tx, key) {
                Ok(active) if active == (id, group) => {}
                Ok(_) | Err(Error::Denied) => return Err(Error::Unauthorized),
                Err(error) => return Err(error),
            }
            tx.commit()?;
            return Ok(false);
        }
        let reserved: bool = tx
            .query_one(
                "SELECT EXISTS(SELECT 1 FROM invitations WHERE digest=$1
                UNION ALL SELECT 1 FROM identities WHERE digest=$1
                UNION ALL SELECT 1 FROM devices WHERE id=$2)",
                &[&key, &id],
            )?
            .get(0);
        if reserved {
            return Err(Error::Conflict);
        }
        tx.execute(
            "INSERT INTO devices(id,group_id) VALUES ($1,$2)",
            &[&id, &group],
        )?;
        tx.execute(
            "INSERT INTO identities(digest,id,role,group_id) VALUES ($1,$2,'agent',$3)",
            &[&key, &id, &group],
        )?;
        tx.execute(
            "UPDATE invitations SET redeemed_digest=$1 WHERE digest=$2",
            &[&key, &invitation],
        )?;
        tx.execute(
            "INSERT INTO events(group_id,actor,event,object) VALUES ($1,$2,'device.enrolled',$3)",
            &[&group, &format!("agent/{id}"), &id],
        )?;
        tx.commit()?;
        Ok(true)
    }

    pub fn enqueue(
        &mut self,
        digest: &[u8],
        group: &str,
        key: &str,
        package: &str,
    ) -> Result<Batch, Error> {
        if !atom(group, 64, b"_-", false)
            || !atom(key, 64, b"_-", false)
            || !atom(package, 128, b"@._+-", true)
        {
            return Err(Error::Invalid);
        }
        // Match Stratum's typed action JSON field order.
        let action = format!(r#"{{"type":"package_check","package":{}}}"#, json!(package));
        let mut tx = self.db.transaction()?;
        tx.query_one(LOCK, &[])?;
        let actor = format!("operator/{}", operator(&mut tx, digest, group)?);
        let existing = tx.query_opt(
            "SELECT id,group_id,action FROM batches WHERE actor=$1 AND request_key=$2",
            &[&actor, &key],
        )?;
        let (batch, task, created) = if let Some(row) = existing {
            let batch = row.get(0);
            if row.get::<_, String>(1) != group || row.get::<_, String>(2) != action {
                return Err(Error::Conflict);
            }
            let task = tx
                .query_one("SELECT id FROM tasks WHERE batch_id=$1", &[&batch])?
                .get(0);
            (batch, task, false)
        } else {
            let batch: i64 = tx.query_one(
                "INSERT INTO batches(actor,request_key,group_id,action) VALUES ($1,$2,$3,$4) RETURNING id",
                &[&actor, &key, &group, &action],
            )?.get(0);
            let targets = tx.query(
                "SELECT id FROM devices WHERE group_id=$1 ORDER BY id LIMIT 2",
                &[&group],
            )?;
            let [target] = targets.as_slice() else {
                return Err(Error::Conflict);
            };
            let id: String = target.get(0);
            let task = tx
                .query_one(
                    "INSERT INTO tasks(batch_id,device_id) VALUES ($1,$2) RETURNING id",
                    &[&batch, &id],
                )?
                .get(0);
            event(&mut tx, group, &actor, "batch.dispatched", batch, None)?;
            (batch, task, true)
        };
        tx.commit()?;
        Ok(Batch {
            batch,
            task,
            created,
        })
    }

    pub fn claim(&mut self, digest: &[u8]) -> Result<Option<Lease>, Error> {
        let mut tx = self.db.transaction()?;
        tx.query_one(LOCK, &[])?;
        let (id, group) = device(&mut tx, digest)?;
        let now: i64 = tx.query_one(DB_TIME, &[])?.get(0);
        tx.execute(
            "UPDATE devices SET last_seen_at=$1 WHERE id=$2 AND group_id=$3",
            &[&now, &id, &group],
        )?;
        let row = tx.query_opt(
            "SELECT t.id,t.attempt,t.lease_until,b.action FROM tasks t JOIN batches b ON b.id=t.batch_id
             WHERE t.device_id=$1 AND b.group_id=$2 AND t.status IN ('queued','leased')
             ORDER BY t.id LIMIT 1",
            &[&id, &group],
        )?;
        let Some(row) = row else {
            tx.commit()?;
            return Ok(None);
        };
        if row
            .get::<_, Option<i64>>(2)
            .is_some_and(|expiry| expiry > now)
        {
            tx.commit()?;
            return Ok(None);
        }
        let action = row.get::<_, String>(3);
        let package = check_package(&action)?.to_owned();
        let task: i64 = row.get(0);
        let attempt = row.get::<_, i64>(1).checked_add(1).ok_or(Error::Invalid)?;
        let expiry = now.checked_add(30).ok_or(Error::Invalid)?;
        tx.execute(
            "UPDATE tasks SET status='leased',attempt=$1,lease_until=$2 WHERE id=$3",
            &[&attempt, &expiry, &task],
        )?;
        event(
            &mut tx,
            &group,
            &format!("agent/{id}"),
            "task.leased",
            task,
            Some(attempt),
        )?;
        tx.commit()?;
        Ok(Some(Lease {
            lease_until: expiry,
            task,
            package,
            attempt,
        }))
    }

    pub fn report(
        &mut self,
        digest: &[u8],
        task: i64,
        attempt: i64,
        outcome: Outcome,
        detail: &str,
    ) -> Result<bool, Error> {
        if task <= 0 || attempt <= 0 || detail.len() > 4096 {
            return Err(Error::Invalid);
        }
        let (outcome_status, outcome_event) = outcome.wire();
        let mut tx = self.db.transaction()?;
        tx.query_one(LOCK, &[])?;
        let (id, group) = device(&mut tx, digest)?;
        let now: i64 = tx.query_one(DB_TIME, &[])?.get(0);
        let row = tx.query_opt(
            "SELECT t.status,t.attempt,t.detail,t.lease_until,b.action
             FROM tasks t JOIN batches b ON b.id=t.batch_id WHERE t.id=$1 AND t.device_id=$2 AND b.group_id=$3",
            &[&task, &id, &group],
        )?.ok_or(Error::Conflict)?;
        let action = row.get::<_, String>(4);
        let package = check_package(&action)?;
        if matches!(outcome, Outcome::Applied) {
            let report: Value = serde_json::from_str(detail).map_err(|_| Error::Invalid)?;
            if report["package"].as_str() != Some(package) || !report["installed"].is_boolean() {
                return Err(Error::Invalid);
            }
        }
        let status: String = row.get(0);
        let previous_attempt: i64 = row.get(1);
        if status == outcome_status
            && previous_attempt == attempt
            && row.get::<_, Option<String>>(2).as_deref() == Some(detail)
        {
            tx.commit()?;
            return Ok(false);
        }
        if status != "leased"
            || previous_attempt != attempt
            || !row
                .get::<_, Option<i64>>(3)
                .is_some_and(|expiry| expiry > now)
        {
            return Err(Error::Conflict);
        }
        tx.execute(
            "UPDATE tasks SET status=$1,detail=$2,lease_until=NULL WHERE id=$3",
            &[&outcome_status, &detail, &task],
        )?;
        tx.execute(
            "UPDATE devices SET last_seen_at=$1 WHERE id=$2 AND group_id=$3",
            &[&now, &id, &group],
        )?;
        event(
            &mut tx,
            &group,
            &format!("agent/{id}"),
            outcome_event,
            task,
            Some(attempt),
        )?;
        tx.commit()?;
        Ok(true)
    }

    pub fn history(
        &mut self,
        digest: &[u8],
        group: &str,
        after: i64,
    ) -> Result<Vec<HistoryRow>, Error> {
        let mut tx = self.db.transaction()?;
        operator(&mut tx, digest, group)?;
        let rows = tx.query(
            "SELECT t.id,t.batch_id,t.status,t.attempt,t.detail FROM tasks t JOIN batches b ON b.id=t.batch_id
             WHERE b.group_id=$1 AND t.id>$2 ORDER BY t.id LIMIT 200", &[&group, &after],
        )?.into_iter().map(|row| HistoryRow {
            task: row.get(0), batch: row.get(1), status: row.get(2), attempt: row.get(3), detail: row.get(4),
        }).collect();
        tx.commit()?;
        Ok(rows)
    }
}

fn check_package(action: &str) -> Result<&str, Error> {
    // The canonical string contains exactly this ASCII package identifier.
    action
        .strip_prefix(r#"{"type":"package_check","package":""#)
        .and_then(|s| s.strip_suffix(r#""}"#))
        .filter(|s| atom(s, 128, b"@._+-", true))
        .ok_or(Error::Invalid)
}
