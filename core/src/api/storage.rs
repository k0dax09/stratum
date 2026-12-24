//! Server storage operations without HTTP policy.

pub(super) mod compatibility;
#[cfg(feature = "postgres-storage")]
pub(super) mod postgres;
pub(super) mod reconciliation;
mod report_policy;
pub(super) mod service_operations;
mod sqlite_agent;
pub(super) mod sqlite_tasks;
use rusqlite::{params, Connection, OptionalExtension, Result};
use serde::Serialize;
pub(super) use sqlite_agent::{claim_task_verified, report_task};

#[derive(Debug, Eq, PartialEq)]
pub(super) struct ScopedIdentity {
    pub(super) id: String,
    pub(super) role: String,
    pub(super) group: String,
}

pub(super) fn active_identity(db: &Connection, digest: &[u8]) -> Result<Option<ScopedIdentity>> {
    db.query_row(
        "SELECT id, role, group_id FROM identities WHERE digest = ?1
         AND NOT EXISTS (SELECT 1 FROM revoked_agent_keys WHERE digest = ?1)",
        [digest],
        |row| {
            Ok(ScopedIdentity {
                id: row.get(0)?,
                role: row.get(1)?,
                group: row.get(2)?,
            })
        },
    )
    .optional()
}

pub(super) fn credential_reserved(db: &Connection, digest: &[u8]) -> Result<bool> {
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM identities WHERE digest = ?1
                       UNION ALL SELECT 1 FROM invitations WHERE digest = ?1)",
        [digest],
        |row| row.get(0),
    )
}

pub(super) fn list_groups(db: &Connection) -> Result<Vec<String>> {
    let mut query = db.prepare("SELECT id FROM groups ORDER BY id")?;
    let rows = query.query_map([], |row| row.get(0))?;
    rows.collect()
}

pub(super) fn group_exists(db: &Connection, group: &str) -> Result<bool> {
    db.query_row("SELECT id FROM groups WHERE id = ?1", [group], |_| Ok(()))
        .optional()
        .map(|row| row.is_some())
}

#[derive(Serialize)]
pub(super) struct DeviceSummary {
    id: String,
    last_seen_at: Option<i64>,
}

pub(super) fn list_devices(db: &Connection, group: &str) -> Result<Option<Vec<DeviceSummary>>> {
    if !group_exists(db, group)? {
        return Ok(None);
    }
    let mut query =
        db.prepare("SELECT id, last_seen_at FROM devices WHERE group_id = ?1 ORDER BY id")?;
    let rows = query.query_map([group], |row| {
        Ok(DeviceSummary {
            id: row.get(0)?,
            last_seen_at: row.get(1)?,
        })
    })?;
    rows.collect::<Result<Vec<_>>>().map(Some)
}

pub(super) struct PolicyObservationRow {
    pub(super) id: String,
    pub(super) last_seen_at: Option<i64>,
    pub(super) received_at: Option<i64>,
    pub(super) detail: Option<String>,
}

pub(super) fn policy_observations(
    db: &Connection,
    group: &str,
) -> Result<Option<Vec<PolicyObservationRow>>> {
    // Match the transactional receipt, not the agent's wall clock or task ID.
    // Missing groups and empty groups are distinct in the same snapshot.
    let mut query = db.prepare(
        "SELECT d.id,d.last_seen_at,e.at,t.detail
         FROM groups g LEFT JOIN devices d ON d.group_id=g.id
         LEFT JOIN events e ON e.id=(
           SELECT ev.id FROM tasks tt JOIN batches b ON b.id=tt.batch_id
           JOIN events ev ON ev.group_id=b.group_id AND ev.event='task.applied'
               AND ev.actor='agent/' || tt.device_id AND ev.object=CAST(tt.id AS TEXT)
               AND ev.attempt=tt.attempt
           WHERE tt.device_id=d.id AND b.group_id=g.id AND tt.status='applied'
             AND json_extract(b.action,'$.type')='inventory'
           ORDER BY ev.id DESC LIMIT 1)
         LEFT JOIN tasks t ON t.device_id=d.id AND CAST(t.id AS TEXT)=e.object
         WHERE g.id=?1 ORDER BY d.id",
    )?;
    let mut rows = query.query([group])?;
    let mut result = Vec::new();
    let mut exists = false;
    while let Some(row) = rows.next()? {
        exists = true;
        if let Some(id) = row.get(0)? {
            result.push(PolicyObservationRow {
                id,
                last_seen_at: row.get(1)?,
                received_at: row.get(2)?,
                detail: row.get(3)?,
            });
        }
    }
    Ok(exists.then_some(result))
}

pub(super) use crate::modules::observation::{ModuleObservationRow, MODULE_OVERVIEW_LIMIT};

pub(super) fn module_observations(
    db: &Connection,
    group: &str,
    module: &str,
    device: Option<&str>,
) -> Result<Option<Vec<ModuleObservationRow>>> {
    let mut query = db.prepare(include_str!("storage/sql/module_observations.sqlite.sql"))?;
    let mut rows = query.query(params![group, module, device])?;
    let mut result = Vec::new();
    let mut exists = false;
    while let Some(row) = rows.next()? {
        exists = true;
        if let Some(id) = row.get(0)? {
            result.push(ModuleObservationRow {
                id,
                last_seen_at: row.get(1)?,
                latest_task_id: row.get(2)?,
                latest_task_status: row.get(3)?,
                observed_task_id: row.get(4)?,
                received_at: row.get(5)?,
                action: row.get(6)?,
                detail: row.get(7)?,
            });
        }
    }
    Ok(exists.then_some(result))
}

pub(super) fn module_overview(
    db: &mut Connection,
    group: &str,
    module: &str,
) -> std::result::Result<Option<(Vec<ModuleObservationRow>, i64)>, super::ApiError> {
    let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Deferred)?;
    let count: i64 = tx.query_row(
        "SELECT count(*) FROM (SELECT id FROM devices WHERE group_id=?1 LIMIT ?2)",
        params![group, MODULE_OVERVIEW_LIMIT + 1],
        |row| row.get(0),
    )?;
    if count > MODULE_OVERVIEW_LIMIT {
        return Err(super::ApiError::conflict(
            "group update overview exceeds 64 devices",
        ));
    }
    let rows = module_observations(&tx, group, module, None)?;
    if rows.as_ref().is_some_and(|rows| rows.len() as i64 != count) {
        return Err(super::ApiError::internal("module overview roster mismatch"));
    }
    let now = tx.query_row("SELECT unixepoch()", [], |row| row.get::<_, i64>(0))?;
    tx.commit()?;
    Ok(rows.map(|rows| (rows, now)))
}

pub(super) struct DeviceCard {
    pub(super) last_seen_at: Option<i64>,
    pub(super) last_known_os: Option<String>,
    pub(super) inventory_detail: Option<String>,
}

pub(super) fn device_card(db: &Connection, id: &str, group: &str) -> Result<Option<DeviceCard>> {
    let Some(last_seen_at) = db
        .query_row(
            "SELECT last_seen_at FROM devices WHERE id = ?1 AND group_id = ?2",
            params![id, group],
            |row| row.get(0),
        )
        .optional()?
    else {
        return Ok(None);
    };
    let latest_observation = |action| -> Result<Option<String>> {
        Ok(db
            .query_row(
                "SELECT detail FROM tasks JOIN batches ON batches.id = tasks.batch_id
             WHERE device_id = ?1 AND group_id = ?2 AND status = 'applied'
             AND json_extract(action, '$.type') = ?3
             ORDER BY tasks.id DESC LIMIT 1",
                params![id, group, action],
                |row| row.get(0),
            )
            .optional()?
            .flatten())
    };
    Ok(Some(DeviceCard {
        last_seen_at,
        last_known_os: latest_observation("os_release")?,
        inventory_detail: latest_observation("inventory")?,
    }))
}

pub(super) fn agent_key_active(
    db: &Connection,
    credential: &[u8],
    device: &str,
    group: &str,
) -> Result<bool> {
    db.query_row(
        "SELECT EXISTS(
            SELECT 1 FROM identities i JOIN devices d ON d.id=i.id AND d.group_id=i.group_id
            WHERE i.digest=?1 AND i.role='agent' AND i.id=?2 AND i.group_id=?3
              AND NOT EXISTS (SELECT 1 FROM revoked_agent_keys r WHERE r.digest=i.digest)
         )",
        params![credential, device, group],
        |row| row.get(0),
    )
}

pub(super) fn write_event(
    db: &Connection,
    group: &str,
    actor: &str,
    kind: &str,
    object: &str,
    attempt: Option<i64>,
) -> Result<()> {
    db.execute(
        "INSERT INTO events (group_id, actor, event, object, attempt) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![group, actor, kind, object, attempt],
    )?;
    Ok(())
}

use crate::contract::{Action, Report};

#[derive(Serialize)]
pub(super) struct TaskSummary {
    pub(super) id: i64,
    pub(super) batch_id: i64,
    pub(super) device: String,
    pub(super) action: Action,
    pub(super) status: String,
    pub(super) attempt: i64,
    pub(super) lease_until: Option<i64>,
    pub(super) detail: Option<String>,
}

#[derive(Serialize)]
pub(super) struct AuditRecord {
    pub(super) id: i64,
    pub(super) actor: String,
    pub(super) event: String,
    pub(super) object: String,
    pub(super) attempt: Option<i64>,
    pub(super) at: i64,
}

pub(super) use crate::tasks::dispatch::{
    cancel_state, CancelState, CancelTask, DispatchInput, DispatchRequest, DispatchResult,
    CANCELLED_DETAIL, CANCEL_CONFLICT,
};

pub(super) struct TaskAgent<'a> {
    pub(super) device: &'a str,
    pub(super) group: &'a str,
    pub(super) credential: &'a [u8],
    pub(super) audit_actor: &'a str,
}

#[derive(Debug)]
pub(super) enum TaskError {
    Sql(rusqlite::Error),
    #[cfg(feature = "postgres-storage")]
    Pg(tokio_postgres::Error),
    InvalidAction(serde_json::Error),
    InvalidModuleReceipt,
    InsecureTransport,
    MissingSnapshotTarget,
    AttemptOverflow,
    InactiveKey,
    Missing,
    LeaseConflict,
}

impl From<rusqlite::Error> for TaskError {
    fn from(error: rusqlite::Error) -> Self {
        Self::Sql(error)
    }
}

impl From<serde_json::Error> for TaskError {
    fn from(error: serde_json::Error) -> Self {
        Self::InvalidAction(error)
    }
}

fn validate_report_transport(payload: &str, secure: bool) -> Result<(), TaskError> {
    if !secure && serde_json::from_str::<Action>(payload)?.requires_managed_https() {
        return Err(TaskError::InsecureTransport);
    }
    Ok(())
}

fn validate_module_report(payload: &str, input: &Report) -> Result<(), TaskError> {
    if input.outcome == crate::contract::Outcome::Applied {
        match serde_json::from_str::<Action>(payload)? {
            Action::ModuleInstall { release }
                if !crate::module_bundle::valid_install_receipt(
                    &release.release,
                    &input.detail,
                ) =>
            {
                return Err(TaskError::InvalidModuleReceipt)
            }
            Action::ModuleReplace {
                release,
                previous,
                restore,
            } if !crate::module_bundle::valid_replace_receipt(
                &release.release,
                &previous,
                restore,
                &input.detail,
            ) =>
            {
                return Err(TaskError::InvalidModuleReceipt)
            }
            Action::ModuleRemove { id, previous }
                if !crate::module_bundle::valid_remove_receipt(&id, &previous, &input.detail) =>
            {
                return Err(TaskError::InvalidModuleReceipt)
            }
            Action::ModuleStatus { id }
                if !crate::module_bundle::valid_status_receipt(&id, &input.detail) =>
            {
                return Err(TaskError::InvalidModuleReceipt)
            }
            Action::ModuleInvoke {
                release,
                input: module_input,
            } if !crate::module_bundle::valid_invoke_receipt(
                &release.release,
                &module_input,
                &input.detail,
            ) =>
            {
                return Err(TaskError::InvalidModuleReceipt)
            }
            Action::ScriptRun {
                script,
                input: script_input,
            } if !crate::script_release::valid_receipt(
                &script.script,
                &script_input,
                &input.detail,
            ) =>
            {
                return Err(TaskError::InvalidModuleReceipt)
            }
            _ => {}
        }
    }
    Ok(())
}
pub(super) use crate::tasks::claim::{
    lease_seconds, ClaimCapabilities, ModuleClaimPolicy, ARTIFACT_RETRY_LEASE_EVENT,
    IDLE_HEARTBEAT_SECONDS, MODULE_TRUST_ACTOR, MODULE_TRUST_DENIED, MODULE_TRUST_EVENT,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scoped_identity_and_admin_reservation_are_distinct() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(crate::db::SQLITE_SCHEMA).unwrap();
        conn.execute_batch(
            "INSERT INTO groups VALUES ('lab');
             INSERT INTO devices(id,group_id) VALUES ('pc','lab');
             INSERT INTO identities(digest,id,role,group_id) VALUES
                (x'01','pc','agent','lab'), (x'02','op','operator','lab');
             INSERT INTO invitations(digest,device_id,group_id,expires_at)
                VALUES(x'03','pc-next','lab',0);",
        )
        .unwrap();

        assert_eq!(
            active_identity(&conn, &[1]).unwrap(),
            Some(ScopedIdentity {
                id: "pc".into(),
                role: "agent".into(),
                group: "lab".into(),
            })
        );
        assert_eq!(
            active_identity(&conn, &[2]).unwrap().unwrap().role,
            "operator"
        );
        assert_eq!(active_identity(&conn, &[3]).unwrap(), None);
        assert_eq!(active_identity(&conn, &[4]).unwrap(), None);
        assert!(credential_reserved(&conn, &[3]).unwrap()); // expiry is not release
        assert!(!credential_reserved(&conn, &[4]).unwrap());

        conn.execute("INSERT INTO revoked_agent_keys VALUES(x'01')", [])
            .unwrap();
        assert_eq!(active_identity(&conn, &[1]).unwrap(), None);
        assert!(credential_reserved(&conn, &[1]).unwrap());
        assert!(active_identity(&conn, &[2]).unwrap().is_some());
    }
}
