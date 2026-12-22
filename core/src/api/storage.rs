//! Server storage operations without HTTP policy.

pub(super) mod compatibility;
#[cfg(feature = "postgres-storage")]
pub(super) mod postgres;
pub(super) mod sqlite_tasks;
use rusqlite::{params, Connection, OptionalExtension, Result, TransactionBehavior};
use serde::Serialize;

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

pub(super) fn agent_key_active(db: &Connection, credential: &[u8]) -> Result<bool> {
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM identities WHERE role = 'agent' AND digest = ?1)
           AND NOT EXISTS (SELECT 1 FROM revoked_agent_keys WHERE digest = ?1)",
        [credential],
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

use crate::contract::{Action, Assignment, Report};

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

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct DispatchInput {
    pub(super) group: String,
    pub(super) action: Action,
    pub(super) expected_devices: Option<Vec<String>>,
}

pub(super) struct DispatchRequest {
    pub(super) input: DispatchInput,
    pub(super) canonical_action: String,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub(super) struct DispatchResult {
    pub(super) batch_id: i64,
    pub(super) task_ids: Vec<i64>,
}

// V1 terminal states remain wire-compatible. Attempt zero is reserved for
// server cancellation: an agent report always has a positive attempt.
pub(super) const CANCELLED_DETAIL: &str = "cancelled before first claim";
pub(super) const CANCEL_CONFLICT: &str = "batch has already issued tasks; cannot cancel atomically";

pub(super) struct CancelTask {
    pub(super) id: i64,
    pub(super) status: String,
    pub(super) attempt: i64,
    pub(super) lease_until: Option<i64>,
    pub(super) detail: Option<String>,
}

pub(super) enum CancelState {
    Ready,
    AlreadyCancelled,
    Conflict,
}

pub(super) fn cancel_state(tasks: &[CancelTask]) -> CancelState {
    if tasks.is_empty() {
        return CancelState::Conflict;
    }
    if tasks.iter().all(|task| {
        task.status == "queued"
            && task.attempt == 0
            && task.lease_until.is_none()
            && task.detail.is_none()
    }) {
        CancelState::Ready
    } else if tasks.iter().all(|task| {
        task.status == "failed"
            && task.attempt == 0
            && task.lease_until.is_none()
            && task.detail.as_deref() == Some(CANCELLED_DETAIL)
    }) {
        CancelState::AlreadyCancelled
    } else {
        CancelState::Conflict
    }
}

impl DispatchRequest {
    pub(super) fn new(mut input: DispatchInput) -> std::result::Result<Self, super::ApiError> {
        if !super::valid_id(&input.group) || !input.action.validate() {
            return Err(super::ApiError::bad(
                "invalid group identifier or action payload",
            ));
        }
        let expected = if let Some(mut ids) = input.expected_devices.take() {
            ids.sort_unstable();
            if ids.is_empty()
                || ids.iter().any(|id| !super::valid_id(id))
                || ids.windows(2).any(|pair| pair[0] == pair[1])
            {
                return Err(super::ApiError::bad("invalid expected device set"));
            }
            Some(ids)
        } else {
            None
        };
        // The current exact-update action carries one snapshot receipt.
        // A group-wide dispatch must not reuse it across multiple devices.
        if matches!(&input.action, Action::PackageUpdateExact { .. })
            && !matches!(expected.as_ref(), Some(ids) if ids.len() == 1)
        {
            return Err(super::ApiError::bad(
                "exact update requires one explicit snapshot target",
            ));
        }
        if let Action::PackageUpdateGroupExact { update } = &mut input.action {
            // Include one receipt per frozen target, and serialize a canonical
            // order so equivalent retries retain the original batch.
            update
                .targets
                .sort_unstable_by(|a, b| a.device_id.cmp(&b.device_id));
            let targets: Vec<_> = update.targets.iter().map(|t| t.device_id.clone()).collect();
            if expected.as_ref() != Some(&targets) {
                return Err(super::ApiError::bad(
                    "group update snapshot targets differ from expected devices",
                ));
            }
        }
        let action = serde_json::to_string(&input.action).map_err(super::ApiError::internal)?;
        input.expected_devices = expected;
        Ok(Self {
            input,
            canonical_action: action,
        })
    }
}

pub(super) struct TaskAgent<'a> {
    pub(super) device: &'a str,
    pub(super) group: &'a str,
    pub(super) credential: &'a [u8],
    pub(super) audit_actor: &'a str,
}

impl TaskAgent<'_> {
    fn require_active(&self, db: &Connection) -> Result<(), TaskError> {
        // Recheck inside the same write transaction as the agent operation.
        if !agent_key_active(db, self.credential)? {
            return Err(TaskError::InactiveKey);
        }
        Ok(())
    }
}

#[derive(Debug)]
pub(super) enum TaskError {
    Sql(rusqlite::Error),
    #[cfg(feature = "postgres-storage")]
    Pg(tokio_postgres::Error),
    InvalidAction(serde_json::Error),
    InvalidModuleReceipt,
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
fn lease_seconds(action: &Action) -> i64 {
    match action {
        Action::PackageListInstall { .. }
        | Action::PackageListInstallExact { .. }
        | Action::PackageUpdateExact { .. }
        | Action::PackageUpdateGroupExact { .. } => 1800,
        Action::ModuleInstall { .. }
        | Action::ModuleReplace { .. }
        | Action::ModuleRemove { .. }
        | Action::ModuleStatus { .. }
        | Action::ModuleInvoke { .. }
        | Action::ScriptRun { .. } => 150,
        Action::PackageListCheck { .. } => 150,
        _ => 30,
    }
}

/// A claim-time recheck of the current verified catalog. An earlier
/// successful dispatch does not authorize a later delivery after trust changes.
pub(super) struct ModuleClaimPolicy<'a> {
    catalog: Option<&'a crate::module_catalog::Catalog>,
}
impl<'a> ModuleClaimPolicy<'a> {
    pub(super) fn new(catalog: Option<&'a crate::module_catalog::Catalog>) -> Self {
        Self { catalog }
    }

    pub(super) fn permits(&self, action: &Action) -> bool {
        let release = match action {
            Action::ModuleInstall { release }
            | Action::ModuleReplace { release, .. }
            | Action::ModuleInvoke { release, .. } => release,
            _ => return true, // status/removal and ordinary tasks remain available
        };
        self.catalog
            .and_then(|catalog| catalog.get(&release.release.id, &release.release.version))
            == Some(release)
    }
}
pub(super) const MODULE_TRUST_DENIED: &str =
    "module release is no longer trusted by the current server catalog";
pub(super) const MODULE_TRUST_EVENT: &str = "task.module_not_trusted";
pub(super) const MODULE_TRUST_ACTOR: &str = "server/catalog";

pub(super) fn claim_task_verified(
    db: &mut Connection,
    agent: TaskAgent<'_>,
    module_install_capable: bool,
    script_capable: bool,
    lifecycle_capable: bool,
    report_capable: bool,
    policy: &ModuleClaimPolicy<'_>,
) -> Result<Option<Assignment>, TaskError> {
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    agent.require_active(&tx)?;
    let now: i64 = tx.query_row("SELECT unixepoch()", [], |row| row.get(0))?;
    tx.execute(
        "UPDATE devices SET last_seen_at = ?1 WHERE id = ?2",
        params![now, agent.device],
    )?;
    let next = tx
        .query_row(
            "SELECT tasks.id, attempt, lease_until, action
         FROM tasks JOIN batches ON batches.id = tasks.batch_id
         WHERE device_id = ?1 AND status IN ('queued', 'leased') ORDER BY tasks.id LIMIT 1",
            [agent.device],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, Option<i64>>(2)?,
                    row.get::<_, String>(3)?,
                ))
            },
        )
        .optional()?;
    let Some((id, previous_attempt, previous_lease, payload)) = next else {
        tx.commit()?;
        return Ok(None);
    };
    if previous_lease.is_some_and(|until| until > now) {
        tx.commit()?;
        return Ok(None);
    }

    // An expired issued task on a stopped rollout is uncertain, not retriable.
    // Retain it at the front of this device queue until explicit recovery.
    if previous_attempt > 0 && tx.query_row("PRAGMA user_version",[],|r|r.get::<_,i64>(0))? >= 3
        && tx.query_row("SELECT EXISTS(SELECT 1 FROM rollout_stages s JOIN rollout_plans p ON p.id=s.rollout_id JOIN tasks t ON t.batch_id=s.batch_id WHERE t.id=?1 AND p.phase='stopped')",[id],|r|r.get::<_,bool>(0))? {
        tx.commit()?;
        return Ok(None);
    }
    let action: Action = serde_json::from_str(&payload)?;
    if !policy.permits(&action) {
        // Do not allocate a lease or disclose the signed action. An expired
        // previous attempt remains in the audit and is never reissued here.
        tx.execute(
            "UPDATE tasks SET status='failed', detail=?1, lease_until=NULL WHERE id=?2",
            params![MODULE_TRUST_DENIED, id],
        )?;
        write_event(
            &tx,
            agent.group,
            MODULE_TRUST_ACTOR,
            MODULE_TRUST_EVENT,
            &id.to_string(),
            Some(previous_attempt),
        )?;
        tx.commit()?;
        return Ok(None);
    }
    if (action.requires_read_report() && !report_capable)
        || (matches!(&action, Action::ModuleInstall { .. }) && !module_install_capable)
        || (matches!(&action, Action::ScriptRun { .. }) && !script_capable)
        || (matches!(
            &action,
            Action::ModuleReplace { .. }
                | Action::ModuleRemove { .. }
                | Action::ModuleStatus { .. }
                | Action::ModuleInvoke { .. }
        ) && !lifecycle_capable)
    {
        tx.commit()?;
        return Ok(None);
    }

    let action = action
        .for_device(agent.device)
        .ok_or(TaskError::MissingSnapshotTarget)?;
    let attempt = previous_attempt
        .checked_add(1)
        .ok_or(TaskError::AttemptOverflow)?;
    let lease_until = now + lease_seconds(&action);
    tx.execute(
        "UPDATE tasks SET status = 'leased', attempt = ?1, lease_until = ?2 WHERE id = ?3",
        params![attempt, lease_until, id],
    )?;
    write_event(
        &tx,
        agent.group,
        agent.audit_actor,
        "task.leased",
        &id.to_string(),
        Some(attempt),
    )?;
    tx.commit()?;
    Ok(Some(Assignment {
        id,
        attempt,
        lease_until,
        action,
    }))
}

pub(super) fn report_task(
    db: &mut Connection,
    agent: TaskAgent<'_>,
    id: i64,
    input: Report,
) -> Result<(), TaskError> {
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    agent.require_active(&tx)?;
    let row = tx.query_row(
        "SELECT t.status,t.attempt,t.detail,t.lease_until > unixepoch(),b.action FROM tasks t JOIN batches b ON b.id=t.batch_id WHERE t.id=?1 AND t.device_id=?2 AND b.group_id=?3",
        params![id, agent.device, agent.group],
        |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?, row.get::<_, Option<String>>(2)?, row.get::<_, Option<bool>>(3)?,row.get::<_,String>(4)?)),
    ).optional()?.ok_or(TaskError::Missing)?;
    let (status, attempt, detail, lease_live, payload) = row;
    let outcome = input.outcome.as_str();
    if attempt == input.attempt && status == outcome && detail.as_deref() == Some(&input.detail) {
        return Ok(());
    }
    if status != "leased" || attempt != input.attempt || lease_live != Some(true) {
        return Err(TaskError::LeaseConflict);
    }
    validate_module_report(&payload, &input)?;
    tx.execute(
        "UPDATE tasks SET status = ?1, detail = ?2, lease_until = NULL WHERE id = ?3",
        params![outcome, input.detail, id],
    )?;
    tx.execute(
        "UPDATE devices SET last_seen_at = unixepoch() WHERE id = ?1",
        [agent.device],
    )?;
    let kind = if outcome == "applied" {
        "task.applied"
    } else {
        "task.failed"
    };
    write_event(
        &tx,
        agent.group,
        agent.audit_actor,
        kind,
        &id.to_string(),
        Some(attempt),
    )?;
    tx.commit()?;
    Ok(())
}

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
