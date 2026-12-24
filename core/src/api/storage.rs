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

/// Historical lifecycle receipt and latest assigned lifecycle task for one module.
/// The rows are observations, not evidence that the on-device state is current.
pub(super) struct ModuleObservationRow {
    pub(super) id: String,
    pub(super) last_seen_at: Option<i64>,
    pub(super) latest_task_id: Option<i64>,
    pub(super) latest_task_status: Option<String>,
    pub(super) observed_task_id: Option<i64>,
    pub(super) received_at: Option<i64>,
    pub(super) action: Option<String>,
    pub(super) detail: Option<String>,
}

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

/// Read a complete small group snapshot, or refuse before loading history.
/// The cap matches the existing managed lifecycle roster contract.
pub(super) const MODULE_OVERVIEW_LIMIT: i64 = 64;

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
    pub(super) artifact_retry_required: bool,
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
            artifact_retry_required: false,
        })
    }
}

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
pub(super) const ARTIFACT_RETRY_LEASE_EVENT: &str = "task.artifact_retry_claimed";

/// Fresh capabilities on this poll; independently checked in both storage
/// adapters. Unknown or absent headers never authorize a newer wire contract.
#[derive(Clone, Copy, Default)]
pub(super) struct ClaimCapabilities {
    pub(super) secure_transport: bool,
    pub(super) module_install: bool,
    pub(super) script: bool,
    pub(super) lifecycle: bool,
    pub(super) read_report: bool,
    pub(super) service_report: bool,
    pub(super) artifact_retry: bool,
    pub(super) artifact_retry_required: bool,
}
impl ClaimCapabilities {
    pub(super) fn permits(&self, action: &Action) -> bool {
        !(self.artifact_retry_required
            && action.requires_artifact_download()
            && !self.artifact_retry
            || action.requires_managed_https() && !self.secure_transport
            || action.requires_read_report() && !self.read_report
            || action.requires_service_report() && !self.service_report
            || matches!(action, Action::ModuleInstall { .. }) && !self.module_install
            || matches!(action, Action::ScriptRun { .. }) && !self.script
            || matches!(
                action,
                Action::ModuleReplace { .. }
                    | Action::ModuleRemove { .. }
                    | Action::ModuleStatus { .. }
                    | Action::ModuleInvoke { .. }
            ) && !self.lifecycle)
    }
}

/// Idle polls may coalesce the persisted heartbeat; actual leases and
/// accepted reports still record the exact database time.
pub(super) const IDLE_HEARTBEAT_SECONDS: i64 = 10;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn claim_capabilities_do_not_offer_service_manifest_to_an_old_agent() {
        use crate::module_bundle::{InvokeInput, Release, ReleasePin, SignedRelease};
        let release = SignedRelease {
            release: Release {
                id: "report".into(),
                version: "1.0.0".into(),
                protocol: 1,
                schema: "read_report".into(),
                platform: "linux-x86_64-static".into(),
                publisher: "lab".into(),
                author: "Lab".into(),
                license: "Apache-2.0".into(),
                permissions: vec!["inventory.read".into(), "service.read".into()],
                size: 128,
                sha256: "ab".repeat(32),
            },
            signature: "11".repeat(64),
        };
        let old = ClaimCapabilities {
            secure_transport: true,
            module_install: true,
            script: true,
            lifecycle: true,
            read_report: true,
            service_report: false,
            ..ClaimCapabilities::default()
        };
        let new = ClaimCapabilities {
            service_report: true,
            ..old
        };
        for action in [
            Action::ModuleInstall {
                release: release.clone(),
            },
            Action::ModuleReplace {
                release: release.clone(),
                previous: ReleasePin {
                    version: "0.9.0".into(),
                    sha256: "cd".repeat(32),
                },
                restore: false,
            },
            Action::ModuleReplace {
                release: release.clone(),
                previous: ReleasePin {
                    version: "0.9.0".into(),
                    sha256: "cd".repeat(32),
                },
                restore: true,
            },
            Action::ModuleInvoke {
                release: release.clone(),
                input: InvokeInput::ReadReport {
                    inventory: true,
                    os_release: false,
                    packages: vec![],
                    services: vec![],
                },
            },
        ] {
            assert!(!old.permits(&action));
            assert!(new.permits(&action));
        }
        let mut legacy = release;
        legacy.release.permissions.retain(|p| p != "service.read");
        let install = Action::ModuleInstall { release: legacy };
        assert!(old.permits(&install));
        let bounded_old = ClaimCapabilities {
            artifact_retry_required: true,
            ..old
        };
        assert!(!bounded_old.permits(&install));
        assert!(bounded_old.permits(&Action::Inventory {}));
        assert!(bounded_old.permits(&Action::ModuleStatus {
            id: "report".into()
        }));
        let bounded_new = ClaimCapabilities {
            artifact_retry: true,
            ..bounded_old
        };
        assert!(bounded_new.permits(&install));
        assert!(old.permits(&Action::ModuleStatus {
            id: "report".into()
        }));
        assert!(ClaimCapabilities::default().permits(&Action::Inventory {}));
    }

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
