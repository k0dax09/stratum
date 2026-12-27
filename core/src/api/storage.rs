//! Server storage operations without HTTP policy.

pub(super) mod compatibility;
#[cfg(feature = "postgres-storage")]
pub(super) mod postgres;
pub(super) mod reconciliation;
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
    db.prepare_cached(
        "SELECT id, role, group_id FROM identities WHERE digest = ?1
         AND NOT EXISTS (SELECT 1 FROM revoked_agent_keys WHERE digest = ?1)",
    )?
    .query_row([digest], |row| {
        Ok(ScopedIdentity {
            id: row.get(0)?,
            role: row.get(1)?,
            group: row.get(2)?,
        })
    })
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
    let mut query = db.prepare(include_str!("storage/sql/policy_observations.sqlite.sql"))?;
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

/// Exact compatible inventory for a previously validated roster. The
/// dispatch path needs neither last-seen times nor os_release history.
pub(super) fn dispatch_inventory(
    db: &Connection,
    group: &str,
) -> Result<Vec<(String, Option<String>)>> {
    let mut query = db.prepare(include_str!("storage/sql/dispatch_inventory.sqlite.sql"))?;
    let rows = query.query_map([group], |row| Ok((row.get(0)?, row.get(1)?)))?;
    rows.collect()
}

pub(super) struct DeviceCard {
    pub(super) last_seen_at: Option<i64>,
    pub(super) last_known_os: Option<String>,
    pub(super) inventory_detail: Option<String>,
}

pub(super) fn device_card(db: &Connection, id: &str, group: &str) -> Result<Option<DeviceCard>> {
    // All observations and last_seen_at share one statement snapshot.
    // Scope and newest applied row (including NULL detail) match the old queries.
    db.prepare_cached(
        "SELECT d.last_seen_at,
            (SELECT t.detail FROM tasks t JOIN batches b ON b.id=t.batch_id
             WHERE t.device_id=d.id AND b.group_id=d.group_id AND t.status='applied'
               AND json_extract(b.action, '$.type')='os_release' ORDER BY t.id DESC LIMIT 1),
            (SELECT t.detail FROM tasks t JOIN batches b ON b.id=t.batch_id
             WHERE t.device_id=d.id AND b.group_id=d.group_id AND t.status='applied'
               AND json_extract(b.action, '$.type')='inventory' ORDER BY t.id DESC LIMIT 1)
         FROM devices d WHERE d.id=?1 AND d.group_id=?2",
    )?
    .query_row(params![id, group], |row| {
        Ok(DeviceCard {
            last_seen_at: row.get(0)?,
            last_known_os: row.get(1)?,
            inventory_detail: row.get(2)?,
        })
    })
    .optional()
}

pub(super) fn agent_key_active(
    db: &Connection,
    credential: &[u8],
    device: &str,
    group: &str,
) -> Result<bool> {
    // Reuse only the parameterized SQL program; authorization is evaluated
    // against the current transaction on every invocation.
    db.prepare_cached(
        "SELECT EXISTS(
            SELECT 1 FROM identities i JOIN devices d ON d.id=i.id AND d.group_id=i.group_id
            WHERE i.digest=?1 AND i.role='agent' AND i.id=?2 AND i.group_id=?3
              AND NOT EXISTS (SELECT 1 FROM revoked_agent_keys r WHERE r.digest=i.digest)
         )",
    )?
    .query_row(params![credential, device, group], |row| row.get(0))
}

pub(super) fn write_event(
    db: &Connection,
    group: &str,
    actor: &str,
    kind: &str,
    object: &str,
    attempt: Option<i64>,
) -> Result<()> {
    db.prepare_cached(
        "INSERT INTO events (group_id, actor, event, object, attempt) VALUES (?1, ?2, ?3, ?4, ?5)",
    )?
    .execute(params![group, actor, kind, object, attempt])?;
    Ok(())
}

use crate::contract::{Action, PackageUpdatePin};
use std::{borrow::Cow, collections::HashMap};

/// Adjacent task history rows often share a batch's full serialized action.
/// Keep a single bounded, exact-payload cache per list operation. Validate
/// group actions before indexing their per-device receipts, preserving the
/// same fail-closed projection as Action::for_device.
#[derive(Default)]
pub(super) struct HistoryActionCache {
    last: Option<HistoryEntry>,
}
struct HistoryEntry {
    batch_id: i64,
    payload: String,
    projection: HistoryProjection,
}
enum HistoryProjection {
    Plain(Action),
    InvalidGroup,
    Group {
        name: String,
        from_version: String,
        version: String,
        targets: HashMap<String, String>,
    },
}

impl HistoryActionCache {
    pub(super) fn project(
        &mut self,
        batch_id: i64,
        stored: Cow<'_, str>,
        device: &str,
    ) -> std::result::Result<Option<Action>, serde_json::Error> {
        if !self
            .last
            .as_ref()
            .is_some_and(|row| row.batch_id == batch_id && row.payload.as_str() == stored.as_ref())
        {
            let action: Action = serde_json::from_str(stored.as_ref())?;
            let projection = match action {
                Action::PackageUpdateGroupExact { update }
                    if crate::contract::valid_group_update_pin(&update) =>
                {
                    HistoryProjection::Group {
                        name: update.name,
                        from_version: update.from_version,
                        version: update.version,
                        targets: update
                            .targets
                            .into_iter()
                            .map(|target| (target.device_id, target.snapshot_id))
                            .collect(),
                    }
                }
                Action::PackageUpdateGroupExact { .. } => HistoryProjection::InvalidGroup,
                other => HistoryProjection::Plain(other),
            };
            self.last = Some(HistoryEntry {
                batch_id,
                payload: stored.into_owned(),
                projection,
            });
        }
        Ok(
            match &self.last.as_ref().expect("cached action").projection {
                HistoryProjection::Plain(action) => Some(action.clone()),
                HistoryProjection::InvalidGroup => None,
                HistoryProjection::Group {
                    name,
                    from_version,
                    version,
                    targets,
                } => targets
                    .get(device)
                    .map(|snapshot_id| Action::PackageUpdateExact {
                        update: PackageUpdatePin {
                            name: name.clone(),
                            from_version: from_version.clone(),
                            version: version.clone(),
                            snapshot_id: snapshot_id.clone(),
                        },
                    }),
            },
        )
    }
}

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

impl From<crate::tasks::report::ReportRejection> for TaskError {
    fn from(error: crate::tasks::report::ReportRejection) -> Self {
        use crate::tasks::report::ReportRejection;
        match error {
            ReportRejection::InvalidAction(error) => Self::InvalidAction(error),
            ReportRejection::InvalidModuleReceipt => Self::InvalidModuleReceipt,
            ReportRejection::InsecureTransport => Self::InsecureTransport,
            ReportRejection::LeaseConflict => Self::LeaseConflict,
        }
    }
}

pub(super) use crate::tasks::claim::{
    ClaimCapabilities, ModuleClaimPolicy, ARTIFACT_RETRY_LEASE_EVENT, IDLE_HEARTBEAT_SECONDS,
    MODULE_TRUST_ACTOR, MODULE_TRUST_DENIED, MODULE_TRUST_EVENT,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_device_card_uses_one_consistent_statement() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let count = AtomicUsize::new(0);
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(crate::db::SQLITE_SCHEMA).unwrap();
        db.execute_batch(
            r#"INSERT INTO groups VALUES ('lab'),('other');
            INSERT INTO devices(id,group_id,last_seen_at) VALUES ('pc','lab',123);
            INSERT INTO batches(actor,request_key,group_id,action)
            VALUES ('fixture','1','lab','{"type":"os_release"}'),
                   ('fixture','2','lab','{"type":"inventory"}'),
                   ('fixture','3','lab','{"type":"inventory"}'),
                   ('fixture','4','other','{"type":"inventory"}'),
                   ('fixture','5','lab','{"type":"os_release"}');
            INSERT INTO tasks(batch_id,device_id,status,detail)
            VALUES (1,'pc','applied','old os'),(2,'pc','applied','old inventory'),
                   (3,'pc','applied',NULL),(4,'pc','applied','foreign'),
                   (5,'pc','failed','not applied');"#,
        )
        .unwrap();
        unsafe extern "C" fn trace(
            _: u32,
            data: *mut std::ffi::c_void,
            _: *mut std::ffi::c_void,
            _: *mut std::ffi::c_void,
        ) -> i32 {
            // SAFETY: data points to count while the registered callback is active.
            unsafe { &*data.cast::<AtomicUsize>() }.fetch_add(1, Ordering::Relaxed);
            0
        }
        // SAFETY: the connection is private to this test, count outlives the
        // registered callback, and the callback is removed before assertions.
        unsafe {
            assert_eq!(
                rusqlite::ffi::sqlite3_trace_v2(
                    db.handle(),
                    rusqlite::ffi::SQLITE_TRACE_STMT,
                    Some(trace),
                    (&count as *const AtomicUsize).cast_mut().cast()
                ),
                0
            );
        }
        let card = device_card(&db, "pc", "lab");
        unsafe {
            assert_eq!(
                rusqlite::ffi::sqlite3_trace_v2(db.handle(), 0, None, std::ptr::null_mut()),
                0
            );
        }
        let card = card.unwrap().unwrap();
        assert_eq!(card.last_seen_at, Some(123));
        assert_eq!(card.last_known_os.as_deref(), Some("old os"));
        assert_eq!(
            card.inventory_detail, None,
            "latest NULL must not fall back to older detail"
        );
        assert!(device_card(&db, "pc", "other").unwrap().is_none());
        assert_eq!(
            count.load(Ordering::Relaxed),
            1,
            "all card fields must share one SQLite snapshot"
        );
    }

    #[test]
    fn recovery_history_cache_projects_exact_payload_and_never_leaks_targets() {
        use crate::contract::{PackageGroupUpdatePin, SnapshotTarget};
        use std::borrow::Cow;
        let original = Action::PackageUpdateGroupExact {
            update: PackageGroupUpdatePin {
                name: "bash".into(),
                from_version: "1.0".into(),
                version: "2.0".into(),
                targets: vec![
                    SnapshotTarget {
                        device_id: "alpha".into(),
                        snapshot_id: "ab".repeat(16),
                    },
                    SnapshotTarget {
                        device_id: "beta".into(),
                        snapshot_id: "cd".repeat(16),
                    },
                ],
            },
        };
        let bytes = serde_json::to_string(&original).unwrap();
        let mut cache = HistoryActionCache::default();
        for device in ["alpha", "beta", "missing", "alpha"] {
            let projected = cache.project(1, Cow::Borrowed(&bytes), device).unwrap();
            assert_eq!(projected, original.clone().for_device(device));
        }
        // Same batch ID alone is not proof of equality: re-evaluate differing text.
        let inventory = serde_json::to_string(&Action::Inventory {}).unwrap();
        assert_eq!(
            cache.project(1, Cow::Owned(inventory), "alpha").unwrap(),
            Some(Action::Inventory {})
        );
        let mut invalid = original.clone();
        if let Action::PackageUpdateGroupExact { update } = &mut invalid {
            update.targets[1].snapshot_id = "AB".repeat(16);
        }
        let bad = serde_json::to_string(&invalid).unwrap();
        assert_eq!(
            cache.project(1, Cow::Borrowed(&bad), "alpha").unwrap(),
            None
        );
        assert!(cache
            .project(1, Cow::Borrowed("malformed"), "alpha")
            .is_err());
        for device in ["beta", "alpha"] {
            assert_eq!(
                cache.project(2, Cow::Borrowed(&bytes), device).unwrap(),
                original.clone().for_device(device)
            );
        }
    }

    #[test]
    #[ignore = "explicit paired history projection benchmark"]
    fn benchmark_recovery_history_projection() {
        use crate::contract::{PackageGroupUpdatePin, SnapshotTarget};
        use std::{borrow::Cow, hint::black_box, time::Instant};
        let devices: Vec<_> = (1..=64).map(|i| format!("pc-{i}")).collect();
        let action = Action::PackageUpdateGroupExact {
            update: PackageGroupUpdatePin {
                name: "bash".into(),
                from_version: "1.0".into(),
                version: "2.0".into(),
                targets: devices
                    .iter()
                    .enumerate()
                    .map(|(i, d)| SnapshotTarget {
                        device_id: d.clone(),
                        snapshot_id: format!("{:032x}", i + 1),
                    })
                    .collect(),
            },
        };
        let payload = serde_json::to_string(&action).unwrap();
        let baseline = || {
            (0..192)
                .map(|i| {
                    serde_json::from_str::<Action>(&payload)
                        .unwrap()
                        .for_device(&devices[i % 64])
                        .unwrap()
                })
                .collect::<Vec<_>>()
        };
        let optimized = || {
            let mut cache = HistoryActionCache::default();
            (0..192)
                .map(|i| {
                    cache
                        .project((i / 64) as i64, Cow::Borrowed(&payload), &devices[i % 64])
                        .unwrap()
                        .unwrap()
                })
                .collect::<Vec<_>>()
        };
        assert_eq!(baseline(), optimized());
        let mut old = Vec::new();
        let mut new = Vec::new();
        for run in 0..9 {
            let mut measure_old = || {
                let at = Instant::now();
                black_box(baseline());
                old.push(at.elapsed().as_micros());
            };
            let mut measure_new = || {
                let at = Instant::now();
                black_box(optimized());
                new.push(at.elapsed().as_micros());
            };
            if run % 2 == 0 {
                measure_old();
                measure_new();
            } else {
                measure_new();
                measure_old();
            }
        }
        old.sort_unstable();
        new.sort_unstable();
        eprintln!(
            "192 tasks / 3 batches / 64 exact targets; median us {} -> {}; speedup {:.2}x",
            old[4],
            new[4],
            old[4] as f64 / new[4].max(1) as f64
        );
    }

    #[test]
    fn report_rejections_map_back_to_existing_storage_errors() {
        use crate::tasks::report::ReportRejection;
        assert!(matches!(
            TaskError::from(ReportRejection::InvalidModuleReceipt),
            TaskError::InvalidModuleReceipt
        ));
        assert!(matches!(
            TaskError::from(ReportRejection::InsecureTransport),
            TaskError::InsecureTransport
        ));
        assert!(matches!(
            TaskError::from(ReportRejection::LeaseConflict),
            TaskError::LeaseConflict
        ));
        let error = serde_json::from_str::<Action>("malformed").unwrap_err();
        assert!(matches!(
            TaskError::from(ReportRejection::InvalidAction(error)),
            TaskError::InvalidAction(_)
        ));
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
