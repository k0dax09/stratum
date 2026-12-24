//! Last reported lifecycle state, not current-state attestation.
use super::*;
use crate::module_bundle::{self, ManagedState, ReleasePin, StatusReceipt};
use serde::Serialize;
use storage::ModuleObservationRow;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ObservationQuery {
    group: String,
    id: String,
}

#[derive(Serialize)]
struct LatestModuleTask {
    id: i64,
    status: String,
}

#[derive(Serialize)]
struct ModuleObservation {
    task_id: i64,
    received_at: i64,
    source: Option<&'static str>,
    state: &'static str,
    version: Option<String>,
    sha256: Option<String>,
}

impl ModuleObservation {
    fn confirmed(&mut self, state: &'static str, pin: Option<ReleasePin>) {
        self.state = state;
        if let Some(pin) = pin {
            self.version = Some(pin.version);
            self.sha256 = Some(pin.sha256);
        }
    }
}

#[derive(Serialize)]
struct ModuleObservationDevice {
    id: String,
    last_seen_at: Option<i64>,
    latest_task: Option<LatestModuleTask>,
    observation: Option<ModuleObservation>,
}

#[derive(Serialize)]
pub(super) struct ModuleObservationsResponse {
    group: String,
    module: String,
    items: Vec<ModuleObservationDevice>,
}

fn observe(row: &ModuleObservationRow, id: &str) -> Option<ModuleObservation> {
    let mut result = ModuleObservation {
        task_id: row.observed_task_id?,
        received_at: row.received_at?,
        source: None,
        state: "invalid_report",
        version: None,
        sha256: None,
    };
    if let (Some(action), Some(detail)) = (&row.action, &row.detail) {
        if let Ok(action) = serde_json::from_str::<Action>(action) {
            if action.validate() {
                match action {
                    Action::ModuleInstall { release } if release.release.id == id => {
                        result.source = Some("module_install");
                        if module_bundle::valid_install_receipt(&release.release, detail) {
                            result.confirmed(
                                "installed",
                                Some(ReleasePin::from_release(&release.release)),
                            );
                        }
                    }
                    Action::ModuleReplace {
                        release,
                        previous,
                        restore,
                    } if release.release.id == id => {
                        result.source = Some("module_replace");
                        if module_bundle::valid_replace_receipt(
                            &release.release,
                            &previous,
                            restore,
                            detail,
                        ) {
                            result.confirmed(
                                "installed",
                                Some(ReleasePin::from_release(&release.release)),
                            );
                        }
                    }
                    Action::ModuleRemove {
                        id: module,
                        previous,
                    } if module == id => {
                        result.source = Some("module_remove");
                        if module_bundle::valid_remove_receipt(id, &previous, detail) {
                            result.confirmed("removed", Some(previous));
                        }
                    }
                    Action::ModuleStatus { id: module } if module == id => {
                        result.source = Some("module_status");
                        if module_bundle::valid_status_receipt(id, detail) {
                            if let Ok(receipt) = serde_json::from_str::<StatusReceipt>(detail) {
                                let state = match receipt.state {
                                    ManagedState::Installed => "installed",
                                    ManagedState::Removed => "removed",
                                    ManagedState::Missing => "missing",
                                };
                                result.confirmed(
                                    state,
                                    receipt
                                        .release
                                        .as_ref()
                                        .map(|signed| ReleasePin::from_release(&signed.release)),
                                );
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    Some(result)
}

pub(super) async fn status(
    actor: Actor,
    State(app): State<App>,
    scope: Result<Query<ObservationQuery>, axum::extract::rejection::QueryRejection>,
) -> Result<Json<ModuleObservationsResponse>, ApiError> {
    let Query(scope) = scope.map_err(|_| ApiError::bad("invalid module observations query"))?;
    actor.operator_group(&scope.group, false)?;
    if !valid_id(&scope.group)
        || !module_bundle::valid_id(&scope.id)
        || matches!(scope.id.as_str(), "os-release" | "os_release")
    {
        return Err(ApiError::bad("invalid group or module identifier"));
    }
    let rows: Option<Vec<ModuleObservationRow>>;
    #[cfg(feature = "postgres-storage")]
    if let Some(db) = app.pg().await? {
        rows = storage::postgres::module_observations(&*db, &scope.group, &scope.id, None).await?;
    } else {
        rows = storage::module_observations(&*app.db()?, &scope.group, &scope.id, None)?;
    }
    #[cfg(not(feature = "postgres-storage"))]
    {
        rows = storage::module_observations(&*app.db()?, &scope.group, &scope.id, None)?;
    }
    let items = rows
        .ok_or_else(ApiError::missing)?
        .into_iter()
        .map(|row| {
            let observation = observe(&row, &scope.id);
            ModuleObservationDevice {
                id: row.id,
                last_seen_at: row.last_seen_at,
                latest_task: row
                    .latest_task_id
                    .zip(row.latest_task_status)
                    .map(|(id, status)| LatestModuleTask { id, status }),
                observation,
            }
        })
        .collect();
    Ok(Json(ModuleObservationsResponse {
        group: scope.group,
        module: scope.id,
        items,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(action: Value, detail: Value, state: &str, pin: Option<(&str, &str)>) {
        let row = ModuleObservationRow {
            id: "pc".into(),
            last_seen_at: None,
            latest_task_id: Some(2),
            latest_task_status: Some("queued".into()),
            observed_task_id: Some(1),
            received_at: Some(99),
            action: Some(action.to_string()),
            detail: Some(detail.to_string()),
        };
        let observed = observe(&row, "probe").unwrap();
        assert_eq!(observed.state, state);
        assert_eq!(observed.version.as_deref(), pin.map(|p| p.0));
        assert_eq!(observed.sha256.as_deref(), pin.map(|p| p.1));
    }

    #[test]
    fn validates_replace_remove_and_reported_status_without_disclosing_metadata() {
        let old = "ab".repeat(32);
        let new = "ef".repeat(32);
        let previous = json!({"version":"1.0.0","sha256":old});
        let current = json!({"version":"2.0.0","sha256":new});
        let signed = json!({"release":{"id":"probe","version":"2.0.0","protocol":1,"schema":"ping",
            "platform":"linux-x86_64-static","publisher":"lab","author":"Lab","license":"Apache-2.0",
            "permissions":[],"size":128,"sha256":new},"signature":"cd".repeat(64)});
        let replace =
            json!({"type":"module_replace","release":signed,"previous":previous,"restore":false});
        let receipt = json!({"module":"probe","previous":previous,"current":current,"restore":false,"result":"updated"});
        check(
            replace.clone(),
            receipt.clone(),
            "installed",
            Some(("2.0.0", &new)),
        );
        let mut wrong = receipt;
        wrong["current"]["version"] = json!("9.0.0");
        check(replace, wrong, "invalid_report", None);
        check(
            json!({"type":"module_remove","id":"probe","previous":previous}),
            json!({"module":"probe","previous":previous,"result":"removed"}),
            "removed",
            Some(("1.0.0", &old)),
        );
        let status = json!({"type":"module_status","id":"probe"});
        for state in ["installed", "removed"] {
            check(
                status.clone(),
                json!({"module":"probe","state":state,"release":signed}),
                state,
                Some(("2.0.0", &new)),
            );
        }
        check(
            status.clone(),
            json!({"module":"probe","state":"missing","release":null}),
            "missing",
            None,
        );
        check(
            status,
            json!({"module":"probe","state":"missing","release":signed}),
            "invalid_report",
            None,
        );
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct UpdateQuery {
    group: String,
    id: String,
    device: String,
}

const UPDATE_OBSERVATION_SECONDS: i64 = 300;

/// Deliberately only compare canonical stable SemVer triples; arbitrary legacy
/// versions and prerelease/build labels have no inferred ordering here.
fn stable_version(text: &str) -> Option<[u64; 3]> {
    let mut values = [0; 3];
    let mut parts = text.split('.');
    for value in &mut values {
        let part = parts.next()?;
        if part.is_empty()
            || (part.len() > 1 && part.starts_with('0'))
            || !part.bytes().all(|v| v.is_ascii_digit())
        {
            return None;
        }
        *value = part.parse().ok()?;
    }
    parts.next().is_none().then_some(values)
}

fn observed_signed(row: &ModuleObservationRow) -> Option<module_bundle::SignedRelease> {
    match serde_json::from_str::<Action>(row.action.as_deref()?).ok()? {
        Action::ModuleInstall { release } | Action::ModuleReplace { release, .. } => Some(release),
        Action::ModuleStatus { .. } => {
            serde_json::from_str::<StatusReceipt>(row.detail.as_deref()?)
                .ok()?
                .release
        }
        _ => None,
    }
}

#[derive(Serialize)]
struct UpdateCandidate {
    release: module_bundle::Release,
    permission_added: Vec<String>,
    permission_removed: Vec<String>,
}

#[derive(Serialize)]
pub(super) struct UpdateResponse {
    group: String,
    module: String,
    device: String,
    catalog_scope: &'static str,
    status: &'static str,
    last_seen_at: Option<i64>,
    latest_task: Option<LatestModuleTask>,
    observation: Option<ModuleObservation>,
    installed: Option<module_bundle::Release>,
    excluded_uncomparable: usize,
    excluded_policy: usize,
    candidates: Vec<UpdateCandidate>,
}

fn candidate_list(
    current: &module_bundle::Release,
    catalog: &crate::module_catalog::Catalog,
    current_version: [u64; 3],
) -> (Vec<UpdateCandidate>, usize, usize) {
    let trust = catalog.trust_store();
    let mut candidates = Vec::new();
    let (mut uncomparable, mut policy) = (0, 0);
    for release in catalog
        .all_releases()
        .into_iter()
        .filter(|r| r.id == current.id && r.version != current.version)
    {
        let Some(version) = stable_version(&release.version) else {
            uncomparable += 1;
            continue;
        };
        if version <= current_version {
            continue;
        }
        if release.publisher != current.publisher
            || catalog.get(&release.id, &release.version).is_none()
            || trust.is_historical_version(&release.id, &release.version)
            || trust.select(&release.id, Some(&release.publisher)).is_err()
        {
            policy += 1;
            continue;
        }
        let permission_added = release
            .permissions
            .iter()
            .filter(|p| !current.permissions.contains(p))
            .cloned()
            .collect();
        let permission_removed = current
            .permissions
            .iter()
            .filter(|p| !release.permissions.contains(p))
            .cloned()
            .collect();
        candidates.push((
            version,
            UpdateCandidate {
                release,
                permission_added,
                permission_removed,
            },
        ));
    }
    candidates.sort_by_key(|a| std::cmp::Reverse(a.0));
    (
        candidates
            .into_iter()
            .map(|(_, candidate)| candidate)
            .collect(),
        uncomparable,
        policy,
    )
}

fn update_projection(
    scope: UpdateQuery,
    row: ModuleObservationRow,
    now: i64,
    catalog: &crate::module_catalog::Catalog,
) -> UpdateResponse {
    let observation = observe(&row, &scope.id);
    let mut result = UpdateResponse {
        group: scope.group,
        module: scope.id,
        device: scope.device,
        catalog_scope: "local_verified_catalog_only",
        status: "unobserved",
        last_seen_at: row.last_seen_at,
        latest_task: row
            .latest_task_id
            .zip(row.latest_task_status.clone())
            .map(|(id, status)| LatestModuleTask { id, status }),
        observation,
        installed: None,
        excluded_uncomparable: 0,
        excluded_policy: 0,
        candidates: Vec::new(),
    };
    let Some(observed) = result.observation.as_ref() else {
        return result;
    };
    if result
        .latest_task
        .as_ref()
        .is_none_or(|task| task.id != observed.task_id || task.status != "applied")
        || now
            .checked_sub(observed.received_at)
            .is_none_or(|age| !(0..=UPDATE_OBSERVATION_SECONDS).contains(&age))
    {
        result.status = "stale";
        return result;
    }
    if observed.state != "installed" {
        result.status = observed.state;
        return result;
    }
    let Some(signed) = observed_signed(&row) else {
        result.status = "current_release_unverified";
        return result;
    };
    let Some(pinned) = catalog.get(&signed.release.id, &signed.release.version) else {
        result.status = "current_release_unverified";
        return result;
    };
    if pinned.release.publisher != signed.release.publisher {
        result.status = "publisher_mismatch";
        return result;
    }
    if pinned != &signed
        || catalog
            .trust_store()
            .select(&signed.release.id, Some(&signed.release.publisher))
            .is_err()
    {
        result.status = "current_release_unverified";
        return result;
    }
    result.installed = Some(signed.release.clone());
    let Some(version) = stable_version(&signed.release.version) else {
        result.status = "unsupported_version";
        return result;
    };
    let (candidates, uncomparable, policy) = candidate_list(&signed.release, catalog, version);
    result.status = if !candidates.is_empty() {
        "candidates"
    } else if uncomparable > 0 || policy > 0 {
        "no_comparable_later"
    } else {
        "no_later_local_release"
    };
    result.candidates = candidates;
    result.excluded_uncomparable = uncomparable;
    result.excluded_policy = policy;
    result
}

pub(super) async fn update_candidates(
    actor: Actor,
    State(app): State<App>,
    scope: Result<Query<UpdateQuery>, axum::extract::rejection::QueryRejection>,
) -> Result<Json<UpdateResponse>, ApiError> {
    actor.admin()?;
    let Query(scope) = scope.map_err(|_| ApiError::bad("invalid update candidates query"))?;
    if !valid_id(&scope.group)
        || !valid_id(&scope.device)
        || !module_bundle::valid_id(&scope.id)
        || matches!(scope.id.as_str(), "os-release" | "os_release")
    {
        return Err(ApiError::bad("invalid group, device or module identifier"));
    }
    // One exact device; no group-wide materialization, no state write.
    let (rows, now);
    #[cfg(feature = "postgres-storage")]
    if let Some(db) = app.pg().await? {
        rows = storage::postgres::module_observations(
            &*db,
            &scope.group,
            &scope.id,
            Some(&scope.device),
        )
        .await?;
        now = db
            .query_one(
                "SELECT floor(extract(epoch FROM clock_timestamp()))::bigint",
                &[],
            )
            .await?
            .try_get::<_, i64>(0)?;
    } else {
        let db = app.db()?;
        rows = storage::module_observations(&db, &scope.group, &scope.id, Some(&scope.device))?;
        now = db.query_row("SELECT unixepoch()", [], |r| r.get::<_, i64>(0))?;
    }
    #[cfg(not(feature = "postgres-storage"))]
    {
        let db = app.db()?;
        rows = storage::module_observations(&db, &scope.group, &scope.id, Some(&scope.device))?;
        now = db.query_row("SELECT unixepoch()", [], |r| r.get::<_, i64>(0))?;
    }
    let row = rows
        .and_then(|mut rows| if rows.len() == 1 { rows.pop() } else { None })
        .ok_or_else(ApiError::missing)?;
    let catalog = app.module_catalog()?;
    Ok(Json(update_projection(scope, row, now, &catalog)))
}

const UPDATE_STATUSES: [&str; 11] = [
    "unobserved",
    "missing",
    "removed",
    "invalid_report",
    "stale",
    "current_release_unverified",
    "publisher_mismatch",
    "unsupported_version",
    "candidates",
    "no_comparable_later",
    "no_later_local_release",
];

#[derive(Serialize)]
struct UpdateOverviewItem {
    device: String,
    status: &'static str,
    last_seen_at: Option<i64>,
    latest_task: Option<LatestModuleTask>,
    observation: Option<ModuleObservation>,
    installed: Option<module_bundle::Release>,
    excluded_uncomparable: usize,
    excluded_policy: usize,
    candidate_count: usize,
    highest_candidate: Option<UpdateCandidate>,
}

#[derive(Serialize)]
pub(super) struct UpdateOverview {
    group: String,
    module: String,
    catalog_scope: &'static str,
    observed_at: i64,
    roster_limit: i64,
    counts: std::collections::BTreeMap<&'static str, usize>,
    items: Vec<UpdateOverviewItem>,
}

fn overview_projection(
    scope: ObservationQuery,
    rows: Vec<ModuleObservationRow>,
    now: i64,
    catalog: &crate::module_catalog::Catalog,
) -> Result<UpdateOverview, ApiError> {
    let mut counts: std::collections::BTreeMap<_, _> = UPDATE_STATUSES
        .into_iter()
        .map(|status| (status, 0))
        .collect();
    let mut items = Vec::with_capacity(rows.len());
    for row in rows {
        // Exactly the same receipt and catalog comparison as the point call.
        let projection = update_projection(
            UpdateQuery {
                group: scope.group.clone(),
                id: scope.id.clone(),
                device: row.id.clone(),
            },
            row,
            now,
            catalog,
        );
        *counts
            .get_mut(projection.status)
            .ok_or_else(|| ApiError::internal("unknown module update status"))? += 1;
        items.push(UpdateOverviewItem {
            device: projection.device,
            status: projection.status,
            last_seen_at: projection.last_seen_at,
            latest_task: projection.latest_task,
            observation: projection.observation,
            installed: projection.installed,
            excluded_uncomparable: projection.excluded_uncomparable,
            excluded_policy: projection.excluded_policy,
            candidate_count: projection.candidates.len(),
            highest_candidate: projection.candidates.into_iter().next(),
        });
    }
    items.sort_by(|a, b| a.device.cmp(&b.device));
    Ok(UpdateOverview {
        group: scope.group,
        module: scope.id,
        catalog_scope: "local_verified_catalog_only",
        observed_at: now,
        roster_limit: storage::MODULE_OVERVIEW_LIMIT,
        counts,
        items,
    })
}

pub(super) async fn update_overview(
    actor: Actor,
    State(app): State<App>,
    scope: Result<Query<ObservationQuery>, axum::extract::rejection::QueryRejection>,
) -> Result<Json<UpdateOverview>, ApiError> {
    actor.admin()?;
    let Query(scope) = scope.map_err(|_| ApiError::bad("invalid update overview query"))?;
    if !valid_id(&scope.group)
        || !module_bundle::valid_id(&scope.id)
        || matches!(scope.id.as_str(), "os-release" | "os_release")
    {
        return Err(ApiError::bad("invalid group or module identifier"));
    }
    let snapshot;
    #[cfg(feature = "postgres-storage")]
    if let Some(mut db) = app.pg().await? {
        snapshot = storage::postgres::module_overview(&mut db, &scope.group, &scope.id).await?;
    } else {
        snapshot = storage::module_overview(&mut *app.db()?, &scope.group, &scope.id)?;
    }
    #[cfg(not(feature = "postgres-storage"))]
    {
        snapshot = storage::module_overview(&mut *app.db()?, &scope.group, &scope.id)?;
    }
    let (rows, now) = snapshot.ok_or_else(ApiError::missing)?;
    let catalog = app.module_catalog()?;
    Ok(Json(overview_projection(scope, rows, now, &catalog)?))
}

#[cfg(test)]
mod update_version_tests {
    use super::stable_version;
    #[test]
    fn only_canonical_stable_triples_compare_numerically() {
        assert!(stable_version("10.0.0") > stable_version("2.9.9"));
        assert_eq!(stable_version("0.0.0"), Some([0, 0, 0]));
        assert_eq!(
            stable_version("18446744073709551615.0.1"),
            Some([u64::MAX, 0, 1])
        );
        for text in [
            "1",
            "1.2",
            "1.2.3.4",
            "01.2.3",
            "1.02.3",
            "1.2.03",
            "1.2.3-rc1",
            "1.2.3+build",
            "1..3",
            "v1.2.3",
            "18446744073709551616.0.0",
            "1.2.٣",
        ] {
            assert_eq!(stable_version(text), None, "{text}");
        }
    }
}
