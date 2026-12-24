//! Shared read-only update decision for both a single device and a group.
use super::{
    latest_task, observe, LatestModuleTask, LifecycleState, ModuleObservation,
    ModuleObservationRow, MODULE_OVERVIEW_LIMIT,
};
use crate::contract::Action;
use crate::module_bundle::{self, StatusReceipt};
use serde::Serialize;

const CATALOG_SCOPE: &str = "local_verified_catalog_only";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum UpdateStatus {
    Unobserved,
    Missing,
    Removed,
    InvalidReport,
    Stale,
    CurrentReleaseUnverified,
    PublisherMismatch,
    UnsupportedVersion,
    Candidates,
    NoComparableLater,
    NoLaterLocalRelease,
}

impl UpdateStatus {
    const ALL: [Self; 11] = [
        Self::Unobserved,
        Self::Missing,
        Self::Removed,
        Self::InvalidReport,
        Self::Stale,
        Self::CurrentReleaseUnverified,
        Self::PublisherMismatch,
        Self::UnsupportedVersion,
        Self::Candidates,
        Self::NoComparableLater,
        Self::NoLaterLocalRelease,
    ];

    fn as_str(self) -> &'static str {
        match self {
            Self::Unobserved => "unobserved",
            Self::Missing => "missing",
            Self::Removed => "removed",
            Self::InvalidReport => "invalid_report",
            Self::Stale => "stale",
            Self::CurrentReleaseUnverified => "current_release_unverified",
            Self::PublisherMismatch => "publisher_mismatch",
            Self::UnsupportedVersion => "unsupported_version",
            Self::Candidates => "candidates",
            Self::NoComparableLater => "no_comparable_later",
            Self::NoLaterLocalRelease => "no_later_local_release",
        }
    }
}

impl Serialize for UpdateStatus {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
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
pub(crate) struct UpdateResponse {
    group: String,
    module: String,
    device: String,
    catalog_scope: &'static str,
    status: UpdateStatus,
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

pub(crate) fn update_projection(
    group: String,
    module: String,
    device: String,
    row: ModuleObservationRow,
    now: i64,
    catalog: &crate::module_catalog::Catalog,
) -> UpdateResponse {
    let observation = observe(&row, &module);
    let mut result = UpdateResponse {
        group,
        module,
        device,
        catalog_scope: CATALOG_SCOPE,
        status: UpdateStatus::Unobserved,
        last_seen_at: row.last_seen_at,
        latest_task: latest_task(&row),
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
        result.status = UpdateStatus::Stale;
        return result;
    }
    match observed.state {
        LifecycleState::Installed => {}
        LifecycleState::Removed => {
            result.status = UpdateStatus::Removed;
            return result;
        }
        LifecycleState::Missing => {
            result.status = UpdateStatus::Missing;
            return result;
        }
        LifecycleState::InvalidReport => {
            result.status = UpdateStatus::InvalidReport;
            return result;
        }
    }
    let Some(signed) = observed_signed(&row) else {
        result.status = UpdateStatus::CurrentReleaseUnverified;
        return result;
    };
    let Some(pinned) = catalog.get(&signed.release.id, &signed.release.version) else {
        result.status = UpdateStatus::CurrentReleaseUnverified;
        return result;
    };
    if pinned.release.publisher != signed.release.publisher {
        result.status = UpdateStatus::PublisherMismatch;
        return result;
    }
    if pinned != &signed
        || catalog
            .trust_store()
            .select(&signed.release.id, Some(&signed.release.publisher))
            .is_err()
    {
        result.status = UpdateStatus::CurrentReleaseUnverified;
        return result;
    }
    result.installed = Some(signed.release.clone());
    let Some(version) = stable_version(&signed.release.version) else {
        result.status = UpdateStatus::UnsupportedVersion;
        return result;
    };
    let (candidates, uncomparable, policy) = candidate_list(&signed.release, catalog, version);
    result.status = if !candidates.is_empty() {
        UpdateStatus::Candidates
    } else if uncomparable > 0 || policy > 0 {
        UpdateStatus::NoComparableLater
    } else {
        UpdateStatus::NoLaterLocalRelease
    };
    result.candidates = candidates;
    result.excluded_uncomparable = uncomparable;
    result.excluded_policy = policy;
    result
}

#[derive(Serialize)]
struct UpdateOverviewItem {
    device: String,
    status: UpdateStatus,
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
pub(crate) struct UpdateOverview {
    group: String,
    module: String,
    catalog_scope: &'static str,
    observed_at: i64,
    roster_limit: i64,
    counts: std::collections::BTreeMap<&'static str, usize>,
    items: Vec<UpdateOverviewItem>,
}

pub(crate) fn overview_projection(
    group: String,
    module: String,
    rows: Vec<ModuleObservationRow>,
    now: i64,
    catalog: &crate::module_catalog::Catalog,
) -> UpdateOverview {
    let mut counts: std::collections::BTreeMap<_, _> = UpdateStatus::ALL
        .into_iter()
        .map(|status| (status.as_str(), 0))
        .collect();
    let mut items = Vec::with_capacity(rows.len());
    for row in rows {
        // Exactly the same receipt and catalog comparison as the point call.
        let projection = update_projection(
            group.clone(),
            module.clone(),
            row.id.clone(),
            row,
            now,
            catalog,
        );
        *counts.entry(projection.status.as_str()).or_default() += 1;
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
    UpdateOverview {
        group,
        module,
        catalog_scope: CATALOG_SCOPE,
        observed_at: now,
        roster_limit: MODULE_OVERVIEW_LIMIT,
        counts,
        items,
    }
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

#[cfg(test)]
mod projection_contract_tests {
    use super::*;
    use serde_json::json;

    fn missing(id: &str, received_at: i64, latest: i64, status: &str) -> ModuleObservationRow {
        ModuleObservationRow {
            id: id.into(),
            last_seen_at: Some(received_at),
            latest_task_id: Some(latest),
            latest_task_status: Some(status.into()),
            observed_task_id: Some(1),
            received_at: Some(received_at),
            action: Some(json!({"type":"module_status","id":"probe"}).to_string()),
            detail: Some(json!({"module":"probe","state":"missing","release":null}).to_string()),
        }
    }

    #[test]
    fn update_status_names_are_the_complete_wire_count_keys() {
        let names: Vec<_> = UpdateStatus::ALL
            .into_iter()
            .map(|status| {
                let wire = serde_json::to_value(status).unwrap();
                assert_eq!(wire, status.as_str());
                status.as_str()
            })
            .collect();
        assert_eq!(
            names,
            [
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
                "no_later_local_release"
            ]
        );
    }

    #[test]
    fn exact_freshness_and_roster_projection_wire_contract() {
        let dir = tempfile::tempdir().unwrap();
        let catalog =
            crate::module_catalog::Catalog::open(dir.path(), "lab".into(), [7; 32]).unwrap();
        for (received, latest, task_status, expected) in [
            (1000, 1, "applied", "missing"),
            (700, 1, "applied", "missing"),
            (699, 1, "applied", "stale"),
            (1001, 1, "applied", "stale"),
            (i64::MIN, 1, "applied", "stale"),
            (1000, 2, "applied", "stale"),
            (1000, 1, "queued", "stale"),
        ] {
            let point = update_projection(
                "lab".into(),
                "probe".into(),
                "pc".into(),
                missing("pc", received, latest, task_status),
                1000,
                &catalog,
            );
            let json = serde_json::to_value(point).unwrap();
            assert_eq!(json["status"], expected);
            assert_eq!(json["catalog_scope"], "local_verified_catalog_only");
            assert_eq!(json["candidates"], json!([]));
        }
        let overview = overview_projection(
            "lab".into(),
            "probe".into(),
            vec![
                missing("z", 699, 1, "applied"),
                missing("a", 700, 1, "applied"),
            ],
            1000,
            &catalog,
        );
        let json = serde_json::to_value(overview).unwrap();
        assert_eq!(json["counts"].as_object().unwrap().len(), 11);
        assert_eq!(json["counts"]["missing"], 1);
        assert_eq!(json["counts"]["stale"], 1);
        assert_eq!(json["counts"]["candidates"], 0);
        assert_eq!(json["items"][0]["device"], "a");
        assert_eq!(json["items"][0]["status"], "missing");
        assert_eq!(json["items"][1]["device"], "z");
        assert_eq!(json["items"][1]["status"], "stale");
        assert_eq!(json["roster_limit"], 64);
    }
}
