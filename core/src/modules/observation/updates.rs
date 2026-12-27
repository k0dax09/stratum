//! Shared read-only update decision for both a single device and a group.
use super::{
    latest_task, observe_evidence, LatestModuleTask, LifecycleState, ModuleObservation,
    ModuleObservationRow, MODULE_OVERVIEW_LIMIT,
};
use crate::module_bundle;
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

#[derive(Clone, Serialize)]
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
    for (release, revoked) in catalog
        .releases_for(&current.id)
        .filter(|(r, _)| r.version != current.version)
    {
        let Some(version) = stable_version(&release.version) else {
            uncomparable += 1;
            continue;
        };
        if version <= current_version {
            continue;
        }
        if release.publisher != current.publisher
            || revoked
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
                release: release.clone(),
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
    let (mut result, version) = review_current(group, module, device, row, now, catalog);
    if let (Some(version), Some(installed)) = (version, result.installed.as_ref()) {
        let (candidates, uncomparable, policy) = candidate_list(installed, catalog, version);
        result.status = candidate_status(candidates.len(), uncomparable, policy);
        result.candidates = candidates;
        result.excluded_uncomparable = uncomparable;
        result.excluded_policy = policy;
    }
    result
}

fn candidate_status(count: usize, uncomparable: usize, policy: usize) -> UpdateStatus {
    if count > 0 {
        UpdateStatus::Candidates
    } else if uncomparable > 0 || policy > 0 {
        UpdateStatus::NoComparableLater
    } else {
        UpdateStatus::NoLaterLocalRelease
    }
}

/// Every device must independently prove freshness and its exact signed
/// catalog release before any candidate result can be reused.
fn review_current(
    group: String,
    module: String,
    device: String,
    row: ModuleObservationRow,
    now: i64,
    catalog: &crate::module_catalog::Catalog,
) -> (UpdateResponse, Option<[u64; 3]>) {
    let (observation, installed_signed) = match observe_evidence(&row, &module) {
        Some(evidence) => (Some(evidence.view), evidence.installed_signed),
        None => (None, None),
    };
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
        return (result, None);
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
        return (result, None);
    }
    match observed.state {
        LifecycleState::Installed => {}
        LifecycleState::Removed => {
            result.status = UpdateStatus::Removed;
            return (result, None);
        }
        LifecycleState::Missing => {
            result.status = UpdateStatus::Missing;
            return (result, None);
        }
        LifecycleState::InvalidReport => {
            result.status = UpdateStatus::InvalidReport;
            return (result, None);
        }
    }
    let Some(signed) = installed_signed else {
        result.status = UpdateStatus::CurrentReleaseUnverified;
        return (result, None);
    };
    let Some(pinned) = catalog.get(&signed.release.id, &signed.release.version) else {
        result.status = UpdateStatus::CurrentReleaseUnverified;
        return (result, None);
    };
    if pinned.release.publisher != signed.release.publisher {
        result.status = UpdateStatus::PublisherMismatch;
        return (result, None);
    }
    if pinned != &signed
        || catalog
            .trust_store()
            .select(&signed.release.id, Some(&signed.release.publisher))
            .is_err()
    {
        result.status = UpdateStatus::CurrentReleaseUnverified;
        return (result, None);
    }
    let version = stable_version(&signed.release.version);
    result.installed = Some(signed.release);
    let Some(version) = version else {
        result.status = UpdateStatus::UnsupportedVersion;
        return (result, None);
    };
    (result, Some(version))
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
    overview_projection_with(group, module, rows, now, catalog, candidate_list)
}
struct CandidateSummary {
    status: UpdateStatus,
    excluded_uncomparable: usize,
    excluded_policy: usize,
    count: usize,
    highest: Option<UpdateCandidate>,
}

fn overview_projection_with(
    group: String,
    module: String,
    rows: Vec<ModuleObservationRow>,
    now: i64,
    catalog: &crate::module_catalog::Catalog,
    mut compare: impl FnMut(
        &module_bundle::Release,
        &crate::module_catalog::Catalog,
        [u64; 3],
    ) -> (Vec<UpdateCandidate>, usize, usize),
) -> UpdateOverview {
    let mut counts: std::collections::BTreeMap<_, _> = UpdateStatus::ALL
        .into_iter()
        .map(|status| (status.as_str(), 0))
        .collect();
    let mut items = Vec::with_capacity(rows.len());
    // Request-local summary keyed by canonical installed version. One catalog
    // and module apply to the entire roster; review_current already matched
    // each release's full signed metadata against that immutable catalog.
    // Never cache an observation or trust decision, only candidate comparison.
    let mut summaries = std::collections::BTreeMap::<[u64; 3], CandidateSummary>::new();
    for row in rows {
        let (projection, version) = review_current(
            group.clone(),
            module.clone(),
            row.id.clone(),
            row,
            now,
            catalog,
        );
        let summary = match (version, projection.installed.as_ref()) {
            (Some(version), Some(installed)) => {
                Some(summaries.entry(version).or_insert_with(|| {
                    let (candidates, uncomparable, policy) = compare(installed, catalog, version);
                    let count = candidates.len();
                    CandidateSummary {
                        status: candidate_status(count, uncomparable, policy),
                        excluded_uncomparable: uncomparable,
                        excluded_policy: policy,
                        count,
                        highest: candidates.into_iter().next(),
                    }
                }))
            }
            _ => None,
        };
        let status = summary.as_ref().map_or(projection.status, |s| s.status);
        *counts.entry(status.as_str()).or_default() += 1;
        items.push(UpdateOverviewItem {
            device: projection.device,
            status,
            last_seen_at: projection.last_seen_at,
            latest_task: projection.latest_task,
            observation: projection.observation,
            installed: projection.installed,
            excluded_uncomparable: summary.as_ref().map_or(0, |s| s.excluded_uncomparable),
            excluded_policy: summary.as_ref().map_or(0, |s| s.excluded_policy),
            candidate_count: summary.as_ref().map_or(0, |s| s.count),
            highest_candidate: summary.and_then(|s| s.highest.clone()),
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

    // Paired reference implementation: the old owned-metadata/policy route.
    fn legacy_candidate_list(
        current: &module_bundle::Release,
        catalog: &crate::module_catalog::Catalog,
        current_version: [u64; 3],
    ) -> (Vec<UpdateCandidate>, usize, usize) {
        let trust: crate::publisher_trust::TrustStore = catalog.trust_store().clone();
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

    fn full_catalog_fixture() -> (
        tempfile::TempDir,
        crate::module_catalog::Catalog,
        module_bundle::SignedRelease,
    ) {
        use ring::signature::{Ed25519KeyPair, KeyPair};
        let temp = tempfile::tempdir().unwrap();
        let signer = Ed25519KeyPair::from_seed_unchecked(&[8; 32]).unwrap();
        let retired_signer = Ed25519KeyPair::from_seed_unchecked(&[9; 32]).unwrap();
        let write_release = |id: &str, version: &str, signer: &Ed25519KeyPair, permission: &str| {
            let artifact = format!("# {id} {version}\n");
            let release = module_bundle::Release {
                id: id.into(),
                version: version.into(),
                protocol: 1,
                schema: "read_report".into(),
                platform: "linux-x86_64-python3".into(),
                publisher: "lab".into(),
                author: "Lab".into(),
                license: "Apache-2.0".into(),
                permissions: vec![permission.into()],
                size: artifact.len() as u64,
                sha256: module_bundle::encode_hex(
                    ring::digest::digest(&ring::digest::SHA256, artifact.as_bytes()).as_ref(),
                ),
            };
            let signature = module_bundle::encode_hex(
                signer
                    .sign(&module_bundle::signing_bytes(&release))
                    .as_ref(),
            );
            let signed = module_bundle::SignedRelease { release, signature };
            let dir = temp.path().join(id).join(version);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(
                dir.join("release.json"),
                serde_json::to_vec(&signed).unwrap(),
            )
            .unwrap();
            std::fs::write(dir.join("module"), artifact).unwrap();
            signed
        };
        let current = write_release("probe", "1.0.0", &signer, "inventory.read");
        let retired = write_release("probe", "7.0.0", &retired_signer, "inventory.read");
        for version in ["0.9.0", "2.0.0", "3.0.0-rc1", "10.0.0"] {
            write_release("probe", version, &signer, "service.read");
        }
        for i in 0..58 {
            write_release(&format!("other{i:03}"), "9.0.0", &signer, "inventory.read");
        }
        let mut ids = vec!["probe".to_owned()];
        ids.extend((0..255).map(|i| format!("other{i:03}")));
        let trust = crate::publisher_trust::TrustStore::parse(&serde_json::to_vec(&json!({
            "publishers": [{"id":"lab", "public_key": module_bundle::encode_hex(signer.public_key().as_ref()), "ids": ids}],
            "revoked_module_ids": ["other000"],
            "retired_module_keys": [{
                "publisher": "lab", "public_key": module_bundle::encode_hex(retired_signer.public_key().as_ref()),
                "pins": [{"id":"probe", "version":"7.0.0", "signed_sha256": module_bundle::signed_fingerprint(&retired).unwrap()}]
            }]
        })).unwrap()).unwrap();
        let catalog = crate::module_catalog::Catalog::open_with_trust(temp.path(), trust).unwrap();
        (temp, catalog, current)
    }

    #[test]
    fn catalog_borrows_policy_and_metadata_and_preserves_candidate_wire_output() {
        let (_temp, catalog, current) = full_catalog_fixture();
        assert_eq!(catalog.release_count(), 64);
        assert!(std::ptr::eq(catalog.trust_store(), catalog.trust_store()));
        let releases: Vec<_> = catalog.releases_for("probe").collect();
        assert_eq!(releases.len(), 6);
        for (release, revoked) in releases {
            assert_eq!(release.id, "probe");
            assert!(!revoked);
            assert!(std::ptr::eq(
                release,
                &catalog.get("probe", &release.version).unwrap().release
            ));
        }
        let mut revoked = catalog.releases_for("other000");
        let (release, is_revoked) = revoked.next().unwrap();
        assert!(is_revoked);
        assert!(std::ptr::eq(
            release,
            &catalog
                .get_for_verification("other000", "9.0.0")
                .unwrap()
                .release
        ));
        assert!(revoked.next().is_none());
        assert!(catalog.get("other000", "9.0.0").is_none());

        let old = legacy_candidate_list(&current.release, &catalog, [1, 0, 0]);
        let new = candidate_list(&current.release, &catalog, [1, 0, 0]);
        assert_eq!(
            serde_json::to_vec(&old).unwrap(),
            serde_json::to_vec(&new).unwrap()
        );
        assert_eq!((new.0.len(), new.1, new.2), (2, 1, 1));
        assert_eq!(new.0[0].release.version, "10.0.0");
        assert_eq!(new.0[1].release.version, "2.0.0");
        assert_eq!(new.0[0].permission_added, ["service.read"]);
        assert_eq!(new.0[0].permission_removed, ["inventory.read"]);

        // Exercise policy-exclusion parity even on a revoked catalog subject.
        // Normal review_current rejects it before candidate_list is called.
        let mut revoked_current = release.clone();
        revoked_current.version = "1.0.0".to_owned();
        let old = legacy_candidate_list(&revoked_current, &catalog, [1, 0, 0]);
        let new = candidate_list(&revoked_current, &catalog, [1, 0, 0]);
        assert_eq!(
            serde_json::to_vec(&old).unwrap(),
            serde_json::to_vec(&new).unwrap()
        );
        assert_eq!((new.0.len(), new.1, new.2), (0, 0, 1));
    }

    #[test]
    #[ignore = "paired synthetic catalog projection benchmark"]
    fn benchmark_borrowed_catalog_projection() {
        use std::{hint::black_box, time::Instant};
        let (_temp, catalog, current) = full_catalog_fixture();
        // Exactly 64 independently reviewed devices and one distinct version:
        // the group overview already caches only candidate summaries.
        let old = || {
            let mut allowed = 0;
            for _ in 0..64 {
                let trust: crate::publisher_trust::TrustStore = catalog.trust_store().clone();
                allowed += usize::from(
                    trust
                        .select(&current.release.id, Some(&current.release.publisher))
                        .is_ok(),
                );
            }
            (
                allowed,
                legacy_candidate_list(&current.release, &catalog, [1, 0, 0]),
            )
        };
        let new = || {
            let mut allowed = 0;
            for _ in 0..64 {
                allowed += usize::from(
                    catalog
                        .trust_store()
                        .select(&current.release.id, Some(&current.release.publisher))
                        .is_ok(),
                );
            }
            (
                allowed,
                candidate_list(&current.release, &catalog, [1, 0, 0]),
            )
        };
        assert_eq!(
            serde_json::to_vec(&old()).unwrap(),
            serde_json::to_vec(&new()).unwrap()
        );
        let mut timings = [Vec::new(), Vec::new()];
        for round in 0..8 {
            for index in if round % 2 == 0 { [0, 1] } else { [1, 0] } {
                let start = Instant::now();
                for _ in 0..200 {
                    black_box(if index == 0 { old() } else { new() });
                }
                timings[index].push(start.elapsed().as_secs_f64() * 1000.0);
            }
        }
        for values in &mut timings {
            values.sort_by(f64::total_cmp);
        }
        let median = |values: &[f64]| (values[3] + values[4]) / 2.0;
        let before = median(&timings[0]);
        let after = median(&timings[1]);
        println!("paired 200x catalog review: owned={before:.3} ms borrowed={after:.3} ms speedup={:.2}x", before/after);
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

    #[test]
    fn stale_precedes_invalid_historical_receipt_in_update_projection() {
        let dir = tempfile::tempdir().unwrap();
        let catalog =
            crate::module_catalog::Catalog::open(dir.path(), "lab".into(), [7; 32]).unwrap();
        for (received, latest, status, expected) in [
            (1000, 1, "applied", "invalid_report"),
            (700, 1, "applied", "invalid_report"),
            (699, 1, "applied", "stale"),
            (1001, 1, "applied", "stale"),
            (1000, 2, "applied", "stale"),
            (1000, 1, "queued", "stale"),
        ] {
            let mut row = missing("pc", received, latest, status);
            row.detail = Some("malformed historical receipt".into());
            let response = serde_json::to_value(update_projection(
                "lab".into(),
                "probe".into(),
                "pc".into(),
                row,
                1000,
                &catalog,
            ))
            .unwrap();
            assert_eq!(response["status"], expected);
            assert_eq!(response["observation"]["source"], "module_status");
            assert_eq!(response["observation"]["state"], "invalid_report");
            assert!(response["installed"].is_null());
            assert_eq!(response["candidates"], json!([]));
        }
    }

    #[test]
    fn overview_reuses_candidates_per_verified_install_and_preserves_point_contract() {
        use ring::signature::{Ed25519KeyPair, KeyPair};
        let temp = tempfile::tempdir().unwrap();
        let signer = Ed25519KeyPair::from_seed_unchecked(&[8; 32]).unwrap();
        let key = signer.public_key().as_ref().try_into().unwrap();
        let mut releases = Vec::new();
        for (version, permissions) in [
            ("1.0.0", vec!["inventory.read"]),
            ("2.0.0", vec!["os_release.read"]),
            ("10.0.0", vec!["inventory.read", "service.read"]),
            ("3.0.0-rc1", vec!["inventory.read"]),
        ] {
            let artifact = format!("# {version}\n");
            let digest = ring::digest::digest(&ring::digest::SHA256, artifact.as_bytes());
            let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect();
            let release = module_bundle::Release {
                id: "probe".into(),
                version: version.into(),
                protocol: 1,
                schema: "read_report".into(),
                platform: "linux-x86_64-python3".into(),
                publisher: "lab".into(),
                author: "Lab".into(),
                license: "Apache-2.0".into(),
                permissions: permissions.into_iter().map(str::to_owned).collect(),
                size: artifact.len() as u64,
                sha256: hex(digest.as_ref()),
            };
            let signature = hex(signer
                .sign(&module_bundle::signing_bytes(&release))
                .as_ref());
            let signed = module_bundle::SignedRelease { release, signature };
            let dir = temp.path().join("probe").join(version);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(
                dir.join("release.json"),
                serde_json::to_vec(&signed).unwrap(),
            )
            .unwrap();
            std::fs::write(dir.join("module"), artifact).unwrap();
            releases.push(signed);
        }
        let catalog = crate::module_catalog::Catalog::open(temp.path(), "lab".into(), key).unwrap();
        let installed = |id: &str, signed: &module_bundle::SignedRelease, received| {
            let mut row = missing(id, received, 1, "applied");
            row.detail =
                Some(json!({"module":"probe","state":"installed","release":signed}).to_string());
            row
        };
        let mut forged = releases[0].clone();
        forged.signature = "aa".repeat(64);
        let make_rows = || {
            let mut rows: Vec<_> = (0..60)
                .map(|i| installed(&format!("pc{i:02}"), &releases[0], 1000))
                .collect();
            rows.push(installed("second", &releases[1], 1000));
            rows.push(installed("stale", &releases[0], 699));
            rows.push(installed("forged", &forged, 1000));
            rows.push(missing("missing", 1000, 1, "applied"));
            rows
        };
        let mut comparisons = 0;
        let overview = overview_projection_with(
            "lab".into(),
            "probe".into(),
            make_rows(),
            1000,
            &catalog,
            |release, catalog, version| {
                comparisons += 1;
                candidate_list(release, catalog, version)
            },
        );
        assert_eq!(
            comparisons, 2,
            "only distinct exact installed releases require comparison"
        );
        let overview = serde_json::to_value(overview).unwrap();
        assert_eq!(overview["counts"]["candidates"], 61);
        assert_eq!(overview["counts"]["stale"], 1);
        assert_eq!(overview["counts"]["current_release_unverified"], 1);
        assert_eq!(overview["counts"]["missing"], 1);
        for row in make_rows() {
            let device = row.id.clone();
            let point = serde_json::to_value(update_projection(
                "lab".into(),
                "probe".into(),
                device.clone(),
                row,
                1000,
                &catalog,
            ))
            .unwrap();
            let item = overview["items"]
                .as_array()
                .unwrap()
                .iter()
                .find(|item| item["device"] == device)
                .unwrap();
            for field in [
                "status",
                "installed",
                "observation",
                "latest_task",
                "last_seen_at",
                "excluded_uncomparable",
                "excluded_policy",
            ] {
                assert_eq!(item[field], point[field], "{device}: {field}");
            }
            let candidates = point["candidates"].as_array().unwrap();
            assert_eq!(item["candidate_count"], candidates.len());
            assert_eq!(
                item["highest_candidate"],
                candidates
                    .first()
                    .unwrap_or(&serde_json::Value::Null)
                    .clone()
            );
        }
    }
}
