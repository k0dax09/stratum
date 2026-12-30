//! Transport-independent historical lifecycle read model.
//! It never claims the observed state is current, mutates storage or executes a module.
use crate::contract::Action;
use crate::module_bundle::{self, ManagedState, ReleasePin, SignedRelease};
use serde::Serialize;

pub(crate) mod updates;

/// Maximum complete roster supported by module lifecycle review.
pub(crate) const MODULE_OVERVIEW_LIMIT: i64 = 64;

/// Historical lifecycle receipt and latest assigned lifecycle task for one module.
/// The rows are observations, not evidence that the on-device state is current.
pub(crate) struct ModuleObservationRow {
    pub(crate) id: String,
    pub(crate) last_seen_at: Option<i64>,
    pub(crate) latest_task_id: Option<i64>,
    pub(crate) latest_task_status: Option<String>,
    pub(crate) observed_task_id: Option<i64>,
    pub(crate) received_at: Option<i64>,
    pub(crate) action: Option<String>,
    pub(crate) detail: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum LifecycleState {
    Installed,
    Removed,
    Missing,
    InvalidReport,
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
    state: LifecycleState,
    version: Option<String>,
    sha256: Option<String>,
}

impl ModuleObservation {
    fn confirmed(&mut self, state: LifecycleState, pin: Option<ReleasePin>) {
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
pub(crate) struct ModuleObservationsResponse {
    group: String,
    module: String,
    items: Vec<ModuleObservationDevice>,
}

// Private evidence: a validated historical receipt shape, never proof of
// current trust, freshness or execution state. The only installed metadata
// exposed here comes from the same parsed action/receipt as the view.
struct ObservationEvidence {
    view: ModuleObservation,
    installed_signed: Option<SignedRelease>,
}

fn observe_evidence(row: &ModuleObservationRow, id: &str) -> Option<ObservationEvidence> {
    let mut result = ModuleObservation {
        task_id: row.observed_task_id?,
        received_at: row.received_at?,
        source: None,
        state: LifecycleState::InvalidReport,
        version: None,
        sha256: None,
    };
    let mut installed_signed = None;
    if let (Some(action), Some(detail)) = (&row.action, &row.detail) {
        if let Ok(action) = serde_json::from_str::<Action>(action) {
            if action.validate() {
                match action {
                    Action::ModuleInstall { release } if release.release.id == id => {
                        result.source = Some("module_install");
                        if module_bundle::valid_install_receipt(&release.release, detail) {
                            result.confirmed(
                                LifecycleState::Installed,
                                Some(ReleasePin::from_release(&release.release)),
                            );
                            installed_signed = Some(release);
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
                                LifecycleState::Installed,
                                Some(ReleasePin::from_release(&release.release)),
                            );
                            installed_signed = Some(release);
                        }
                    }
                    Action::ModuleRemove {
                        id: module,
                        previous,
                    } if module == id => {
                        result.source = Some("module_remove");
                        if module_bundle::valid_remove_receipt(id, &previous, detail) {
                            result.confirmed(LifecycleState::Removed, Some(previous));
                        }
                    }
                    Action::ModuleStatus { id: module } if module == id => {
                        result.source = Some("module_status");
                        if let Some(receipt) = module_bundle::parse_status_receipt(id, detail) {
                            let state = match receipt.state {
                                ManagedState::Installed => LifecycleState::Installed,
                                ManagedState::Removed => LifecycleState::Removed,
                                ManagedState::Missing => LifecycleState::Missing,
                            };
                            result.confirmed(
                                state,
                                receipt
                                    .release
                                    .as_ref()
                                    .map(|signed| ReleasePin::from_release(&signed.release)),
                            );
                            if state == LifecycleState::Installed {
                                installed_signed = receipt.release;
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    Some(ObservationEvidence {
        view: result,
        installed_signed,
    })
}

fn observe(row: &ModuleObservationRow, id: &str) -> Option<ModuleObservation> {
    observe_evidence(row, id).map(|evidence| evidence.view)
}

fn latest_task(row: &ModuleObservationRow) -> Option<LatestModuleTask> {
    row.latest_task_id
        .zip(row.latest_task_status.clone())
        .map(|(id, status)| LatestModuleTask { id, status })
}

pub(crate) fn observations_projection(
    group: String,
    module: String,
    rows: Vec<ModuleObservationRow>,
) -> ModuleObservationsResponse {
    let items = rows
        .into_iter()
        .map(|row| {
            let observation = observe(&row, &module);
            let latest_task = latest_task(&row);
            ModuleObservationDevice {
                id: row.id,
                last_seen_at: row.last_seen_at,
                latest_task,
                observation,
            }
        })
        .collect();
    ModuleObservationsResponse {
        group,
        module,
        items,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    // Reference implementation retains the old repeated decoding path.
    fn legacy_status_valid(id: &str, detail: &str) -> bool {
        serde_json::from_str::<module_bundle::StatusReceipt>(detail).is_ok_and(|r| {
            r.module == id
                && match (r.state, r.release) {
                    (ManagedState::Missing, None) => true,
                    (ManagedState::Installed | ManagedState::Removed, Some(s)) => {
                        s.release.id == id && module_bundle::valid_signed_shape(&s)
                    }
                    _ => false,
                }
        })
    }

    fn legacy_observe(row: &ModuleObservationRow, id: &str) -> Option<ModuleObservation> {
        let mut result = ModuleObservation {
            task_id: row.observed_task_id?,
            received_at: row.received_at?,
            source: None,
            state: LifecycleState::InvalidReport,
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
                                    LifecycleState::Installed,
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
                                    LifecycleState::Installed,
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
                                result.confirmed(LifecycleState::Removed, Some(previous));
                            }
                        }
                        Action::ModuleStatus { id: module } if module == id => {
                            result.source = Some("module_status");
                            if legacy_status_valid(id, detail) {
                                if let Ok(receipt) =
                                    serde_json::from_str::<module_bundle::StatusReceipt>(detail)
                                {
                                    let state = match receipt.state {
                                        ManagedState::Installed => LifecycleState::Installed,
                                        ManagedState::Removed => LifecycleState::Removed,
                                        ManagedState::Missing => LifecycleState::Missing,
                                    };
                                    result.confirmed(
                                        state,
                                        receipt.release.as_ref().map(|signed| {
                                            ReleasePin::from_release(&signed.release)
                                        }),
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

    fn legacy_evidence(
        row: &ModuleObservationRow,
        id: &str,
    ) -> Option<(ModuleObservation, Option<module_bundle::SignedRelease>)> {
        let view = legacy_observe(row, id)?;
        let signed = if view.state == LifecycleState::Installed {
            match serde_json::from_str::<Action>(row.action.as_deref()?).ok()? {
                Action::ModuleInstall { release } | Action::ModuleReplace { release, .. } => {
                    Some(release)
                }
                Action::ModuleStatus { .. } => {
                    serde_json::from_str::<module_bundle::StatusReceipt>(row.detail.as_deref()?)
                        .ok()?
                        .release
                }
                _ => None,
            }
        } else {
            None
        };
        Some((view, signed))
    }

    fn signed_fixture() -> Value {
        json!({"release":{"id":"probe","version":"2.0.0","protocol":1,"schema":"read_report",
            "platform":"linux-x86_64-python3","publisher":"lab","author":"Lab",
            "license":"Apache-2.0","permissions":["inventory.read","service.read"],"size":128,
            "sha256":"ef".repeat(32)},"signature":"cd".repeat(64)})
    }

    fn row_fixture(id: &str, action: Value, detail: Value) -> ModuleObservationRow {
        ModuleObservationRow {
            id: id.into(),
            last_seen_at: Some(1000),
            latest_task_id: Some(1),
            latest_task_status: Some("applied".into()),
            observed_task_id: Some(1),
            received_at: Some(1000),
            action: Some(action.to_string()),
            detail: Some(detail.to_string()),
        }
    }

    #[test]
    fn typed_evidence_passes_only_matching_valid_installed_release() {
        let signed = signed_fixture();
        let previous = json!({"version":"1.0.0","sha256":"ab".repeat(32)});
        let pin = json!({"version":"2.0.0","sha256":"ef".repeat(32)});
        let status = json!({"type":"module_status","id":"probe"});
        let mut malformed = signed.clone();
        malformed["signature"] = json!("bad");
        let cases = [
            (
                json!({"type":"module_install","release":signed}),
                json!({"module":"probe","version":"2.0.0","sha256":"ef".repeat(32),"installed":true,"result":"installed"}),
                true,
            ),
            (
                json!({"type":"module_install","release":signed}),
                json!({"module":"probe","version":"9.0.0","sha256":"ef".repeat(32),"installed":true,"result":"installed"}),
                false,
            ),
            (
                json!({"type":"module_replace","release":signed,"previous":previous,"restore":false}),
                json!({"module":"probe","previous":previous,"current":pin,"restore":false,"result":"updated"}),
                true,
            ),
            (
                status.clone(),
                json!({"module":"probe","state":"installed","release":signed}),
                true,
            ),
            (
                status.clone(),
                json!({"module":"probe","state":"removed","release":signed}),
                false,
            ),
            (
                status.clone(),
                json!({"module":"probe","state":"missing","release":null}),
                false,
            ),
            (
                status.clone(),
                json!({"module":"probe","state":"missing","release":signed}),
                false,
            ),
            (
                status.clone(),
                json!({"module":"probe","state":"installed","release":malformed}),
                false,
            ),
            (
                status.clone(),
                json!({"module":"foreign","state":"installed","release":signed}),
                false,
            ),
            (
                status.clone(),
                json!({"module":"probe","state":"installed","release":signed,"unknown":1}),
                false,
            ),
            (
                json!({"type":"module_remove","id":"probe","previous":previous}),
                json!({"module":"probe","previous":previous,"result":"removed"}),
                false,
            ),
            (
                json!({"type":"module_status","id":"foreign"}),
                json!({"module":"probe","state":"installed","release":signed}),
                false,
            ),
        ];
        for (action, detail, installed) in cases {
            let row = row_fixture("pc", action, detail);
            let (legacy_view, legacy_signed) = legacy_evidence(&row, "probe").unwrap();
            let reviewed = observe_evidence(&row, "probe").unwrap();
            assert_eq!(
                serde_json::to_vec(&legacy_view).unwrap(),
                serde_json::to_vec(&reviewed.view).unwrap()
            );
            assert_eq!(legacy_signed, reviewed.installed_signed);
            assert_eq!(reviewed.installed_signed.is_some(), installed);
            if let Some(signed) = reviewed.installed_signed {
                assert_eq!(serde_json::to_value(signed).unwrap(), signed_fixture());
            }
        }
    }

    #[test]
    fn typed_status_parser_matches_legacy_bool_contract() {
        let signed = signed_fixture();
        for detail in [
            json!({"module":"probe","state":"installed","release":signed}),
            json!({"module":"probe","state":"removed","release":signed}),
            json!({"module":"probe","state":"missing","release":null}),
            json!({"module":"probe","state":"missing","release":signed}),
            json!({"module":"probe","state":"installed","release":null}),
            json!({"module":"foreign","state":"installed","release":signed}),
        ] {
            let detail = detail.to_string();
            assert_eq!(
                module_bundle::parse_status_receipt("probe", &detail).is_some(),
                legacy_status_valid("probe", &detail)
            );
            assert_eq!(
                module_bundle::valid_status_receipt("probe", &detail),
                legacy_status_valid("probe", &detail)
            );
        }
    }

    #[test]
    #[ignore = "paired synthetic typed lifecycle projection benchmark"]
    fn benchmark_typed_lifecycle_evidence() {
        use std::{hint::black_box, time::Instant};
        let signed = signed_fixture();
        let rows: Vec<_> = (0..64)
            .map(|i| {
                row_fixture(
                    &format!("pc{i:02}"),
                    json!({"type":"module_status","id":"probe"}),
                    json!({"module":"probe","state":"installed","release":signed}),
                )
            })
            .collect();
        let legacy = || {
            rows.iter()
                .map(|row| legacy_evidence(row, "probe").unwrap())
                .collect::<Vec<_>>()
        };
        let typed = || {
            rows.iter()
                .map(|row| {
                    let evidence = observe_evidence(row, "probe").unwrap();
                    (evidence.view, evidence.installed_signed)
                })
                .collect::<Vec<_>>()
        };
        assert_eq!(
            serde_json::to_vec(&legacy()).unwrap(),
            serde_json::to_vec(&typed()).unwrap()
        );
        let mut timings = [Vec::new(), Vec::new()];
        for round in 0..8 {
            for index in if round % 2 == 0 { [0, 1] } else { [1, 0] } {
                let start = Instant::now();
                for _ in 0..200 {
                    black_box(if index == 0 { legacy() } else { typed() });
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
        println!(
            "paired 200x 64 status receipts: old={before:.3} ms typed={after:.3} ms speedup={:.2}x",
            before / after
        );
    }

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
        assert_eq!(serde_json::to_value(observed.state).unwrap(), state);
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
