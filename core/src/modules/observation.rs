//! Transport-independent historical lifecycle read model.
//! It never claims the observed state is current, mutates storage or executes a module.
use crate::contract::Action;
use crate::module_bundle::{self, ManagedState, ReleasePin, StatusReceipt};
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

fn observe(row: &ModuleObservationRow, id: &str) -> Option<ModuleObservation> {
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
                        if module_bundle::valid_status_receipt(id, detail) {
                            if let Ok(receipt) = serde_json::from_str::<StatusReceipt>(detail) {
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
