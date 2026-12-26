//! Pure report acceptance contract; database adapters retain transactions and clocks.
use crate::contract::{Action, Outcome, Report};

#[derive(Debug)]
pub(crate) enum ReportRejection {
    InvalidAction(serde_json::Error),
    InvalidModuleReceipt,
    InsecureTransport,
    LeaseConflict,
}

impl From<serde_json::Error> for ReportRejection {
    fn from(error: serde_json::Error) -> Self {
        Self::InvalidAction(error)
    }
}

/// Facts captured by one authorized adapter transaction. Lease liveness must
/// be computed using that adapter's existing authoritative database clock.
pub(crate) struct ReportSnapshot<'a> {
    pub(crate) status: &'a str,
    pub(crate) attempt: i64,
    pub(crate) detail: Option<&'a str>,
    pub(crate) lease_live: bool,
    pub(crate) payload: &'a str,
}

pub(crate) enum Decision {
    Replay,
    Commit { audit_event: &'static str },
}

pub(crate) fn decide(
    stored: ReportSnapshot<'_>,
    input: &Report,
    secure_transport: bool,
) -> Result<Decision, ReportRejection> {
    validate_report_transport(stored.payload, secure_transport)?;
    if stored.attempt == input.attempt
        && stored.status == input.outcome.as_str()
        && stored.detail == Some(input.detail.as_str())
    {
        return Ok(Decision::Replay);
    }
    if stored.status != "leased" || stored.attempt != input.attempt || !stored.lease_live {
        return Err(ReportRejection::LeaseConflict);
    }
    validate_module_report(stored.payload, input)?;
    Ok(Decision::Commit {
        audit_event: match input.outcome {
            Outcome::Applied => "task.applied",
            Outcome::Failed => "task.failed",
        },
    })
}

fn validate_report_transport(payload: &str, secure: bool) -> Result<(), ReportRejection> {
    if !secure && serde_json::from_str::<Action>(payload)?.requires_managed_https() {
        return Err(ReportRejection::InsecureTransport);
    }
    Ok(())
}

fn validate_module_report(payload: &str, input: &Report) -> Result<(), ReportRejection> {
    if input.outcome == crate::contract::Outcome::Applied {
        match serde_json::from_str::<Action>(payload)? {
            Action::ModuleInstall { release }
                if !crate::module_bundle::valid_install_receipt(
                    &release.release,
                    &input.detail,
                ) =>
            {
                return Err(ReportRejection::InvalidModuleReceipt)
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
                return Err(ReportRejection::InvalidModuleReceipt)
            }
            Action::ModuleRemove { id, previous }
                if !crate::module_bundle::valid_remove_receipt(&id, &previous, &input.detail) =>
            {
                return Err(ReportRejection::InvalidModuleReceipt)
            }
            Action::ModuleStatus { id }
                if !crate::module_bundle::valid_status_receipt(&id, &input.detail) =>
            {
                return Err(ReportRejection::InvalidModuleReceipt)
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
                return Err(ReportRejection::InvalidModuleReceipt)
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
                return Err(ReportRejection::InvalidModuleReceipt)
            }
            _ => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contract::Outcome;

    #[test]
    fn full_report_state_matrix() {
        for outcome in [Outcome::Applied, Outcome::Failed] {
            let input = Report {
                attempt: 2,
                outcome,
                detail: "exact".into(),
            };
            for status in ["queued", "leased", "applied", "failed", "unknown"] {
                for attempt in [0, 1, 2, 3] {
                    for detail in [None, Some("exact"), Some("exact "), Some("")] {
                        for lease_live in [false, true] {
                            let snapshot = ReportSnapshot {
                                status,
                                attempt,
                                detail,
                                lease_live,
                                payload: r#"{"type":"inventory"}"#,
                            };
                            let result = decide(snapshot, &input, true);
                            let replay = status == outcome.as_str()
                                && attempt == 2
                                && detail == Some("exact");
                            if replay {
                                assert!(matches!(result, Ok(Decision::Replay)));
                            } else if status == "leased" && attempt == 2 && lease_live {
                                let event = if outcome == Outcome::Applied {
                                    "task.applied"
                                } else {
                                    "task.failed"
                                };
                                assert!(
                                    matches!(result,Ok(Decision::Commit{audit_event}) if audit_event==event)
                                );
                            } else {
                                assert!(matches!(result, Err(ReportRejection::LeaseConflict)));
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn malformed_stored_payload_preserves_transport_lease_and_replay_order() {
        let report = Report {
            attempt: 2,
            outcome: Outcome::Applied,
            detail: "exact".into(),
        };
        let snapshot = |status, lease_live| ReportSnapshot {
            status,
            attempt: 2,
            detail: Some("exact"),
            lease_live,
            payload: "malformed",
        };
        assert!(matches!(
            decide(snapshot("applied", false), &report, false),
            Err(ReportRejection::InvalidAction(_))
        ));
        assert!(matches!(
            decide(snapshot("applied", false), &report, true),
            Ok(Decision::Replay)
        ));
        assert!(matches!(
            decide(snapshot("leased", false), &report, true),
            Err(ReportRejection::LeaseConflict)
        ));
        assert!(matches!(
            decide(snapshot("leased", true), &report, true),
            Err(ReportRejection::InvalidAction(_))
        ));
        let failed = Report {
            attempt: 2,
            outcome: Outcome::Failed,
            detail: "failure".into(),
        };
        assert!(matches!(
            decide(snapshot("leased", true), &failed, true),
            Ok(Decision::Commit {
                audit_event: "task.failed"
            })
        ));
    }

    #[test]
    fn transport_precedes_replay_and_new_receipt_validation_follows_live_lease() {
        let input = Report {
            attempt: 1,
            outcome: Outcome::Applied,
            detail: "invalid receipt".into(),
        };
        let managed = r#"{"type":"module_status","id":"fixture"}"#;
        let snapshot = |status, lease_live| ReportSnapshot {
            status,
            attempt: 1,
            detail: Some("invalid receipt"),
            lease_live,
            payload: managed,
        };
        assert!(matches!(
            decide(snapshot("applied", false), &input, false),
            Err(ReportRejection::InsecureTransport)
        ));
        assert!(matches!(
            decide(snapshot("leased", true), &input, false),
            Err(ReportRejection::InsecureTransport)
        ));
        assert!(matches!(
            decide(snapshot("applied", false), &input, true),
            Ok(Decision::Replay)
        ));
        assert!(matches!(
            decide(snapshot("leased", false), &input, true),
            Err(ReportRejection::LeaseConflict)
        ));
        assert!(matches!(
            decide(snapshot("leased", true), &input, true),
            Err(ReportRejection::InvalidModuleReceipt)
        ));
        let failed = Report {
            attempt: 1,
            outcome: Outcome::Failed,
            detail: "failed".into(),
        };
        assert!(matches!(
            decide(snapshot("leased", true), &failed, true),
            Ok(Decision::Commit {
                audit_event: "task.failed"
            })
        ));
    }
}
