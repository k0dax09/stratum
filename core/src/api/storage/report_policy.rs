//! Shared report decision; database adapters retain their transaction/clock.
use super::{validate_module_report, validate_report_transport, TaskError};
use crate::contract::{Outcome, Report};

/// Facts captured by one authorized adapter transaction. Lease liveness must
/// be computed using that adapter's existing authoritative database clock.
pub(super) struct ReportSnapshot<'a> {
    pub(super) status: &'a str,
    pub(super) attempt: i64,
    pub(super) detail: Option<&'a str>,
    pub(super) lease_live: bool,
    pub(super) payload: &'a str,
}

pub(super) enum Decision {
    Replay,
    Commit { audit_event: &'static str },
}

pub(super) fn decide(
    stored: ReportSnapshot<'_>,
    input: &Report,
    secure_transport: bool,
) -> Result<Decision, TaskError> {
    validate_report_transport(stored.payload, secure_transport)?;
    if stored.attempt == input.attempt
        && stored.status == input.outcome.as_str()
        && stored.detail == Some(input.detail.as_str())
    {
        return Ok(Decision::Replay);
    }
    if stored.status != "leased" || stored.attempt != input.attempt || !stored.lease_live {
        return Err(TaskError::LeaseConflict);
    }
    validate_module_report(stored.payload, input)?;
    Ok(Decision::Commit {
        audit_event: match input.outcome {
            Outcome::Applied => "task.applied",
            Outcome::Failed => "task.failed",
        },
    })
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
                                assert!(matches!(result, Err(TaskError::LeaseConflict)));
                            }
                        }
                    }
                }
            }
        }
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
            Err(TaskError::InsecureTransport)
        ));
        assert!(matches!(
            decide(snapshot("leased", true), &input, false),
            Err(TaskError::InsecureTransport)
        ));
        assert!(matches!(
            decide(snapshot("applied", false), &input, true),
            Ok(Decision::Replay)
        ));
        assert!(matches!(
            decide(snapshot("leased", false), &input, true),
            Err(TaskError::LeaseConflict)
        ));
        assert!(matches!(
            decide(snapshot("leased", true), &input, true),
            Err(TaskError::InvalidModuleReceipt)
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
