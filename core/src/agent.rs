use std::{error::Error, io::Read, path::Path, time::Duration};

use crate::{
    api::valid_token,
    contract::Assignment,
    transport::{body::read_bounded, client::server_client},
};
use reqwest::{blocking::Client, StatusCode, Url};

pub(crate) mod enrollment;
mod execution;
mod local_db;
pub(crate) mod recovery_health;
mod report_delivery;
mod service_helper;
pub(crate) mod service_operations;

const POLL_INTERVAL: Duration = Duration::from_secs(3);
const MAX_RETRY_INTERVAL: Duration = Duration::from_secs(30);
// The normal dispatch request body is bounded at 16 KiB; allow headroom
// for the serialized claim envelope, not for separately transferred artifacts.
const ASSIGNMENT_BODY_LIMIT: usize = 32 * 1024;

struct PollBackoff {
    next_failure_delay: Duration,
}

impl Default for PollBackoff {
    fn default() -> Self {
        Self {
            next_failure_delay: POLL_INTERVAL,
        }
    }
}

impl PollBackoff {
    fn after_failure(&mut self) -> Duration {
        use ring::rand::{SecureRandom, SystemRandom};
        let mut sample = [0u8; 4];
        // Independent OS entropy, never derived from credentials. If entropy
        // is unavailable, retain the previous nominal retry interval.
        if SystemRandom::new().fill(&mut sample).is_err() {
            sample = [0u8; 4];
        }
        self.after_failure_with_sample(u32::from_le_bytes(sample))
    }

    fn after_failure_with_sample(&mut self, sample: u32) -> Duration {
        let nominal = self.next_failure_delay;
        self.next_failure_delay = (nominal * 2).min(MAX_RETRY_INTERVAL);
        // Spread simultaneous failure retries without increasing their rate
        // or exceeding the existing 30-second cap. Healthy polls remain 3s.
        let lower = nominal.as_millis() as u64;
        let upper = (nominal + nominal / 3).min(MAX_RETRY_INTERVAL).as_millis() as u64;
        let jitter = (u64::from(sample) * (upper - lower + 1)) >> 32;
        Duration::from_millis(lower + jitter)
    }

    fn after_success(&mut self) -> Duration {
        self.next_failure_delay = POLL_INTERVAL;
        POLL_INTERVAL
    }
}

pub fn run_once(
    base: &str,
    token: &str,
    local_db: &str,
    ca_cert: Option<&Path>,
) -> Result<(), Box<dyn Error>> {
    let (base, client) = server_client(base, ca_cert)?;
    if !valid_token(token) {
        return Err("agent token must contain 64 hexadecimal characters".into());
    }
    poll(
        &client,
        &base,
        token,
        local_db,
        &mut report_delivery::ReportDelivery::default(),
    )
}

pub fn run(
    base: &str,
    token: &str,
    local_db: &str,
    ca_cert: Option<&Path>,
) -> Result<(), Box<dyn Error>> {
    let (base, client) = server_client(base, ca_cert)?;
    if !valid_token(token) {
        return Err("agent token must contain 64 hexadecimal characters".into());
    }
    let mut backoff = PollBackoff::default();
    let mut delivery = report_delivery::ReportDelivery::default();
    loop {
        let delay = match poll(&client, &base, token, local_db, &mut delivery) {
            Ok(()) => backoff.after_success(),
            Err(error) => {
                if error
                    .downcast_ref::<reqwest::Error>()
                    .and_then(reqwest::Error::status)
                    == Some(StatusCode::UNAUTHORIZED)
                {
                    eprintln!("agent credential rejected (HTTP 401)");
                    std::process::exit(77);
                }
                let delay = backoff.after_failure();
                eprintln!(
                    "agent poll failed: {error}; retry in {}ms",
                    delay.as_millis()
                );
                delay
            }
        };
        std::thread::sleep(delay);
    }
}

// Explicit one-shot transport only: no signing key, polling, or local state
// mutation. Provider signs separately; the server is the verifier.
fn parse_recovery_proof(input: impl Read) -> Result<crate::recovery_proof::Proof, Box<dyn Error>> {
    let bytes =
        read_bounded(input, 16 * 1024).map_err(|e| e.into_boxed("oversized recovery proof"))?;
    let proof: crate::recovery_proof::Proof = serde_json::from_slice(&bytes)?;
    if !proof.challenge.valid_at(proof.challenge.issued_at) {
        return Err("invalid recovery challenge shape".into());
    }
    Ok(proof)
}

fn parse_recovery_receipt(
    input: impl Read,
    challenge: &crate::recovery_proof::Challenge,
) -> Result<crate::recovery_proof::ProofReceipt, Box<dyn Error>> {
    let bytes =
        read_bounded(input, 4096).map_err(|e| e.into_boxed("oversized recovery proof receipt"))?;
    let receipt: crate::recovery_proof::ProofReceipt = serde_json::from_slice(&bytes)?;
    if receipt.nonce != challenge.nonce
        || receipt.task_id != challenge.task_id
        || receipt.attempt != challenge.attempt
        || receipt.fence_cleared
        || !challenge.valid_at(receipt.accepted_at)
    {
        return Err("invalid or fence-changing recovery proof receipt".into());
    }
    Ok(receipt)
}

pub(crate) fn submit_recovery_proof(
    base: &str,
    token: &str,
    ca_cert: Option<&Path>,
    input: impl Read,
) -> Result<crate::recovery_proof::ProofReceipt, Box<dyn Error>> {
    if !valid_token(token) {
        return Err("agent token must contain 64 hexadecimal characters".into());
    }
    if Url::parse(base)?.scheme() != "https" || ca_cert.is_none() {
        return Err("recovery proof transport requires HTTPS and configured CA".into());
    }
    let proof = parse_recovery_proof(input)?;
    let (base, client) = server_client(base, ca_cert)?;
    let response = client
        .post(base.join("v1/agent/recovery-proofs")?)
        .bearer_auth(token)
        .json(&proof)
        .send()?
        .error_for_status()?;
    if response.status() != StatusCode::CREATED {
        return Err("unexpected recovery proof response".into());
    }
    parse_recovery_receipt(response, &proof.challenge)
}

fn parse_assignment(input: impl Read) -> Result<Assignment, Box<dyn Error>> {
    let bytes = read_bounded(input, ASSIGNMENT_BODY_LIMIT as u64)
        .map_err(|e| e.into_boxed("assignment response exceeds size limit"))?;
    let assignment: Assignment = serde_json::from_slice(&bytes)?;
    // Match the assigned-task wire contract before entering any local action.
    // The server owns lease time; do not compare it to the agent's clock.
    if assignment.id <= 0 || assignment.attempt <= 0 || assignment.lease_until < 0 {
        return Err("invalid assignment envelope".into());
    }
    Ok(assignment)
}

fn poll(
    client: &Client,
    base: &Url,
    token: &str,
    local_db: &str,
    delivery: &mut report_delivery::ReportDelivery,
) -> Result<(), Box<dyn Error>> {
    if delivery.has_pending() {
        return delivery.flush(client, base, token);
    }
    let response = client
        .post(base.join("v1/agent/claim")?)
        .header(
            "x-stratum-module-install",
            if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
                "1"
            } else {
                "0"
            },
        )
        .header(crate::contract::ARTIFACT_RETRY_HEADER, "1")
        .header("x-stratum-script-run", "1")
        .header("x-stratum-module-lifecycle", "1")
        .header("x-stratum-module-read-report", "1")
        .header(
            "x-stratum-module-service-report",
            if crate::host::services::available() {
                "1"
            } else {
                "0"
            },
        )
        .bearer_auth(token)
        .send()?;
    let response = response.error_for_status()?;
    let assignment: Assignment = match response.status() {
        StatusCode::OK => {
            if response
                .content_length()
                .is_some_and(|size| size > ASSIGNMENT_BODY_LIMIT as u64)
            {
                return Err("assignment response exceeds size limit".into());
            }
            // A chunked response may not advertise a length. Read at most
            // limit+1 before parsing or executing, irrespective of framing.
            parse_assignment(response)?
        }
        StatusCode::NO_CONTENT => {
            return Ok(());
        }
        status => return Err(format!("unexpected claim status: {status}").into()),
    };
    let report = execution::execute(client, base, token, local_db, &assignment)?;
    delivery.record(assignment.id, report);
    delivery.flush(client, base, token)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contract::Action;

    #[test]
    fn simultaneous_agent_failures_do_not_retry_in_lockstep() {
        let first_delays: std::collections::HashSet<_> = (0..64)
            .map(|_| PollBackoff::default().after_failure())
            .collect();
        assert!(
            first_delays.len() > 1,
            "all 64 agents retry at the same instant"
        );
        assert!(first_delays
            .iter()
            .all(|delay| { *delay >= POLL_INTERVAL && *delay <= Duration::from_secs(4) }));
    }

    #[test]
    fn poll_backoff_is_bounded_and_resets_on_success() {
        let mut backoff = PollBackoff::default();
        assert_eq!(backoff.after_success(), Duration::from_secs(3));
        for seconds in [3, 6, 12, 24, 30, 30] {
            assert_eq!(
                backoff.after_failure_with_sample(0),
                Duration::from_secs(seconds)
            );
        }
        for _ in 0..1024 {
            assert_eq!(
                backoff.after_failure_with_sample(u32::MAX),
                Duration::from_secs(30)
            );
        }
        assert_eq!(backoff.after_success(), Duration::from_secs(3));
        assert_eq!(backoff.after_success(), Duration::from_secs(3));
        assert_eq!(backoff.after_failure_with_sample(0), Duration::from_secs(3));
        assert_eq!(
            backoff.after_failure_with_sample(u32::MAX),
            Duration::from_secs(8)
        );
    }

    #[test]
    fn retry_jitter_upper_bounds_and_healthy_interval() {
        let mut backoff = PollBackoff::default();
        for seconds in [4, 8, 16, 30, 30, 30] {
            assert_eq!(
                backoff.after_failure_with_sample(u32::MAX),
                Duration::from_secs(seconds)
            );
        }
        assert_eq!(backoff.after_success(), POLL_INTERVAL);
        assert_eq!(
            backoff.after_failure_with_sample(u32::MAX),
            Duration::from_secs(4)
        );
    }

    #[test]
    fn modeled_burst_spreads_64_retries_over_first_second() {
        let mut bins = [0usize; 11];
        for agent in 0..64u64 {
            // Evenly spaced injected samples make this test deterministic.
            let sample = (agent * u64::from(u32::MAX) / 63) as u32;
            let delay = PollBackoff::default().after_failure_with_sample(sample);
            bins[((delay.as_millis() - 3000) / 100) as usize] += 1;
        }
        assert_eq!(bins.iter().sum::<usize>(), 64);
        assert!(bins.iter().copied().max().unwrap() <= 7);
    }

    #[test]
    fn recovery_transport_is_bounded_and_requires_an_exact_nonclearing_receipt() {
        let challenge =
            serde_json::from_value::<crate::recovery_proof::Challenge>(serde_json::json!({
                "rollout_id":"r1","task_id":42,"attempt":1,"device":"pc-1","package":"fixture",
                "from_version":"1.0-alt1","target_version":"2.0-alt1","snapshot_id":"22".repeat(16),
                "nonce":"aa".repeat(32),"issued_at":1000,"expires_at":1300
            }))
            .unwrap();
        let proof = crate::recovery_proof::test_signed_proof(challenge.clone(), 7, false);
        let bytes = serde_json::to_vec(&proof).unwrap();
        assert!(parse_recovery_proof(&bytes[..]).is_ok());
        assert!(parse_recovery_proof(&vec![b' '; 16 * 1024 + 1][..]).is_err());
        assert!(parse_recovery_proof(&b"{}"[..]).is_err());
        let good = serde_json::json!({"nonce":challenge.nonce,"task_id":42,"attempt":1,"accepted_at":1200,"fence_cleared":false});
        assert!(
            parse_recovery_receipt(&serde_json::to_vec(&good).unwrap()[..], &challenge).is_ok()
        );
        for (field, bad) in [
            ("fence_cleared", serde_json::json!(true)),
            ("task_id", serde_json::json!(43)),
            ("attempt", serde_json::json!(2)),
            ("accepted_at", serde_json::json!(1301)),
            ("nonce", serde_json::json!("bb".repeat(32))),
        ] {
            let mut wrong = good.clone();
            wrong[field] = bad;
            assert!(
                parse_recovery_receipt(&serde_json::to_vec(&wrong).unwrap()[..], &challenge)
                    .is_err()
            );
        }
        assert!(parse_recovery_receipt(&vec![b' '; 4097][..], &challenge).is_err());
        assert!(
            submit_recovery_proof("http://127.0.0.1:1", &"a".repeat(64), None, &bytes[..]).is_err()
        );
    }

    #[test]
    fn execution_preserves_validation_failure_and_attempt() {
        let (base, client) = server_client("http://127.0.0.1:1", None).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("agent.sqlite");
        let assignment = Assignment {
            id: 9,
            attempt: 3,
            lease_until: 10,
            action: Action::PackageCheck {
                package: "../invalid".into(),
            },
        };
        let report = execution::execute(
            &client,
            &base,
            &"a".repeat(64),
            db.to_str().unwrap(),
            &assignment,
        )
        .unwrap();
        assert_eq!(report.attempt, 3);
        assert_eq!(report.outcome.as_str(), "failed");
        assert_eq!(report.detail, "invalid assignment");
        assert!(!db.exists());
    }

    #[test]
    fn execution_rejects_managed_operation_over_unpinned_http() {
        let (base, client) = server_client("http://127.0.0.1:1", None).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("agent.sqlite");
        let assignment = Assignment {
            id: 9,
            attempt: 2,
            lease_until: 10,
            action: Action::ModuleStatus {
                id: "fixture".into(),
            },
        };
        let report = execution::execute(
            &client,
            &base,
            &"a".repeat(64),
            db.to_str().unwrap(),
            &assignment,
        )
        .unwrap();
        assert_eq!(report.attempt, 2);
        assert_eq!(report.outcome.as_str(), "failed");
        assert_eq!(
            report.detail,
            "module lifecycle requires supported Linux and pinned HTTPS"
        );
        assert!(!db.exists());
    }

    #[test]
    fn replay_does_not_restore_stale_local_state() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("agent.sqlite");
        let db = db.to_str().unwrap();
        let assignment = |id, label: &str| Assignment {
            id,
            attempt: 1,
            lease_until: 0,
            action: Action::DeviceLabel {
                label: label.to_owned(),
            },
        };
        let (base, client) = server_client("http://127.0.0.1:1", None).unwrap();
        let execute = |assignment: &Assignment| {
            execution::execute(&client, &base, &"a".repeat(64), db, assignment).map(|report| {
                assert_eq!(report.outcome.as_str(), "applied");
                assert_eq!(report.attempt, assignment.attempt);
                report.detail
            })
        };
        assert_eq!(execute(&assignment(1, "one")).unwrap(), "one");
        assert_eq!(execute(&assignment(1, "one")).unwrap(), "one");
        assert!(execute(&assignment(1, "changed")).is_err());
        assert_eq!(execute(&assignment(2, "two")).unwrap(), "two");
        assert!(execute(&assignment(1, "one")).is_err());
        assert_eq!(execute(&assignment(2, "two")).unwrap(), "two");
    }
}
