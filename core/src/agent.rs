use std::{error::Error, fs, io::Read, path::Path, time::Duration};

use crate::{api::valid_token, contract::Assignment};
use reqwest::{blocking::Client, redirect::Policy, tls::Version, Certificate, StatusCode, Url};

pub(crate) mod enrollment;
mod execution;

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
    poll(&client, &base, token, local_db)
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
    loop {
        if let Err(error) = poll(&client, &base, token, local_db) {
            if error
                .downcast_ref::<reqwest::Error>()
                .and_then(reqwest::Error::status)
                == Some(StatusCode::UNAUTHORIZED)
            {
                eprintln!("agent credential rejected (HTTP 401)");
                std::process::exit(77);
            }
            eprintln!("agent poll failed: {error}");
        }
        std::thread::sleep(Duration::from_secs(3));
    }
}

// Explicit one-shot transport only: no signing key, polling, or local state
// mutation. Provider signs separately; the server is the verifier.
fn parse_recovery_proof(input: impl Read) -> Result<crate::recovery_proof::Proof, Box<dyn Error>> {
    let mut bytes = Vec::new();
    input.take(16 * 1024 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > 16 * 1024 {
        return Err("oversized recovery proof".into());
    }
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
    let mut bytes = Vec::new();
    input.take(4097).read_to_end(&mut bytes)?;
    if bytes.len() > 4096 {
        return Err("oversized recovery proof receipt".into());
    }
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

fn poll(client: &Client, base: &Url, token: &str, local_db: &str) -> Result<(), Box<dyn Error>> {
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
        .header("x-stratum-script-run", "1")
        .header("x-stratum-module-lifecycle", "1")
        .header("x-stratum-module-read-report", "1")
        .bearer_auth(token)
        .send()?;
    let response = response.error_for_status()?;
    let assignment: Assignment = match response.status() {
        StatusCode::OK => response.json()?,
        StatusCode::NO_CONTENT => {
            return Ok(());
        }
        status => return Err(format!("unexpected claim status: {status}").into()),
    };
    let report = execution::execute(client, base, token, local_db, &assignment)?;
    let confirmation = client
        .post(base.join(&format!("v1/agent/tasks/{}/report", assignment.id))?)
        .bearer_auth(token)
        .json(&report)
        .send()?
        .error_for_status()?;
    if confirmation.status() != StatusCode::NO_CONTENT {
        return Err(format!("unexpected report status: {}", confirmation.status()).into());
    }
    println!(
        "task {} {}, attempt {}",
        assignment.id,
        report.outcome.as_str(),
        assignment.attempt
    );
    Ok(())
}

pub(crate) fn server_client(
    base: &str,
    ca_cert: Option<&Path>,
) -> Result<(Url, Client), Box<dyn Error>> {
    let base = Url::parse(base)?;
    let loopback = base.host_str().is_some_and(|host| {
        host.trim_matches(['[', ']'])
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
    });
    if !base.username().is_empty()
        || base.password().is_some()
        || base.path() != "/"
        || base.query().is_some()
        || base.fragment().is_some()
    {
        return Err(
            "agent requires a server origin without credentials, path, query or fragment".into(),
        );
    }
    let mut client = Client::builder()
        .timeout(Duration::from_secs(5))
        .redirect(Policy::none())
        .no_proxy()
        .tls_built_in_root_certs(false);
    match (base.scheme(), ca_cert) {
        ("https", Some(path)) => {
            let roots = Certificate::from_pem_bundle(&fs::read(path)?)?;
            if roots.is_empty() {
                return Err("STRATUM_CORE_CA_CERT must contain a PEM certificate".into());
            }
            client = client.https_only(true).min_tls_version(Version::TLS_1_2);
            for root in roots {
                client = client.add_root_certificate(root);
            }
        }
        ("https", None) => return Err("HTTPS requires STRATUM_CORE_CA_CERT".into()),
        ("http", None) if loopback => {}
        _ => {
            return Err(
                "HTTP requires a numeric loopback address and no STRATUM_CORE_CA_CERT".into(),
            )
        }
    }
    Ok((base, client.build()?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contract::Action;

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
