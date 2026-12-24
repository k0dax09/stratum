//! Explicit one-shot transport of a separately signed health proof.
//! No provider observation, signing key, local state write or automatic retry.
use std::{error::Error, io::Read, path::Path};

use reqwest::{StatusCode, Url};

use crate::{
    api::valid_token,
    recovery::health::{HealthChallenge, HealthProof},
    recovery_proof::ProofReceipt,
    transport::{body::read_bounded, client::server_client},
};

type Result<T> = std::result::Result<T, Box<dyn Error>>;
const PROOF_LIMIT: usize = 16 * 1024;
const RECEIPT_LIMIT: usize = 4096;

fn parse_proof(input: impl Read) -> Result<HealthProof> {
    let bytes = read_bounded(input, PROOF_LIMIT as u64)
        .map_err(|e| e.into_boxed("oversized recovery health proof"))?;
    let proof: HealthProof =
        serde_json::from_slice(&bytes).map_err(|_| "invalid recovery health proof JSON")?;
    if !proof.valid_shape() {
        return Err("invalid recovery health proof binding".into());
    }
    Ok(proof)
}

fn parse_receipt(input: impl Read, challenge: &HealthChallenge) -> Result<ProofReceipt> {
    let bytes = read_bounded(input, RECEIPT_LIMIT as u64)
        .map_err(|e| e.into_boxed("oversized recovery health receipt"))?;
    let receipt: ProofReceipt =
        serde_json::from_slice(&bytes).map_err(|_| "invalid recovery health receipt JSON")?;
    if receipt.nonce != challenge.nonce
        || receipt.task_id != challenge.task_id
        || receipt.attempt != challenge.attempt
        || receipt.fence_cleared
        || !challenge.valid_at(receipt.accepted_at)
    {
        return Err("invalid or fence-changing recovery health receipt".into());
    }
    Ok(receipt)
}

pub(crate) fn submit(
    base: &str,
    token: &str,
    ca: Option<&Path>,
    input: impl Read,
) -> Result<ProofReceipt> {
    if !valid_token(token) {
        return Err("agent token must contain 64 hexadecimal characters".into());
    }
    // Server DB time decides freshness; local clock does not grant acceptance.
    // Never downgrade to developer HTTP, even on numeric loopback.
    if Url::parse(base)
        .map_err(|_| "invalid recovery health server origin")?
        .scheme()
        != "https"
        || ca.is_none()
    {
        return Err("recovery health transport requires HTTPS and configured CA".into());
    }
    let proof = parse_proof(input)?;
    let (base, client) =
        server_client(base, ca).map_err(|_| "invalid recovery health TLS configuration")?;
    let response = client
        .post(base.join("v1/agent/recovery-health-proofs")?)
        .bearer_auth(token)
        .json(&proof)
        .send()
        .map_err(|_| "recovery health HTTPS request failed")?;
    if response.status() != StatusCode::CREATED {
        return Err(format!(
            "recovery health proof refused (HTTP {})",
            response.status().as_u16()
        )
        .into());
    }
    parse_receipt(response, &proof.challenge)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn fixture() -> HealthProof {
        let old = serde_json::from_value(json!({"rollout_id":"r1","task_id":42,"attempt":1,
            "device":"pc-1","package":"fixture","from_version":"1.0-alt1","target_version":"2.0-alt1",
            "snapshot_id":"22".repeat(16),"nonce":"aa".repeat(32),"issued_at":1000,"expires_at":1300})).unwrap();
        let observation = crate::recovery_proof::test_signed_proof(old, 7, false).observation;
        HealthProof {
            challenge: HealthChallenge {
                recovery_nonce: "aa".repeat(32),
                nonce: "bb".repeat(32),
                rollout_id: "r1".into(),
                device: "pc-1".into(),
                task_id: 42,
                attempt: 1,
                restored_uuid: observation.restored_uuid.clone(),
                issued_at: 1200,
                expires_at: 1320,
            },
            observation,
            signature: "ab".repeat(64),
        }
    }

    #[test]
    fn local_shape_and_receipt_are_exact_and_bounded() {
        let proof = fixture();
        let json = serde_json::to_vec(&proof).unwrap();
        assert!(parse_proof(&json[..]).is_ok());
        assert!(parse_proof(&vec![b' '; PROOF_LIMIT + 1][..]).is_err());
        let mut wrong = serde_json::to_value(&proof).unwrap();
        wrong["challenge"]["restored_uuid"] = json!("ff".repeat(16));
        assert!(parse_proof(&serde_json::to_vec(&wrong).unwrap()[..]).is_err());
        wrong = serde_json::to_value(&proof).unwrap();
        wrong["challenge"]["nonce"] = wrong["challenge"]["recovery_nonce"].clone();
        assert!(parse_proof(&serde_json::to_vec(&wrong).unwrap()[..]).is_err());
        wrong = serde_json::to_value(&proof).unwrap();
        wrong["challenge"]["expires_at"] = json!(1321);
        assert!(parse_proof(&serde_json::to_vec(&wrong).unwrap()[..]).is_err());
        wrong = serde_json::to_value(&proof).unwrap();
        wrong["signature"] = json!("00".repeat(64));
        assert!(parse_proof(&serde_json::to_vec(&wrong).unwrap()[..]).is_err());
        let receipt = json!({"nonce":proof.challenge.nonce,"task_id":42,"attempt":1,"accepted_at":1300,"fence_cleared":false});
        assert!(
            parse_receipt(&serde_json::to_vec(&receipt).unwrap()[..], &proof.challenge).is_ok()
        );
        for (field, value) in [
            ("nonce", json!("cc".repeat(32))),
            ("task_id", json!(43)),
            ("attempt", json!(2)),
            ("accepted_at", json!(1321)),
            ("fence_cleared", json!(true)),
        ] {
            let mut wrong = receipt.clone();
            wrong[field] = value;
            assert!(
                parse_receipt(&serde_json::to_vec(&wrong).unwrap()[..], &proof.challenge).is_err()
            );
        }
        assert!(parse_receipt(&vec![b' '; RECEIPT_LIMIT + 1][..], &proof.challenge).is_err());
        assert!(submit("http://127.0.0.1:1", &"a".repeat(64), None, &json[..]).is_err());
        assert!(submit("https://127.0.0.1:1", &"a".repeat(64), None, &json[..]).is_err());
    }
}
