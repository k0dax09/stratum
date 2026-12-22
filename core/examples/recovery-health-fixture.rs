//! Offline verifier for the experimental fresh-health contract. No server API.
#[allow(dead_code)]
#[path = "../src/contract.rs"]
mod contract;
#[allow(dead_code)]
#[path = "../src/modules/bundle/mod.rs"]
mod module_bundle;
#[path = "../src/recovery/health.rs"]
mod recovery_health;
#[allow(dead_code)]
#[path = "../src/recovery/proof.rs"]
mod recovery_proof;
#[allow(dead_code)]
#[path = "../src/scripts/contract.rs"]
mod script_contract;

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    old_challenge: recovery_proof::Challenge,
    prior: recovery_proof::Proof,
    receipt: recovery_proof::ProofReceipt,
    expected: recovery_health::HealthChallenge,
    health: recovery_health::HealthProof,
    public_key: String,
    now: i64,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    use std::io::Read;
    let mut input = String::new();
    std::io::stdin().take(32769).read_to_string(&mut input)?;
    if input.len() > 32768 {
        return Err("oversized health fixture".into());
    }
    let input: Input = serde_json::from_str(&input)?;
    let key = recovery_proof::decode_hex::<32>(&input.public_key).ok_or("invalid public key")?;
    recovery_health::verify_health(
        &input.old_challenge,
        &input.prior,
        &input.receipt,
        &input.expected,
        &input.health,
        &key,
        input.now,
    )?;
    println!("PASS: fresh Ed25519 health observation verified (offline fixture; fence unchanged)");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use recovery_health::{signing_bytes, verify_health, HealthChallenge, HealthProof};
    use recovery_proof::{Challenge, ProofReceipt};
    use ring::signature::Ed25519KeyPair;

    #[test]
    fn fresh_health_is_independent_of_receipt_and_binds_current_restored_root() {
        let old = Challenge {
            rollout_id: "r1".into(),
            task_id: 42,
            attempt: 1,
            device: "pc-1".into(),
            package: "fixture".into(),
            from_version: "1.0-alt1".into(),
            target_version: "2.0-alt1".into(),
            snapshot_id: "22".repeat(16),
            nonce: "aa".repeat(32),
            issued_at: 1000,
            expires_at: 1120,
        };
        let prior = recovery_proof::test_signed_proof(old.clone(), 7, false);
        let receipt = ProofReceipt {
            nonce: old.nonce.clone(),
            task_id: 42,
            attempt: 1,
            accepted_at: 1050,
            fence_cleared: false,
        };
        let expected = HealthChallenge {
            recovery_nonce: old.nonce.clone(),
            nonce: "bb".repeat(32),
            rollout_id: old.rollout_id.clone(),
            device: old.device.clone(),
            task_id: 42,
            attempt: 1,
            restored_uuid: prior.observation.restored_uuid.clone(),
            issued_at: 1100,
            expires_at: 1220,
        };
        let signer = Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
        let public = recovery_proof::decode_hex::<32>(&recovery_proof::test_public_key(7)).unwrap();
        let mut current = prior.observation.clone();
        // A subsequent genuine boot is acceptable only when freshly attested,
        // with every other verified root/lineage fact unchanged.
        current.boot_id = "66".repeat(16);
        let sign = |c: &HealthChallenge, o: &recovery_proof::Observation| HealthProof {
            challenge: c.clone(),
            observation: o.clone(),
            signature: signer
                .sign(&signing_bytes(c, o))
                .as_ref()
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect(),
        };
        let proof = sign(&expected, &current);
        assert!(verify_health(&old, &prior, &receipt, &expected, &proof, &public, 1110).is_ok());
        for now in [1099, 1221] {
            assert!(
                verify_health(&old, &prior, &receipt, &expected, &proof, &public, now).is_err()
            );
        }
        let bad_key =
            recovery_proof::decode_hex::<32>(&recovery_proof::test_public_key(8)).unwrap();
        assert!(verify_health(&old, &prior, &receipt, &expected, &proof, &bad_key, 1110).is_err());
        let mut wrong = current.clone();
        wrong.version = "2.0-alt1".into();
        assert!(verify_health(
            &old,
            &prior,
            &receipt,
            &expected,
            &sign(&expected, &wrong),
            &public,
            1110
        )
        .is_err());
        let mut wrong = current.clone();
        wrong.restored_uuid = "77".repeat(16);
        assert!(verify_health(
            &old,
            &prior,
            &receipt,
            &expected,
            &sign(&expected, &wrong),
            &public,
            1110
        )
        .is_err());
        let mut wrong = current.clone();
        wrong.boot_id = "00".repeat(16);
        assert!(verify_health(
            &old,
            &prior,
            &receipt,
            &expected,
            &sign(&expected, &wrong),
            &public,
            1110
        )
        .is_err());
        let mut wrong_challenge = expected.clone();
        wrong_challenge.device = "pc-2".into();
        assert!(verify_health(
            &old,
            &prior,
            &receipt,
            &wrong_challenge,
            &sign(&wrong_challenge, &current),
            &public,
            1110
        )
        .is_err());
        let mut wrong_challenge = expected.clone();
        wrong_challenge.nonce = old.nonce.clone();
        assert!(verify_health(
            &old,
            &prior,
            &receipt,
            &wrong_challenge,
            &sign(&wrong_challenge, &current),
            &public,
            1110
        )
        .is_err());
        let mut wrong_challenge = expected.clone();
        wrong_challenge.issued_at = 1049;
        wrong_challenge.expires_at = 1169;
        assert!(verify_health(
            &old,
            &prior,
            &receipt,
            &wrong_challenge,
            &sign(&wrong_challenge, &current),
            &public,
            1110
        )
        .is_err());
        let mut wrong_challenge = expected.clone();
        wrong_challenge.expires_at = 1221;
        assert!(verify_health(
            &old,
            &prior,
            &receipt,
            &wrong_challenge,
            &sign(&wrong_challenge, &current),
            &public,
            1110
        )
        .is_err());
        let mut tampered = prior.clone();
        tampered.observation.version = "2.0-alt1".into();
        assert!(
            verify_health(&old, &tampered, &receipt, &expected, &proof, &public, 1110).is_err()
        );
        for (field, replacement) in [
            ("fsid", serde_json::json!("44".repeat(16))),
            ("snapshot_uuid", serde_json::json!("44".repeat(16))),
            ("rpm_verified", serde_json::json!(false)),
            ("snapshot_readonly", serde_json::json!(false)),
        ] {
            let mut observed = serde_json::to_value(&current).unwrap();
            observed[field] = replacement;
            let wrong: recovery_proof::Observation = serde_json::from_value(observed).unwrap();
            assert!(verify_health(
                &old,
                &prior,
                &receipt,
                &expected,
                &sign(&expected, &wrong),
                &public,
                1110
            )
            .is_err());
        }
        let mut bad_attempt = expected.clone();
        bad_attempt.attempt = 2;
        assert!(verify_health(
            &old,
            &prior,
            &receipt,
            &bad_attempt,
            &sign(&bad_attempt, &current),
            &public,
            1110
        )
        .is_err());
        let mut bad_nonce = expected.clone();
        bad_nonce.nonce = "cc".repeat(32);
        assert!(verify_health(
            &old,
            &prior,
            &receipt,
            &expected,
            &sign(&bad_nonce, &current),
            &public,
            1110
        )
        .is_err());
        let receipt_already_cleared = ProofReceipt {
            nonce: receipt.nonce.clone(),
            task_id: receipt.task_id,
            attempt: receipt.attempt,
            accepted_at: receipt.accepted_at,
            fence_cleared: true,
        };
        assert!(verify_health(
            &old,
            &prior,
            &receipt_already_cleared,
            &expected,
            &proof,
            &public,
            1110
        )
        .is_err());
        // An actual old Ed25519 signature must not verify in the health domain.
        let prior_json = serde_json::to_value(&prior).unwrap();
        let mut replay = proof.clone();
        replay.signature = prior_json["signature"].as_str().unwrap().into();
        assert!(verify_health(&old, &prior, &receipt, &expected, &replay, &public, 1110).is_err());
    }
}
