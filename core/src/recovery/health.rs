//! Experimental health proof verifier; never grants fence release.
use crate::recovery_proof::{Challenge, Observation, Proof, ProofReceipt};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct HealthChallenge {
    pub(crate) recovery_nonce: String,
    pub(crate) nonce: String,
    pub(crate) rollout_id: String,
    pub(crate) device: String,
    pub(crate) task_id: i64,
    pub(crate) attempt: i64,
    pub(crate) restored_uuid: String,
    pub(crate) issued_at: i64,
    pub(crate) expires_at: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct HealthProof {
    pub(crate) challenge: HealthChallenge,
    pub(crate) observation: Observation,
    pub(crate) signature: String,
}

impl HealthChallenge {
    pub(crate) fn valid_at(&self, now: i64) -> bool {
        use crate::recovery_proof::{decode_hex, valid_id};
        valid_id(&self.rollout_id)
            && valid_id(&self.device)
            && self.task_id > 0
            && self.attempt > 0
            && self.nonce != self.recovery_nonce
            && decode_hex::<32>(&self.nonce).is_some_and(|v| v != [0; 32])
            && decode_hex::<32>(&self.recovery_nonce).is_some_and(|v| v != [0; 32])
            && decode_hex::<16>(&self.restored_uuid).is_some_and(|v| v != [0; 16])
            && self.issued_at >= 0
            && now >= self.issued_at
            && now <= self.expires_at
            && self
                .expires_at
                .checked_sub(self.issued_at)
                .is_some_and(|v| (1..=120).contains(&v))
    }
}

impl HealthProof {
    pub(crate) fn valid_shape(&self) -> bool {
        self.challenge.valid_at(self.challenge.issued_at)
            && self.observation.valid_restored_shape()
            && self.observation.restored_uuid == self.challenge.restored_uuid
            && crate::recovery_proof::decode_hex::<64>(&self.signature)
                .is_some_and(|v| v != [0; 64])
    }
}

pub(crate) fn signing_bytes(challenge: &HealthChallenge, observation: &Observation) -> Vec<u8> {
    let mut out = b"STRATUM-RECOVERY-HEALTH-V1\0".to_vec();
    out.extend(serde_json::to_vec(&(challenge, observation)).unwrap());
    out
}

pub(crate) fn verify_health(
    old_challenge: &Challenge,
    prior: &Proof,
    receipt: &ProofReceipt,
    expected: &HealthChallenge,
    health: &HealthProof,
    key: &[u8; 32],
    now: i64,
) -> Result<(), &'static str> {
    use crate::recovery_proof::{decode_hex, verify};

    if receipt.nonce != old_challenge.nonce
        || receipt.task_id != old_challenge.task_id
        || receipt.attempt != old_challenge.attempt
        || receipt.fence_cleared
    {
        return Err("invalid_original_receipt");
    }
    verify(old_challenge, prior, key, receipt.accepted_at)?;
    if !health.valid_shape()
        || !expected.valid_at(now)
        || expected != &health.challenge
        || expected.recovery_nonce != old_challenge.nonce
        || expected.nonce == expected.recovery_nonce
        || !decode_hex::<32>(&expected.nonce).is_some_and(|value| value != [0; 32])
        || expected.rollout_id != old_challenge.rollout_id
        || expected.device != old_challenge.device
        || expected.task_id != old_challenge.task_id
        || expected.attempt != old_challenge.attempt
        || expected.restored_uuid != prior.observation.restored_uuid
        || expected.issued_at < receipt.accepted_at
        || expected
            .expires_at
            .checked_sub(expected.issued_at)
            .is_none_or(|age| !(1..=120).contains(&age))
        || now < expected.issued_at
        || now > expected.expires_at
    {
        return Err("invalid_health_challenge");
    }
    if !decode_hex::<16>(&health.observation.boot_id).is_some_and(|value| value != [0; 16]) {
        return Err("invalid_health_boot");
    }
    // Every established root, snapshot, package and integrity fact is still
    // required, but the same restored root may legitimately have rebooted.
    let mut expected_observation = prior.observation.clone();
    expected_observation.boot_id = health.observation.boot_id.clone();
    if health.observation != expected_observation {
        return Err("health_observation_mismatch");
    }
    let signature = decode_hex::<64>(&health.signature).ok_or("invalid_health_signature")?;
    ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, key)
        .verify(&signing_bytes(expected, &health.observation), &signature)
        .map_err(|_| "invalid_health_signature")
}
