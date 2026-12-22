//! Pending server recovery-proof contract; no fence-changing endpoint.
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Challenge {
    rollout_id: String,
    task_id: i64,
    attempt: i64,
    device: String,
    package: String,
    from_version: String,
    target_version: String,
    snapshot_id: String,
    nonce: String,
    issued_at: i64,
    expires_at: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Observation {
    provider: String,
    package: String,
    version: String,
    rpm_verified: bool,
    fsid: String,
    source_uuid: String,
    snapshot_uuid: String,
    snapshot_generation: u64,
    snapshot_change_transaction: u64,
    snapshot_creation_transaction: u64,
    snapshot_readonly: bool,
    restored_uuid: String,
    restored_parent_uuid: String,
    boot_id: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Proof {
    challenge: Challenge,
    observation: Observation,
    signature: String,
}

fn signing_bytes(challenge: &Challenge, observation: &Observation) -> Vec<u8> {
    let mut out = b"STRATUM-RECOVERY-PROOF-V1\0".to_vec();
    out.extend(serde_json::to_vec(&(challenge, observation)).unwrap());
    out
}
pub(crate) fn decode_hex<const N: usize>(raw: &str) -> Option<[u8; N]> {
    if raw.len() != N * 2
        || !raw
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    {
        return None;
    }
    let mut bytes = [0; N];
    for (i, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&raw[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(bytes)
}
fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}
fn nonzero<const N: usize>(raw: &str) -> bool {
    decode_hex::<N>(raw).is_some_and(|bytes| bytes != [0; N])
}
pub(crate) fn verify(
    expected: &Challenge,
    proof: &Proof,
    key: &[u8; 32],
    now: i64,
) -> Result<(), &'static str> {
    use crate::contract::{valid_update_pin, PackageUpdatePin};
    if expected != &proof.challenge {
        return Err("challenge_mismatch");
    }
    if !valid_id(&expected.rollout_id)
        || !valid_id(&expected.device)
        || expected.task_id <= 0
        || expected.attempt <= 0
        || expected.issued_at < 0
        || !expected
            .expires_at
            .checked_sub(expected.issued_at)
            .is_some_and(|age| (1..=300).contains(&age))
        || now < expected.issued_at
        || now > expected.expires_at
        || !nonzero::<32>(&expected.nonce)
        || !nonzero::<16>(&expected.snapshot_id)
        || !valid_update_pin(&PackageUpdatePin {
            name: expected.package.clone(),
            from_version: expected.from_version.clone(),
            version: expected.target_version.clone(),
            snapshot_id: expected.snapshot_id.clone(),
        })
    {
        return Err("invalid_or_expired_challenge");
    }
    let obs = &proof.observation;
    if obs.provider != "btrfs-v1"
        || obs.package != expected.package
        || obs.version != expected.from_version
        || !obs.rpm_verified
        || !obs.snapshot_readonly
        || obs.snapshot_generation == 0
        || obs.snapshot_change_transaction == 0
        || obs.snapshot_creation_transaction != obs.snapshot_change_transaction
        || obs.snapshot_generation < obs.snapshot_change_transaction
        || !nonzero::<16>(&obs.fsid)
        || !nonzero::<16>(&obs.source_uuid)
        || !nonzero::<16>(&obs.restored_uuid)
        || !nonzero::<16>(&obs.boot_id)
        || obs.snapshot_uuid != expected.snapshot_id
        || obs.restored_parent_uuid != obs.snapshot_uuid
        || obs.source_uuid == obs.snapshot_uuid
        || obs.restored_uuid == obs.source_uuid
        || obs.restored_uuid == obs.snapshot_uuid
    {
        return Err("invalid_restore_observation");
    }
    let signature = decode_hex::<64>(&proof.signature).ok_or("invalid_signature")?;
    ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, key)
        .verify(&signing_bytes(expected, obs), &signature)
        .map_err(|_| "invalid_signature")
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::{Ed25519KeyPair, KeyPair};
    fn key(seed: u8) -> Ed25519KeyPair {
        Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap()
    }
    fn challenge() -> Challenge {
        Challenge {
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
        }
    }
    fn observation() -> Observation {
        Observation {
            provider: "btrfs-v1".into(),
            package: "fixture".into(),
            version: "1.0-alt1".into(),
            rpm_verified: true,
            fsid: "99".repeat(16),
            source_uuid: "11".repeat(16),
            snapshot_uuid: "22".repeat(16),
            snapshot_generation: 18,
            snapshot_change_transaction: 18,
            snapshot_creation_transaction: 18,
            snapshot_readonly: true,
            restored_uuid: "33".repeat(16),
            restored_parent_uuid: "22".repeat(16),
            boot_id: "55".repeat(16),
        }
    }
    fn proof(challenge: &Challenge, observation: &Observation, key: &Ed25519KeyPair) -> Proof {
        let sig = key.sign(&signing_bytes(challenge, observation));
        Proof {
            challenge: challenge.clone(),
            observation: observation.clone(),
            signature: sig.as_ref().iter().map(|b| format!("{b:02x}")).collect(),
        }
    }
    #[test]
    fn signed_proof_is_challenge_bound_and_requires_verified_restore_observation() {
        let expected = challenge();
        let obs = observation();
        let signer = key(7);
        let pubkey = signer.public_key().as_ref().try_into().unwrap();
        let valid = proof(&expected, &obs, &signer);
        assert!(verify(&expected, &valid, pubkey, 1050).is_ok());
        assert!(verify(&expected, &valid, pubkey, 1121).is_err());
        assert!(verify(
            &expected,
            &valid,
            key(8).public_key().as_ref().try_into().unwrap(),
            1050
        )
        .is_err());
        let mut tampered = valid.clone();
        tampered.observation.version = "2.0-alt1".into();
        assert!(verify(&expected, &tampered, pubkey, 1050).is_err());
        for different in [
            Challenge {
                device: "pc-2".into(),
                ..expected.clone()
            },
            Challenge {
                task_id: 43,
                ..expected.clone()
            },
            Challenge {
                attempt: 2,
                ..expected.clone()
            },
            Challenge {
                snapshot_id: "99".repeat(16),
                ..expected.clone()
            },
            Challenge {
                nonce: "bb".repeat(32),
                ..expected.clone()
            },
        ] {
            assert!(verify(&expected, &proof(&different, &obs, &signer), pubkey, 1050).is_err());
        }
        for bad in [
            Observation {
                version: "2.0-alt1".into(),
                ..obs.clone()
            },
            Observation {
                rpm_verified: false,
                ..obs.clone()
            },
            Observation {
                snapshot_readonly: false,
                ..obs.clone()
            },
            Observation {
                snapshot_change_transaction: 19,
                ..obs.clone()
            },
            Observation {
                restored_parent_uuid: "99".repeat(16),
                ..obs.clone()
            },
            Observation {
                restored_uuid: obs.source_uuid.clone(),
                ..obs.clone()
            },
        ] {
            assert!(verify(&expected, &proof(&expected, &bad, &signer), pubkey, 1050).is_err());
        }
    }
}
