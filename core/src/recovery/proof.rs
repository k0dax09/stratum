//! Pending server recovery-proof contract; no fence-changing endpoint.
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Challenge {
    pub(crate) rollout_id: String,
    pub(crate) task_id: i64,
    pub(crate) attempt: i64,
    pub(crate) device: String,
    pub(crate) package: String,
    pub(crate) from_version: String,
    pub(crate) target_version: String,
    pub(crate) snapshot_id: String,
    pub(crate) nonce: String,
    pub(crate) issued_at: i64,
    pub(crate) expires_at: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Observation {
    provider: String,
    package: String,
    pub(crate) version: String,
    rpm_verified: bool,
    fsid: String,
    source_uuid: String,
    snapshot_uuid: String,
    snapshot_generation: u64,
    snapshot_change_transaction: u64,
    snapshot_creation_transaction: u64,
    snapshot_readonly: bool,
    pub(crate) restored_uuid: String,
    restored_parent_uuid: String,
    pub(crate) boot_id: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Proof {
    pub(crate) challenge: Challenge,
    pub(crate) observation: Observation,
    signature: String,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ProofReceipt {
    pub(crate) nonce: String,
    pub(crate) task_id: i64,
    pub(crate) attempt: i64,
    pub(crate) accepted_at: i64,
    pub(crate) fence_cleared: bool,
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
pub(crate) fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}
fn nonzero<const N: usize>(raw: &str) -> bool {
    decode_hex::<N>(raw).is_some_and(|bytes| bytes != [0; N])
}
impl Challenge {
    pub(crate) fn valid_at(&self, now: i64) -> bool {
        use crate::contract::{valid_update_pin, PackageUpdatePin};
        valid_id(&self.rollout_id)
            && valid_id(&self.device)
            && self.task_id > 0
            && self.attempt > 0
            && self.issued_at >= 0
            && self
                .expires_at
                .checked_sub(self.issued_at)
                .is_some_and(|age| (1..=300).contains(&age))
            && now >= self.issued_at
            && now <= self.expires_at
            && nonzero::<32>(&self.nonce)
            && nonzero::<16>(&self.snapshot_id)
            && valid_update_pin(&PackageUpdatePin {
                name: self.package.clone(),
                from_version: self.from_version.clone(),
                version: self.target_version.clone(),
                snapshot_id: self.snapshot_id.clone(),
            })
    }
}

impl Observation {
    // Independent self-consistency checks for local transport. Exact version,
    // snapshot, prior proof and provider signature are server-side decisions.
    pub(crate) fn valid_restored_shape(&self) -> bool {
        self.provider == "btrfs-v1"
            && crate::contract::valid_pin(&crate::contract::PackagePin {
                name: self.package.clone(),
                version: self.version.clone(),
            })
            && self.rpm_verified
            && self.snapshot_readonly
            && self.snapshot_generation > 0
            && self.snapshot_change_transaction > 0
            && self.snapshot_creation_transaction == self.snapshot_change_transaction
            && self.snapshot_generation >= self.snapshot_change_transaction
            && nonzero::<16>(&self.fsid)
            && nonzero::<16>(&self.source_uuid)
            && nonzero::<16>(&self.snapshot_uuid)
            && nonzero::<16>(&self.restored_uuid)
            && nonzero::<16>(&self.boot_id)
            && self.restored_parent_uuid == self.snapshot_uuid
            && self.source_uuid != self.snapshot_uuid
            && self.restored_uuid != self.source_uuid
            && self.restored_uuid != self.snapshot_uuid
    }
}

pub(crate) fn verify(
    expected: &Challenge,
    proof: &Proof,
    key: &[u8; 32],
    now: i64,
) -> Result<(), &'static str> {
    if expected != &proof.challenge {
        return Err("challenge_mismatch");
    }
    if !expected.valid_at(now) {
        return Err("invalid_or_expired_challenge");
    }
    let obs = &proof.observation;
    if !obs.valid_restored_shape()
        || obs.package != expected.package
        || obs.version != expected.from_version
        || obs.snapshot_uuid != expected.snapshot_id
    {
        return Err("invalid_restore_observation");
    }
    let signature = decode_hex::<64>(&proof.signature).ok_or("invalid_signature")?;
    ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, key)
        .verify(&signing_bytes(expected, obs), &signature)
        .map_err(|_| "invalid_signature")
}

#[cfg(test)]
pub(crate) fn test_public_key(seed: u8) -> String {
    use ring::signature::{Ed25519KeyPair, KeyPair};
    Ed25519KeyPair::from_seed_unchecked(&[seed; 32])
        .unwrap()
        .public_key()
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}
#[cfg(test)]
pub(crate) fn test_signed_proof(challenge: Challenge, seed: u8, bad_version: bool) -> Proof {
    let observation = Observation {
        provider: "btrfs-v1".into(),
        package: challenge.package.clone(),
        version: if bad_version {
            challenge.target_version.clone()
        } else {
            challenge.from_version.clone()
        },
        rpm_verified: true,
        fsid: "99".repeat(16),
        source_uuid: "11".repeat(16),
        snapshot_uuid: challenge.snapshot_id.clone(),
        snapshot_generation: 18,
        snapshot_change_transaction: 13,
        snapshot_creation_transaction: 13,
        snapshot_readonly: true,
        restored_uuid: "33".repeat(16),
        restored_parent_uuid: challenge.snapshot_id.clone(),
        boot_id: "55".repeat(16),
    };
    let key = ring::signature::Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap();
    let signature = key
        .sign(&signing_bytes(&challenge, &observation))
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    Proof {
        challenge,
        observation,
        signature,
    }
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
