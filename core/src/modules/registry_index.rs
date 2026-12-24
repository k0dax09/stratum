//! Signed discovery metadata. A registry key cannot authorize a publisher.
use base64::{engine::general_purpose::STANDARD, Engine};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

use crate::module_bundle::{decode_hex, valid_id, valid_version};

pub(crate) const MAX_INDEX: usize = 1024 * 1024;
const MAX_ENTRIES: usize = 500;
const MAX_SEQUENCE: u64 = (1 << 53) - 1;
const MAX_LIFETIME: u64 = 7 * 24 * 60 * 60;
const DOMAIN: &[u8] = b"STRATUM-MODULE-REGISTRY-V1\0";

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Entry {
    pub id: String,
    pub version: String,
    pub publisher: String,
    pub package_sha256: String,
    pub package_size: usize,
    pub artifact_sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_repo: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Payload {
    schema: u8,
    registry_id: String,
    sequence: u64,
    generated_at: u64,
    expires_at: u64,
    releases: Vec<Entry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    payload_base64: String,
    signature: String,
}

#[derive(Debug)]
pub(crate) struct VerifiedIndex {
    payload: Payload,
    digest: [u8; 32],
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Selector {
    pub sequence: u64,
    pub id: String,
    pub version: String,
    pub package_sha256: String,
}

fn valid_text(text: &str, max: usize) -> bool {
    !text.is_empty()
        && text.len() <= max
        && text.trim() == text
        && !text.chars().any(char::is_control)
}
fn valid_repo(value: &str) -> bool {
    if !valid_text(value, 512) {
        return false;
    }
    reqwest::Url::parse(value).is_ok_and(|url| {
        url.scheme() == "https"
            && url.host_str().is_some()
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none()
    })
}
pub(crate) fn valid_digest(value: &str) -> bool {
    decode_hex::<32>(value).is_some_and(|bytes| bytes != [0; 32])
}
pub(crate) fn hash(bytes: &[u8]) -> [u8; 32] {
    ring::digest::digest(&ring::digest::SHA256, bytes)
        .as_ref()
        .try_into()
        .expect("SHA256")
}
impl Entry {
    fn valid(&self) -> bool {
        valid_id(&self.id)
            && !matches!(self.id.as_str(), "os-release" | "os_release")
            && valid_version(&self.version)
            && valid_id(&self.publisher)
            && valid_digest(&self.package_sha256)
            && valid_digest(&self.artifact_sha256)
            && (1..=super::package::MAX_PACKAGE).contains(&self.package_size)
            && self.title.as_deref().is_none_or(|v| valid_text(v, 128))
            && self
                .description
                .as_deref()
                .is_none_or(|v| valid_text(v, 512))
            && self.source_repo.as_deref().is_none_or(valid_repo)
    }
}
impl Selector {
    pub(crate) fn valid(&self) -> bool {
        (1..=MAX_SEQUENCE).contains(&self.sequence)
            && valid_id(&self.id)
            && valid_version(&self.version)
            && valid_digest(&self.package_sha256)
    }
}
impl VerifiedIndex {
    pub(crate) fn verify(
        bytes: &[u8],
        registry: &str,
        key: &[u8; 32],
    ) -> Result<Self, &'static str> {
        if bytes.is_empty() || bytes.len() > MAX_INDEX || key == &[0; 32] {
            return Err("invalid registry index size or key");
        }
        let envelope: Envelope =
            serde_json::from_slice(bytes).map_err(|_| "invalid registry index envelope")?;
        let payload_bytes = STANDARD
            .decode(&envelope.payload_base64)
            .map_err(|_| "invalid registry payload encoding")?;
        if STANDARD.encode(&payload_bytes) != envelope.payload_base64 {
            return Err("noncanonical registry payload encoding");
        }
        let signature =
            decode_hex::<64>(&envelope.signature).ok_or("invalid registry signature encoding")?;
        let mut signed = Vec::with_capacity(DOMAIN.len() + payload_bytes.len());
        signed.extend_from_slice(DOMAIN);
        signed.extend_from_slice(&payload_bytes);
        ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, key)
            .verify(&signed, &signature)
            .map_err(|_| "invalid registry index signature")?;
        let payload: Payload =
            serde_json::from_slice(&payload_bytes).map_err(|_| "invalid registry payload")?;
        if payload.schema != 1
            || payload.registry_id != registry
            || !valid_id(registry)
            || !(1..=MAX_SEQUENCE).contains(&payload.sequence)
            || payload.generated_at == 0
            || payload.expires_at <= payload.generated_at
            || payload.expires_at - payload.generated_at > MAX_LIFETIME
            || payload.releases.len() > MAX_ENTRIES
        {
            return Err("unsupported registry index metadata");
        }
        let mut ids = HashSet::new();
        if !payload
            .releases
            .iter()
            .all(|entry| entry.valid() && ids.insert((&entry.id, &entry.version)))
        {
            return Err("invalid or duplicate registry release");
        }
        Ok(Self {
            payload,
            digest: hash(&payload_bytes),
        })
    }
    pub(crate) fn sequence(&self) -> u64 {
        self.payload.sequence
    }
    pub(crate) fn fresh(&self, now: u64) -> bool {
        self.payload.generated_at <= now && now < self.payload.expires_at
    }
    pub(crate) fn can_advance(&self, previous: &Self) -> bool {
        self.sequence() > previous.sequence()
            || (self.sequence() == previous.sequence() && self.digest == previous.digest)
    }
    pub(crate) fn select(&self, selector: &Selector, now: u64) -> Option<&Entry> {
        if !self.fresh(now) || selector.sequence != self.sequence() || !selector.valid() {
            return None;
        }
        self.payload.releases.iter().find(|entry| {
            entry.id == selector.id
                && entry.version == selector.version
                && entry.package_sha256 == selector.package_sha256
        })
    }
    pub(crate) fn view(&self, now: u64) -> serde_json::Value {
        serde_json::json!({"registry_id":self.payload.registry_id,"sequence":self.sequence(),
            "generated_at":self.payload.generated_at,"expires_at":self.payload.expires_at,
            "status":if self.fresh(now) {"fresh"} else {"expired"},"releases":self.payload.releases})
    }
}

pub(crate) fn now() -> Result<u64, &'static str> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|v| v.as_secs())
        .map_err(|_| "invalid registry server clock")
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use serde_json::{json, Value};

    pub(crate) fn signer() -> Ed25519KeyPair {
        Ed25519KeyPair::from_seed_unchecked(&[71; 32]).unwrap()
    }
    pub(crate) fn key(signer: &Ed25519KeyPair) -> [u8; 32] {
        signer.public_key().as_ref().try_into().unwrap()
    }
    pub(crate) fn sign(payload: &Value, signer: &Ed25519KeyPair) -> Vec<u8> {
        let bytes = serde_json::to_vec(payload).unwrap();
        let mut signed = DOMAIN.to_vec();
        signed.extend_from_slice(&bytes);
        let signature: String = signer
            .sign(&signed)
            .as_ref()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        serde_json::to_vec(&json!({"payload_base64":STANDARD.encode(bytes),"signature":signature}))
            .unwrap()
    }
    pub(crate) fn payload(sequence: u64, generated: u64, expires: u64) -> Value {
        json!({"schema":1,"registry_id":"test","sequence":sequence,"generated_at":generated,"expires_at":expires,
            "releases":[{"id":"probe","version":"1.0","publisher":"lab","artifact_sha256":"ab".repeat(32),
            "package_sha256":"cd".repeat(32),"package_size":42}]})
    }
    #[test]
    fn signed_bytes_identity_freshness_and_sequence() {
        let signer = signer();
        let key = key(&signer);
        let payload1 = payload(3, 100, 200);
        let bytes = sign(&payload1, &signer);
        let first = VerifiedIndex::verify(&bytes, "test", &key).unwrap();
        assert!(VerifiedIndex::verify(&bytes, "other", &key).is_err());
        assert!(VerifiedIndex::verify(&bytes, "test", &[12; 32]).is_err());
        assert!(!first.fresh(99));
        assert!(first.fresh(100));
        assert!(!first.fresh(200));
        assert!(VerifiedIndex::verify(&bytes, "test", &key)
            .unwrap()
            .can_advance(&first));
        assert!(
            !VerifiedIndex::verify(&sign(&payload(2, 100, 200), &signer), "test", &key)
                .unwrap()
                .can_advance(&first)
        );
        assert!(
            !VerifiedIndex::verify(&sign(&payload(3, 100, 201), &signer), "test", &key)
                .unwrap()
                .can_advance(&first)
        );
        assert!(
            VerifiedIndex::verify(&sign(&payload(4, 100, 200), &signer), "test", &key)
                .unwrap()
                .can_advance(&first)
        );
        let mut invalid = payload1;
        let entry = invalid["releases"][0].clone();
        invalid["releases"].as_array_mut().unwrap().push(entry);
        assert!(VerifiedIndex::verify(&sign(&invalid, &signer), "test", &key).is_err());
    }
}
