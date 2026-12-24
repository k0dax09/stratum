//! Explicit publisher-to-ID bindings. Keys are public and configuration is
//! provisioned locally; a signed manifest cannot appoint its own publisher.
use crate::module_bundle::{
    decode_hex, signed_fingerprint, valid_id, valid_version, verify_release, SignedRelease,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    env, fs,
    io::Read,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::Path,
};
const MAX_POLICY: usize = 65536;
const MAX_PUBLISHERS: usize = 64;
const MAX_IDS: usize = 256;
const MAX_RETIRED_PINS: usize = 256;
#[path = "publisher_policy_document.rs"]
pub(crate) mod policy_document;
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    publishers: Vec<Publisher>,
    #[serde(default)]
    revoked_module_ids: Vec<String>,
    #[serde(default)]
    revoked_module_publishers: Vec<String>,
    #[serde(default)]
    retired_module_keys: Vec<RetiredModuleKey>,
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Publisher {
    id: String,
    public_key: String,
    ids: Vec<String>,
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RetiredModuleKey {
    publisher: String,
    public_key: String,
    pins: Vec<RetiredPin>,
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RetiredPin {
    id: String,
    version: String,
    signed_sha256: String,
}
type RetiredBinding = (String, [u8; 32], String);

#[derive(Clone)]
pub(crate) struct TrustStore {
    legacy: Option<(String, [u8; 32])>,
    by_id: BTreeMap<String, (String, [u8; 32])>,
    revoked: BTreeSet<String>,
    retired: BTreeMap<(String, String), RetiredBinding>,
}
fn valid_subject(id: &str) -> bool {
    valid_id(id) && !matches!(id, "os_release" | "os-release")
}
impl TrustStore {
    pub(crate) fn single(publisher: String, key: [u8; 32]) -> Result<Self, &'static str> {
        if !valid_id(&publisher) || key == [0; 32] {
            return Err("invalid publisher configuration");
        }
        Ok(Self {
            legacy: Some((publisher, key)),
            by_id: BTreeMap::new(),
            revoked: BTreeSet::new(),
            retired: BTreeMap::new(),
        })
    }
    #[allow(dead_code)] // plain-policy fixture contracts still exercise this entrypoint
    pub(crate) fn parse(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() > MAX_POLICY {
            return Err("publisher policy exceeds size bound");
        }
        let policy: Policy =
            serde_json::from_slice(bytes).map_err(|_| "invalid publisher policy")?;
        Self::from_policy(policy)
    }

    fn from_policy(policy: Policy) -> Result<Self, &'static str> {
        if !(1..=MAX_PUBLISHERS).contains(&policy.publishers.len()) {
            return Err("invalid publisher count");
        }
        let mut publishers = BTreeSet::new();
        let mut keys = BTreeSet::new();
        let mut by_id = BTreeMap::new();
        for p in policy.publishers {
            let key = decode_hex::<32>(&p.public_key)
                .filter(|k| k != &[0; 32])
                .ok_or("invalid publisher key")?;
            if !valid_id(&p.id)
                || !publishers.insert(p.id.clone())
                || !keys.insert(key)
                || p.ids.is_empty()
            {
                return Err("invalid or duplicate publisher binding");
            }
            for id in p.ids {
                if !valid_subject(&id)
                    || by_id.len() >= MAX_IDS
                    || by_id.insert(id, (p.id.clone(), key)).is_some()
                {
                    return Err("invalid or duplicate subject binding");
                }
            }
        }
        let mut revoked = BTreeSet::new();
        let mut revoked_publishers = BTreeSet::new();
        for id in policy.revoked_module_ids {
            if !by_id.contains_key(&id) || !revoked.insert(id) {
                return Err("unknown or duplicate revoked module ID");
            }
        }
        for publisher in policy.revoked_module_publishers {
            if !publishers.contains(&publisher) || !revoked_publishers.insert(publisher) {
                return Err("unknown or duplicate revoked module publisher");
            }
        }
        for (id, (publisher, _)) in &by_id {
            if revoked_publishers.contains(publisher) {
                revoked.insert(id.clone());
            }
        }
        let mut retired = BTreeMap::new();
        if policy.retired_module_keys.len() > MAX_PUBLISHERS {
            return Err("too many retired module keys");
        }
        for entry in policy.retired_module_keys {
            let key = decode_hex::<32>(&entry.public_key)
                .filter(|k| k != &[0; 32])
                .ok_or("invalid retired module key")?;
            if !publishers.contains(&entry.publisher) || !keys.insert(key) || entry.pins.is_empty()
            {
                return Err("invalid or duplicate retired module binding");
            }
            for pin in entry.pins {
                if !valid_subject(&pin.id)
                    || !valid_version(&pin.version)
                    || decode_hex::<32>(&pin.signed_sha256).is_none_or(|h| h == [0; 32])
                    || by_id
                        .get(&pin.id)
                        .is_none_or(|(owner, _)| owner != &entry.publisher)
                    || retired.len() >= MAX_RETIRED_PINS
                    || retired
                        .insert(
                            (pin.id, pin.version),
                            (entry.publisher.clone(), key, pin.signed_sha256),
                        )
                        .is_some()
                {
                    return Err("invalid or duplicate retired release pin");
                }
            }
        }
        Ok(Self {
            legacy: None,
            by_id,
            revoked,
            retired,
        })
    }

    #[allow(dead_code)] // also compiled by standalone module fixtures
    pub(crate) fn contains_key(&self, key: &[u8; 32]) -> bool {
        self.legacy.as_ref().is_some_and(|(_, known)| known == key)
            || self.by_id.values().any(|(_, known)| known == key)
            || self.retired.values().any(|(_, known, _)| known == key)
    }

    pub(crate) fn is_revoked(&self, id: &str) -> bool {
        self.revoked.contains(id)
    }

    pub(crate) fn require_script_policy(&self) -> Result<(), &'static str> {
        if self.revoked.is_empty() && self.retired.is_empty() {
            Ok(())
        } else {
            Err("module revocations and retired keys are not valid in script policy")
        }
    }

    pub(crate) fn select(
        &self,
        id: &str,
        expected: Option<&str>,
    ) -> Result<(String, [u8; 32]), &'static str> {
        if self.is_revoked(id) {
            return Err("module publisher trust explicitly revoked");
        }
        self.select_for_verification(id, expected)
    }

    // This retains the key solely to verify old stored data. Admission,
    // download, replacement and invocation must use select() instead.
    pub(crate) fn select_for_verification(
        &self,
        id: &str,
        expected: Option<&str>,
    ) -> Result<(String, [u8; 32]), &'static str> {
        if !valid_subject(id) {
            return Err("invalid publisher subject");
        }
        let selected = self
            .legacy
            .as_ref()
            .or_else(|| self.by_id.get(id))
            .ok_or("publisher not trusted for subject")?;
        if expected.is_some_and(|value| value != selected.0) {
            return Err("publisher does not own subject");
        }
        Ok(selected.clone())
    }
    pub(crate) fn is_historical_version(&self, id: &str, version: &str) -> bool {
        self.retired.contains_key(&(id.into(), version.into()))
    }

    /// Resolve a signed existing release, including a deliberately pinned old
    /// key. The pinned version and fingerprint must match exactly. This is
    /// verification, not authority to admit an absent release.
    pub(crate) fn resolve_module_for_verification(
        &self,
        signed: &SignedRelease,
    ) -> Result<(String, [u8; 32]), &'static str> {
        let (publisher, active) =
            self.select_for_verification(&signed.release.id, Some(&signed.release.publisher))?;
        // A reserved historical version must match its exact old signature,
        // even if the current key would verify different metadata for it.
        if let Some((owner, key, pin)) = self
            .retired
            .get(&(signed.release.id.clone(), signed.release.version.clone()))
        {
            if owner != &publisher || &signed_fingerprint(signed)? != pin {
                return Err("signed release differs from exact retired-key pin");
            }
            verify_release(signed, owner, key)?;
            return Ok((owner.clone(), *key));
        }
        verify_release(signed, &publisher, &active)?;
        Ok((publisher, active))
    }

    // Active use of a previously admitted/pinned release still respects an
    // explicit revocation. New admission separately uses select() only.
    pub(crate) fn resolve_module_for_use(
        &self,
        signed: &SignedRelease,
    ) -> Result<(String, [u8; 32]), &'static str> {
        if self.is_revoked(&signed.release.id) {
            return Err("module publisher trust explicitly revoked");
        }
        self.resolve_module_for_verification(signed)
    }

    pub(crate) fn open(path: &Path) -> Result<Self, &'static str> {
        policy_document::PolicyDocument::read(path)?.trust()
    }
    pub(crate) fn configured(
        file_var: &str,
        publisher_var: &str,
        key_var: &str,
    ) -> Result<Option<Self>, &'static str> {
        let file = env::var_os(file_var);
        let publisher = env::var_os(publisher_var);
        let key = env::var_os(key_var);
        match (file, publisher, key) {
            (None, None, None) => Ok(None),
            (Some(file), None, None) => Self::open(Path::new(&file)).map(Some),
            (None, Some(p), Some(k)) => {
                let p = p.into_string().map_err(|_| "invalid publisher ID")?;
                let key = k
                    .to_str()
                    .and_then(decode_hex::<32>)
                    .ok_or("invalid publisher key")?;
                Self::single(p, key).map(Some)
            }
            _ => Err("configure either a publisher policy file or one publisher and key"),
        }
    }
}
pub(crate) fn read_root_policy(path: &Path, limit: usize) -> Result<Vec<u8>, &'static str> {
    if !path.is_absolute()
        || path
            .canonicalize()
            .map_err(|_| "publisher policy unavailable")?
            != path
    {
        return Err("publisher policy must be absolute and real");
    }
    for parent in path.ancestors().skip(1) {
        let m = fs::symlink_metadata(parent).map_err(|_| "publisher policy parent unavailable")?;
        if !m.is_dir() || m.uid() != 0 || m.permissions().mode() & 0o022 != 0 {
            return Err("publisher policy parents must be root-owned and non-writable");
        }
    }
    let first = fs::symlink_metadata(path).map_err(|_| "publisher policy unavailable")?;
    if !first.is_file()
        || first.uid() != 0
        || first.permissions().mode() & 0o022 != 0
        || first.len() > limit as u64
    {
        return Err("unsafe publisher policy file");
    }
    let file = fs::File::open(path).map_err(|_| "publisher policy unreadable")?;
    let opened = file
        .metadata()
        .map_err(|_| "publisher policy unavailable")?;
    if opened.dev() != first.dev() || opened.ino() != first.ino() {
        return Err("publisher policy file changed");
    }
    let mut bytes = Vec::new();
    file.take((limit + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| "publisher policy unreadable")?;
    Ok(bytes)
}
pub(crate) fn module_agent_trust() -> Result<TrustStore, &'static str> {
    TrustStore::configured(
        "STRATUM_MODULE_TRUST_FILE",
        "STRATUM_MODULE_PUBLISHER",
        "STRATUM_MODULE_PUBLISHER_KEY",
    )?
    .ok_or("module publisher trust not configured")
}

pub(crate) fn script_agent(id: &str, expected: &str) -> Result<(String, [u8; 32]), &'static str> {
    let trust = TrustStore::configured(
        "STRATUM_SCRIPT_TRUST_FILE",
        "STRATUM_SCRIPT_PUBLISHER",
        "STRATUM_SCRIPT_PUBLISHER_KEY",
    )?
    .ok_or("script publisher trust not configured")?;
    trust.require_script_policy()?;
    trust.select(id, Some(expected))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn explicit_policies_bind_each_id_to_one_distinct_key() {
        let policy = serde_json::json!({"publishers":[{"id":"alpha","public_key":"11".repeat(32),"ids":["probe"]},{"id":"beta","public_key":"22".repeat(32),"ids":["assess"]}]});
        let parse =
            |v: &serde_json::Value| TrustStore::parse(serde_json::to_vec(v).unwrap().as_slice());
        let trust = parse(&policy).unwrap();
        assert_eq!(
            trust.select("probe", Some("alpha")).unwrap(),
            ("alpha".into(), [17; 32])
        );
        assert_eq!(
            trust.select("assess", None).unwrap(),
            ("beta".into(), [34; 32])
        );
        assert!(trust.select("probe", Some("beta")).is_err());
        assert!(trust.select("other", None).is_err());
        let mut overlap = policy.clone();
        overlap["publishers"][1]["ids"] = serde_json::json!(["probe"]);
        assert!(parse(&overlap).is_err());
        let mut same_key = policy.clone();
        same_key["publishers"][1]["public_key"] = serde_json::json!("11".repeat(32));
        assert!(parse(&same_key).is_err());
        let mut wrong = policy.clone();
        wrong["publishers"][0]["ids"] = serde_json::json!(["os_release"]);
        assert!(parse(&wrong).is_err());
        let legacy = TrustStore::single("lab".into(), [1; 32]).unwrap();
        assert_eq!(legacy.select("arbitrary", Some("lab")).unwrap().1, [1; 32]);
        assert!(legacy.select("arbitrary", Some("other")).is_err());
    }
    #[test]
    fn explicit_module_revocation_preserves_verification_only_binding() {
        let policy = serde_json::json!({"publishers":[
            {"id":"alpha","public_key":"11".repeat(32),"ids":["probe","other-probe"]},
            {"id":"beta","public_key":"22".repeat(32),"ids":["assess"]}
        ],"revoked_module_ids":["probe"],"revoked_module_publishers":["beta"]});
        let parse = |v: &serde_json::Value| TrustStore::parse(&serde_json::to_vec(v).unwrap());
        let store = parse(&policy).expect("explicit revoke metadata is understood");
        assert!(store.select("probe", Some("alpha")).is_err());
        assert!(store.select("assess", Some("beta")).is_err());
        assert_eq!(
            store.select("other-probe", Some("alpha")).unwrap().1,
            [17; 32]
        );
        assert_eq!(
            store
                .select_for_verification("probe", Some("alpha"))
                .unwrap()
                .1,
            [17; 32]
        );
        assert!(
            store.is_revoked("probe")
                && store.is_revoked("assess")
                && !store.is_revoked("other-probe")
        );
        let mut bad = policy.clone();
        bad["revoked_module_ids"] = serde_json::json!(["unknown"]);
        assert!(parse(&bad).is_err());
        let mut bad = policy.clone();
        bad["revoked_module_publishers"] = serde_json::json!(["unknown"]);
        assert!(parse(&bad).is_err());
        let mut bad = policy.clone();
        bad["revoked_module_ids"] = serde_json::json!(["probe", "probe"]);
        assert!(parse(&bad).is_err());
    }
    #[test]
    fn retired_pins_must_have_one_owner_key_and_unique_version() {
        let value = serde_json::json!({
            "publishers":[{"id":"alpha","public_key":"11".repeat(32),"ids":["probe"]},{"id":"beta","public_key":"22".repeat(32),"ids":["other-probe"]}],
            "retired_module_keys":[{"publisher":"alpha","public_key":"33".repeat(32),"pins":[{"id":"probe","version":"1.0.0","signed_sha256":"aa".repeat(32)}]}]
        });
        let parse = |v: &serde_json::Value| TrustStore::parse(&serde_json::to_vec(v).unwrap());
        let valid = parse(&value).unwrap();
        assert!(valid.is_historical_version("probe", "1.0.0"));
        assert!(!valid.is_historical_version("probe", "2.0.0"));
        assert!(valid.require_script_policy().is_err());
        let mut duplicate = value.clone();
        duplicate["retired_module_keys"].as_array_mut().unwrap().push(serde_json::json!({"publisher":"alpha","public_key":"44".repeat(32),"pins":[{"id":"probe","version":"1.0.0","signed_sha256":"bb".repeat(32)}]}));
        assert!(parse(&duplicate).is_err());
        let mut bad = value.clone();
        bad["retired_module_keys"][0]["public_key"] = serde_json::json!("11".repeat(32));
        assert!(parse(&bad).is_err());
        let mut bad = value.clone();
        bad["retired_module_keys"][0]["pins"][0]["id"] = serde_json::json!("other-probe");
        assert!(parse(&bad).is_err());
        let mut bad = value.clone();
        bad["retired_module_keys"][0]["pins"][0]["signed_sha256"] =
            serde_json::json!("0".repeat(64));
        assert!(parse(&bad).is_err());
    }
    #[test]
    fn managed_policy_history_has_exact_chain_and_no_fabricated_initial_event() {
        use super::policy_document::PolicyDocument;
        let initial = serde_json::json!({"publishers":[{"id":"alpha","public_key":"11".repeat(32),"ids":["probe"]}]});
        let initial_bytes = serde_json::to_vec(&initial).unwrap();
        let first = PolicyDocument::parse(&initial_bytes).unwrap();
        assert!(first.history().is_empty());
        let mut candidate = initial.clone();
        candidate["revoked_module_ids"] = serde_json::json!(["probe"]);
        let second = PolicyDocument::parse(&serde_json::to_vec(&candidate).unwrap()).unwrap();
        let updated = first.updated(&second, "planned revocation", 123).unwrap();
        let history = updated.history();
        assert_eq!(history.len(), 1);
        let event = serde_json::to_value(&history[0]).unwrap();
        assert_eq!(event["revision"], 1);
        assert_eq!(event["at"], 123);
        assert_eq!(event["from_sha256"], first.policy_sha256());
        assert_eq!(event["to_sha256"], second.policy_sha256());
        let encoded = updated.encode().unwrap();
        let read_back = PolicyDocument::parse(&encoded).unwrap();
        assert_eq!(read_back.policy_sha256(), second.policy_sha256());
        assert!(read_back.trust().unwrap().is_revoked("probe"));
        let no_op = read_back.updated(&second, "not a transition", 124).unwrap();
        assert_eq!(no_op.history().len(), 1);
        let mut tamper: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
        tamper["history"][0]["to_sha256"] = serde_json::json!("0".repeat(64));
        assert!(PolicyDocument::parse(&serde_json::to_vec(&tamper).unwrap()).is_err());
        assert!(!serde_json::to_string(&history)
            .unwrap()
            .contains(&"11".repeat(32)));
    }
}
