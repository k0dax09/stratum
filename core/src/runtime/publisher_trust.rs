//! Explicit publisher-to-ID bindings. Keys are public and configuration is
//! provisioned locally; a signed manifest cannot appoint its own publisher.
use crate::module_bundle::{decode_hex, valid_id};
use serde::Deserialize;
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
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    publishers: Vec<Publisher>,
    #[serde(default)]
    revoked_module_ids: Vec<String>,
    #[serde(default)]
    revoked_module_publishers: Vec<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Publisher {
    id: String,
    public_key: String,
    ids: Vec<String>,
}
#[derive(Clone)]
pub(crate) struct TrustStore {
    legacy: Option<(String, [u8; 32])>,
    by_id: BTreeMap<String, (String, [u8; 32])>,
    revoked: BTreeSet<String>,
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
        })
    }
    pub(crate) fn parse(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() > MAX_POLICY {
            return Err("publisher policy exceeds size bound");
        }
        let policy: Policy =
            serde_json::from_slice(bytes).map_err(|_| "invalid publisher policy")?;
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
        Ok(Self {
            legacy: None,
            by_id,
            revoked,
        })
    }

    pub(crate) fn is_revoked(&self, id: &str) -> bool {
        self.revoked.contains(id)
    }

    pub(crate) fn require_script_policy(&self) -> Result<(), &'static str> {
        if self.revoked.is_empty() {
            Ok(())
        } else {
            Err("module revocations are not valid in script policy")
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
    pub(crate) fn open(path: &Path) -> Result<Self, &'static str> {
        let bytes = read_root_policy(path, MAX_POLICY)?;
        Self::parse(&bytes)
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
fn module_agent_trust() -> Result<TrustStore, &'static str> {
    TrustStore::configured(
        "STRATUM_MODULE_TRUST_FILE",
        "STRATUM_MODULE_PUBLISHER",
        "STRATUM_MODULE_PUBLISHER_KEY",
    )?
    .ok_or("module publisher trust not configured")
}

pub(crate) fn module_agent(
    id: &str,
    expected: Option<&str>,
) -> Result<(String, [u8; 32]), &'static str> {
    module_agent_trust()?.select(id, expected)
}

// Only status/removal may verify a revoked installed module, with the
// independent read/remove grant and exact local identity checks unchanged.
#[allow(dead_code)] // the standalone bundle fixture does not run agent maintenance
pub(crate) fn module_agent_for_maintenance(id: &str) -> Result<(String, [u8; 32]), &'static str> {
    module_agent_trust()?.select_for_verification(id, None)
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
}
