//! Independent script catalog: source artifacts, not installed modules.
use crate::publisher_trust::TrustStore;
use crate::{
    module_bundle::{self, MAX_SCRIPT},
    module_catalog::{real_directory, safe_read},
    script_release::{self, ScriptRelease, SignedScript},
};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};
const MAX_RELEASES: usize = 64;
struct Entry {
    signed: SignedScript,
    executable: PathBuf,
}
pub(crate) struct Catalog {
    trust: TrustStore,
    entries: BTreeMap<(String, String), Entry>,
}
impl Catalog {
    #[cfg(test)]
    pub(crate) fn open(
        root: &Path,
        publisher: String,
        key: [u8; 32],
    ) -> Result<Self, &'static str> {
        Self::open_with_trust(root, TrustStore::single(publisher, key)?)
    }
    pub(crate) fn open_with_trust(root: &Path, trust: TrustStore) -> Result<Self, &'static str> {
        trust.require_script_policy()?;
        real_directory(root)?;
        let mut entries = BTreeMap::new();
        let mut directories = 0;
        for id_entry in fs::read_dir(root).map_err(|_| "catalog unavailable")? {
            let id_entry = id_entry.map_err(|_| "catalog unavailable")?;
            let id = id_entry
                .file_name()
                .into_string()
                .map_err(|_| "invalid catalog ID")?;
            directories += 1;
            if directories > MAX_RELEASES || !module_bundle::valid_id(&id) {
                return Err("invalid or excessive catalog IDs");
            }
            real_directory(&id_entry.path())?;
            for version_entry in fs::read_dir(id_entry.path()).map_err(|_| "catalog unavailable")? {
                let version_entry = version_entry.map_err(|_| "catalog unavailable")?;
                let version = version_entry
                    .file_name()
                    .into_string()
                    .map_err(|_| "invalid catalog version")?;
                if entries.len() >= MAX_RELEASES || !module_bundle::valid_version(&version) {
                    return Err("invalid or excessive catalog releases");
                }
                let directory = version_entry.path();
                real_directory(&directory)?;
                let signed: SignedScript =
                    serde_json::from_slice(&safe_read(&directory.join("script.json"), 16384)?)
                        .map_err(|_| "invalid signed script release")?;
                if signed.script.id != id || signed.script.version != version {
                    return Err("catalog path differs from signed release");
                }
                let executable = directory.join("script");
                let bytes = safe_read(&executable, MAX_SCRIPT)?;
                let (publisher, key) = trust.select(&id, Some(&signed.script.publisher))?;
                script_release::verify(&signed, &publisher, &key, &bytes)?;
                if entries
                    .insert((id.clone(), version), Entry { signed, executable })
                    .is_some()
                {
                    return Err("duplicate script release");
                }
            }
        }
        Ok(Self { trust, entries })
    }
    pub(crate) fn list(&self) -> Vec<ScriptRelease> {
        self.entries
            .values()
            .map(|entry| entry.signed.script.clone())
            .collect()
    }
    pub(crate) fn get(&self, id: &str, version: &str) -> Option<&SignedScript> {
        self.entries
            .get(&(id.into(), version.into()))
            .map(|entry| &entry.signed)
    }
    pub(crate) fn artifact(&self, signed: &SignedScript) -> Result<Vec<u8>, &'static str> {
        let entry = self
            .entries
            .get(&(signed.script.id.clone(), signed.script.version.clone()))
            .ok_or("script release unavailable")?;
        if &entry.signed != signed {
            return Err("script release changed");
        }
        real_directory(
            entry
                .executable
                .parent()
                .ok_or("invalid catalog directory")?,
        )?;
        // The requested metadata equals the already verified catalog pin.
        let limit = signed.script.size.min(MAX_SCRIPT as u64) as usize;
        let artifact = safe_read(&entry.executable, limit)?;
        let (publisher, key) = self
            .trust
            .select(&signed.script.id, Some(&signed.script.publisher))?;
        script_release::verify(signed, &publisher, &key, &artifact)?;
        Ok(artifact)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::{Ed25519KeyPair, KeyPair};
    #[test]
    fn valid_signature_from_other_script_publisher_does_not_transfer_id() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let a = Ed25519KeyPair::from_seed_unchecked(&[31; 32]).unwrap();
        let b = Ed25519KeyPair::from_seed_unchecked(&[32; 32]).unwrap();
        let hex = |data: &[u8]| data.iter().map(|x| format!("{x:02x}")).collect::<String>();
        let policy = serde_json::json!({"publishers":[{"id":"first","public_key":hex(a.public_key().as_ref()),"ids":["probe"]},{"id":"second","public_key":hex(b.public_key().as_ref()),"ids":["assess"]}]});
        let trust = TrustStore::parse(&serde_json::to_vec(&policy).unwrap()).unwrap();
        let bytes = b"fixture\n";
        let meta = |id: &str, publisher: &str, engine: &str| ScriptRelease {
            id: id.into(),
            version: "1.0.0".into(),
            engine: engine.into(),
            schema: "ping".into(),
            publisher: publisher.into(),
            author: "Lab".into(),
            license: "AGPL-3.0-only".into(),
            permissions: vec![],
            size: bytes.len() as u64,
            sha256: hex(ring::digest::digest(&ring::digest::SHA256, bytes).as_ref()),
        };
        let sign = |script: ScriptRelease, key: &Ed25519KeyPair| SignedScript {
            signature: hex(key.sign(&script_release::signing_bytes(&script)).as_ref()),
            script,
        };
        let one = sign(meta("probe", "first", "bash"), &a);
        let two = sign(meta("assess", "second", "lua54"), &b);
        for s in [&one, &two] {
            let dir = root.join(&s.script.id).join(&s.script.version);
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("script.json"), serde_json::to_vec(s).unwrap()).unwrap();
            fs::write(dir.join("script"), bytes).unwrap();
        }
        let catalog = Catalog::open_with_trust(root, trust.clone()).unwrap();
        assert_eq!(catalog.list().len(), 2);
        assert_eq!(catalog.artifact(&two).unwrap(), bytes);
        let source = root.join("assess/1.0.0/script");
        fs::write(&source, [bytes.as_slice(), b"x"].concat()).unwrap();
        assert_eq!(
            catalog.artifact(&two),
            Err("unsafe or oversized catalog file")
        );
        fs::write(&source, bytes).unwrap();
        assert_eq!(catalog.artifact(&two).unwrap(), bytes);
        let impostor = sign(meta("assess", "first", "lua54"), &a);
        fs::write(
            root.join("assess/1.0.0/script.json"),
            serde_json::to_vec(&impostor).unwrap(),
        )
        .unwrap();
        assert!(Catalog::open_with_trust(root, trust).is_err());
    }
}
