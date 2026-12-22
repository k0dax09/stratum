//! Independent script catalog: source artifacts, not installed modules.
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
    publisher: String,
    key: [u8; 32],
    entries: BTreeMap<(String, String), Entry>,
}
impl Catalog {
    pub(crate) fn open(
        root: &Path,
        publisher: String,
        key: [u8; 32],
    ) -> Result<Self, &'static str> {
        real_directory(root)?;
        if !module_bundle::valid_id(&publisher) || key == [0; 32] {
            return Err("invalid catalog publisher configuration");
        }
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
                script_release::verify(&signed, &publisher, &key, &bytes)?;
                if entries
                    .insert((id.clone(), version), Entry { signed, executable })
                    .is_some()
                {
                    return Err("duplicate script release");
                }
            }
        }
        Ok(Self {
            publisher,
            key,
            entries,
        })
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
        let artifact = safe_read(&entry.executable, MAX_SCRIPT)?;
        script_release::verify(signed, &self.publisher, &self.key, &artifact)?;
        Ok(artifact)
    }
}
