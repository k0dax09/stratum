//! A server-controlled catalog. No network lookups or arbitrary client paths.
use crate::catalog_fs::{real_directory, safe_open, safe_read, visit_releases};
use crate::module_bundle::{self, Release, SignedRelease, MAX_ARTIFACT};
use crate::publisher_trust::TrustStore;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum AdmissionSource {
    LocalCli,
    HttpsAdmin,
}

// Server-owned acceptance record; deliberately not a publisher signature or
// a time claim from the uploaded manifest. It commits with the release.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AdmissionRecord {
    schema: u8,
    id: String,
    version: String,
    publisher: String,
    sha256: String,
    source: AdmissionSource,
    admitted_at: u64,
}

impl AdmissionRecord {
    #[allow(dead_code)] // The standalone verification fixture only reads records.
    pub(crate) fn new(release: &Release, source: AdmissionSource) -> Result<Self, &'static str> {
        let admitted_at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| "invalid server clock for admission")?
            .as_secs();
        if admitted_at == 0 {
            return Err("invalid server clock for admission");
        }
        Ok(Self {
            schema: 1,
            id: release.id.clone(),
            version: release.version.clone(),
            publisher: release.publisher.clone(),
            sha256: release.sha256.clone(),
            source,
            admitted_at,
        })
    }

    fn matches(&self, release: &Release) -> bool {
        self.schema == 1
            && self.admitted_at > 0
            && self.id == release.id
            && self.version == release.version
            && self.publisher == release.publisher
            && self.sha256 == release.sha256
    }

    fn read(directory: &Path, release: &Release) -> Result<Option<Self>, &'static str> {
        let path = directory.join("admission.json");
        match fs::symlink_metadata(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err("admission receipt unavailable"),
            Ok(_) => {}
        }
        let record: Self = serde_json::from_slice(&safe_read(&path, 4096)?)
            .map_err(|_| "invalid admission receipt")?;
        if !record.matches(release) {
            return Err("admission receipt differs from verified release");
        }
        Ok(Some(record))
    }
}
struct Entry {
    signed: SignedRelease,
    executable: PathBuf,
    revoked: bool,
    #[allow(dead_code)] // The standalone verification fixture does not list receipts.
    admission: Option<AdmissionRecord>,
}
pub(crate) struct Catalog {
    #[allow(dead_code)] // Standalone bundle fixture only verifies catalog contents.
    root: PathBuf,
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
        let mut entries = BTreeMap::new();
        visit_releases(root, |id, version, directory| {
            let signed: SignedRelease =
                serde_json::from_slice(&safe_read(&directory.join("release.json"), 16384)?)
                    .map_err(|_| "invalid signed module release")?;
            if signed.release.id != id || signed.release.version != version {
                return Err("catalog path differs from signed release");
            }
            let executable = directory.join("module");
            if module_bundle::RuntimeKind::from_platform(&signed.release.platform)
                == Some(module_bundle::RuntimeKind::Static)
            {
                let file = safe_open(&executable, MAX_ARTIFACT)?;
                let (publisher, key) = trust.resolve_module_for_verification(&signed)?;
                module_bundle::verify_static_bundle_reader(&signed, &publisher, &key, file)
                    .map_err(|error| match error {
                        module_bundle::ArtifactStreamError::Read => "cannot read catalog file",
                        module_bundle::ArtifactStreamError::Oversized => "oversized catalog file",
                        module_bundle::ArtifactStreamError::Verification(reason) => reason,
                    })?;
            } else {
                let bytes = safe_read(&executable, MAX_ARTIFACT)?;
                let (publisher, key) = trust.resolve_module_for_verification(&signed)?;
                module_bundle::verify_bundle(&signed, &publisher, &key, &bytes)?;
            }
            let admission = AdmissionRecord::read(directory, &signed.release)?;
            if entries
                .insert(
                    (id.to_owned(), version.to_owned()),
                    Entry {
                        signed,
                        executable,
                        admission,
                        revoked: trust.is_revoked(id),
                    },
                )
                .is_some()
            {
                return Err("duplicate module release");
            }
            Ok(())
        })?;
        Ok(Self {
            root: root.to_path_buf(),
            trust,
            entries,
        })
    }
    #[allow(dead_code)] // Not used by the standalone verification fixture.
    pub(crate) fn root(&self) -> &Path {
        &self.root
    }
    #[allow(dead_code)]
    pub(crate) fn trust_store(&self) -> &TrustStore {
        &self.trust
    }
    /// A read-only view of all verified releases for one module, including
    /// revoked entries for policy-exclusion counts. The flag is this entry's
    /// catalog revocation state; active-use policy must still be checked.
    #[allow(dead_code)] // the standalone verification fixture only uses list/get
    pub(crate) fn releases_for<'a>(
        &'a self,
        id: &'a str,
    ) -> impl Iterator<Item = (&'a Release, bool)> + 'a {
        self.entries
            .values()
            .filter(move |entry| entry.signed.release.id == id)
            .map(|entry| (&entry.signed.release, entry.revoked))
    }

    #[allow(dead_code)] // admission capacity counts all active and revoked releases
    pub(crate) fn release_count(&self) -> usize {
        self.entries.len()
    }
    /// Borrow the active, verified metadata in deterministic catalog order.
    /// Keep policy exclusions at this boundary, before any caller filters.
    #[allow(dead_code)] // the standalone bundle fixture only lists in tests
    pub(crate) fn active_releases(&self) -> impl Iterator<Item = &Release> {
        self.entries
            .values()
            .filter(|entry| !entry.revoked)
            .map(|entry| &entry.signed.release)
    }

    #[cfg(test)]
    pub(crate) fn list(&self) -> Vec<Release> {
        self.active_releases().cloned().collect()
    }
    #[allow(dead_code)] // the standalone bundle fixture only reads active releases
    pub(crate) fn revoked(&self) -> Vec<Release> {
        self.entries
            .values()
            .filter(|entry| entry.revoked)
            .map(|entry| entry.signed.release.clone())
            .collect()
    }
    #[allow(dead_code)] // used by the catalog admission and policy planners
    pub(crate) fn all_releases(&self) -> Vec<Release> {
        self.entries
            .values()
            .map(|entry| entry.signed.release.clone())
            .collect()
    }
    #[allow(dead_code)] // The standalone verification fixture does not list receipts.
    pub(crate) fn admissions(&self) -> Vec<AdmissionRecord> {
        self.entries
            .values()
            .filter_map(|entry| entry.admission.clone())
            .collect()
    }

    pub(crate) fn get(&self, id: &str, version: &str) -> Option<&SignedRelease> {
        self.entries
            .get(&(id.into(), version.into()))
            .filter(|entry| !entry.revoked)
            .map(|entry| &entry.signed)
    }
    #[allow(dead_code)] // offline trust-impact planner only
    pub(crate) fn get_for_verification(&self, id: &str, version: &str) -> Option<&SignedRelease> {
        self.entries
            .get(&(id.into(), version.into()))
            .map(|entry| &entry.signed)
    }
    pub(crate) fn artifact(&self, signed: &SignedRelease) -> Result<Vec<u8>, &'static str> {
        if self.trust.is_revoked(&signed.release.id) {
            return Err("module release is explicitly revoked");
        }
        self.artifact_for_verification(signed)
    }
    // Used only to check existing catalog bytes; never send these to agents
    // unless artifact() above has independently passed the active-trust check.
    pub(crate) fn artifact_for_verification(
        &self,
        signed: &SignedRelease,
    ) -> Result<Vec<u8>, &'static str> {
        let entry = self
            .entries
            .get(&(signed.release.id.clone(), signed.release.version.clone()))
            .ok_or("module release unavailable")?;
        if &entry.signed != signed {
            return Err("module release changed");
        }
        real_directory(
            entry
                .executable
                .parent()
                .ok_or("invalid catalog directory")?,
        )?;
        // The requested metadata equals the already verified catalog pin.
        let limit = signed.release.size.min(MAX_ARTIFACT as u64) as usize;
        let artifact = safe_read(&entry.executable, limit)?;
        let (publisher, key) = self.trust.resolve_module_for_verification(signed)?;
        module_bundle::verify_bundle(signed, &publisher, &key, &artifact)?;
        Ok(artifact)
    }
}
