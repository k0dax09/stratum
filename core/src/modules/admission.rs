//! Global offline admission of an already-signed module. This command never
//! appoints a publisher, dispatches a task, runs an artifact, or edits trust.
use crate::{
    catalog_fs::{self, MAX_RELEASES},
    module_bundle::{self, SignedRelease, MAX_ARTIFACT},
    module_catalog::{AdmissionRecord, AdmissionSource, Catalog},
    publisher_trust::TrustStore,
};
use ring::rand::{SecureRandom, SystemRandom};
use serde::Serialize;
use std::{
    env,
    ffi::CString,
    fs::{self, File, OpenOptions},
    io::Write,
    os::fd::AsRawFd,
    os::unix::{
        ffi::OsStrExt,
        fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    },
    path::{Path, PathBuf},
};

#[derive(Debug, Serialize)]
pub(crate) struct Admission {
    pub status: &'static str,
    pub id: String,
    pub version: String,
    pub publisher: String,
    pub sha256: String,
    pub restart_required: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum AdmissionFailureKind {
    Rejected,
    Conflict,
    Unavailable,
    /// An atomic rename succeeded, but durable publication was not confirmed.
    Uncertain,
}

#[derive(Debug)]
pub(crate) struct AdmissionFailure {
    pub(crate) kind: AdmissionFailureKind,
    pub(crate) message: &'static str,
}
impl AdmissionFailure {
    fn rejected(message: &'static str) -> Self {
        Self {
            kind: AdmissionFailureKind::Rejected,
            message,
        }
    }
    fn conflict(message: &'static str) -> Self {
        Self {
            kind: AdmissionFailureKind::Conflict,
            message,
        }
    }
    fn unavailable(message: &'static str) -> Self {
        Self {
            kind: AdmissionFailureKind::Unavailable,
            message,
        }
    }
    fn uncertain(message: &'static str) -> Self {
        Self {
            kind: AdmissionFailureKind::Uncertain,
            message,
        }
    }
    fn local_message(&self) -> &'static str {
        match self.kind {
            AdmissionFailureKind::Uncertain => {
                "catalog publication outcome uncertain; inspect catalog before retrying"
            }
            _ => self.message,
        }
    }
}

fn receipt(signed: &SignedRelease, status: &'static str) -> Admission {
    Admission {
        status,
        id: signed.release.id.clone(),
        version: signed.release.version.clone(),
        publisher: signed.release.publisher.clone(),
        sha256: signed.release.sha256.clone(),
        restart_required: true, // catalog is read at server startup; live state is not queried
    }
}

fn read_bundle(path: &Path) -> Result<(SignedRelease, Vec<u8>), &'static str> {
    catalog_fs::real_directory(path)?;
    let signed: SignedRelease =
        serde_json::from_slice(&catalog_fs::safe_read(&path.join("release.json"), 16384)?)
            .map_err(|_| "invalid signed module release")?;
    if path.file_name().and_then(|name| name.to_str()) != Some(&signed.release.version)
        || path
            .parent()
            .and_then(Path::file_name)
            .and_then(|name| name.to_str())
            != Some(&signed.release.id)
    {
        return Err("staged directory must be ID/VERSION");
    }
    let mut names = fs::read_dir(path)
        .map_err(|_| "cannot enumerate staged release")?
        .map(|e| e.map(|entry| entry.file_name()))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| "cannot enumerate staged release")?;
    names.sort();
    if names != ["module", "release.json"] {
        return Err("staged release must contain exactly module and release.json");
    }
    let artifact = catalog_fs::safe_read(&path.join("module"), MAX_ARTIFACT)?;
    Ok((signed, artifact))
}

struct Staging(PathBuf);
impl Drop for Staging {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn staging(parent: &Path) -> Result<Staging, &'static str> {
    catalog_fs::real_directory(parent)?;
    let rng = SystemRandom::new();
    for _ in 0..4 {
        let mut random = [0u8; 16];
        rng.fill(&mut random)
            .map_err(|_| "could not generate staging name")?;
        let nonce: String = random.iter().map(|b| format!("{b:02x}")).collect();
        let path = parent.join(format!(".stratum-catalog-import-{nonce}"));
        match fs::DirBuilder::new().mode(0o700).create(&path) {
            Ok(()) => return Ok(Staging(path)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(_) => return Err("cannot create protected import staging directory"),
        }
    }
    Err("cannot allocate import staging directory")
}

fn write_file(path: &Path, data: &[u8]) -> Result<(), &'static str> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .open(path)
        .map_err(|_| "cannot create staged release file")?;
    file.write_all(data)
        .map_err(|_| "cannot write staged release file")?;
    file.set_permissions(fs::Permissions::from_mode(0o644))
        .map_err(|_| "cannot set release file permissions")?;
    file.sync_all()
        .map_err(|_| "cannot sync staged release file")
}
fn sync_dir(path: &Path) -> Result<(), &'static str> {
    File::open(path)
        .and_then(|f| f.sync_all())
        .map_err(|_| "cannot sync catalog directory")
}
fn rename_noreplace(from: &Path, to: &Path) -> Result<(), AdmissionFailure> {
    let from = CString::new(from.as_os_str().as_bytes())
        .map_err(|_| AdmissionFailure::unavailable("invalid source path"))?;
    let to = CString::new(to.as_os_str().as_bytes())
        .map_err(|_| AdmissionFailure::unavailable("invalid destination path"))?;
    // SAFETY: both paths are valid owned NUL-terminated C strings; Linux
    // renameat2 with RENAME_NOREPLACE never replaces an existing destination.
    let rc = unsafe {
        libc::renameat2(
            libc::AT_FDCWD,
            from.as_ptr(),
            libc::AT_FDCWD,
            to.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if rc == 0 {
        return Ok(());
    }
    let error = std::io::Error::last_os_error();
    if error.kind() == std::io::ErrorKind::AlreadyExists
        || error.raw_os_error() == Some(libc::ENOTEMPTY)
    {
        return Err(AdmissionFailure::conflict(
            "catalog destination appeared; retry plan",
        ));
    }
    Err(AdmissionFailure::unavailable(
        "atomic no-replace publication failed; catalog was not overwritten",
    ))
}

#[derive(Debug)]
pub(crate) struct CatalogLock(File);

impl Drop for CatalogLock {
    fn drop(&mut self) {
        // A concurrent fork can briefly retain the open-file description,
        // even with close-on-exec. End the critical section explicitly.
        // SAFETY: the owned directory descriptor is still valid here.
        unsafe { libc::flock(self.0.as_raw_fd(), libc::LOCK_UN) };
    }
}

fn lock_catalog_classified(root: &Path) -> Result<CatalogLock, AdmissionFailure> {
    catalog_fs::real_directory(root).map_err(AdmissionFailure::unavailable)?;
    let file = File::open(root).map_err(|_| {
        AdmissionFailure::unavailable("cannot open catalog directory for admission lock")
    })?;
    // SAFETY: file is a live directory descriptor; flock's scope is this
    // open file description. The guard explicitly unlocks on drop.
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc == 0 {
        return Ok(CatalogLock(file));
    }
    if std::io::Error::last_os_error().kind() == std::io::ErrorKind::WouldBlock {
        Err(AdmissionFailure::conflict(
            "another catalog import is active",
        ))
    } else {
        Err(AdmissionFailure::unavailable(
            "cannot lock catalog directory",
        ))
    }
}

pub(crate) fn lock_catalog(root: &Path) -> Result<CatalogLock, &'static str> {
    lock_catalog_classified(root).map_err(|failure| failure.message)
}

fn publish_staged(
    root: &Path,
    id: &Path,
    destination: &Path,
    staged_id: &Path,
    staged_version: &Path,
    sync: impl Fn(&Path) -> Result<(), &'static str>,
) -> Result<(), AdmissionFailure> {
    // Any concurrent writer must win create, never overwrite an existing release.
    catalog_fs::real_directory(root).map_err(AdmissionFailure::unavailable)?;
    if id.exists() {
        catalog_fs::real_directory(id).map_err(AdmissionFailure::unavailable)?;
        rename_noreplace(staged_version, destination)?;
        sync(id).map_err(AdmissionFailure::uncertain)?;
    } else {
        rename_noreplace(staged_id, id)?;
    }
    // From this point, the release may be visible even when fsync fails.
    sync(root).map_err(AdmissionFailure::uncertain)
}

pub(crate) fn admit(
    root: &Path,
    trust: TrustStore,
    source: &Path,
    apply: bool,
) -> Result<Admission, &'static str> {
    let (signed, artifact) = read_bundle(source)?;
    admit_signed(
        root,
        trust,
        signed,
        artifact,
        apply,
        AdmissionSource::LocalCli,
    )
    .map_err(|failure| failure.local_message())
}

pub(crate) fn admit_signed(
    root: &Path,
    trust: TrustStore,
    signed: SignedRelease,
    artifact: Vec<u8>,
    apply: bool,
    source: AdmissionSource,
) -> Result<Admission, AdmissionFailure> {
    let _lock = if apply {
        Some(lock_catalog_classified(root)?)
    } else {
        None
    };
    let catalog =
        Catalog::open_with_trust(root, trust.clone()).map_err(AdmissionFailure::unavailable)?;
    let release = &signed.release;
    if trust.is_revoked(&release.id) {
        return Err(AdmissionFailure::rejected(
            "module publisher trust explicitly revoked",
        ));
    }
    if let Some(existing) = catalog.get(&release.id, &release.version) {
        if existing != &signed
            || catalog
                .artifact(existing)
                .map_err(AdmissionFailure::unavailable)?
                != artifact
        {
            return Err(AdmissionFailure::conflict(
                "release ID/version is already registered with different contents",
            ));
        }
        return Ok(receipt(&signed, "already_present"));
    }
    if trust.is_historical_version(&release.id, &release.version) {
        return Err(AdmissionFailure::rejected(
            "release version is reserved by a retired-key pin",
        ));
    }
    // A historic pin validates only an existing exact release; an absent
    // release must always carry the current active key's signature.
    let (publisher, key) = trust
        .select(&release.id, Some(&release.publisher))
        .map_err(AdmissionFailure::rejected)?;
    module_bundle::verify_bundle(&signed, &publisher, &key, &artifact)
        .map_err(AdmissionFailure::rejected)?;
    if catalog.all_releases().len() >= MAX_RELEASES {
        return Err(AdmissionFailure::rejected("catalog capacity reached"));
    }
    let id = root.join(&release.id);
    let destination = id.join(&release.version);
    match fs::symlink_metadata(&id) {
        Ok(_) => catalog_fs::real_directory(&id).map_err(AdmissionFailure::unavailable)?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if fs::read_dir(root)
                .map_err(|_| AdmissionFailure::unavailable("catalog unavailable"))?
                .count()
                >= MAX_RELEASES
            {
                return Err(AdmissionFailure::rejected(
                    "catalog module ID capacity reached",
                ));
            }
        }
        Err(_) => {
            return Err(AdmissionFailure::unavailable(
                "cannot inspect catalog module directory",
            ))
        }
    }
    match fs::symlink_metadata(&destination) {
        Ok(_) => {
            return Err(AdmissionFailure::conflict(
                "catalog destination appeared; retry plan",
            ))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => {
            return Err(AdmissionFailure::unavailable(
                "cannot inspect catalog destination",
            ))
        }
    }
    if !apply {
        return Ok(receipt(&signed, "planned"));
    }
    let parent = root
        .parent()
        .ok_or_else(|| AdmissionFailure::unavailable("catalog must have a parent directory"))?;
    let stage = staging(parent).map_err(AdmissionFailure::unavailable)?;
    let staged_id = stage.0.join(&release.id);
    let staged_version = staged_id.join(&release.version);
    for directory in [&staged_id, &staged_version] {
        fs::DirBuilder::new()
            .mode(0o755)
            .create(directory)
            .map_err(|_| AdmissionFailure::unavailable("cannot create staged release directory"))?;
        fs::set_permissions(directory, fs::Permissions::from_mode(0o755)).map_err(|_| {
            AdmissionFailure::unavailable("cannot set release directory permissions")
        })?;
    }
    write_file(&staged_version.join("module"), &artifact).map_err(AdmissionFailure::unavailable)?;
    write_file(
        &staged_version.join("release.json"),
        &serde_json::to_vec(&signed)
            .map_err(|_| AdmissionFailure::unavailable("cannot serialize release"))?,
    )
    .map_err(AdmissionFailure::unavailable)?;
    // The receipt is part of the same staged directory as the artifact.
    let record = AdmissionRecord::new(release, source).map_err(AdmissionFailure::unavailable)?;
    write_file(
        &staged_version.join("admission.json"),
        &serde_json::to_vec(&record)
            .map_err(|_| AdmissionFailure::unavailable("cannot serialize admission receipt"))?,
    )
    .map_err(AdmissionFailure::unavailable)?;
    sync_dir(&staged_version).map_err(AdmissionFailure::unavailable)?;
    sync_dir(&staged_id).map_err(AdmissionFailure::unavailable)?;
    publish_staged(
        root,
        &id,
        &destination,
        &staged_id,
        &staged_version,
        sync_dir,
    )?;
    Ok(receipt(&signed, "imported"))
}

pub(crate) fn configured(source: &Path, apply: bool) -> Result<Admission, &'static str> {
    let _policy = crate::publisher_trust::policy_document::configured_shared_lock()?;
    let root = env::var_os("STRATUM_CORE_MODULE_CATALOG_DIR")
        .ok_or("explicit global catalog directory required")?;
    let trust = TrustStore::configured(
        "STRATUM_CORE_MODULE_TRUST_FILE",
        "STRATUM_CORE_MODULE_PUBLISHER",
        "STRATUM_CORE_MODULE_PUBLISHER_KEY",
    )?
    .ok_or("explicit module publisher trust required")?;
    admit(Path::new(&root), trust, source, apply)
}
#[cfg(test)]
mod tests;
