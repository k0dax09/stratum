//! Agent-owned private artifact storage, locks, atomic replacement and tombstones.
use super::metadata::{
    valid_id, verify_bundle, verify_release, verify_static_bundle_reader, ArtifactStreamError,
    Release, RuntimeKind, SignedRelease, MAX_ARTIFACT,
};
use super::receipts::{
    InstallOutcome, ManagedState, ReleasePin, RemoveOutcome, ReplaceOutcome, StatusReceipt,
};

mod fs;

use fs::{create_stage, exchange_dirs, module_lock, open_private, prepare_stage, read_private};
#[allow(unused_imports)] // Standalone module fixtures do not use the sandbox identity helper.
pub(crate) use fs::{local_uid, ModuleLock};
pub(crate) use fs::{private_root, write_private};

fn local_manifest(r: &Release) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({"id":r.id,"protocol":r.protocol,"schema":r.schema,"permissions":r.permissions})).expect("serializable local manifest")
}

pub(crate) fn install_bundle(
    root: &std::path::Path,
    signed: &SignedRelease,
    publisher: &str,
    key: &[u8; 32],
    artifact: &[u8],
) -> Result<InstallOutcome, &'static str> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    verify_bundle(signed, publisher, key, artifact)?;
    let uid = private_root(root)?;
    let _lock = module_lock(root, uid, true)?;
    let metadata = serde_json::to_vec(signed).map_err(|_| "invalid signed metadata")?;
    let manifest = local_manifest(&signed.release);
    let target = root.join(&signed.release.id);
    match std::fs::symlink_metadata(&target) {
        Ok(m) => {
            if !m.is_dir() || m.uid() != uid || m.permissions().mode() & 0o077 != 0 {
                return Err("unsafe existing module directory");
            }
            if read_private(&target.join("release.json"), 16384, uid)? != metadata
                || read_private(&target.join("manifest.json"), 16384, uid)? != manifest
                || read_private(&target.join("module"), MAX_ARTIFACT, uid)? != artifact
            {
                return Err("module already installed with different or corrupted content");
            }
            return Ok(InstallOutcome::AlreadyInstalled);
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err("cannot inspect module target"),
    }
    let stage = prepare_stage(root, &metadata, &manifest, artifact, None)?;
    std::fs::rename(&stage.0, &target).map_err(|_| "cannot publish module directory")?;
    std::fs::File::open(root)
        .and_then(|d| d.sync_all())
        .map_err(|_| "cannot sync module root")?;
    Ok(InstallOutcome::Installed)
}

// Resolve the appropriate verified publisher key separately for each signed
// release while the store lock is held. The caller constrains current use
// versus verification-only maintenance; fixed-key fixtures remain supported.
pub(crate) type ModuleKeyResolver<'a> =
    dyn Fn(&SignedRelease) -> Result<(String, [u8; 32]), &'static str> + 'a;

#[allow(dead_code)] // fixed-key compatibility and standalone verification fixture
fn fixed_key<'a>(
    publisher: &'a str,
    key: &'a [u8; 32],
) -> impl Fn(&SignedRelease) -> Result<(String, [u8; 32]), &'static str> + 'a {
    move |_| Ok((publisher.into(), *key))
}

/// Re-check a managed release before passing its executable into Bubblewrap.
/// Missing, tampered, conflicting or unverified files never fall back.
pub(crate) struct VerifiedModule {
    pub(crate) path: std::path::PathBuf,
    pub(crate) release: Release,
    pub(crate) signed: SignedRelease,
    pub(crate) _lock: fs::ModuleLock,
}
#[allow(dead_code)] // fixed-key compatibility and standalone verification fixture
pub(crate) fn verify_installed(
    root: &std::path::Path,
    id: &str,
    schema: &str,
    publisher: &str,
    key: &[u8; 32],
) -> Result<std::path::PathBuf, &'static str> {
    Ok(verify_installed_release(root, id, schema, publisher, key)?.path)
}
#[allow(dead_code)] // fixed-key compatibility and standalone verification fixture
pub(crate) fn verify_installed_release(
    root: &std::path::Path,
    id: &str,
    schema: &str,
    publisher: &str,
    key: &[u8; 32],
) -> Result<VerifiedModule, &'static str> {
    verify_installed_release_with_keys(root, id, schema, &fixed_key(publisher, key))
}

pub(crate) fn verify_installed_release_with_keys(
    root: &std::path::Path,
    id: &str,
    schema: &str,
    resolve: &ModuleKeyResolver<'_>,
) -> Result<VerifiedModule, &'static str> {
    let uid = private_root(root)?;
    let lock = module_lock(root, uid, false)?;
    let (path, signed) = verify_directory(root, id, schema, resolve, uid)?;
    Ok(VerifiedModule {
        path,
        release: signed.release.clone(),
        signed,
        _lock: lock,
    })
}

fn verify_directory(
    root: &std::path::Path,
    id: &str,
    schema: &str,
    resolve: &ModuleKeyResolver<'_>,
    uid: u32,
) -> Result<(std::path::PathBuf, SignedRelease), &'static str> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    if !valid_id(id) {
        return Err("invalid managed module ID");
    }
    let directory = root.join(id);
    let meta = std::fs::symlink_metadata(&directory).map_err(|_| "managed module not installed")?;
    if !meta.is_dir() || meta.uid() != uid || meta.permissions().mode() & 0o077 != 0 {
        return Err("unsafe installed module directory");
    }
    if !matches!(std::fs::symlink_metadata(directory.join("removed.json")),Err(e) if e.kind()==std::io::ErrorKind::NotFound)
    {
        return Err("managed module removed or marker invalid");
    }
    let signed: SignedRelease =
        serde_json::from_slice(&read_private(&directory.join("release.json"), 16384, uid)?)
            .map_err(|_| "invalid installed release")?;
    if signed.release.id != id || signed.release.schema != schema {
        return Err("installed module identity or schema mismatch");
    }
    if read_private(&directory.join("manifest.json"), 16384, uid)?
        != local_manifest(&signed.release)
    {
        return Err("installed manifest differs from signed release");
    }
    let path = directory.join("module");
    if RuntimeKind::from_platform(&signed.release.platform) == Some(RuntimeKind::Static) {
        let file = open_private(&path, MAX_ARTIFACT, uid)?;
        let (publisher, key) = resolve(&signed)?;
        verify_static_bundle_reader(&signed, &publisher, &key, file).map_err(
            |error| match error {
                ArtifactStreamError::Read => "cannot read installed module file",
                ArtifactStreamError::Oversized => "installed module file exceeds limit",
                ArtifactStreamError::Verification(reason) => reason,
            },
        )?;
    } else {
        let bytes = read_private(&path, MAX_ARTIFACT, uid)?;
        let (publisher, key) = resolve(&signed)?;
        verify_bundle(&signed, &publisher, &key, &bytes)?;
    }
    Ok((path, signed))
}

#[allow(dead_code)] // fixed-key compatibility and standalone verification fixture
pub(crate) fn replace_bundle(
    root: &std::path::Path,
    previous: &ReleasePin,
    signed: &SignedRelease,
    publisher: &str,
    key: &[u8; 32],
    artifact: &[u8],
) -> Result<ReplaceOutcome, &'static str> {
    replace_bundle_with_keys(root, previous, signed, &fixed_key(publisher, key), artifact)
}

pub(crate) fn replace_bundle_with_keys(
    root: &std::path::Path,
    previous: &ReleasePin,
    signed: &SignedRelease,
    resolve: &ModuleKeyResolver<'_>,
    artifact: &[u8],
) -> Result<ReplaceOutcome, &'static str> {
    let (publisher, key) = resolve(signed)?;
    verify_bundle(signed, &publisher, &key, artifact)?;
    let next = ReleasePin::from_release(&signed.release);
    if !previous.valid() || previous.version == next.version {
        return Err("invalid previous module pin or unchanged target");
    }
    let uid = private_root(root)?;
    let _lock = module_lock(root, uid, true)?;
    let (_, current) = verify_directory(
        root,
        &signed.release.id,
        &signed.release.schema,
        resolve,
        uid,
    )?;
    let current = ReleasePin::from_release(&current.release);
    let transition = transition_bytes(previous, false)?;
    let target = root.join(&signed.release.id);
    if current == next {
        if read_private(&target.join("transition.json"), 4096, uid)? == transition {
            return Ok(ReplaceOutcome::AlreadyUpdated);
        }
        return Err("module target exists with different transition");
    }
    if &current != previous {
        return Err("installed module differs from expected previous pin");
    }
    let metadata = serde_json::to_vec(signed).map_err(|_| "invalid signed release")?;
    let stage = prepare_stage(
        root,
        &metadata,
        &local_manifest(&signed.release),
        artifact,
        Some(&transition),
    )?;
    exchange_dirs(&stage.0, &target)?;
    std::fs::File::open(root)
        .and_then(|d| d.sync_all())
        .map_err(|_| "cannot sync replaced module root")?;
    Ok(ReplaceOutcome::Updated)
}

fn transition_bytes(previous: &ReleasePin, removed: bool) -> Result<Vec<u8>, &'static str> {
    serde_json::to_vec(&serde_json::json!({"previous":previous,"removed":removed}))
        .map_err(|_| "invalid previous pin")
}
fn read_directory_release(
    root: &std::path::Path,
    id: &str,
    uid: u32,
    resolve: &ModuleKeyResolver<'_>,
) -> Result<SignedRelease, &'static str> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    if !valid_id(id) {
        return Err("invalid managed module ID");
    }
    let dir = root.join(id);
    let meta = std::fs::symlink_metadata(&dir).map_err(|_| "managed module not installed")?;
    if !meta.is_dir() || meta.uid() != uid || meta.permissions().mode() & 0o077 != 0 {
        return Err("unsafe managed module directory");
    }
    let signed: SignedRelease =
        serde_json::from_slice(&read_private(&dir.join("release.json"), 16384, uid)?)
            .map_err(|_| "invalid installed metadata")?;
    if signed.release.id != id {
        return Err("managed module identity mismatch");
    }
    let (publisher, key) = resolve(&signed)?;
    verify_release(&signed, &publisher, &key)?;
    Ok(signed)
}
fn tombstone(dir: &std::path::Path, pin: &ReleasePin, uid: u32) -> Result<bool, &'static str> {
    match std::fs::symlink_metadata(dir.join("removed.json")) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(_) => Err("cannot inspect removed module marker"),
        Ok(_) => {
            let bytes = read_private(&dir.join("removed.json"), 4096, uid)?;
            let found: ReleasePin =
                serde_json::from_slice(&bytes).map_err(|_| "invalid removed module marker")?;
            if &found != pin
                || !matches!(std::fs::symlink_metadata(dir.join("module")),Err(e) if e.kind()==std::io::ErrorKind::NotFound)
                || !matches!(std::fs::symlink_metadata(dir.join("manifest.json")),Err(e) if e.kind()==std::io::ErrorKind::NotFound)
            {
                return Err("invalid removed module state");
            }
            Ok(true)
        }
    }
}
#[allow(dead_code)] // fixed-key compatibility and standalone verification fixture
pub(crate) fn remove_bundle(
    root: &std::path::Path,
    id: &str,
    previous: &ReleasePin,
    publisher: &str,
    key: &[u8; 32],
) -> Result<RemoveOutcome, &'static str> {
    remove_bundle_with_keys(root, id, previous, &fixed_key(publisher, key))
}

pub(crate) fn remove_bundle_with_keys(
    root: &std::path::Path,
    id: &str,
    previous: &ReleasePin,
    resolve: &ModuleKeyResolver<'_>,
) -> Result<RemoveOutcome, &'static str> {
    if !previous.valid() {
        return Err("invalid previous module pin");
    }
    let uid = private_root(root)?;
    let _lock = module_lock(root, uid, true)?;
    let signed = read_directory_release(root, id, uid, resolve)?;
    let pin = ReleasePin::from_release(&signed.release);
    if &pin != previous {
        return Err("installed module differs from expected previous pin");
    }
    let target = root.join(id);
    if tombstone(&target, &pin, uid)? {
        return Ok(RemoveOutcome::AlreadyRemoved);
    }
    verify_directory(root, id, &signed.release.schema, resolve, uid)?;
    let stage = create_stage(root)?;
    let metadata = serde_json::to_vec(&signed).map_err(|_| "invalid installed metadata")?;
    let marker = serde_json::to_vec(previous).map_err(|_| "invalid previous pin")?;
    write_private(&stage.0.join("release.json"), &metadata, 0o400)?;
    write_private(&stage.0.join("removed.json"), &marker, 0o400)?;
    std::fs::File::open(&stage.0)
        .and_then(|d| d.sync_all())
        .map_err(|_| "cannot sync removed module marker")?;
    exchange_dirs(&stage.0, &target)?;
    std::fs::File::open(root)
        .and_then(|d| d.sync_all())
        .map_err(|_| "cannot sync removed module root")?;
    Ok(RemoveOutcome::Removed)
}
#[allow(dead_code)] // fixed-key compatibility and standalone verification fixture
pub(crate) fn restore_bundle(
    root: &std::path::Path,
    previous: &ReleasePin,
    signed: &SignedRelease,
    publisher: &str,
    key: &[u8; 32],
    artifact: &[u8],
) -> Result<ReplaceOutcome, &'static str> {
    restore_bundle_with_keys(root, previous, signed, &fixed_key(publisher, key), artifact)
}

pub(crate) fn restore_bundle_with_keys(
    root: &std::path::Path,
    previous: &ReleasePin,
    signed: &SignedRelease,
    resolve: &ModuleKeyResolver<'_>,
    artifact: &[u8],
) -> Result<ReplaceOutcome, &'static str> {
    let (publisher, key) = resolve(signed)?;
    verify_bundle(signed, &publisher, &key, artifact)?;
    if !previous.valid() {
        return Err("invalid previous module pin");
    }
    let uid = private_root(root)?;
    let _lock = module_lock(root, uid, true)?;
    let old = read_directory_release(root, &signed.release.id, uid, resolve)?;
    if old.release.schema != signed.release.schema {
        return Err("module schema mismatch");
    }
    let current = ReleasePin::from_release(&old.release);
    let next = ReleasePin::from_release(&signed.release);
    if previous.version == next.version && previous != &next {
        return Err("module version cannot be reused with different content");
    }
    let target = root.join(&signed.release.id);
    let transition = transition_bytes(previous, true)?;
    if !tombstone(&target, &current, uid)? {
        verify_directory(
            root,
            &signed.release.id,
            &signed.release.schema,
            resolve,
            uid,
        )?;
        if current == next
            && read_private(&target.join("transition.json"), 4096, uid)? == transition
        {
            return Ok(ReplaceOutcome::AlreadyUpdated);
        }
        return Err("module is not removed with expected previous pin");
    }
    if &current != previous {
        return Err("removed module differs from expected previous pin");
    }
    let metadata = serde_json::to_vec(signed).map_err(|_| "invalid signed release")?;
    let stage = prepare_stage(
        root,
        &metadata,
        &local_manifest(&signed.release),
        artifact,
        Some(&transition),
    )?;
    exchange_dirs(&stage.0, &target)?;
    std::fs::File::open(root)
        .and_then(|d| d.sync_all())
        .map_err(|_| "cannot sync restored module root")?;
    Ok(ReplaceOutcome::Updated)
}

#[allow(dead_code)] // fixed-key compatibility and standalone verification fixture
pub(crate) fn inspect_bundle(
    root: &std::path::Path,
    id: &str,
    publisher: &str,
    key: &[u8; 32],
) -> Result<StatusReceipt, &'static str> {
    inspect_bundle_with_keys(root, id, &fixed_key(publisher, key))
}

pub(crate) fn inspect_bundle_with_keys(
    root: &std::path::Path,
    id: &str,
    resolve: &ModuleKeyResolver<'_>,
) -> Result<StatusReceipt, &'static str> {
    if !valid_id(id) || matches!(id, "os-release" | "os_release") {
        return Err("invalid managed module ID");
    }
    let uid = private_root(root)?;
    let _lock = module_lock(root, uid, false)?;
    inspect_locked(root, id, resolve, uid)
}

// One lock covers enumeration and validation of every module, so concurrent
// install/remove/replace cannot mix snapshots. The agent-owned lock may be
// initialized in an empty store; no release or tombstone is changed.
#[allow(dead_code)] // Standalone verification fixture only invokes this in tests.
pub(crate) fn inspect_store_with_keys(
    root: &std::path::Path,
    resolve: &ModuleKeyResolver<'_>,
) -> Result<Vec<StatusReceipt>, &'static str> {
    const MAX_MANAGED: usize = 256;
    let uid = private_root(root)?;
    let _lock = module_lock(root, uid, false)?;
    let mut ids = Vec::new();
    for entry in std::fs::read_dir(root).map_err(|_| "cannot inspect managed module store")? {
        let id = entry
            .map_err(|_| "cannot inspect managed module entry")?
            .file_name()
            .into_string()
            .map_err(|_| "invalid managed module entry name")?;
        if id == ".install.lock" {
            continue;
        }
        if ids.len() >= MAX_MANAGED
            || !valid_id(&id)
            || matches!(id.as_str(), "os-release" | "os_release")
        {
            return Err("unexpected or excessive managed module store entries");
        }
        ids.push(id);
    }
    ids.sort_unstable();
    let mut receipts = Vec::with_capacity(ids.len());
    for id in ids {
        let receipt = inspect_locked(root, &id, resolve, uid)?;
        if receipt.state == ManagedState::Missing {
            return Err("managed module store changed during inspection");
        }
        receipts.push(receipt);
    }
    Ok(receipts)
}

fn inspect_locked(
    root: &std::path::Path,
    id: &str,
    resolve: &ModuleKeyResolver<'_>,
    uid: u32,
) -> Result<StatusReceipt, &'static str> {
    let target = root.join(id);
    if matches!(std::fs::symlink_metadata(&target),Err(e) if e.kind()==std::io::ErrorKind::NotFound)
    {
        return Ok(StatusReceipt {
            module: id.into(),
            state: ManagedState::Missing,
            release: None,
        });
    }
    let signed = read_directory_release(root, id, uid, resolve)?;
    let pin = ReleasePin::from_release(&signed.release);
    let state = if tombstone(&target, &pin, uid)? {
        ManagedState::Removed
    } else {
        verify_directory(root, id, &signed.release.schema, resolve, uid)?;
        ManagedState::Installed
    };
    Ok(StatusReceipt {
        module: id.into(),
        state,
        release: Some(signed),
    })
}
