//! Signed module release format. The verifier does not execute artifacts.
use serde::{Deserialize, Serialize};

pub(crate) const MAX_ARTIFACT: usize = 8 * 1024 * 1024;
pub(crate) const MAX_SCRIPT: usize = 1024 * 1024;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RuntimeKind {
    Static,
    Python3,
    Bash,
    Lua54,
}
impl RuntimeKind {
    pub(crate) fn from_platform(platform: &str) -> Option<Self> {
        match platform {
            "linux-x86_64-static" => Some(Self::Static),
            "linux-x86_64-python3" => Some(Self::Python3),
            "linux-x86_64-bash" => Some(Self::Bash),
            "linux-x86_64-lua54" => Some(Self::Lua54),
            _ => None,
        }
    }
    pub(crate) fn platform(self) -> &'static str {
        match self {
            Self::Static => "linux-x86_64-static",
            Self::Python3 => "linux-x86_64-python3",
            Self::Bash => "linux-x86_64-bash",
            Self::Lua54 => "linux-x86_64-lua54",
        }
    }
    pub(crate) fn profile(self) -> &'static str {
        match self {
            Self::Static => "static",
            Self::Python3 => "python3",
            Self::Bash => "bash",
            Self::Lua54 => "lua54",
        }
    }
    fn size_ok(self, size: u64) -> bool {
        match self {
            Self::Static => (64..=MAX_ARTIFACT as u64).contains(&size),
            _ => (1..=MAX_SCRIPT as u64).contains(&size),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Release {
    pub(crate) id: String,
    pub(crate) version: String,
    pub(crate) protocol: u32,
    pub(crate) schema: String,
    pub(crate) platform: String,
    pub(crate) publisher: String,
    pub(crate) author: String,
    pub(crate) license: String,
    pub(crate) permissions: Vec<String>,
    pub(crate) size: u64,
    pub(crate) sha256: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SignedRelease {
    pub(crate) release: Release,
    pub(crate) signature: String,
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
    for (i, value) in bytes.iter_mut().enumerate() {
        *value = u8::from_str_radix(&raw[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(bytes)
}

pub(crate) fn signing_bytes(release: &Release) -> Vec<u8> {
    let mut bytes = b"STRATUM-MODULE-RELEASE-V1\0".to_vec();
    bytes.extend(serde_json::to_vec(release).expect("serializable release"));
    bytes
}

pub(crate) fn valid_id(id: &str) -> bool {
    (1..=64).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

pub(crate) fn valid_version(version: &str) -> bool {
    let bytes = version.as_bytes();
    (1..=64).contains(&bytes.len())
        && bytes.first().is_some_and(u8::is_ascii_alphanumeric)
        && bytes.last().is_some_and(u8::is_ascii_alphanumeric)
        && !version.contains("..")
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b".-_+".contains(b))
}

pub(crate) fn valid_author(author: &str) -> bool {
    (1..=128).contains(&author.len())
        && author.trim() == author
        && !author.chars().any(char::is_control)
}

pub(crate) const READ_CAPABILITIES: [&str; 3] =
    ["inventory.read", "os_release.read", "package.read"];
pub(crate) fn valid_permissions(schema: &str, permissions: &[String]) -> bool {
    if schema != stratum_module_sdk::read_report::SCHEMA {
        return permissions.is_empty();
    }
    (1..=READ_CAPABILITIES.len()).contains(&permissions.len())
        && permissions.windows(2).all(|p| p[0] < p[1])
        && permissions
            .iter()
            .all(|p| READ_CAPABILITIES.contains(&p.as_str()))
}
pub(crate) fn valid_signed_shape(signed: &SignedRelease) -> bool {
    let r = &signed.release;
    valid_id(&r.id)
        && !matches!(r.id.as_str(), "os_release" | "os-release")
        && valid_version(&r.version)
        && r.protocol == 1
        && matches!(r.schema.as_str(), "ping" | "package_assess" | "read_report")
        && RuntimeKind::from_platform(&r.platform).is_some_and(|kind| {
            matches!(kind, RuntimeKind::Static | RuntimeKind::Python3) && kind.size_ok(r.size)
        })
        && valid_id(&r.publisher)
        && valid_author(&r.author)
        && valid_version(&r.license)
        && valid_permissions(&r.schema, &r.permissions)
        && decode_hex::<32>(&r.sha256).is_some_and(|value| value != [0; 32])
        && decode_hex::<64>(&signed.signature).is_some()
}

pub(crate) fn verify_release(
    signed: &SignedRelease,
    publisher: &str,
    key: &[u8; 32],
) -> Result<(), &'static str> {
    if !valid_signed_shape(signed) || signed.release.publisher != publisher || key == &[0; 32] {
        return Err("unsupported module release");
    }
    let signature = decode_hex::<64>(&signed.signature).ok_or("invalid module signature")?;
    ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, key)
        .verify(&signing_bytes(&signed.release), &signature)
        .map_err(|_| "invalid module signature")
}

fn static_x86_64_elf(bytes: &[u8]) -> Option<()> {
    fn u16_at(b: &[u8], n: usize) -> Option<u16> {
        Some(u16::from_le_bytes(b.get(n..n + 2)?.try_into().ok()?))
    }
    fn u32_at(b: &[u8], n: usize) -> Option<u32> {
        Some(u32::from_le_bytes(b.get(n..n + 4)?.try_into().ok()?))
    }
    fn u64_at(b: &[u8], n: usize) -> Option<u64> {
        Some(u64::from_le_bytes(b.get(n..n + 8)?.try_into().ok()?))
    }
    if bytes.get(..7)? != b"\x7fELF\x02\x01\x01"
        || !matches!(u16_at(bytes, 16)?, 2 | 3)
        || u16_at(bytes, 18)? != 62
        || u32_at(bytes, 20)? != 1
        || u16_at(bytes, 52)? != 64
        || u16_at(bytes, 54)? != 56
    {
        return None;
    }
    let offset = usize::try_from(u64_at(bytes, 32)?).ok()?;
    let count = usize::from(u16_at(bytes, 56)?);
    if offset < 64 || !(1..=1024).contains(&count) {
        return None;
    }
    let end = offset.checked_add(count.checked_mul(56)?)?;
    let table = bytes.get(offset..end)?;
    let mut load = false;
    for entry in table.as_chunks::<56>().0 {
        match u32_at(entry, 0)? {
            // PT_INTERP requests a dynamic loader, which this sandbox does not provide.
            3 => return None,
            1 => {
                let offset = usize::try_from(u64_at(entry, 8)?).ok()?;
                let filesz = usize::try_from(u64_at(entry, 32)?).ok()?;
                if u64_at(entry, 32)? > u64_at(entry, 40)? {
                    return None;
                }
                bytes.get(offset..offset.checked_add(filesz)?)?;
                load = true;
            }
            _ => {}
        }
    }
    load.then_some(())
}

pub(crate) fn verify_bundle(
    signed: &SignedRelease,
    publisher: &str,
    key: &[u8; 32],
    artifact: &[u8],
) -> Result<(), &'static str> {
    verify_release(signed, publisher, key)?;
    if artifact.len() > MAX_ARTIFACT || artifact.len() as u64 != signed.release.size {
        return Err("module artifact size mismatch");
    }
    let expected = decode_hex::<32>(&signed.release.sha256).ok_or("invalid module digest")?;
    if ring::digest::digest(&ring::digest::SHA256, artifact).as_ref() != expected {
        return Err("module artifact digest mismatch");
    }
    match RuntimeKind::from_platform(&signed.release.platform)
        .ok_or("unsupported module runtime")?
    {
        RuntimeKind::Static => {
            static_x86_64_elf(artifact).ok_or("unsupported native module artifact")
        }
        _ if !artifact.is_empty()
            && artifact.len() <= MAX_SCRIPT
            && !artifact.contains(&0)
            && std::str::from_utf8(artifact).is_ok() =>
        {
            Ok(())
        }
        _ => Err("invalid UTF-8 script artifact"),
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum InstallOutcome {
    Installed,
    AlreadyInstalled,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct InstallReceipt {
    pub(crate) module: String,
    pub(crate) version: String,
    pub(crate) sha256: String,
    pub(crate) installed: bool,
    pub(crate) result: InstallOutcome,
}
pub(crate) fn valid_install_receipt(release: &Release, detail: &str) -> bool {
    serde_json::from_str::<InstallReceipt>(detail).is_ok_and(|receipt| {
        receipt.installed
            && receipt.module == release.id
            && receipt.version == release.version
            && receipt.sha256 == release.sha256
    })
}

pub(crate) fn local_uid() -> Result<u32, &'static str> {
    let status = std::fs::read_to_string("/proc/self/status")
        .map_err(|_| "cannot identify module installer")?;
    let line = status
        .lines()
        .find_map(|line| line.strip_prefix("Uid:"))
        .ok_or("cannot identify module installer")?;
    let ids = line
        .split_whitespace()
        .map(str::parse::<u32>)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| "cannot identify module installer")?;
    match ids.as_slice() {
        [r, e, s, f] if *r != 0 && r == e && e == s && s == f => Ok(*e),
        _ => Err("refusing privileged module installer"),
    }
}

pub(crate) fn private_root(root: &std::path::Path) -> Result<u32, &'static str> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let uid = local_uid()?;
    if !root.is_absolute()
        || root
            .canonicalize()
            .map_err(|_| "managed module root unavailable")?
            != root
    {
        return Err("managed module root must be a real absolute directory");
    }
    let meta = std::fs::symlink_metadata(root).map_err(|_| "managed module root unavailable")?;
    if !meta.is_dir() || meta.uid() != uid || meta.permissions().mode() & 0o077 != 0 {
        return Err("managed module root must be private and owned by agent");
    }
    Ok(uid)
}

fn read_private(path: &std::path::Path, limit: usize, uid: u32) -> Result<Vec<u8>, &'static str> {
    use std::{
        io::Read,
        os::unix::fs::{MetadataExt, PermissionsExt},
    };
    let first = std::fs::symlink_metadata(path).map_err(|_| "missing installed module file")?;
    if !first.is_file() || first.uid() != uid || first.permissions().mode() & 0o077 != 0 {
        return Err("unsafe installed module file");
    }
    let file = std::fs::File::open(path).map_err(|_| "cannot read installed module file")?;
    let opened = file
        .metadata()
        .map_err(|_| "cannot inspect installed module file")?;
    if !opened.is_file()
        || opened.dev() != first.dev()
        || opened.ino() != first.ino()
        || opened.len() > limit as u64
    {
        return Err("unsafe installed module file");
    }
    let mut bytes = Vec::new();
    file.take((limit + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| "cannot read installed module file")?;
    if bytes.len() > limit {
        return Err("installed module file exceeds limit");
    }
    Ok(bytes)
}

pub(crate) fn write_private(
    path: &std::path::Path,
    bytes: &[u8],
    mode: u32,
) -> Result<(), &'static str> {
    use std::{io::Write, os::unix::fs::OpenOptionsExt};
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)
        .map_err(|_| "cannot create module file")?;
    f.write_all(bytes)
        .and_then(|()| f.sync_all())
        .map_err(|_| "cannot persist module file")
}

fn local_manifest(r: &Release) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({"id":r.id,"protocol":r.protocol,"schema":r.schema,"permissions":r.permissions})).expect("serializable local manifest")
}

fn module_lock(
    root: &std::path::Path,
    uid: u32,
    exclusive: bool,
) -> Result<std::fs::File, &'static str> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    let lock_path = root.join(".install.lock");
    // The 0700 agent-owned directory excludes other users. Refuse a preexisting
    // symlink and only ever open one regular lock, avoiding partial replacement.
    if std::fs::symlink_metadata(&lock_path)
        .is_ok_and(|m| !m.is_file() || m.uid() != uid || m.permissions().mode() & 0o077 != 0)
    {
        return Err("unsafe module install lock");
    }
    let lock = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(&lock_path)
        .map_err(|_| "cannot open module install lock")?;
    if exclusive {
        lock.try_lock().map_err(|_| "module installation busy")?;
    } else {
        lock.try_lock_shared()
            .map_err(|_| "module installation busy")?;
    }
    Ok(lock)
}

struct Stage(std::path::PathBuf);
impl Drop for Stage {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
fn create_stage(root: &std::path::Path) -> Result<Stage, &'static str> {
    use ring::rand::{SecureRandom, SystemRandom};
    use std::os::unix::fs::DirBuilderExt;
    let mut nonce = [0u8; 16];
    SystemRandom::new()
        .fill(&mut nonce)
        .map_err(|_| "cannot obtain module staging nonce")?;
    let suffix: String = nonce.iter().map(|b| format!("{b:02x}")).collect();
    let stage = root.join(format!(".staging-{suffix}"));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&stage)
        .map_err(|_| "cannot create module staging directory")?;
    Ok(Stage(stage))
}
fn prepare_stage(
    root: &std::path::Path,
    metadata: &[u8],
    manifest: &[u8],
    artifact: &[u8],
    transition: Option<&[u8]>,
) -> Result<Stage, &'static str> {
    let cleanup = create_stage(root)?;
    let stage = &cleanup.0;
    write_private(&stage.join("release.json"), metadata, 0o400)?;
    write_private(&stage.join("manifest.json"), manifest, 0o400)?;
    write_private(&stage.join("module"), artifact, 0o500)?;
    if let Some(transition) = transition {
        write_private(&stage.join("transition.json"), transition, 0o400)?;
    }
    std::fs::File::open(stage)
        .and_then(|d| d.sync_all())
        .map_err(|_| "cannot sync module staging directory")?;
    Ok(cleanup)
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

/// Re-check a managed release before passing its executable into Bubblewrap.
/// Missing, tampered, conflicting or unverified files never fall back.
pub(crate) struct VerifiedModule {
    pub(crate) path: std::path::PathBuf,
    pub(crate) release: Release,
    pub(crate) _lock: std::fs::File,
}
pub(crate) fn verify_installed(
    root: &std::path::Path,
    id: &str,
    schema: &str,
    publisher: &str,
    key: &[u8; 32],
) -> Result<std::path::PathBuf, &'static str> {
    Ok(verify_installed_release(root, id, schema, publisher, key)?.path)
}
pub(crate) fn verify_installed_release(
    root: &std::path::Path,
    id: &str,
    schema: &str,
    publisher: &str,
    key: &[u8; 32],
) -> Result<VerifiedModule, &'static str> {
    let uid = private_root(root)?;
    let lock = module_lock(root, uid, false)?;
    let (path, release) = verify_directory(root, id, schema, publisher, key, uid)?;
    Ok(VerifiedModule {
        path,
        release,
        _lock: lock,
    })
}
fn verify_directory(
    root: &std::path::Path,
    id: &str,
    schema: &str,
    publisher: &str,
    key: &[u8; 32],
    uid: u32,
) -> Result<(std::path::PathBuf, Release), &'static str> {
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
    let bytes = read_private(&path, MAX_ARTIFACT, uid)?;
    verify_bundle(&signed, publisher, key, &bytes)?;
    Ok((path, signed.release))
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ReleasePin {
    pub(crate) version: String,
    pub(crate) sha256: String,
}
impl ReleasePin {
    pub(crate) fn from_release(r: &Release) -> Self {
        Self {
            version: r.version.clone(),
            sha256: r.sha256.clone(),
        }
    }
    pub(crate) fn valid(&self) -> bool {
        valid_version(&self.version) && decode_hex::<32>(&self.sha256).is_some_and(|d| d != [0; 32])
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ReplaceOutcome {
    Updated,
    AlreadyUpdated,
}
fn exchange_dirs(a: &std::path::Path, b: &std::path::Path) -> Result<(), &'static str> {
    use std::{ffi::CString, os::unix::ffi::OsStrExt};
    #[cfg(target_os = "linux")]
    {
        unsafe extern "C" {
            fn renameat2(
                oldfd: i32,
                old: *const std::ffi::c_char,
                newfd: i32,
                new: *const std::ffi::c_char,
                flags: u32,
            ) -> i32;
        }
        let a = CString::new(a.as_os_str().as_bytes()).map_err(|_| "invalid module directory")?;
        let b = CString::new(b.as_os_str().as_bytes()).map_err(|_| "invalid module directory")?;
        // AT_FDCWD=-100; RENAME_EXCHANGE=2. Both paths are existing private sibling directories.
        if unsafe { renameat2(-100, a.as_ptr(), -100, b.as_ptr(), 2) } == 0 {
            return Ok(());
        }
    }
    Err("atomic module directory exchange unsupported or failed")
}
pub(crate) fn replace_bundle(
    root: &std::path::Path,
    previous: &ReleasePin,
    signed: &SignedRelease,
    publisher: &str,
    key: &[u8; 32],
    artifact: &[u8],
) -> Result<ReplaceOutcome, &'static str> {
    verify_bundle(signed, publisher, key, artifact)?;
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
        publisher,
        key,
        uid,
    )?;
    let current = ReleasePin::from_release(&current);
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
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum RemoveOutcome {
    Removed,
    AlreadyRemoved,
}
fn read_directory_release(
    root: &std::path::Path,
    id: &str,
    uid: u32,
    publisher: &str,
    key: &[u8; 32],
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
    verify_release(&signed, publisher, key)?;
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
pub(crate) fn remove_bundle(
    root: &std::path::Path,
    id: &str,
    previous: &ReleasePin,
    publisher: &str,
    key: &[u8; 32],
) -> Result<RemoveOutcome, &'static str> {
    if !previous.valid() {
        return Err("invalid previous module pin");
    }
    let uid = private_root(root)?;
    let _lock = module_lock(root, uid, true)?;
    let signed = read_directory_release(root, id, uid, publisher, key)?;
    let pin = ReleasePin::from_release(&signed.release);
    if &pin != previous {
        return Err("installed module differs from expected previous pin");
    }
    let target = root.join(id);
    if tombstone(&target, &pin, uid)? {
        return Ok(RemoveOutcome::AlreadyRemoved);
    }
    verify_directory(root, id, &signed.release.schema, publisher, key, uid)?;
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
pub(crate) fn restore_bundle(
    root: &std::path::Path,
    previous: &ReleasePin,
    signed: &SignedRelease,
    publisher: &str,
    key: &[u8; 32],
    artifact: &[u8],
) -> Result<ReplaceOutcome, &'static str> {
    verify_bundle(signed, publisher, key, artifact)?;
    if !previous.valid() {
        return Err("invalid previous module pin");
    }
    let uid = private_root(root)?;
    let _lock = module_lock(root, uid, true)?;
    let old = read_directory_release(root, &signed.release.id, uid, publisher, key)?;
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
            publisher,
            key,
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

#[derive(Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ReplaceReceipt {
    pub(crate) module: String,
    pub(crate) previous: ReleasePin,
    pub(crate) current: ReleasePin,
    pub(crate) restore: bool,
    pub(crate) result: ReplaceOutcome,
}
#[derive(Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RemoveReceipt {
    pub(crate) module: String,
    pub(crate) previous: ReleasePin,
    pub(crate) result: RemoveOutcome,
}
pub(crate) fn valid_replace_receipt(
    release: &Release,
    previous: &ReleasePin,
    restore: bool,
    detail: &str,
) -> bool {
    serde_json::from_str::<ReplaceReceipt>(detail).is_ok_and(|r| {
        r.module == release.id
            && &r.previous == previous
            && r.current == ReleasePin::from_release(release)
            && r.restore == restore
    })
}
pub(crate) fn valid_remove_receipt(id: &str, previous: &ReleasePin, detail: &str) -> bool {
    serde_json::from_str::<RemoveReceipt>(detail)
        .is_ok_and(|r| r.module == id && &r.previous == previous)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ManagedState {
    Missing,
    Installed,
    Removed,
}
#[derive(Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct StatusReceipt {
    pub(crate) module: String,
    pub(crate) state: ManagedState,
    pub(crate) release: Option<SignedRelease>,
}
pub(crate) fn inspect_bundle(
    root: &std::path::Path,
    id: &str,
    publisher: &str,
    key: &[u8; 32],
) -> Result<StatusReceipt, &'static str> {
    if !valid_id(id) || matches!(id, "os-release" | "os_release") {
        return Err("invalid managed module ID");
    }
    let uid = private_root(root)?;
    let _lock = module_lock(root, uid, false)?;
    let target = root.join(id);
    if matches!(std::fs::symlink_metadata(&target),Err(e) if e.kind()==std::io::ErrorKind::NotFound)
    {
        return Ok(StatusReceipt {
            module: id.into(),
            state: ManagedState::Missing,
            release: None,
        });
    }
    let signed = read_directory_release(root, id, uid, publisher, key)?;
    let pin = ReleasePin::from_release(&signed.release);
    let state = if tombstone(&target, &pin, uid)? {
        ManagedState::Removed
    } else {
        verify_directory(root, id, &signed.release.schema, publisher, key, uid)?;
        ManagedState::Installed
    };
    Ok(StatusReceipt {
        module: id.into(),
        state,
        release: Some(signed),
    })
}
pub(crate) fn valid_status_receipt(id: &str, detail: &str) -> bool {
    serde_json::from_str::<StatusReceipt>(detail).is_ok_and(|r| {
        r.module == id
            && match (r.state, r.release) {
                (ManagedState::Missing, None) => true,
                (ManagedState::Installed | ManagedState::Removed, Some(s)) => {
                    s.release.id == id && valid_signed_shape(&s)
                }
                _ => false,
            }
    })
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum InvokeInput {
    Ping {},
    ReadReport {
        inventory: bool,
        os_release: bool,
        packages: Vec<String>,
    },
    PackageAssess {
        package: String,
        desired_version: String,
    },
}
impl InvokeInput {
    pub(crate) fn valid_for(&self, release: &Release) -> bool {
        match self {
            Self::ReadReport {
                inventory,
                os_release,
                packages,
            } => {
                use stratum_module_sdk::read_report as report;
                release.schema == report::SCHEMA
                    && (*inventory || *os_release || !packages.is_empty())
                    && packages.len() <= report::MAX_PACKAGES
                    && packages.iter().all(|p| report::package_name(p))
                    && packages
                        .iter()
                        .collect::<std::collections::BTreeSet<_>>()
                        .len()
                        == packages.len()
                    && self
                        .requested_capabilities()
                        .iter()
                        .all(|p| release.permissions.iter().any(|declared| declared == p))
            }
            Self::Ping {} => release.schema == stratum_module_sdk::SCHEMA,
            Self::PackageAssess {
                package,
                desired_version,
            } => {
                release.schema == stratum_module_sdk::package_assess::SCHEMA
                    && stratum_module_sdk::package_assess::Request::new(
                        package,
                        desired_version,
                        stratum_module_sdk::package_assess::Observation::Missing,
                    )
                    .is_ok()
            }
        }
    }
    pub(crate) fn requested_capabilities(&self) -> Vec<&'static str> {
        if let Self::ReadReport {
            inventory,
            os_release,
            packages,
        } = self
        {
            let mut capabilities = Vec::new();
            if *inventory {
                capabilities.push("inventory.read");
            }
            if *os_release {
                capabilities.push("os_release.read");
            }
            if !packages.is_empty() {
                capabilities.push("package.read");
            }
            capabilities
        } else {
            Vec::new()
        }
    }
}
#[derive(Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum InvokeResult {
    ReadReport {
        report: stratum_module_sdk::read_report::Report,
    },
    Ping {
        reply: stratum_module_sdk::Envelope,
    },
    PackageAssess {
        package: String,
        desired_version: String,
        verdict: stratum_module_sdk::package_assess::Verdict,
    },
}
#[derive(Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct InvokeReceipt {
    pub(crate) module: String,
    pub(crate) current: ReleasePin,
    pub(crate) result: InvokeResult,
}
pub(crate) fn valid_invoke_receipt(release: &Release, input: &InvokeInput, detail: &str) -> bool {
    use stratum_module_sdk::{package_assess::Verdict, Envelope};
    serde_json::from_str::<InvokeReceipt>(detail).is_ok_and(|r| {
        r.module == release.id
            && r.current == ReleasePin::from_release(release)
            && match (input, r.result) {
                (InvokeInput::ReadReport { .. }, InvokeResult::ReadReport { report }) => {
                    report.id == release.id && report.write(Vec::new()).is_ok()
                }
                (InvokeInput::Ping {}, InvokeResult::Ping { reply }) => {
                    reply == Envelope::ping(&release.id).pong()
                }
                (
                    InvokeInput::PackageAssess {
                        package,
                        desired_version,
                    },
                    InvokeResult::PackageAssess {
                        package: p,
                        desired_version: v,
                        verdict,
                    },
                ) => &p == package && &v == desired_version && verdict != Verdict::QueryError,
                _ => false,
            }
    })
}
