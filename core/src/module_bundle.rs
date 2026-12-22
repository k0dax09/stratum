//! Signed module release format. The verifier does not execute artifacts.
use serde::{Deserialize, Serialize};

pub(crate) const MAX_ARTIFACT: usize = 8 * 1024 * 1024;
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

fn valid_author(author: &str) -> bool {
    (1..=128).contains(&author.len())
        && author.trim() == author
        && !author.chars().any(char::is_control)
}

pub(crate) fn valid_signed_shape(signed: &SignedRelease) -> bool {
    let r = &signed.release;
    valid_id(&r.id)
        && !matches!(r.id.as_str(), "os_release" | "os-release")
        && valid_version(&r.version)
        && r.protocol == 1
        && matches!(r.schema.as_str(), "ping" | "package_assess")
        && r.platform == "linux-x86_64-static"
        && valid_id(&r.publisher)
        && valid_author(&r.author)
        && valid_version(&r.license)
        && r.permissions.is_empty()
        && (64..=MAX_ARTIFACT as u64).contains(&r.size)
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
    static_x86_64_elf(artifact).ok_or("unsupported native module artifact")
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

fn local_uid() -> Result<u32, &'static str> {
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

fn private_root(root: &std::path::Path) -> Result<u32, &'static str> {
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

fn write_private(path: &std::path::Path, bytes: &[u8], mode: u32) -> Result<(), &'static str> {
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

pub(crate) fn install_bundle(
    root: &std::path::Path,
    signed: &SignedRelease,
    publisher: &str,
    key: &[u8; 32],
    artifact: &[u8],
) -> Result<InstallOutcome, &'static str> {
    use ring::rand::{SecureRandom, SystemRandom};
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
    verify_bundle(signed, publisher, key, artifact)?;
    let uid = private_root(root)?;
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
    lock.try_lock().map_err(|_| "module installation busy")?;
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
    struct Stage(std::path::PathBuf);
    impl Drop for Stage {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let _cleanup = Stage(stage.clone());
    write_private(&stage.join("release.json"), &metadata, 0o400)?;
    write_private(&stage.join("manifest.json"), &manifest, 0o400)?;
    write_private(&stage.join("module"), artifact, 0o500)?;
    std::fs::File::open(&stage)
        .and_then(|d| d.sync_all())
        .map_err(|_| "cannot sync module staging directory")?;
    std::fs::rename(&stage, &target).map_err(|_| "cannot publish module directory")?;
    std::fs::File::open(root)
        .and_then(|d| d.sync_all())
        .map_err(|_| "cannot sync module root")?;
    Ok(InstallOutcome::Installed)
}

/// Re-check a managed release before passing its executable into Bubblewrap.
/// Missing, tampered, conflicting or unverified files never fall back.
pub(crate) fn verify_installed(
    root: &std::path::Path,
    id: &str,
    schema: &str,
    publisher: &str,
    key: &[u8; 32],
) -> Result<std::path::PathBuf, &'static str> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    if !valid_id(id) {
        return Err("invalid managed module ID");
    }
    let uid = private_root(root)?;
    let directory = root.join(id);
    let meta = std::fs::symlink_metadata(&directory).map_err(|_| "managed module not installed")?;
    if !meta.is_dir() || meta.uid() != uid || meta.permissions().mode() & 0o077 != 0 {
        return Err("unsafe installed module directory");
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
    Ok(path)
}
