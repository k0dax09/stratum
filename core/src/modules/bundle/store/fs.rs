//! Agent private filesystem, inode checks, locks and atomic staging primitives.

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

fn private_regular_file(meta: &std::fs::Metadata, uid: u32) -> bool {
    use std::os::unix::fs::MetadataExt;
    meta.is_file() && meta.uid() == uid && meta.nlink() == 1 && meta.mode() & 0o077 == 0
}

pub(super) fn open_private(
    path: &std::path::Path,
    limit: usize,
    uid: u32,
) -> Result<std::fs::File, &'static str> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let first = std::fs::symlink_metadata(path).map_err(|_| "missing installed module file")?;
    if !private_regular_file(&first, uid) {
        return Err("unsafe installed module file");
    }
    // Open without following a final symlink or waiting on a substituted FIFO.
    // The agent's private directory remains the trust boundary.
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| "cannot read installed module file")?;
    let opened = file
        .metadata()
        .map_err(|_| "cannot inspect installed module file")?;
    if !private_regular_file(&opened, uid)
        || opened.dev() != first.dev()
        || opened.ino() != first.ino()
        || opened.len() > limit as u64
    {
        return Err("unsafe installed module file");
    }
    Ok(file)
}

pub(super) fn read_private(
    path: &std::path::Path,
    limit: usize,
    uid: u32,
) -> Result<Vec<u8>, &'static str> {
    use std::io::Read;
    let file = open_private(path, limit, uid)?;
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

pub(super) fn module_lock(
    root: &std::path::Path,
    uid: u32,
    exclusive: bool,
) -> Result<std::fs::File, &'static str> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let lock_path = root.join(".install.lock");
    // The 0700 agent-owned directory excludes other users. The installed
    // lock is a single private inode, not a link to an unrelated file.
    let previous = match std::fs::symlink_metadata(&lock_path) {
        Ok(meta) if private_regular_file(&meta, uid) => Some(meta),
        Ok(_) => return Err("unsafe module install lock"),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(_) => return Err("cannot inspect module install lock"),
    };
    let lock = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&lock_path)
        .map_err(|_| "cannot open module install lock")?;
    let opened = lock
        .metadata()
        .map_err(|_| "cannot inspect module install lock")?;
    if !private_regular_file(&opened, uid)
        || previous.is_some_and(|meta| meta.dev() != opened.dev() || meta.ino() != opened.ino())
    {
        return Err("unsafe module install lock");
    }
    if exclusive {
        lock.try_lock().map_err(|_| "module installation busy")?;
    } else {
        lock.try_lock_shared()
            .map_err(|_| "module installation busy")?;
    }
    Ok(lock)
}

pub(super) struct Stage(pub(super) std::path::PathBuf);
impl Drop for Stage {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
pub(super) fn create_stage(root: &std::path::Path) -> Result<Stage, &'static str> {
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
pub(super) fn prepare_stage(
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
pub(super) fn exchange_dirs(a: &std::path::Path, b: &std::path::Path) -> Result<(), &'static str> {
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        os::unix::fs::{symlink, MetadataExt, PermissionsExt},
    };

    #[test]
    fn private_file_rejects_links_permissions_and_oversize() {
        let dir = tempfile::tempdir().unwrap();
        let artifact = dir.path().join("module");
        write_private(&artifact, b"fixture", 0o600).unwrap();
        let uid = fs::metadata(&artifact).unwrap().uid();
        assert_eq!(read_private(&artifact, 7, uid).unwrap(), b"fixture");
        assert!(open_private(&artifact, 6, uid).is_err());
        assert!(open_private(&artifact, 7, uid.wrapping_add(1)).is_err());
        let alias = dir.path().join("alias");
        fs::hard_link(&artifact, &alias).unwrap();
        assert!(open_private(&artifact, 7, uid).is_err());
        fs::remove_file(&alias).unwrap();
        symlink(&artifact, &alias).unwrap();
        assert!(open_private(&alias, 7, uid).is_err());
        fs::set_permissions(&artifact, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(open_private(&artifact, 7, uid).is_err());
        assert!(open_private(dir.path(), 7, uid).is_err());
    }
}
