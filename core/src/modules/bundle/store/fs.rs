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

/// Own exactly one independently opened lock description. Do not expose
/// the descriptor or implement Clone: moving the guard transfers the entire
/// critical section, including the shared verification-to-execution lifetime.
pub(crate) struct ModuleLock {
    file: std::fs::File,
}

impl Drop for ModuleLock {
    fn drop(&mut self) {
        // A concurrent fork can briefly retain the same open-file description
        // even with close-on-exec, so merely closing our File is not sufficient.
        // Explicit unlock ends this guard's critical section without affecting
        // other guards on independently opened descriptions.
        loop {
            match self.file.unlock() {
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                _ => break,
            }
        }
    }
}

pub(super) fn module_lock(
    root: &std::path::Path,
    uid: u32,
    exclusive: bool,
) -> Result<ModuleLock, &'static str> {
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
    Ok(ModuleLock { file: lock })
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
    let suffix: String = crate::module_bundle::encode_hex(&nonce);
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

    const PROBE_ROOT: &str = "STRATUM_TEST_INTERNAL_MODULE_LOCK_PROBE_ROOT";
    const PROBE_MODE: &str = "STRATUM_TEST_INTERNAL_MODULE_LOCK_PROBE_MODE";
    const PROBE_ALLOWED: &str = "STRATUM_TEST_INTERNAL_MODULE_LOCK_PROBE_ALLOWED";

    fn fixture_root() -> tempfile::TempDir {
        let root = tempfile::Builder::new()
            .prefix("stratum-module-lock-")
            .tempdir()
            .unwrap();
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
        root
    }

    // This entry is executed only as a controlled subprocess in the parent
    // tests. It independently opens the actual lock inode, rather than
    // inheriting the guarded descriptor.
    #[test]
    fn lock_probe_child() {
        let Some(root) = std::env::var_os(PROBE_ROOT) else {
            return;
        };
        let root = std::path::PathBuf::from(root);
        assert!(root
            .file_name()
            .and_then(|v| v.to_str())
            .unwrap()
            .starts_with("stratum-module-lock-"));
        let exclusive = std::env::var(PROBE_MODE).unwrap() == "exclusive";
        let allowed = std::env::var(PROBE_ALLOWED).unwrap() == "yes";
        let uid = private_root(&root).unwrap();
        let result = module_lock(&root, uid, exclusive);
        if allowed {
            assert!(result.is_ok());
        } else {
            assert_eq!(result.err(), Some("module installation busy"));
        }
    }

    fn independent_probe(root: &std::path::Path, exclusive: bool, allowed: bool) {
        let name = concat!(module_path!(), "::lock_probe_child")
            .split_once("::")
            .unwrap()
            .1;
        let result = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", name, "--nocapture"])
            .env(PROBE_ROOT, root)
            .env(PROBE_MODE, if exclusive { "exclusive" } else { "shared" })
            .env(PROBE_ALLOWED, if allowed { "yes" } else { "no" })
            .output()
            .unwrap();
        assert!(
            result.status.success() && String::from_utf8_lossy(&result.stdout).contains("1 passed"),
            "{:?}",
            result
        );
    }

    struct WaitingChild(std::process::Child);
    impl Drop for WaitingChild {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    // A child must never access module content under a parent's guard. This
    // controlled cat only blocks on its private stdin. Clear CLOEXEC *only in
    // the child* to hold the parent's open-file-description past parent drop.
    fn inherited_waiter(fd: std::os::fd::RawFd, lock_path: &std::path::Path) -> WaitingChild {
        use std::{
            io,
            os::unix::process::CommandExt,
            process::{Command, Stdio},
        };
        let mut command = Command::new("/usr/bin/cat");
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        // SAFETY: pre_exec touches only the inherited test descriptor with
        // async-signal-safe fcntl; no allocation or filesystem operation here.
        unsafe {
            command.pre_exec(move || {
                let flags = libc::fcntl(fd, libc::F_GETFD);
                if flags < 0 || libc::fcntl(fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut child = WaitingChild(command.spawn().unwrap());
        assert!(child.0.try_wait().unwrap().is_none());
        assert_eq!(
            fs::read_link(format!("/proc/{}/fd/{fd}", child.0.id())).unwrap(),
            lock_path
        );
        child
    }

    fn inherited_lock_drop(exclusive: bool) {
        use std::os::fd::AsRawFd;
        let dir = fixture_root();
        let root = dir.path();
        let uid = private_root(root).unwrap();
        let guard = module_lock(root, uid, exclusive).unwrap();
        let fd = guard.file.as_raw_fd();
        // Normal child execution is never supposed to inherit this fd.
        assert_ne!(
            unsafe { libc::fcntl(fd, libc::F_GETFD) } & libc::FD_CLOEXEC,
            0
        );
        let mut child = inherited_waiter(fd, &root.join(".install.lock"));
        independent_probe(root, true, false);
        independent_probe(root, false, !exclusive);
        drop(guard);
        assert!(child.0.try_wait().unwrap().is_none());
        independent_probe(root, true, true);
        assert!(child.0.try_wait().unwrap().is_none());
    }

    #[test]
    fn exclusive_lock_drop_releases_despite_inherited_description() {
        inherited_lock_drop(true);
    }

    #[test]
    fn shared_lock_drop_releases_despite_inherited_description() {
        inherited_lock_drop(false);
    }

    #[test]
    fn error_exit_releases_guard_even_with_inherited_description() {
        use std::os::fd::AsRawFd;
        let dir = fixture_root();
        let root = dir.path();
        let uid = private_root(root).unwrap();
        let mut child = None;
        let error = (|| -> Result<(), &'static str> {
            let guard = module_lock(root, uid, true)?;
            child = Some(inherited_waiter(
                guard.file.as_raw_fd(),
                &root.join(".install.lock"),
            ));
            independent_probe(root, true, false);
            Err("intentional fixture early error")
        })();
        assert_eq!(error, Err("intentional fixture early error"));
        assert!(child.as_mut().unwrap().0.try_wait().unwrap().is_none());
        independent_probe(root, true, true);
    }

    #[test]
    fn independent_shared_holders_and_failed_acquire_preserve_exclusion() {
        let dir = fixture_root();
        let root = dir.path();
        let uid = private_root(root).unwrap();
        let a = module_lock(root, uid, false).unwrap();
        let b = module_lock(root, uid, false).unwrap();
        independent_probe(root, false, true);
        independent_probe(root, true, false);
        assert!(module_lock(root, uid, true).is_err());
        drop(a);
        independent_probe(root, true, false);
        independent_probe(root, false, true);
        drop(b);
        independent_probe(root, true, true);
    }

    #[test]
    fn verified_module_guard_move_keeps_execution_exclusion() {
        use crate::module_bundle::{self, Release, SignedRelease};
        use ring::signature::{Ed25519KeyPair, KeyPair};
        let dir = fixture_root();
        let root = dir.path();
        let key = Ed25519KeyPair::from_seed_unchecked(&[71; 32]).unwrap();
        let public: [u8; 32] = key.public_key().as_ref().try_into().unwrap();
        let artifact = b"print('only a fixture; never executed')\n";
        let release = Release {
            id: "probe".into(),
            version: "1.0.0".into(),
            protocol: 1,
            schema: "ping".into(),
            platform: "linux-x86_64-python3".into(),
            publisher: "lab".into(),
            author: "Lab".into(),
            license: "Apache-2.0".into(),
            permissions: vec![],
            size: artifact.len() as u64,
            sha256: module_bundle::encode_hex(
                ring::digest::digest(&ring::digest::SHA256, artifact).as_ref(),
            ),
        };
        let signature =
            module_bundle::encode_hex(key.sign(&module_bundle::signing_bytes(&release)).as_ref());
        let signed = SignedRelease { release, signature };
        module_bundle::install_bundle(root, &signed, "lab", &public, artifact).unwrap();
        let verified =
            module_bundle::verify_installed_release(root, "probe", "ping", "lab", &public).unwrap();
        independent_probe(root, true, false);
        independent_probe(root, false, true);
        // Runtime extracts path+kind+guard into TrustedExecutable. Moving the
        // guard must not unlock when the other verified fields are dropped.
        let carried = verified._lock;
        assert_eq!(fs::read(verified.path).unwrap(), artifact);
        independent_probe(root, true, false);
        let mut child = inherited_waiter(
            std::os::fd::AsRawFd::as_raw_fd(&carried.file),
            &root.join(".install.lock"),
        );
        drop(carried);
        assert!(child.0.try_wait().unwrap().is_none());
        independent_probe(root, true, true);
    }

    #[test]
    fn module_lock_inode_security_is_unchanged() {
        let dir = fixture_root();
        let root = dir.path();
        let uid = private_root(root).unwrap();
        let path = root.join(".install.lock");
        let original = root.join("other");
        write_private(&original, b"fixture", 0o600).unwrap();
        symlink(&original, &path).unwrap();
        assert!(module_lock(root, uid, true).is_err());
        fs::remove_file(&path).unwrap();
        fs::hard_link(&original, &path).unwrap();
        assert!(module_lock(root, uid, true).is_err());
        fs::remove_file(&path).unwrap();
        write_private(&path, b"", 0o600).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(module_lock(root, uid, true).is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(module_lock(root, uid.wrapping_add(1), true).is_err());
        let inode = fs::metadata(&path).unwrap().ino();
        drop(module_lock(root, uid, true).unwrap());
        let next = module_lock(root, uid, true).unwrap();
        assert_eq!(fs::metadata(&path).unwrap().ino(), inode);
        drop(next);
        assert_eq!(fs::read(&original).unwrap(), b"fixture");
    }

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
