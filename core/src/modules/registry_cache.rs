//! Private, explicitly initialized durable last-good signed index.
//! The parent directory lock is held for the service lifetime, preventing
//! competing cooperating registries from rolling the same cache backwards.
use super::registry_index::{VerifiedIndex, MAX_INDEX};
use ring::rand::{SecureRandom, SystemRandom};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::fd::AsRawFd,
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::Mutex,
};

const EMPTY: &[u8] = b"null";

pub(crate) struct Cache {
    directory: File,
    path: PathBuf,
    expected: Mutex<Option<FileStamp>>,
}
impl Drop for Cache {
    fn drop(&mut self) {
        // Release the service-owned lock explicitly. A concurrent fork may
        // briefly retain the open-file description until exec closes its fd.
        // SAFETY: the directory descriptor is still valid in this destructor.
        unsafe { libc::flock(self.directory.as_raw_fd(), libc::LOCK_UN) };
    }
}
fn uid() -> u32 {
    // SAFETY: geteuid takes no arguments.
    unsafe { libc::geteuid() }
}
fn private_dir(meta: &fs::Metadata) -> bool {
    meta.is_dir() && meta.uid() == uid() && meta.permissions().mode() & 0o777 == 0o700
}
fn private_file(meta: &fs::Metadata) -> bool {
    meta.is_file()
        && meta.uid() == uid()
        && meta.permissions().mode() & 0o777 == 0o600
        && meta.nlink() == 1
}
/// Identity of the exact cache observed under the cooperating directory lock.
/// An out-of-band same-user replacement is a conflict, not a new baseline.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FileStamp {
    dev: u64,
    ino: u64,
    len: u64,
    mtime: (i64, i64),
    ctime: (i64, i64),
    mode: u32,
    uid: u32,
    gid: u32,
    links: u64,
}
impl FileStamp {
    fn of(meta: &fs::Metadata) -> Self {
        Self {
            dev: meta.dev(),
            ino: meta.ino(),
            len: meta.len(),
            mtime: (meta.mtime(), meta.mtime_nsec()),
            ctime: (meta.ctime(), meta.ctime_nsec()),
            mode: meta.mode(),
            uid: meta.uid(),
            gid: meta.gid(),
            links: meta.nlink(),
        }
    }
}
struct Stage(PathBuf);
impl Drop for Stage {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}
impl Cache {
    fn lock(path: &Path) -> Result<Self, &'static str> {
        let parent = path
            .parent()
            .ok_or("registry cache needs a private directory")?;
        if !path.is_absolute()
            || path.file_name().is_none()
            || parent == Path::new("/")
            || parent
                .canonicalize()
                .map_err(|_| "registry cache directory unavailable")?
                != parent
        {
            return Err("registry cache needs an absolute canonical private directory");
        }
        let initial =
            fs::symlink_metadata(parent).map_err(|_| "registry cache directory unavailable")?;
        let directory = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(parent)
            .map_err(|_| "cannot open registry cache directory")?;
        let opened = directory
            .metadata()
            .map_err(|_| "registry cache directory unavailable")?;
        if !private_dir(&initial)
            || !private_dir(&opened)
            || initial.ino() != opened.ino()
            || initial.dev() != opened.dev()
        {
            return Err("registry cache requires mode 0700 directory owned by service user");
        }
        // SAFETY: directory descriptor remains alive for Cache lifetime.
        if unsafe { libc::flock(directory.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err("registry cache directory in use");
        }
        Ok(Self {
            directory,
            path: path.into(),
            expected: Mutex::new(None),
        })
    }

    fn pinned_path(&self) -> Result<PathBuf, &'static str> {
        // Linux /proc/self/fd resolves to the already-opened directory, not
        // a mutable ancestor pathname. Check the configured path also still
        // names that same private directory; never publish into a replacement.
        let parent = self
            .path
            .parent()
            .ok_or("registry cache directory missing")?;
        let configured =
            fs::symlink_metadata(parent).map_err(|_| "registry cache directory disappeared")?;
        let opened = self
            .directory
            .metadata()
            .map_err(|_| "registry cache directory unavailable")?;
        if !private_dir(&configured)
            || !private_dir(&opened)
            || configured.ino() != opened.ino()
            || configured.dev() != opened.dev()
            || parent
                .canonicalize()
                .map_err(|_| "registry cache directory unavailable")?
                != parent
        {
            return Err("registry cache directory changed");
        }
        Ok(
            PathBuf::from(format!("/proc/self/fd/{}", self.directory.as_raw_fd()))
                .join(self.path.file_name().ok_or("invalid registry cache path")?),
        )
    }

    pub(crate) fn initialize(path: &Path) -> Result<(), &'static str> {
        let cache = Self::lock(path)?;
        cache.write(EMPTY, None).map(|_| ())
    }
    pub(crate) fn open(
        path: &Path,
        id: &str,
        key: &[u8; 32],
    ) -> Result<(Self, Option<VerifiedIndex>), &'static str> {
        let cache = Self::lock(path)?;
        let (index, stamp) = cache.read(id, key)?;
        *cache
            .expected
            .lock()
            .map_err(|_| "registry cache lock poisoned")? = Some(stamp);
        Ok((cache, index))
    }
    fn read(
        &self,
        id: &str,
        key: &[u8; 32],
    ) -> Result<(Option<VerifiedIndex>, FileStamp), &'static str> {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(self.pinned_path()?)
            .map_err(|_| "registry cache missing or unsafe; initialize explicitly")?;
        let meta = file.metadata().map_err(|_| "registry cache unavailable")?;
        if !private_file(&meta) || meta.len() > MAX_INDEX as u64 {
            return Err("unsafe registry cache file");
        }
        let stamp = FileStamp::of(&meta);
        let mut bytes = Vec::new();
        (&file)
            .take((MAX_INDEX + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(|_| "cannot read registry cache")?;
        if FileStamp::of(&file.metadata().map_err(|_| "registry cache unavailable")?) != stamp
            || self.current_stamp()? != stamp
            || bytes.len() as u64 != stamp.len
        {
            return Err("registry cache changed while reading");
        }
        let index = if bytes == EMPTY {
            None
        } else {
            Some(VerifiedIndex::verify(&bytes, id, key)?)
        };
        Ok((index, stamp))
    }
    fn current_stamp(&self) -> Result<FileStamp, &'static str> {
        let meta =
            fs::symlink_metadata(self.pinned_path()?).map_err(|_| "registry cache disappeared")?;
        if !private_file(&meta) {
            return Err("unsafe registry cache file");
        }
        Ok(FileStamp::of(&meta))
    }
    pub(crate) fn publish(&self, bytes: &[u8]) -> Result<(), &'static str> {
        if bytes.is_empty() || bytes.len() > MAX_INDEX || bytes == EMPTY {
            return Err("invalid registry cache publication size");
        }
        let mut guard = self
            .expected
            .lock()
            .map_err(|_| "registry cache lock poisoned")?;
        let expected = guard.ok_or("registry cache is not opened")?;
        if self.current_stamp()? != expected {
            return Err("registry cache changed since last verified publication");
        }
        let published = self.write(bytes, Some(expected))?;
        *guard = Some(published);
        Ok(())
    }
    fn write(&self, bytes: &[u8], expected: Option<FileStamp>) -> Result<FileStamp, &'static str> {
        let mut nonce = [0u8; 16];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| "cannot allocate registry cache staging file")?;
        let nonce: String = nonce.iter().map(|b| format!("{b:02x}")).collect();
        let target = self.pinned_path()?;
        let parent = target.parent().ok_or("registry cache directory missing")?;
        let stage = parent.join(format!(".stratum-registry-{nonce}"));
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&stage)
            .map_err(|_| "cannot create registry cache staging file")?;
        let stage = Stage(stage);
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|_| "cannot protect registry cache")?;
        file.write_all(bytes)
            .and_then(|_| file.sync_all())
            .map_err(|_| "cannot sync registry cache")?;
        let staged = FileStamp::of(&file.metadata().map_err(|_| "cannot inspect staging file")?);
        if expected.is_none() {
            fs::hard_link(&stage.0, &target)
                .map_err(|_| "cannot initialize registry cache without overwrite")?;
            fs::remove_file(&stage.0).map_err(|_| "registry cache initialization uncertain")?;
        } else {
            // Recheck immediately before replacement, under the same directory lock.
            if Some(self.current_stamp()?) != expected {
                return Err("registry cache changed before publication");
            }
            fs::rename(&stage.0, &target).map_err(|_| "cannot publish registry cache")?;
        }
        self.directory
            .sync_all()
            .map_err(|_| "registry cache durability uncertain")?;
        let published = FileStamp::of(
            &file
                .metadata()
                .map_err(|_| "cannot inspect published cache")?,
        );
        // Renaming (and the initialize link+unlink) may change ctime but must
        // preserve the exact staged inode, bytes and private mode.
        if (FileStamp {
            ctime: published.ctime,
            ..staged
        }) != published
            || self.current_stamp()? != published
        {
            return Err("registry cache publication identity uncertain");
        }
        Ok(published)
    }
}

#[cfg(test)]
mod tests {
    use super::super::registry_index::tests as fixture;
    use super::*;
    #[test]
    fn replaced_directory_and_linked_cache_are_rejected() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("cache");
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let path = dir.join("registry.json");
        Cache::initialize(&path).unwrap();
        let signer = fixture::signer();
        let key = fixture::key(&signer);
        let (cache, _) = Cache::open(&path, "test", &key).unwrap();
        let moved = root.path().join("moved");
        fs::rename(&dir, &moved).unwrap();
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(&path, EMPTY).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let bytes = fixture::sign(&fixture::payload(3, 1, 2), &signer);
        assert!(cache.publish(&bytes).is_err());
        assert_eq!(fs::read(&path).unwrap(), EMPTY);
        fs::hard_link(&path, dir.join("another")).unwrap();
        assert!(Cache::open(&path, "test", &key).is_err());
    }
    #[test]
    fn dropped_cache_releases_lock_even_if_descriptor_is_still_inherited() {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let path = dir.path().join("registry.json");
        Cache::initialize(&path).unwrap();
        let signer = fixture::signer();
        let key = fixture::key(&signer);
        let (cache, _) = Cache::open(&path, "test", &key).unwrap();
        // A concurrent fork can retain the same open-file description until
        // its exec closes the inherited descriptor. Model that deterministically.
        let inherited = cache.directory.try_clone().unwrap();
        assert!(Cache::open(&path, "test", &key).is_err());
        drop(cache);
        let (next, _) = Cache::open(&path, "test", &key).unwrap();
        drop(inherited);
        assert!(Cache::open(&path, "test", &key).is_err());
        drop(next);
        assert!(Cache::open(&path, "test", &key).is_ok());
    }
    #[test]
    fn recovery_registry_never_overwrites_replaced_high_water() {
        for replace_inode in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
            let path = dir.path().join("registry.json");
            Cache::initialize(&path).unwrap();
            let signer = fixture::signer();
            let key = fixture::key(&signer);
            let (cache, _) = Cache::open(&path, "test", &key).unwrap();
            cache
                .publish(&fixture::sign(&fixture::payload(4, 1, 2), &signer))
                .unwrap();
            let newer = fixture::sign(&fixture::payload(9, 1, 2), &signer);
            if replace_inode {
                let replacement = dir.path().join("new.json");
                fs::write(&replacement, &newer).unwrap();
                fs::set_permissions(&replacement, fs::Permissions::from_mode(0o600)).unwrap();
                fs::rename(replacement, &path).unwrap();
            } else {
                fs::write(&path, &newer).unwrap();
            }
            let offered = fixture::sign(&fixture::payload(5, 1, 2), &signer);
            assert!(
                cache.publish(&offered).is_err(),
                "a stale in-memory index may not overwrite externally replaced durable state"
            );
            assert_eq!(fs::read(&path).unwrap(), newer);
            drop(cache);
            let (_cache, index) = Cache::open(&path, "test", &key).unwrap();
            assert_eq!(index.unwrap().sequence(), 9);
        }
    }

    #[test]
    fn restart_keeps_verified_high_water_and_never_reinitializes() {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let path = dir.path().join("registry.json");
        let signer = fixture::signer();
        let key = fixture::key(&signer);
        assert!(Cache::open(&path, "test", &key).is_err());
        Cache::initialize(&path).unwrap();
        assert!(Cache::initialize(&path).is_err());
        let (cache, index) = Cache::open(&path, "test", &key).unwrap();
        assert!(index.is_none());
        assert!(Cache::open(&path, "test", &key).is_err());
        let bytes = fixture::sign(&fixture::payload(9, 1, 2), &signer);
        cache.publish(&bytes).unwrap();
        drop(cache);
        let (cache, index) = Cache::open(&path, "test", &key).unwrap();
        let index = index.unwrap();
        assert_eq!(index.sequence(), 9);
        assert!(!index.fresh(3));
        drop(cache);
        assert!(Cache::open(&path, "test", &[3; 32]).is_err());
        assert!(Cache::initialize(&path).is_err());
        fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink("missing", &path).unwrap();
        assert!(Cache::open(&path, "test", &key).is_err());
    }
}
