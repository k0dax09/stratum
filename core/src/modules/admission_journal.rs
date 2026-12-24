//! Optional bounded durable administrative import-error history. Success
//! receipts remain authoritative and atomic with their catalog release.
use crate::module_bundle::{self, Release};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, Metadata, OpenOptions},
    io::{Read, Write},
    os::fd::AsRawFd,
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::Mutex,
};

const MAX_ITEMS: usize = 128;
const MAX_BYTES: usize = 64 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ErrorKind {
    Rejected,
    Conflict,
    Unavailable,
    Uncertain,
    Internal,
}
impl ErrorKind {
    fn http_status(self) -> u16 {
        match self {
            Self::Rejected => 400,
            Self::Conflict => 409,
            Self::Unavailable | Self::Uncertain => 503,
            Self::Internal => 500,
        }
    }
}

/// Claims are syntax-checked, never endorsed as verified release metadata.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ClaimedRelease {
    id: Option<String>,
    version: Option<String>,
    sha256: Option<String>,
}
fn valid_id(id: &str) -> bool {
    module_bundle::valid_id(id) && !matches!(id, "os-release" | "os_release")
}
fn valid_digest(sha: &str) -> bool {
    module_bundle::decode_hex::<32>(sha).is_some_and(|bytes| bytes != [0; 32])
}
impl ClaimedRelease {
    pub(crate) fn from_release(release: &Release) -> Self {
        Self {
            id: valid_id(&release.id).then(|| release.id.clone()),
            version: module_bundle::valid_version(&release.version)
                .then(|| release.version.clone()),
            sha256: valid_digest(&release.sha256).then(|| release.sha256.clone()),
        }
    }
    fn valid(&self) -> bool {
        self.id.as_deref().is_none_or(valid_id)
            && self
                .version
                .as_deref()
                .is_none_or(module_bundle::valid_version)
            && self.sha256.as_deref().is_none_or(valid_digest)
    }
}

#[derive(Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AdmissionErrorEvent {
    sequence: u64,
    received_at: u64,
    kind: ErrorKind,
    http_status: u16,
    claimed: ClaimedRelease,
}

#[derive(Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AdmissionErrorHistory {
    schema: u8,
    sequence: u64,
    dropped: u64,
    items: Vec<AdmissionErrorEvent>,
}
impl AdmissionErrorHistory {
    fn empty() -> Self {
        Self {
            schema: 1,
            sequence: 0,
            dropped: 0,
            items: Vec::new(),
        }
    }
    fn valid(&self) -> bool {
        self.schema == 1
            && self.items.len() <= MAX_ITEMS
            && self.dropped.checked_add(self.items.len() as u64) == Some(self.sequence)
            && self.items.iter().enumerate().all(|(index, item)| {
                self.dropped.checked_add(index as u64 + 1) == Some(item.sequence)
                    && item.received_at > 0
                    && item.http_status == item.kind.http_status()
                    && item.claimed.valid()
            })
    }
    fn append(
        &mut self,
        kind: ErrorKind,
        claimed: ClaimedRelease,
        received_at: u64,
    ) -> Result<(), &'static str> {
        if !claimed.valid() || received_at == 0 {
            return Err("invalid admission error event");
        }
        let sequence = self
            .sequence
            .checked_add(1)
            .ok_or("admission error sequence exhausted")?;
        if self.items.len() == MAX_ITEMS {
            self.items.remove(0);
            self.dropped = self
                .dropped
                .checked_add(1)
                .ok_or("admission error retention exhausted")?;
        }
        self.sequence = sequence;
        self.items.push(AdmissionErrorEvent {
            sequence,
            received_at,
            kind,
            http_status: kind.http_status(),
            claimed,
        });
        Ok(())
    }
}

pub(crate) struct AdmissionJournal {
    path: PathBuf,
    gate: Mutex<()>,
}

fn uid() -> u32 {
    // SAFETY: geteuid takes no arguments and has no memory effects.
    unsafe { libc::geteuid() }
}
fn private_directory(meta: &Metadata) -> bool {
    meta.is_dir() && meta.uid() == uid() && meta.permissions().mode() & 0o777 == 0o700
}
fn private_file(meta: &Metadata) -> bool {
    meta.is_file()
        && meta.uid() == uid()
        && meta.permissions().mode() & 0o777 == 0o600
        && meta.nlink() == 1
}
fn same_inode(first: &Metadata, second: &Metadata) -> bool {
    first.dev() == second.dev() && first.ino() == second.ino()
}

struct Temporary(PathBuf);
impl Drop for Temporary {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

impl AdmissionJournal {
    fn new(path: &Path) -> Result<Self, &'static str> {
        let parent = path
            .parent()
            .ok_or("admission error journal requires a private directory")?;
        if !path.is_absolute()
            || path.file_name().is_none()
            || parent == Path::new("/")
            || parent
                .canonicalize()
                .map_err(|_| "admission error directory unavailable")?
                != parent
            || !private_directory(
                &fs::symlink_metadata(parent)
                    .map_err(|_| "admission error directory unavailable")?,
            )
        {
            return Err("admission error journal needs a canonical mode 0700 directory owned by the service user");
        }
        Ok(Self {
            path: path.into(),
            gate: Mutex::new(()),
        })
    }

    /// Explicit local creation; a missing journal never silently resets on restart.
    pub(crate) fn initialize(path: &Path) -> Result<AdmissionErrorHistory, &'static str> {
        let journal = Self::new(path)?;
        journal.with_lock(true, |dir| {
            match fs::symlink_metadata(&journal.path) {
                Ok(_) => return Err("admission error journal already exists"),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => return Err("cannot inspect admission error journal"),
            }
            let document = AdmissionErrorHistory::empty();
            journal.write_document(&document, dir, true)?;
            Ok(document)
        })
    }

    pub(crate) fn open(path: &Path) -> Result<Self, &'static str> {
        let journal = Self::new(path)?;
        journal.history()?;
        Ok(journal)
    }

    fn with_lock<T>(
        &self,
        exclusive: bool,
        f: impl FnOnce(&File) -> Result<T, &'static str>,
    ) -> Result<T, &'static str> {
        let _gate = self
            .gate
            .lock()
            .map_err(|_| "admission error journal lock poisoned")?;
        let parent = self
            .path
            .parent()
            .ok_or("missing admission error directory")?;
        if parent
            .canonicalize()
            .map_err(|_| "admission error directory unavailable")?
            != parent
        {
            return Err("admission error directory changed");
        }
        let initial =
            fs::symlink_metadata(parent).map_err(|_| "admission error directory unavailable")?;
        let dir = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(parent)
            .map_err(|_| "cannot open admission error directory")?;
        let opened = dir
            .metadata()
            .map_err(|_| "admission error directory unavailable")?;
        if !private_directory(&initial)
            || !private_directory(&opened)
            || !same_inode(&initial, &opened)
        {
            return Err("unsafe admission error directory");
        }
        let flag = if exclusive {
            libc::LOCK_EX
        } else {
            libc::LOCK_SH
        };
        // A cooperating process (or a short-lived inherited descriptor during
        // fork/exec) can transiently hold the lock. Retry for a bounded period,
        // never indefinitely blocking an administrative request.
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(250);
        loop {
            // SAFETY: valid directory descriptor, lock releases when dir drops.
            if unsafe { libc::flock(dir.as_raw_fd(), flag | libc::LOCK_NB) } == 0 {
                break;
            }
            let error = std::io::Error::last_os_error();
            if !matches!(
                error.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
            ) {
                return Err("admission error journal lock unavailable");
            }
            if std::time::Instant::now() >= deadline {
                return Err("admission error journal busy");
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        f(&dir)
    }

    fn read_document(&self) -> Result<AdmissionErrorHistory, &'static str> {
        let first = fs::symlink_metadata(&self.path)
            .map_err(|_| "admission error journal missing; initialize explicitly")?;
        if !private_file(&first) || first.len() > MAX_BYTES as u64 {
            return Err("unsafe or oversized admission error journal");
        }
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&self.path)
            .map_err(|_| "admission error journal unavailable")?;
        let opened = file
            .metadata()
            .map_err(|_| "admission error journal unavailable")?;
        if !private_file(&opened) || !same_inode(&first, &opened) {
            return Err("admission error journal changed while opening");
        }
        let mut bytes = Vec::new();
        file.take((MAX_BYTES + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(|_| "cannot read admission error journal")?;
        if bytes.len() > MAX_BYTES {
            return Err("oversized admission error journal");
        }
        let document: AdmissionErrorHistory =
            serde_json::from_slice(&bytes).map_err(|_| "invalid admission error journal")?;
        if !document.valid() {
            return Err("invalid admission error journal history");
        }
        Ok(document)
    }

    fn write_document(
        &self,
        document: &AdmissionErrorHistory,
        dir: &File,
        create: bool,
    ) -> Result<(), &'static str> {
        if !document.valid() {
            return Err("invalid admission error journal history");
        }
        let bytes =
            serde_json::to_vec(document).map_err(|_| "cannot serialize admission error journal")?;
        if bytes.len() > MAX_BYTES {
            return Err("oversized admission error journal");
        }
        let parent = self
            .path
            .parent()
            .ok_or("missing admission error directory")?;
        let rng = SystemRandom::new();
        let mut staged = None;
        for _ in 0..4 {
            let mut nonce = [0u8; 16];
            rng.fill(&mut nonce)
                .map_err(|_| "cannot allocate admission error staging name")?;
            let hex: String = nonce.iter().map(|byte| format!("{byte:02x}")).collect();
            let path = parent.join(format!(".stratum-admission-errors-{hex}"));
            match OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(&path)
            {
                Ok(file) => {
                    staged = Some((Temporary(path), file));
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(_) => return Err("cannot create admission error journal staging file"),
            }
        }
        let (temp, mut file) = staged.ok_or("cannot allocate admission error staging file")?;
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|_| "cannot protect admission error staging file")?;
        file.write_all(&bytes)
            .and_then(|_| file.sync_all())
            .map_err(|_| "cannot sync admission error journal")?;
        drop(file);
        if create {
            // A hard link is atomic no-replace within this private filesystem.
            fs::hard_link(&temp.0, &self.path)
                .map_err(|_| "cannot initialize admission error journal without overwriting")?;
            fs::remove_file(&temp.0)
                .map_err(|_| "admission error journal initialization uncertain")?;
        } else {
            fs::rename(&temp.0, &self.path)
                .map_err(|_| "cannot publish admission error journal")?;
        }
        dir.sync_all()
            .map_err(|_| "admission error journal durability uncertain")
    }

    pub(crate) fn history(&self) -> Result<AdmissionErrorHistory, &'static str> {
        self.with_lock(false, |_| self.read_document())
    }
    pub(crate) fn record(
        &self,
        kind: ErrorKind,
        claimed: ClaimedRelease,
    ) -> Result<(), &'static str> {
        let at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| "invalid admission error server clock")?
            .as_secs();
        self.with_lock(true, |dir| {
            let mut document = self.read_document()?;
            document.append(kind, claimed, at)?;
            self.write_document(&document, dir, false)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn release() -> Release {
        Release {
            id: "probe".into(),
            version: "1.0.0".into(),
            protocol: 1,
            schema: "ping".into(),
            platform: "linux-x86_64-static".into(),
            publisher: "secret-publisher".into(),
            author: "private author".into(),
            license: "Apache-2.0".into(),
            permissions: vec![],
            size: 128,
            sha256: "ab".repeat(32),
        }
    }

    #[test]
    fn bounded_history_persists_and_never_recreates_missing_file() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().canonicalize().unwrap().join("errors.json");
        fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o755)).unwrap();
        assert!(AdmissionJournal::initialize(&path).is_err());
        fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o700)).unwrap();
        assert!(AdmissionJournal::open(&path).is_err());
        assert_eq!(
            AdmissionJournal::initialize(&path).unwrap(),
            AdmissionErrorHistory::empty()
        );
        assert!(AdmissionJournal::initialize(&path).is_err());
        let journal = AdmissionJournal::open(&path).unwrap();
        let mut invalid = release();
        invalid.id = "../private".into();
        invalid.version = "bad/path".into();
        invalid.sha256 = "0".repeat(64);
        assert_eq!(
            ClaimedRelease::from_release(&invalid),
            ClaimedRelease {
                id: None,
                version: None,
                sha256: None
            }
        );
        for _ in 0..MAX_ITEMS + 2 {
            journal
                .record(
                    ErrorKind::Rejected,
                    ClaimedRelease::from_release(&release()),
                )
                .unwrap();
        }
        let history = journal.history().unwrap();
        assert_eq!(history.sequence, 130);
        assert_eq!(history.dropped, 2);
        assert_eq!(history.items.len(), MAX_ITEMS);
        assert_eq!(history.items[0].sequence, 3);
        assert_eq!(
            history,
            AdmissionJournal::open(&path).unwrap().history().unwrap()
        );
        let raw = fs::read_to_string(&path).unwrap();
        assert!(!raw.contains("secret-publisher") && !raw.contains("private author"));
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        fs::remove_file(&path).unwrap();
        assert!(journal.history().is_err());
        assert!(journal
            .record(
                ErrorKind::Rejected,
                ClaimedRelease::from_release(&release())
            )
            .is_err());
        assert!(AdmissionJournal::open(&path).is_err());
        assert!(!path.exists());
    }

    #[test]
    fn concurrent_writers_keep_contiguous_history_and_distinct_failure_kinds() {
        let temp = tempfile::tempdir().unwrap();
        fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let path = temp.path().canonicalize().unwrap().join("errors.json");
        AdmissionJournal::initialize(&path).unwrap();
        let journal = std::sync::Arc::new(AdmissionJournal::open(&path).unwrap());
        let mut workers = Vec::new();
        for kind in [
            ErrorKind::Rejected,
            ErrorKind::Conflict,
            ErrorKind::Unavailable,
            ErrorKind::Uncertain,
            ErrorKind::Internal,
        ] {
            let journal = journal.clone();
            workers.push(std::thread::spawn(move || {
                for _ in 0..3 {
                    journal
                        .record(kind, ClaimedRelease::from_release(&release()))
                        .unwrap();
                }
            }));
        }
        for worker in workers {
            worker.join().unwrap();
        }
        let history = journal.history().unwrap();
        assert!(history.valid());
        assert_eq!(history.sequence, 15);
        for (kind, status) in [
            (ErrorKind::Rejected, 400),
            (ErrorKind::Conflict, 409),
            (ErrorKind::Unavailable, 503),
            (ErrorKind::Uncertain, 503),
            (ErrorKind::Internal, 500),
        ] {
            assert_eq!(
                history
                    .items
                    .iter()
                    .filter(|event| event.kind == kind && event.http_status == status)
                    .count(),
                3
            );
        }
    }

    #[test]
    fn short_external_lock_contention_can_finish_without_losing_the_event() {
        let temp = tempfile::tempdir().unwrap();
        fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let path = temp.path().canonicalize().unwrap().join("errors.json");
        AdmissionJournal::initialize(&path).unwrap();
        let journal = AdmissionJournal::open(&path).unwrap();
        let dir = File::open(temp.path()).unwrap();
        assert_eq!(
            unsafe { libc::flock(dir.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
            0
        );
        let releaser = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(50));
            drop(dir);
        });
        let result = journal.record(
            ErrorKind::Conflict,
            ClaimedRelease::from_release(&release()),
        );
        releaser.join().unwrap();
        result.unwrap();
        assert_eq!(journal.history().unwrap().sequence, 1);
    }

    #[test]
    fn unsafe_corrupt_and_busy_journal_fails_without_overwriting() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().canonicalize().unwrap().join("errors.json");
        fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o755)).unwrap();
        assert!(AdmissionJournal::initialize(&path).is_err());
        fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let other = tmp.path().join("other.json");
        fs::write(&other, b"fixture").unwrap();
        symlink(&other, &path).unwrap();
        assert!(AdmissionJournal::initialize(&path).is_err());
        assert!(AdmissionJournal::open(&path).is_err());
        assert_eq!(fs::read(&other).unwrap(), b"fixture");
        fs::remove_file(&path).unwrap();
        AdmissionJournal::initialize(&path).unwrap();
        let journal = AdmissionJournal::open(&path).unwrap();
        let dir = File::open(tmp.path()).unwrap();
        assert_eq!(
            unsafe { libc::flock(dir.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
            0
        );
        assert!(journal
            .record(
                ErrorKind::Conflict,
                ClaimedRelease::from_release(&release())
            )
            .is_err());
        drop(dir);
        assert_eq!(journal.history().unwrap(), AdmissionErrorHistory::empty());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(journal.history().is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(&path, b"{}\n").unwrap();
        assert!(AdmissionJournal::open(&path).is_err());
        assert!(journal
            .record(
                ErrorKind::Uncertain,
                ClaimedRelease::from_release(&release())
            )
            .is_err());
        assert_eq!(fs::read(&path).unwrap(), b"{}\n");
    }
}
