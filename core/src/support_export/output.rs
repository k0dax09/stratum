//! Exclusive publication of a small redacted report in a private directory.
use super::Result;
use ring::rand::{SecureRandom, SystemRandom};
use std::{
    ffi::CString,
    fs::{self, File, OpenOptions, Permissions},
    io::Write,
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{
            ffi::OsStrExt,
            fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
        },
    },
    path::{Component, Path},
};

pub(super) struct Destination {
    directory: File,
    name: CString,
}

impl Destination {
    pub(super) fn open(path: &Path) -> Result<Self> {
        // SAFETY: getuid/geteuid have no arguments or memory effects.
        let uid = unsafe { libc::getuid() };
        if uid == 0 || unsafe { libc::geteuid() } != uid {
            return Err("support export must run unprivileged");
        }
        if !path.is_absolute()
            || path.components().any(|v| matches!(v, Component::ParentDir))
            || path.extension().and_then(|v| v.to_str()) != Some("json")
        {
            return Err("support output requires absolute new JSON path");
        }
        let parent = path.parent().ok_or("invalid support output path")?;
        let name = CString::new(
            path.file_name()
                .ok_or("invalid support output path")?
                .as_bytes(),
        )
        .map_err(|_| "invalid support output path")?;
        if parent
            .canonicalize()
            .map_err(|_| "unsafe support output parent")?
            != parent
        {
            return Err("unsafe support output parent");
        }
        for ancestor in parent.ancestors() {
            let info =
                fs::symlink_metadata(ancestor).map_err(|_| "unsafe support output parent")?;
            if !info.is_dir() || (info.uid() != uid && info.uid() != 0) || info.mode() & 0o022 != 0
            {
                return Err("unsafe support output parent");
            }
        }
        let initial = fs::symlink_metadata(parent).map_err(|_| "unsafe support output parent")?;
        let directory = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(parent)
            .map_err(|_| "unsafe support output parent")?;
        let opened = directory
            .metadata()
            .map_err(|_| "unsafe support output parent")?;
        if opened.uid() != uid
            || opened.mode() & 0o7777 != 0o700
            || opened.ino() != initial.ino()
            || opened.dev() != initial.dev()
        {
            return Err("unsafe support output parent");
        }
        // SAFETY: descriptor and NUL-terminated basename valid, no symlink following.
        let mut info = std::mem::MaybeUninit::<libc::stat>::uninit();
        let rc = unsafe {
            libc::fstatat(
                directory.as_raw_fd(),
                name.as_ptr(),
                info.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if rc == 0 {
            return Err("support output already exists");
        }
        if std::io::Error::last_os_error().kind() != std::io::ErrorKind::NotFound {
            return Err("unsafe support output path");
        }
        Ok(Self { directory, name })
    }
    pub(super) fn publish(&self, bytes: &[u8]) -> Result<()> {
        if bytes.is_empty() || bytes.len() > 16 * 1024 {
            return Err("support report exceeds output bound");
        }
        let mut random = [0u8; 16];
        SystemRandom::new()
            .fill(&mut random)
            .map_err(|_| "support staging random failed")?;
        let nonce: String = random.iter().map(|b| format!("{b:02x}")).collect();
        let temp = CString::new(format!(".support-{nonce}"))
            .map_err(|_| "invalid support staging name")?;
        let directory = self.directory.as_raw_fd();
        // SAFETY: valid pinned directory, basename and flags; descriptor owned on success.
        let fd = unsafe {
            libc::openat(
                directory,
                temp.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600,
            )
        };
        if fd < 0 {
            return Err("could not create exclusive support staging file");
        }
        let mut file = unsafe { File::from_raw_fd(fd) };
        let result = (|| {
            file.set_permissions(Permissions::from_mode(0o600))
                .map_err(|_| "support staging permission failed")?;
            file.write_all(bytes)
                .and_then(|()| file.sync_all())
                .map_err(|_| "support staging write failed")?;
            // SAFETY: both names are single components in same pinned directory.
            // linkat atomically refuses any existing destination (including symlink).
            if unsafe { libc::linkat(directory, temp.as_ptr(), directory, self.name.as_ptr(), 0) }
                != 0
            {
                return Err("exclusive support publication refused");
            }
            Ok(())
        })();
        // SAFETY: temporary file name was created exclusively in the directory.
        let cleanup = unsafe { libc::unlinkat(directory, temp.as_ptr(), 0) };
        result?;
        if cleanup != 0 {
            return Err("support publication cleanup uncertain");
        }
        self.directory
            .sync_all()
            .map_err(|_| "support publication durability uncertain")?;
        Ok(())
    }
}
