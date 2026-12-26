//! Bounded reads of administrator-provisioned runtime metadata and trust files.
//! Callers independently enforce the protected ancestor/directory policy.
use std::{
    fs::{Metadata, OpenOptions},
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};

fn safe(meta: &Metadata, owner: u32, limit: usize) -> bool {
    meta.is_file() && meta.uid() == owner && meta.mode() & 0o022 == 0 && meta.len() <= limit as u64
}

fn same_version(first: &Metadata, second: &Metadata) -> bool {
    first.dev() == second.dev()
        && first.ino() == second.ino()
        && first.len() == second.len()
        && first.mode() == second.mode()
        && first.uid() == second.uid()
        && first.gid() == second.gid()
        && first.mtime() == second.mtime()
        && first.mtime_nsec() == second.mtime_nsec()
        && first.ctime() == second.ctime()
        && first.ctime_nsec() == second.ctime_nsec()
}

pub(super) fn read_checked(
    path: &Path,
    owner: u32,
    limit: usize,
    first: &Metadata,
) -> Result<Vec<u8>, &'static str> {
    if !safe(first, owner, limit) {
        return Err("unsafe protected metadata file");
    }
    // An administrator may replace the file during validation. Never follow
    // a replacement symlink or block opening a substituted FIFO.
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| "protected metadata file unreadable")?;
    let opened = file
        .metadata()
        .map_err(|_| "protected metadata unavailable")?;
    if !safe(&opened, owner, limit) || !same_version(first, &opened) {
        return Err("protected metadata file changed");
    }
    let mut bytes = Vec::new();
    file.by_ref()
        .take((limit as u64).saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|_| "protected metadata file unreadable")?;
    let after = file
        .metadata()
        .map_err(|_| "protected metadata unavailable")?;
    if bytes.len() > limit
        || bytes.len() as u64 != opened.len()
        || !safe(&after, owner, limit)
        || !same_version(&opened, &after)
    {
        return Err("protected metadata file changed or oversized");
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        time::{Duration, SystemTime},
    };

    #[test]
    fn exact_limit_owner_and_same_size_change() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("policy");
        fs::write(&path, vec![b'a'; 4096]).unwrap();
        let first = fs::symlink_metadata(&path).unwrap();
        assert_eq!(
            read_checked(&path, first.uid(), 4096, &first)
                .unwrap()
                .len(),
            4096
        );
        assert!(read_checked(&path, first.uid(), 4095, &first).is_err());
        assert!(read_checked(&path, first.uid().wrapping_add(1), 4096, &first).is_err());
        fs::write(&path, vec![b'b'; 4096]).unwrap();
        // Explicit timestamp avoids a test depending on filesystem clock granularity.
        fs::File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(1))
            .unwrap();
        assert!(read_checked(&path, first.uid(), 4096, &first).is_err());
        let current = fs::symlink_metadata(&path).unwrap();
        assert_eq!(
            read_checked(&path, current.uid(), 4096, &current).unwrap(),
            vec![b'b'; 4096]
        );
    }
}
