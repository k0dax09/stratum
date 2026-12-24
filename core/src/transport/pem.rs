//! Bounded local PEM material loading for configured server/client TLS.
//! Explicit administrator paths may be symlinks to ordinary PEM files.
use crate::transport::body::read_bounded;
use std::{
    error::Error,
    fs::{self, OpenOptions},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};

const MAX_PEM_BYTES: u64 = 1024 * 1024;
const OVERSIZED: &str = "TLS PEM file exceeds size limit (1 MiB)";
const NOT_REGULAR: &str = "TLS PEM file must be a regular file";

pub(super) fn read_pem_file(path: &Path) -> Result<Vec<u8>, Box<dyn Error>> {
    // Follow configured symlinks, but never open FIFOs/devices. Recheck the
    // opened descriptor; O_NONBLOCK also prevents a substituted FIFO hanging
    // startup between the initial stat and open.
    let before = fs::metadata(path)?;
    if !before.is_file() {
        return Err(NOT_REGULAR.into());
    }
    if before.len() > MAX_PEM_BYTES {
        return Err(OVERSIZED.into());
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)?;
    let opened = file.metadata()?;
    if !opened.is_file() {
        return Err(NOT_REGULAR.into());
    }
    if opened.dev() != before.dev() || opened.ino() != before.ino() {
        return Err("TLS PEM file changed while opening".into());
    }
    if opened.len() > MAX_PEM_BYTES {
        return Err(OVERSIZED.into());
    }
    // The descriptor may grow after stat. Read at most limit+1 and reject
    // overflow rather than parsing truncated material.
    read_bounded(file, MAX_PEM_BYTES).map_err(|error| error.into_boxed(OVERSIZED))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn exact_limit_and_configured_symlink_to_regular_file() {
        let tmp = tempfile::tempdir().unwrap();
        let material = tmp.path().join("ca.pem");
        let alias = tmp.path().join("current.pem");
        fs::write(&material, vec![b'x'; MAX_PEM_BYTES as usize]).unwrap();
        symlink(&material, &alias).unwrap();
        assert_eq!(read_pem_file(&alias).unwrap().len(), MAX_PEM_BYTES as usize);
        fs::write(&material, vec![b'x'; MAX_PEM_BYTES as usize + 1]).unwrap();
        assert_eq!(read_pem_file(&alias).unwrap_err().to_string(), OVERSIZED);
        assert_eq!(
            read_pem_file(tmp.path()).unwrap_err().to_string(),
            NOT_REGULAR
        );
    }
}
