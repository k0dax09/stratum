//! Shared bounded filesystem layout for module and script catalogs.
//! Domain-specific signatures, publishers and receipts remain in their callers.
use crate::module_bundle;
use std::{
    fs,
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::Path,
};

pub(crate) const MAX_RELEASES: usize = 64;

pub(crate) fn real_directory(path: &Path) -> Result<(), &'static str> {
    let meta = fs::symlink_metadata(path).map_err(|_| "catalog directory unavailable")?;
    if !meta.is_dir()
        || meta.permissions().mode() & 0o022 != 0
        || path
            .canonicalize()
            .map_err(|_| "catalog directory unavailable")?
            != path
    {
        return Err("unsafe catalog directory");
    }
    Ok(())
}
fn catalog_file_metadata(path: &Path, limit: usize) -> Result<fs::Metadata, &'static str> {
    let first = fs::symlink_metadata(path).map_err(|_| "catalog file unavailable")?;
    if !first.is_file() || first.permissions().mode() & 0o022 != 0 || first.len() > limit as u64 {
        return Err("unsafe or oversized catalog file");
    }
    Ok(first)
}

pub(crate) fn safe_read(path: &Path, limit: usize) -> Result<Vec<u8>, &'static str> {
    let first = catalog_file_metadata(path, limit)?;
    read_catalog_file(path, limit, &first)
}

pub(crate) fn safe_open(path: &Path, limit: usize) -> Result<fs::File, &'static str> {
    let first = catalog_file_metadata(path, limit)?;
    open_catalog_file(path, limit, &first)
}

fn open_catalog_file(
    path: &Path,
    limit: usize,
    first: &fs::Metadata,
) -> Result<fs::File, &'static str> {
    // A catalog path may change after lstat: never follow a replacement
    // symlink or wait for a writer on a substituted FIFO.
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| "catalog file unavailable")?;
    let metadata = file.metadata().map_err(|_| "catalog file unavailable")?;
    if !metadata.is_file() || metadata.dev() != first.dev() || metadata.ino() != first.ino() {
        return Err("catalog file changed while opening");
    }
    if metadata.permissions().mode() & 0o022 != 0 || metadata.len() > limit as u64 {
        return Err("unsafe or oversized catalog file");
    }
    Ok(file)
}

fn read_catalog_file(
    path: &Path,
    limit: usize,
    first: &fs::Metadata,
) -> Result<Vec<u8>, &'static str> {
    let file = open_catalog_file(path, limit, first)?;
    let mut bytes = Vec::new();
    file.take((limit + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| "cannot read catalog file")?;
    if bytes.len() > limit {
        return Err("oversized catalog file");
    }
    Ok(bytes)
}
/// Walk the canonical ID/VERSION layout without collecting an unbounded
/// directory listing or relying on a domain-specific map's length.
pub(crate) fn visit_releases(
    root: &Path,
    mut visit: impl FnMut(&str, &str, &Path) -> Result<(), &'static str>,
) -> Result<(), &'static str> {
    real_directory(root)?;
    let mut releases = 0;
    for (index, id_entry) in fs::read_dir(root)
        .map_err(|_| "catalog unavailable")?
        .enumerate()
    {
        let id_entry = id_entry.map_err(|_| "catalog unavailable")?;
        let id = id_entry
            .file_name()
            .into_string()
            .map_err(|_| "invalid catalog ID")?;
        if index >= MAX_RELEASES || !module_bundle::valid_id(&id) {
            return Err("invalid or excessive catalog IDs");
        }
        real_directory(&id_entry.path())?;
        for version_entry in fs::read_dir(id_entry.path()).map_err(|_| "catalog unavailable")? {
            let version_entry = version_entry.map_err(|_| "catalog unavailable")?;
            let version = version_entry
                .file_name()
                .into_string()
                .map_err(|_| "invalid catalog version")?;
            if releases >= MAX_RELEASES || !module_bundle::valid_version(&version) {
                return Err("invalid or excessive catalog releases");
            }
            let directory = version_entry.path();
            real_directory(&directory)?;
            visit(&id, &version, &directory)?;
            releases += 1;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        os::unix::fs::{symlink, PermissionsExt},
        path::Path,
    };

    #[test]
    fn catalog_file_rejects_changes_between_metadata_and_open() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("module");
        let original = tmp.path().join("original");
        fs::write(&path, b"test").unwrap();
        let first = fs::symlink_metadata(&path).unwrap();
        assert_eq!(safe_read(&path, 4).unwrap(), b"test");
        assert!(safe_read(&path, 3).is_err());

        // Even a symlink to the original inode violates catalog policy.
        fs::rename(&path, &original).unwrap();
        symlink(&original, &path).unwrap();
        assert!(read_catalog_file(&path, 4, &first).is_err());
    }

    #[test]
    fn catalog_file_rejects_permissions_changed_before_open() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("module");
        fs::write(&path, b"test").unwrap();
        let first = fs::symlink_metadata(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o666)).unwrap();
        assert!(read_catalog_file(&path, 4, &first).is_err());
    }

    #[test]
    fn catalog_file_replaced_by_fifo_returns_without_writer() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("module");
        fs::write(&path, b"test").unwrap();
        let first = fs::symlink_metadata(&path).unwrap();
        fs::rename(&path, tmp.path().join("original")).unwrap();
        assert!(std::process::Command::new("mkfifo")
            .arg(&path)
            .status()
            .unwrap()
            .success());
        let (send, receive) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let result = read_catalog_file(&path, 4, &first);
            let _ = send.send(result);
        });
        assert!(receive
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("catalog open must not block on a substituted FIFO")
            .is_err());
    }

    fn scan(root: &Path) -> Result<Vec<(String, String)>, &'static str> {
        let mut pairs = Vec::new();
        visit_releases(root, |id, version, directory| {
            assert_eq!(directory, root.join(id).join(version));
            pairs.push((id.to_owned(), version.to_owned()));
            Ok(())
        })?;
        pairs.sort();
        Ok(pairs)
    }

    #[test]
    fn bounded_layout_visits_exact_releases_not_empty_id_directories() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        fs::create_dir_all(root.join("probe/1.0")).unwrap();
        fs::create_dir_all(root.join("probe/2.0")).unwrap();
        fs::create_dir(root.join("empty")).unwrap();
        assert_eq!(
            scan(root).unwrap(),
            [
                ("probe".into(), "1.0".into()),
                ("probe".into(), "2.0".into())
            ]
        );
        for i in 2..64 {
            fs::create_dir(root.join(format!("probe/v{i}"))).unwrap();
        }
        assert_eq!(scan(root).unwrap().len(), 64);
        fs::create_dir(root.join("probe/overflow")).unwrap();
        assert_eq!(scan(root), Err("invalid or excessive catalog releases"));
    }

    #[test]
    fn bounded_layout_rejects_excessive_empty_ids() {
        let tmp = tempfile::tempdir().unwrap();
        for i in 0..64 {
            fs::create_dir(tmp.path().join(format!("id{i}"))).unwrap();
        }
        assert!(scan(tmp.path()).unwrap().is_empty());
        fs::create_dir(tmp.path().join("extra")).unwrap();
        assert_eq!(scan(tmp.path()), Err("invalid or excessive catalog IDs"));
    }

    #[test]
    fn bounded_layout_rejects_invalid_names_and_unsafe_directories() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("catalog");
        fs::create_dir_all(root.join("probe")).unwrap();
        let version = root.join("probe/1..2");
        fs::create_dir(&version).unwrap();
        assert_eq!(scan(&root), Err("invalid or excessive catalog releases"));
        fs::remove_dir(&version).unwrap();
        let outside = tmp.path().join("elsewhere");
        fs::create_dir(&outside).unwrap();
        let alias = root.join("probe/1.0");
        symlink(&outside, &alias).unwrap();
        assert_eq!(scan(&root), Err("unsafe catalog directory"));
        fs::remove_file(&alias).unwrap();
        fs::create_dir(&alias).unwrap();
        fs::set_permissions(&alias, fs::Permissions::from_mode(0o777)).unwrap();
        assert_eq!(scan(&root), Err("unsafe catalog directory"));
    }

    #[test]
    fn bounded_layout_propagates_domain_validation_failure() {
        let tmp = tempfile::tempdir().unwrap();
        fs::create_dir_all(tmp.path().join("probe/1.0")).unwrap();
        assert_eq!(
            visit_releases(tmp.path(), |_, _, _| Err("invalid signature")),
            Err("invalid signature")
        );
    }
}
