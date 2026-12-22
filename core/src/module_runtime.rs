//! Optional trusted interpreter roots, mounted read-only into the module sandbox.
//! The base agent does not require or search PATH for interpreters.
use crate::module_bundle::RuntimeKind;
use serde::Deserialize;
use std::{
    fs,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
};

const MAX_ENTRIES: usize = 20_000;
const MAX_BYTES: u64 = 256 * 1024 * 1024;
const MAX_DEPTH: usize = 24;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    profile: String,
    version: String,
    entrypoint: String,
    platform: String,
}
pub(crate) struct Profile {
    pub(crate) root: PathBuf,
    pub(crate) kind: RuntimeKind,
}
impl Profile {
    pub(crate) fn argv(&self) -> &'static [&'static str] {
        match self.kind {
            RuntimeKind::Python3 => &["/usr/bin/python3", "-I", "-S", "-B", "/module"],
            RuntimeKind::Bash => &["/usr/bin/bash", "--noprofile", "--norc", "/module"],
            RuntimeKind::Lua54 => &["/usr/bin/lua5.4", "-E", "/module"],
            RuntimeKind::Static => &["/module"],
        }
    }
}
fn safe_meta(path: &Path, owner: u32) -> Result<fs::Metadata, &'static str> {
    let m = fs::symlink_metadata(path).map_err(|_| "runtime file missing")?;
    if m.uid() != owner || m.permissions().mode() & 0o022 != 0 || (!m.is_dir() && !m.is_file()) {
        return Err("unsafe runtime file ownership, type or permissions");
    }
    Ok(m)
}
fn executable(root: &Path, relative: &str, owner: u32) -> Result<(), &'static str> {
    let p = root.join(relative.trim_start_matches('/'));
    let m = safe_meta(&p, owner)?;
    if !m.is_file() || m.permissions().mode() & 0o111 == 0 {
        return Err("runtime executable missing");
    }
    Ok(())
}
fn scan(
    dir: &Path,
    root: &Path,
    owner: u32,
    depth: usize,
    entries: &mut usize,
    bytes: &mut u64,
) -> Result<(), &'static str> {
    if depth > MAX_DEPTH {
        return Err("runtime tree too deep");
    }
    for entry in fs::read_dir(dir).map_err(|_| "runtime directory unreadable")? {
        let entry = entry.map_err(|_| "runtime directory unreadable")?;
        let path = entry.path();
        if dir == root
            && !matches!(
                entry.file_name().to_str(),
                Some("usr" | "lib" | "lib64" | "dev" | "module" | "runtime.json")
            )
        {
            return Err("unexpected top-level runtime path");
        }
        *entries += 1;
        if *entries > MAX_ENTRIES {
            return Err("runtime has too many files");
        }
        let meta = safe_meta(&path, owner)?;
        if meta.is_dir() {
            scan(&path, root, owner, depth + 1, entries, bytes)?;
        } else {
            *bytes = bytes
                .checked_add(meta.len())
                .ok_or("runtime size overflow")?;
            if *bytes > MAX_BYTES {
                return Err("runtime too large");
            }
        }
    }
    Ok(())
}
fn validate(root: &Path, kind: RuntimeKind, owner: u32) -> Result<Profile, &'static str> {
    if !root.is_absolute()
        || root
            .canonicalize()
            .map_err(|_| "runtime root unavailable")?
            != root
        || !safe_meta(root, owner)?.is_dir()
    {
        return Err("runtime root must be real and absolute");
    }
    let mut entries = 0;
    let mut bytes = 0;
    scan(root, root, owner, 0, &mut entries, &mut bytes)?;
    for name in ["module", "runtime.json"] {
        let m = safe_meta(&root.join(name), owner)?;
        if !m.is_file() || m.len() > 4096 {
            return Err("invalid runtime metadata or mount point");
        }
    }
    if !safe_meta(&root.join("dev"), owner)?.is_dir()
        || fs::read_dir(root.join("dev"))
            .map_err(|_| "runtime dev missing")?
            .next()
            .is_some()
    {
        return Err("runtime dev mount point must be empty");
    }
    let manifest: Manifest = serde_json::from_slice(
        &fs::read(root.join("runtime.json")).map_err(|_| "runtime manifest unreadable")?,
    )
    .map_err(|_| "invalid runtime manifest")?;
    let profile = Profile {
        root: root.to_path_buf(),
        kind,
    };
    if kind == RuntimeKind::Static
        || manifest.profile != kind.profile()
        || manifest.platform != kind.platform()
        || manifest.entrypoint != profile.argv()[0]
        || !(1..=160).contains(&manifest.version.len())
        || manifest.version.chars().any(char::is_control)
    {
        return Err("runtime manifest mismatch");
    }
    executable(root, &manifest.entrypoint, owner)?;
    if kind == RuntimeKind::Bash {
        executable(root, "/usr/bin/jq", owner)?;
    }
    Ok(profile)
}

pub(crate) fn resolve(kind: RuntimeKind) -> Result<Option<Profile>, &'static str> {
    if kind == RuntimeKind::Static {
        return Ok(None);
    }
    let root = std::env::var_os("STRATUM_MODULE_RUNTIME_ROOT")
        .map(PathBuf::from)
        .ok_or("optional module runtime not configured")?;
    if !root.is_absolute()
        || !safe_meta(&root, 0)?.is_dir()
        || root
            .canonicalize()
            .map_err(|_| "runtime root unavailable")?
            != root
    {
        return Err("unsafe module runtime root");
    }
    for parent in root.ancestors().skip(1) {
        if !safe_meta(parent, 0)?.is_dir() {
            return Err("unsafe module runtime ancestor");
        }
    }
    validate(&root.join(kind.profile()), kind, 0).map(Some)
}
pub(crate) fn available() -> Vec<&'static str> {
    if !cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        return Vec::new();
    }
    let mut list = vec![RuntimeKind::Static.platform()];
    let kind = RuntimeKind::Python3;
    if resolve(kind).is_ok() {
        list.push(kind.platform());
    }
    list
}

pub(crate) fn script_engines() -> Vec<&'static str> {
    [RuntimeKind::Bash, RuntimeKind::Lua54]
        .into_iter()
        .filter(|kind| resolve(*kind).is_ok())
        .map(RuntimeKind::profile)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    #[test]
    fn runtime_profile_rejects_writable_symlink_and_extra_host_paths() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let uid = fs::metadata(root).unwrap().uid();
        fs::create_dir_all(root.join("usr/bin")).unwrap();
        fs::create_dir(root.join("dev")).unwrap();
        fs::write(root.join("module"), []).unwrap();
        fs::write(root.join("usr/bin/lua5.4"), b"fixture").unwrap();
        fs::set_permissions(
            root.join("usr/bin/lua5.4"),
            fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        fs::write(root.join("runtime.json"),r#"{"profile":"lua54","version":"Lua 5.4.6","entrypoint":"/usr/bin/lua5.4","platform":"linux-x86_64-lua54"}"#).unwrap();
        assert!(validate(root, RuntimeKind::Lua54, uid).is_ok());
        fs::set_permissions(
            root.join("usr/bin/lua5.4"),
            fs::Permissions::from_mode(0o777),
        )
        .unwrap();
        assert!(validate(root, RuntimeKind::Lua54, uid).is_err());
        fs::set_permissions(
            root.join("usr/bin/lua5.4"),
            fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        symlink("/etc", root.join("etc")).unwrap();
        assert!(validate(root, RuntimeKind::Lua54, uid).is_err());
        fs::remove_file(root.join("etc")).unwrap();
        symlink("/etc/passwd", root.join("usr/bin/escape")).unwrap();
        assert!(validate(root, RuntimeKind::Lua54, uid).is_err());
    }
}
