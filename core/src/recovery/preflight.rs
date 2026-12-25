use serde::Serialize;
use std::path::{Path, PathBuf};

#[derive(Debug, Serialize)]
pub(crate) struct Preflight {
    root_fs: Option<String>,
    root_backing: String,
    root_subvolume: Option<String>,
    available_bytes_estimate: Option<u64>,
    uncovered_critical: Vec<String>,
    missing_critical: Vec<String>,
    candidate: Option<String>,
    verified: bool,
}

#[derive(Debug)]
struct Mount {
    id: u64,
    dev: String,
    root: PathBuf,
    path: PathBuf,
    fstype: String,
    rw: bool,
}

fn decode_path(raw: &str) -> Result<PathBuf, &'static str> {
    let b = raw.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] != b'\\' {
            out.push(b[i]);
            i += 1;
            continue;
        }
        let value = match b.get(i + 1..i + 4) {
            Some(b"040") => b' ',
            Some(b"011") => b'\t',
            Some(b"012") => b'\n',
            Some(b"134") => b'\\',
            _ => return Err("invalid mountinfo escape"),
        };
        out.push(value);
        i += 4;
    }
    let text = String::from_utf8(out).map_err(|_| "non-UTF8 mountinfo path")?;
    let path = PathBuf::from(text);
    if !path.is_absolute() {
        return Err("non-absolute mountinfo path");
    }
    Ok(path)
}
fn mounts(input: &str) -> Result<Vec<Mount>, &'static str> {
    let mut rows = Vec::new();
    let mut ids = std::collections::HashSet::new();
    for line in input.lines() {
        if rows.len() >= 8192 {
            return Err("mountinfo has too many entries");
        }
        let (left, right) = line
            .split_once(" - ")
            .ok_or("malformed mountinfo separator")?;
        let fields: Vec<_> = left.split_whitespace().collect();
        let after: Vec<_> = right.split_whitespace().collect();
        if fields.len() < 6 || after.len() < 3 {
            return Err("malformed mountinfo record");
        }
        let id = fields[0].parse::<u64>().map_err(|_| "invalid mount ID")?;
        if !ids.insert(id) {
            return Err("duplicate mount ID");
        }
        let (major, minor) = fields[2].split_once(':').ok_or("invalid device number")?;
        if major.parse::<u32>().is_err() || minor.parse::<u32>().is_err() {
            return Err("invalid device number");
        }
        if after[0].len() > 32
            || !after[0]
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            return Err("invalid filesystem type");
        }
        rows.push(Mount {
            id,
            dev: fields[2].into(),
            root: decode_path(fields[3])?,
            path: decode_path(fields[4])?,
            fstype: after[0].into(),
            rw: fields[5].split(',').any(|x| x == "rw"),
        });
    }
    if rows.is_empty() {
        return Err("empty mountinfo");
    }
    Ok(rows)
}
fn containing_mount<'a>(rows: &'a [Mount], path: &Path) -> Result<&'a Mount, &'static str> {
    if !path.is_absolute() {
        return Err("preflight path must be absolute");
    }
    let max = rows
        .iter()
        .filter(|r| path.starts_with(&r.path))
        .map(|r| r.path.components().count())
        .max()
        .ok_or("mount path not covered")?;
    let mut candidates = rows
        .iter()
        .filter(|r| path.starts_with(&r.path) && r.path.components().count() == max);
    let mount = candidates.next().ok_or("mount path not covered")?;
    if candidates.next().is_some() {
        return Err("stacked mount path is ambiguous");
    }
    Ok(mount)
}

fn analyze(
    mountinfo: &str,
    critical: &[(&str, Option<&Path>)],
    backing: &str,
    available: Option<u64>,
) -> Result<Preflight, &'static str> {
    let rows = mounts(mountinfo)?;
    let root = containing_mount(&rows, Path::new("/"))?;
    let mut missing_critical = Vec::new();
    let mut uncovered_critical = Vec::new();
    for (label, path) in critical {
        let Some(path) = path else {
            missing_critical.push((*label).to_owned());
            continue;
        };
        match containing_mount(&rows, path) {
            Ok(mount)
                if mount.id == root.id
                    // Checking only the directory itself misses descendant
                    // mount boundaries. A snapshot of @ cannot attest to
                    // those mounts, even on the same Btrfs filesystem.
                    && !rows.iter().any(|row| row.id != root.id && row.path.starts_with(path)) => {}
            Ok(_) => uncovered_critical.push((*label).to_owned()),
            Err(_) => missing_critical.push((*label).to_owned()),
        }
    }
    let at_root = root.fstype == "btrfs" && root.root == Path::new("/@");
    let candidate = if at_root
        && root.rw
        && missing_critical.is_empty()
        && uncovered_critical.is_empty()
        && available.is_some_and(|n| n > 0)
    {
        Some("btrfs_root_at".into())
    } else {
        None
    };
    Ok(Preflight {
        root_fs: Some(root.fstype.clone()),
        root_backing: backing.into(),
        root_subvolume: at_root.then(|| "@".into()),
        available_bytes_estimate: available,
        uncovered_critical,
        missing_critical,
        candidate,
        verified: false,
    })
}
fn observed_backing(dev: &str) -> String {
    let base = PathBuf::from("/sys/dev/block").join(dev);
    match crate::host::read_text(&base.join("dm/uuid").to_string_lossy(), 256) {
        Ok(id) if id.starts_with("LVM-") => "lvm".into(),
        Ok(id) if id.starts_with("CRYPT-") => "crypt".into(),
        Ok(_) => "device_mapper".into(),
        Err(_) if base.exists() => "block".into(),
        Err(_) => "unknown".into(),
    }
}
fn rpm_db_path() -> Option<PathBuf> {
    let output = crate::host::system_command("/usr/bin/rpm", &["--eval", "%{_dbpath}"]).ok()?;
    if !output.status.success() || output.stdout.len() > 4096 {
        return None;
    }
    let text = std::str::from_utf8(&output.stdout).ok()?.trim();
    if text.chars().any(char::is_control) || !Path::new(text).is_absolute() {
        return None;
    }
    std::fs::canonicalize(text).ok()
}
fn available_bytes() -> Option<u64> {
    let output =
        crate::host::system_command("/usr/bin/df", &["-B1", "--output=avail", "/"]).ok()?;
    if !output.status.success() || output.stdout.len() > 4096 {
        return None;
    }
    std::str::from_utf8(&output.stdout)
        .ok()?
        .lines()
        .last()?
        .trim()
        .parse()
        .ok()
}

pub(crate) fn inspect() -> Result<Preflight, Box<dyn std::error::Error>> {
    let input = crate::host::read_text("/proc/self/mountinfo", 2 * 1024 * 1024)?;
    let rows = mounts(&input)?;
    let root = containing_mount(&rows, Path::new("/"))?;
    let backing = observed_backing(&root.dev);
    let mut paths: Vec<(&str, Option<PathBuf>)> = ["boot", "usr", "etc", "var", "opt"]
        .into_iter()
        .map(|name| (name, std::fs::canonicalize(format!("/{name}")).ok()))
        .collect();
    if Path::new("/boot/efi").exists() {
        paths.push(("efi", std::fs::canonicalize("/boot/efi").ok()));
    }
    paths.push(("rpm_db", rpm_db_path()));
    let borrowed: Vec<_> = paths
        .iter()
        .map(|(label, path)| (*label, path.as_deref()))
        .collect();
    Ok(analyze(&input, &borrowed, &backing, available_bytes())?)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn paths() -> [(&'static str, Option<&'static Path>); 4] {
        [
            ("boot", Some(Path::new("/boot"))),
            ("usr", Some(Path::new("/usr"))),
            ("var", Some(Path::new("/var"))),
            ("rpm_db", Some(Path::new("/var/lib/rpm"))),
        ]
    }
    #[test]
    fn nested_mounts_inside_critical_paths_block_snapshot_candidate() {
        let root = "10 1 0:25 /@ / rw - btrfs /dev/sda1 rw\n";
        // A mounted subvolume on the same filesystem is not part of the @
        // snapshot; a separate filesystem or bind mount is not covered either.
        for (mount, label) in [
            (
                "11 10 0:25 /@usr-lib /usr/lib rw - btrfs /dev/sda1 rw",
                "usr",
            ),
            ("11 10 8:2 / /var/lib/data rw - ext4 /dev/sda2 rw", "var"),
            (
                "11 10 0:25 /@home/cache /boot/cache ro - btrfs /dev/sda1 rw",
                "boot",
            ),
        ] {
            let input = format!("{root}{mount}\n");
            let result = analyze(&input, &paths(), "block", Some(1000)).unwrap();
            assert_eq!(result.candidate, None, "{mount}");
            assert_eq!(result.uncovered_critical, [label], "{mount}");
            assert!(!result.verified);
        }
        let unrelated = format!("{root}11 10 0:25 /@home /home rw - btrfs /dev/sda1 rw\n12 10 8:2 / /usr-local rw - ext4 /dev/sda2 rw\n");
        let result = analyze(&unrelated, &paths(), "block", Some(1000)).unwrap();
        assert_eq!(result.candidate.as_deref(), Some("btrfs_root_at"));
        assert!(result.uncovered_critical.is_empty());
    }

    #[test]
    fn refuses_unverified_layouts_and_only_labels_btrfs_at_root_a_candidate() {
        let ext4 = "10 1 8:1 / / rw - ext4 /dev/sda1 rw\n";
        let r = analyze(ext4, &paths(), "block", Some(10_000)).unwrap();
        assert_eq!(r.root_fs.as_deref(), Some("ext4"));
        assert_eq!(r.candidate, None);
        assert!(!r.verified);
        let btrfs="10 1 0:25 /@ / rw - btrfs /dev/sda1 rw\n11 10 0:25 /@home /home rw - btrfs /dev/sda1 rw\n";
        let r = analyze(btrfs, &paths(), "block", Some(10_000)).unwrap();
        assert_eq!(r.candidate.as_deref(), Some("btrfs_root_at"));
        assert!(!r.verified);
        let separate = format!("{btrfs}12 10 8:2 / /boot rw - ext4 /dev/sda2 rw\n");
        let r = analyze(&separate, &paths(), "block", Some(10000)).unwrap();
        assert_eq!(r.candidate, None);
        assert_eq!(r.uncovered_critical, ["boot"]);
        let separate = format!("{btrfs}12 10 8:2 / /var/lib/rpm rw - ext4 /dev/sda2 rw\n");
        assert_eq!(
            analyze(&separate, &paths(), "block", Some(1))
                .unwrap()
                .uncovered_critical,
            ["var", "rpm_db"]
        );
        let r = analyze(btrfs, &[("rpm_db", None)], "block", Some(1)).unwrap();
        assert_eq!(r.missing_critical, ["rpm_db"]);
        assert_eq!(r.candidate, None);
        assert_eq!(
            analyze(btrfs, &paths(), "block", None).unwrap().candidate,
            None
        );
        assert_eq!(
            analyze(btrfs, &paths(), "block", Some(0))
                .unwrap()
                .candidate,
            None
        );
        assert_eq!(
            analyze(ext4, &paths(), "lvm", Some(1)).unwrap().candidate,
            None
        );
        let escaped = format!("{btrfs}13 10 8:3 / /var/lib/rpm\\040db rw - ext4 /dev/sda3 rw\n");
        assert_eq!(
            analyze(
                &escaped,
                &[("rpm_db", Some(Path::new("/var/lib/rpm db")))],
                "block",
                Some(1)
            )
            .unwrap()
            .uncovered_critical,
            ["rpm_db"]
        );
        assert!(analyze("bad", &paths(), "unknown", None).is_err());
        let ambiguous = format!("{btrfs}14 10 8:2 / / rw - ext4 /dev/sda2 rw\n");
        assert!(analyze(&ambiguous, &paths(), "block", Some(1)).is_err());
    }
}
