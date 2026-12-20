use std::{
    env,
    fs::{self, File},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use serde::Deserialize;
use stratum_module_sdk::os_release::{
    read_observation, write_observation, Observation, MESSAGE_LIMIT, MODULE_ID, PERMISSION,
    PROTOCOL_VERSION,
};

const INPUT_LIMIT: u64 = 16_384;
const TIMEOUT: Duration = Duration::from_secs(3);

type ModuleResult<T> = Result<T, &'static str>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    id: String,
    protocol: u32,
    permissions: Vec<String>,
}

pub fn read_os_release() -> ModuleResult<String> {
    if env::var("STRATUM_CORE_OS_RELEASE_GRANT").as_deref() != Ok(PERMISSION) {
        return Err("os_release.read is not granted");
    }
    let directory = env::var_os("STRATUM_CORE_OS_RELEASE_MODULE_DIR")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .ok_or("os_release module directory must be an absolute path")?;
    let manifest = read_regular(&directory.join("manifest.json"))
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Manifest>(&bytes).ok())
        .ok_or("invalid os_release manifest")?;
    if manifest.id != MODULE_ID
        || manifest.protocol != PROTOCOL_VERSION
        || manifest.permissions != [PERMISSION]
    {
        return Err("unsupported os_release manifest or permission request");
    }
    let executable = directory.join("module");
    if !fs::symlink_metadata(&executable).is_ok_and(|metadata| metadata.is_file()) {
        return Err("os_release module executable must be a regular file");
    }

    let bytes = read_regular(Path::new("/etc/os-release"))
        .or_else(|error| {
            if error.kind() == io::ErrorKind::NotFound {
                read_regular(Path::new("/usr/lib/os-release"))
            } else {
                Err(error)
            }
        })
        .map_err(|_| "could not read local os-release")?;
    let text = std::str::from_utf8(&bytes).map_err(|_| "invalid local os-release")?;
    let expected = parse_os_release(text)?;
    let mut input = Vec::new();
    write_observation(&mut input, &expected).map_err(|_| "could not encode module input")?;

    let output = run_sandbox(&executable, &input)?;
    let observed = read_observation(output.as_slice()).map_err(|_| "invalid module output")?;
    if expected != observed {
        return Err("module output differs from os-release");
    }
    Ok(match observed.version_id {
        Some(version) => format!("{} {version}", observed.id),
        None => observed.id,
    })
}

fn read_regular(path: &Path) -> io::Result<Vec<u8>> {
    if !path.metadata()?.is_file() {
        return Err(io::Error::other("expected a regular file"));
    }
    let mut bytes = Vec::new();
    File::open(path)?
        .take(INPUT_LIMIT + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > INPUT_LIMIT {
        return Err(io::Error::other("input exceeds size limit"));
    }
    Ok(bytes)
}

fn parse_os_release(text: &str) -> ModuleResult<Observation> {
    let mut id = None;
    let mut version_id = None;
    for (key, value) in text.lines().filter_map(|line| line.split_once('=')) {
        let target = match key {
            "ID" => &mut id,
            "VERSION_ID" => &mut version_id,
            _ => continue,
        };
        let value = value.trim();
        let value = value
            .strip_prefix('"')
            .and_then(|value| value.strip_suffix('"'))
            .or_else(|| {
                value
                    .strip_prefix('\'')
                    .and_then(|value| value.strip_suffix('\''))
            })
            .unwrap_or(value);
        if value.is_empty()
            || value.len() > 64
            || !value.bytes().all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"._-".contains(&byte)
            })
        {
            return Err("invalid ID or VERSION_ID in local os-release");
        }
        *target = Some(value.to_owned());
    }
    Ok(Observation {
        id: id.ok_or("local os-release lacks ID")?,
        version_id,
    })
}

fn run_sandbox(executable: &Path, input: &[u8]) -> ModuleResult<Vec<u8>> {
    let mut child = Command::new("/usr/bin/bwrap")
        .env_clear()
        .args([
            "--unshare-all",
            "--unshare-user",
            "--disable-userns",
            "--cap-drop",
            "ALL",
            "--die-with-parent",
            "--as-pid-1",
            "--new-session",
            "--clearenv",
            "--ro-bind",
        ])
        .arg(executable)
        .args([
            "/module",
            "--remount-ro",
            "/",
            "--chdir",
            "/",
            "--",
            "/module",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| "could not start module sandbox")?;

    // Both messages fit in a pipe. Excess output blocks the child until the
    // deadline, so neither the sandbox nor its output can stall agent polling.
    let sent = child.stdin.take().expect("piped stdin").write_all(input);
    let result = (|| {
        let deadline = Instant::now() + TIMEOUT;
        loop {
            match child
                .try_wait()
                .map_err(|_| "could not wait for module sandbox")?
            {
                Some(status) if status.success() && sent.is_ok() => break,
                Some(_) => return Err("module sandbox or executable failed"),
                None if Instant::now() >= deadline => return Err("module timed out"),
                None => thread::sleep(Duration::from_millis(10)),
            }
        }
        let mut output = Vec::new();
        child
            .stdout
            .take()
            .expect("piped stdout")
            .take((MESSAGE_LIMIT + 1) as u64)
            .read_to_end(&mut output)
            .map_err(|_| "could not read module output")?;
        if output.len() > MESSAGE_LIMIT {
            return Err("module output exceeds size limit");
        }
        Ok(output)
    })();
    if result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn os_release_input_only_preserves_the_two_permitted_fields() {
        let info =
            parse_os_release("NAME=\"Example OS\"\nID=example\nVERSION_ID='11.2'\n").unwrap();
        assert_eq!(
            serde_json::to_value(info).unwrap(),
            serde_json::json!({"id": "example", "version_id": "11.2"})
        );
        assert!(parse_os_release("ID=\"example os\"").is_err());
        assert!(parse_os_release("NAME=Example").is_err());
        assert_eq!(parse_os_release("ID=example").unwrap().version_id, None);
    }

    #[test]
    fn action_accepts_no_module_arguments() {
        assert!(
            serde_json::from_str::<crate::contract::Action>(r#"{"type":"os_release"}"#).is_ok()
        );
        assert!(serde_json::from_str::<crate::contract::Action>(
            r#"{"type":"os_release","path":"/tmp/os-release"}"#
        )
        .is_err());
    }
}
