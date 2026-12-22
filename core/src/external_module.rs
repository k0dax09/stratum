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
use stratum_module_sdk::package_assess::{
    self, Observation as PackageObservation, Request as PackageRequest, Verdict,
};
use stratum_module_sdk::{Envelope, SCHEMA, VERSION};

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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LocalManifest {
    id: String,
    protocol: u32,
    schema: String,
    permissions: Vec<String>,
}

fn regular_file(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.is_file())
}

struct TrustedExecutable {
    path: PathBuf,
    kind: crate::module_bundle::RuntimeKind,
    _lock: Option<File>,
}
fn trusted_executable(id: &str, schema: &str) -> ModuleResult<TrustedExecutable> {
    if !(1..=64).contains(&id.len())
        || id == MODULE_ID
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return Err("invalid or reserved module ID");
    }
    if !env::var("STRATUM_TRUSTED_MODULES")
        .unwrap_or_default()
        .split(',')
        .any(|entry| entry == id)
    {
        return Err("module is not trusted");
    }
    let managed_root = env::var_os("STRATUM_MANAGED_MODULE_DIR").map(PathBuf::from);
    let managed_present =
        managed_root
            .as_ref()
            .is_some_and(|root| match fs::symlink_metadata(root.join(id)) {
                Ok(_) => true,
                Err(e) => e.kind() != io::ErrorKind::NotFound,
            });
    if managed_present
        || env::var("STRATUM_CORE_MODULE_INSTALL_ALLOWLIST")
            .unwrap_or_default()
            .split(',')
            .any(|entry| entry == id)
    {
        let root = managed_root.ok_or("managed module root not configured")?;
        let (publisher, key) = crate::publisher_trust::module_agent(id, None)?;
        let verified =
            crate::module_bundle::verify_installed_release(&root, id, schema, &publisher, &key)?;
        let kind = crate::module_bundle::RuntimeKind::from_platform(&verified.release.platform)
            .ok_or("unsupported module runtime")?;
        return Ok(TrustedExecutable {
            path: verified.path,
            kind,
            _lock: Some(verified._lock),
        });
    }
    let root = env::var_os("STRATUM_MODULE_DIR")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .ok_or("expected absolute module root")?;
    let dir = root.join(id);
    let path = dir.join("manifest.json");
    if !fs::symlink_metadata(&dir).is_ok_and(|m| m.is_dir()) || !regular_file(&path) {
        return Err("invalid local module directory or manifest");
    }
    let manifest = read_regular(&path)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<LocalManifest>(&bytes).ok())
        .ok_or("invalid module manifest")?;
    if manifest.id != id
        || manifest.protocol != VERSION
        || manifest.schema != schema
        || !manifest.permissions.is_empty()
    {
        return Err("unsupported module manifest");
    }
    let executable = dir.join("module");
    if !regular_file(&executable) {
        return Err("expected regular module executable");
    }
    // Linux procfs reports real, effective, saved and filesystem UIDs.
    let status =
        fs::read_to_string("/proc/self/status").map_err(|_| "cannot verify module caller")?;
    let uids = status
        .lines()
        .find_map(|line| line.strip_prefix("Uid:"))
        .unwrap_or_default();
    if uids.split_whitespace().count() != 4
        || !uids
            .split_whitespace()
            .all(|uid| uid.parse::<u32>().is_ok_and(|n| n > 0))
    {
        return Err("refusing privileged module execution");
    }
    Ok(TrustedExecutable {
        path: executable,
        kind: crate::module_bundle::RuntimeKind::Static,
        _lock: None,
    })
}

pub fn check(id: &str) -> ModuleResult<Envelope> {
    let executable = trusted_executable(id, SCHEMA)?;
    let request = Envelope::ping(id);
    let mut input = Vec::new();
    request
        .write(&mut input)
        .map_err(|_| "invalid module input")?;
    let output = run_sandbox_kind(&executable.path, executable.kind, &input)?;
    let reply = Envelope::read(output.as_slice()).map_err(|_| "invalid module output")?;
    if reply != request.pong() {
        return Err("unexpected module response");
    }
    Ok(reply)
}

pub fn package_assess(id: &str, package: &str, desired: &str) -> ModuleResult<Verdict> {
    let executable = trusted_executable(id, package_assess::SCHEMA)?;
    let request = package_request(package, desired)?;
    let mut input = Vec::new();
    request
        .write(&mut input)
        .map_err(|_| "invalid module input")?;
    let output = run_sandbox_kind(&executable.path, executable.kind, &input)?;
    checked_package_reply(&request, &output)
}

pub(crate) fn package_request(package: &str, desired: &str) -> ModuleResult<PackageRequest> {
    if env::var("STRATUM_CORE_PACKAGE_GRANT").as_deref() != Ok("package.read") {
        return Err("package.read is not granted");
    }
    PackageRequest::new(package, desired, PackageObservation::Missing)
        .map_err(|_| "invalid package assessment fields")?;
    let observation = match crate::alt_packages::package_check_alt(package)? {
        Ok(report) => match report.version {
            Some(version) => PackageObservation::Installed(version),
            None => PackageObservation::Missing,
        },
        Err(_) => PackageObservation::QueryError,
    };
    // A multi-version or otherwise unrepresentable RPM result is not absence.
    PackageRequest::new(package, desired, observation)
        .or_else(|_| PackageRequest::new(package, desired, PackageObservation::QueryError))
        .map_err(|_| "invalid package assessment fields")
}
pub(crate) fn checked_package_reply(
    request: &PackageRequest,
    output: &[u8],
) -> ModuleResult<Verdict> {
    let reply = Verdict::read(output).map_err(|_| "invalid module output")?;
    if reply != request.verdict() {
        return Err("unexpected package assessment");
    }
    Ok(reply)
}
pub(crate) fn invoke_managed(
    root: &Path,
    release: &crate::module_bundle::SignedRelease,
    publisher: &str,
    key: &[u8; 32],
    input: &crate::module_bundle::InvokeInput,
) -> ModuleResult<crate::module_bundle::InvokeReceipt> {
    use crate::module_bundle::{self, InvokeInput, InvokeReceipt, InvokeResult, ReleasePin};
    module_bundle::verify_release(release, publisher, key)?;
    if !input.valid_for(&release.release) {
        return Err("module invocation input schema mismatch");
    }
    if !env::var("STRATUM_TRUSTED_MODULES")
        .unwrap_or_default()
        .split(',')
        .any(|id| id == release.release.id)
    {
        return Err("module is not trusted");
    }
    let verified = module_bundle::verify_installed_release(
        root,
        &release.release.id,
        &release.release.schema,
        publisher,
        key,
    )?;
    if verified.release != release.release {
        return Err("installed module differs from requested release");
    }
    let kind = module_bundle::RuntimeKind::from_platform(&verified.release.platform)
        .ok_or("unsupported module runtime")?;
    let mut bytes = Vec::new();
    let result = match input {
        InvokeInput::ReadReport {
            inventory,
            os_release,
            packages,
        } => {
            use stratum_module_sdk::read_report as report;
            crate::module_capabilities::authorize(
                &release.release.id,
                &input.requested_capabilities(),
            )?;
            let inv = if *inventory {
                Some(crate::inventory::report_inventory()?)
            } else {
                None
            };
            let os = if *os_release {
                let source = crate::host::read_text("/etc/os-release", 16384)
                    .map_err(|_| "cannot read os-release")?;
                Some(report::OsRelease {
                    id: crate::host::os_field(&source, "ID")
                        .ok_or("os-release lacks ID")?
                        .to_owned(),
                    version_id: crate::host::os_field(&source, "VERSION_ID").map(str::to_owned),
                })
            } else {
                None
            };
            let mut observed = Vec::new();
            for name in packages {
                let (state, version) = match crate::alt_packages::package_check(name) {
                    Ok(p) => match p.version {
                        Some(v)
                            if PackageRequest::new(
                                name,
                                "1",
                                PackageObservation::Installed(v.clone()),
                            )
                            .is_ok() =>
                        {
                            (report::PackageState::Installed, Some(v))
                        }
                        Some(_) => (report::PackageState::QueryError, None),
                        None => (report::PackageState::Missing, None),
                    },
                    Err(_) => (report::PackageState::QueryError, None),
                };
                observed.push(report::Package {
                    name: name.clone(),
                    state,
                    version,
                });
            }
            let request = report::Request::new(&release.release.id, inv, os, observed)
                .map_err(|_| "invalid report observation")?;
            request
                .write(&mut bytes)
                .map_err(|_| "report observation too large")?;
            let reply = report::Report::read(
                run_sandbox_kind(&verified.path, kind, &bytes)?.as_slice(),
                &release.release.id,
            )
            .map_err(|_| "invalid module report")?;
            InvokeResult::ReadReport { report: reply }
        }
        InvokeInput::Ping {} => {
            let request = Envelope::ping(&release.release.id);
            request
                .write(&mut bytes)
                .map_err(|_| "invalid module input")?;
            let output = run_sandbox_kind(&verified.path, kind, &bytes)?;
            let reply = Envelope::read(output.as_slice()).map_err(|_| "invalid module output")?;
            if reply != request.pong() {
                return Err("unexpected module response");
            }
            InvokeResult::Ping { reply }
        }
        InvokeInput::PackageAssess {
            package,
            desired_version,
        } => {
            let request = package_request(package, desired_version)?;
            request
                .write(&mut bytes)
                .map_err(|_| "invalid module input")?;
            let verdict =
                checked_package_reply(&request, &run_sandbox_kind(&verified.path, kind, &bytes)?)?;
            if verdict == Verdict::QueryError {
                return Err("package query failed");
            }
            InvokeResult::PackageAssess {
                package: package.clone(),
                desired_version: desired_version.clone(),
                verdict,
            }
        }
    };
    Ok(InvokeReceipt {
        module: release.release.id.clone(),
        current: ReleasePin::from_release(&release.release),
        result,
    })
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
    if !regular_file(&executable) {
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
    run_sandbox_kind(executable, crate::module_bundle::RuntimeKind::Static, input)
}
pub(crate) fn run_sandbox_kind(
    executable: &Path,
    kind: crate::module_bundle::RuntimeKind,
    input: &[u8],
) -> ModuleResult<Vec<u8>> {
    use crate::module_bundle::RuntimeKind;
    crate::module_bundle::local_uid()?;
    let runtime = crate::module_runtime::resolve(kind)?;
    // Limits apply to the sandbox and descendants. Go's reserved virtual memory
    // requires a larger address-space limit than the interpreted profiles;
    // this is a bound on virtual address space, not a measured RSS target.
    let as_limit = if kind == RuntimeKind::Static {
        "--as=1073741824"
    } else {
        "--as=268435456"
    };
    let mut command = Command::new("/usr/bin/prlimit");
    command.env_clear().args([
        as_limit,
        "--cpu=3",
        "--nproc=64",
        "--nofile=64",
        "--fsize=1048576",
        "--core=0",
        "--",
        "/usr/bin/bwrap",
        "--unshare-all",
        "--unshare-user",
        "--disable-userns",
        "--cap-drop",
        "ALL",
        "--die-with-parent",
        "--as-pid-1",
        "--new-session",
        "--clearenv",
    ]);
    if let Some(profile) = runtime {
        command
            .arg("--ro-bind")
            .arg(&profile.root)
            .arg("/")
            .args(["--dev", "/dev", "--ro-bind"])
            .arg(executable)
            .args([
                "/module",
                "--remount-ro",
                "/",
                "--chdir",
                "/",
                "--setenv",
                "PATH",
                "/usr/bin",
                "--",
            ])
            .args(profile.argv());
    } else {
        command.arg("--ro-bind").arg(executable).args([
            "/module",
            "--remount-ro",
            "/",
            "--chdir",
            "/",
            "--",
            "/module",
        ]);
    }
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| "could not start module sandbox")?;

    // Both messages fit in a pipe. Excess output blocks the child until the
    // deadline, so neither the sandbox nor its output can stall agent polling.
    let sent = child.stdin.take().expect("piped stdin").write_all(input);
    let result = (|| {
        // A cold Python stdlib import on slow machines (including TCG guests)
        // can take several seconds; keep CPU bound unchanged and only widen wall time.
        let wall_timeout = if kind == RuntimeKind::Python3 {
            Duration::from_secs(10)
        } else {
            TIMEOUT
        };
        let deadline = Instant::now() + wall_timeout;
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
    #[test]
    fn package_reply_cannot_replace_host_observation() {
        for (observation, good, bad) in [
            (
                PackageObservation::Missing,
                b"\"missing\"".as_slice(),
                b"\"match\"".as_slice(),
            ),
            (
                PackageObservation::QueryError,
                b"\"query_error\"".as_slice(),
                b"\"missing\"".as_slice(),
            ),
            (
                PackageObservation::Installed("2-alt1".into()),
                b"\"mismatch\"".as_slice(),
                b"\"match\"".as_slice(),
            ),
        ] {
            let request = PackageRequest::new("sample", "1-alt1", observation).unwrap();
            assert!(checked_package_reply(&request, good).is_ok());
            assert_eq!(
                checked_package_reply(&request, bad),
                Err("unexpected package assessment")
            );
        }
    }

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
