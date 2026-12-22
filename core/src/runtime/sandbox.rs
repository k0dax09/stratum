//! Bounded, networkless subprocess execution shared by signed modules and scripts.
use std::{
    io::{Read, Write},
    path::Path,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};
use stratum_module_sdk::os_release::MESSAGE_LIMIT;

const TIMEOUT: Duration = Duration::from_secs(3);

pub(crate) fn run_sandbox_kind(
    executable: &Path,
    kind: crate::module_bundle::RuntimeKind,
    input: &[u8],
) -> Result<Vec<u8>, &'static str> {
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
