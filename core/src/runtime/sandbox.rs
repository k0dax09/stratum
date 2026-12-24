//! Bounded, networkless subprocess execution shared by signed modules and scripts.
use std::{
    io::{ErrorKind, Read, Write},
    os::fd::AsRawFd,
    path::Path,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};
use stratum_module_sdk::os_release::MESSAGE_LIMIT;

const TIMEOUT: Duration = Duration::from_secs(3);
// The largest existing request is read_report; individual codecs enforce
// their own smaller limits before entering the shared subprocess launcher.
const INPUT_LIMIT: usize = stratum_module_sdk::read_report::REQUEST_LIMIT;
// Reject a future wire-limit expansion until stdin is pumped nonblocking as well.
const _: () = assert!(INPUT_LIMIT <= 4096);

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
    // A cold Python stdlib import on slow machines (including TCG guests)
    // can take several seconds; keep CPU bound unchanged and widen wall time.
    let wall_timeout = if kind == RuntimeKind::Python3 {
        Duration::from_secs(10)
    } else {
        TIMEOUT
    };
    run_bounded(command, input, wall_timeout)
}

fn run_bounded(
    mut command: Command,
    input: &[u8],
    wall_timeout: Duration,
) -> Result<Vec<u8>, &'static str> {
    if input.len() > INPUT_LIMIT {
        return Err("module input exceeds size limit");
    }
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| "could not start module sandbox")?;
    let result = (|| {
        let deadline = Instant::now() + wall_timeout;
        let mut output = child.stdout.take().ok_or("could not read module output")?;
        let fd = output.as_raw_fd();
        // SAFETY: fd belongs to the live ChildStdout. Only its status flags
        // are read and changed; the sandbox's write end is not modified.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
            return Err("could not configure bounded module output");
        }
        // The largest supported frame is 4096 bytes (read_report), no
        // larger than Linux PIPE_BUF. Other codecs enforce their own limit.
        // Closing stdin signals EOF to the module.
        child
            .stdin
            .take()
            .ok_or("could not write module input")?
            .write_all(input)
            .map_err(|_| "module sandbox or executable failed")?;
        let mut bytes = [0u8; MESSAGE_LIMIT + 1];
        let mut length = 0;
        let mut eof = false;
        loop {
            if Instant::now() >= deadline {
                return Err("module timed out");
            }
            // Read while the subprocess runs. Byte 513 is sufficient evidence
            // of a contract violation; never wait for a flood to fill the pipe.
            while !eof {
                match output.read(&mut bytes[length..]) {
                    Ok(0) => eof = true,
                    Ok(count) => {
                        length += count;
                        if length > MESSAGE_LIMIT {
                            return Err("module output exceeds size limit");
                        }
                    }
                    Err(error) if error.kind() == ErrorKind::WouldBlock => break,
                    Err(error) if error.kind() == ErrorKind::Interrupted => {
                        if Instant::now() >= deadline {
                            return Err("module timed out");
                        }
                    }
                    Err(_) => return Err("could not read module output"),
                }
            }
            match child
                .try_wait()
                .map_err(|_| "could not wait for module sandbox")?
            {
                Some(status) if !status.success() => {
                    return Err("module sandbox or executable failed")
                }
                Some(_) if eof => return Ok(bytes[..length].to_vec()),
                _ => {}
            }
            // Even a successful process exit cannot trigger a blocking read
            // if a descendant inherited stdout. Both EOF and exit are required.
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err("module timed out");
            }
            thread::sleep(remaining.min(Duration::from_millis(10)));
        }
    })();
    if result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}

#[cfg(test)]
mod bounded_io_tests {
    use super::*;

    fn head(count: &str) -> Command {
        let mut command = Command::new("/usr/bin/head");
        command.args(["-c", count, "/dev/zero"]);
        command
    }

    #[test]
    fn accepts_exact_frame_and_rejects_flood_without_waiting_for_pipe_drain() {
        let deadline = Duration::from_secs(2);
        assert_eq!(
            run_bounded(head("512"), b"", deadline).unwrap(),
            vec![0; 512]
        );
        assert_eq!(
            run_bounded(head("513"), b"", deadline).unwrap_err(),
            "module output exceeds size limit"
        );
        assert_eq!(
            run_bounded(head("131072"), b"", deadline).unwrap_err(),
            "module output exceeds size limit"
        );
    }

    #[test]
    fn bounds_input_before_spawn_and_copies_valid_stdin() {
        assert_eq!(
            run_bounded(
                Command::new("/definitely-not-a-command"),
                &[0; INPUT_LIMIT + 1],
                Duration::from_secs(1)
            )
            .unwrap_err(),
            "module input exceeds size limit"
        );
        assert_eq!(
            run_bounded(
                Command::new("/usr/bin/cat"),
                b"message",
                Duration::from_secs(1)
            )
            .unwrap(),
            b"message"
        );
        // read_report can legitimately exceed the legacy 512-byte request.
        let mut read_large = Command::new("/bin/sh");
        read_large.args(["-c", "cat >/dev/null; printf ok"]);
        assert_eq!(
            run_bounded(read_large, &[0; INPUT_LIMIT], Duration::from_secs(1)).unwrap(),
            b"ok"
        );
    }

    #[test]
    fn deadline_covers_running_child_and_inherited_stdout_writer() {
        let mut slow = Command::new("/usr/bin/sleep");
        slow.arg("2");
        assert_eq!(
            run_bounded(slow, b"", Duration::from_millis(50)).unwrap_err(),
            "module timed out"
        );
        // This is an unsandboxed test only: the short-lived descendant inherits
        // stdout after the shell exits. No output read should wait for it.
        let mut held = Command::new("/bin/sh");
        held.args(["-c", "sleep 0.4 & exit 0"]);
        let result = run_bounded(held, b"", Duration::from_millis(50));
        thread::sleep(Duration::from_millis(500));
        assert_eq!(result.unwrap_err(), "module timed out");
    }
}
