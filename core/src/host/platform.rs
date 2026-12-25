use std::{
    fs::File,
    io::{self, Read, Result as IoResult},
    process::{Command, ExitStatus, Output, Stdio},
    thread,
};

pub(crate) fn read_text(path: &str, limit: u64) -> IoResult<String> {
    let mut text = String::new();
    File::open(path)?
        .take(limit + 1)
        .read_to_string(&mut text)?;
    if text.len() as u64 > limit {
        return Err(std::io::Error::other("system file exceeds size limit"));
    }
    Ok(text)
}

pub(crate) fn os_field<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    let value = text
        .lines()
        .filter_map(|line| line.split_once('='))
        .rfind(|(name, _)| *name == key)?
        .1
        .trim();
    let value = value
        .strip_prefix('"')
        .and_then(|inner| inner.strip_suffix('"'))
        .or_else(|| {
            value
                .strip_prefix('\'')
                .and_then(|inner| inner.strip_suffix('\''))
        })
        .unwrap_or(value);
    (!value.is_empty() && value.len() <= 128 && !value.chars().any(char::is_control))
        .then_some(value)
}

pub(crate) fn system_command(path: &str, args: &[&str]) -> IoResult<Output> {
    timed_command("10s", path, args)
}

// A bounded diagnostic/preview response per stream; never buffer arbitrary
// host command output in the agent. Actual installation only needs status.
const MAX_COMMAND_OUTPUT: u64 = 1024 * 1024;

fn command(seconds: &str, path: &str, args: &[&str]) -> Command {
    let mut command = Command::new("/usr/bin/timeout");
    command
        .args(["--kill-after=2s", seconds, path])
        .args(args)
        .env_clear()
        .env("LC_ALL", "C")
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .stdin(Stdio::null());
    command
}

fn read_stream(stream: impl Read) -> IoResult<Vec<u8>> {
    let mut data = Vec::new();
    stream.take(MAX_COMMAND_OUTPUT + 1).read_to_end(&mut data)?;
    if data.len() as u64 > MAX_COMMAND_OUTPUT {
        return Err(io::Error::other("host command output exceeds size limit"));
    }
    Ok(data)
}

pub(crate) fn timed_command(seconds: &str, path: &str, args: &[&str]) -> IoResult<Output> {
    let mut child = command(seconds, path, args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let stdout = child.stdout.take().expect("piped stdout");
    let stderr = child.stderr.take().expect("piped stderr");
    // Both pipes must be consumed concurrently, otherwise a command that
    // writes to one full pipe can block before closing the other. Dropping
    // an oversized pipe stops collection without allocating further bytes.
    let result = thread::scope(|scope| {
        let stderr_reader =
            thread::Builder::new().spawn_scoped(scope, move || read_stream(stderr))?;
        let stdout = read_stream(stdout);
        let stderr = stderr_reader
            .join()
            .map_err(|_| io::Error::other("host command output reader failed"))?;
        let status = child.wait()?;
        Ok(Output {
            status,
            stdout: stdout?,
            stderr: stderr?,
        })
    });
    if result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}

/// The mutating package operation never needs its command output. Do not
/// report an already applied installation as failed because of log volume.
pub(crate) fn timed_status(seconds: &str, path: &str, args: &[&str]) -> IoResult<ExitStatus> {
    command(seconds, path, args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_command_output_rejects_either_oversized_stream() {
        for redirect in ["", " >&2"] {
            let command = format!("head -c 1048577 /dev/zero{redirect}");
            assert!(
                timed_command("3s", "/bin/sh", &["-c", &command]).is_err(),
                "oversized stream must not be retained: {redirect}"
            );
        }
    }

    #[test]
    fn host_command_captures_both_streams_and_preserves_status() {
        let result = timed_command(
            "3s",
            "/bin/sh",
            &[
                "-c",
                "head -c 1048576 /dev/zero; head -c 1048576 /dev/zero >&2; exit 7",
            ],
        )
        .unwrap();
        assert_eq!(result.stdout.len(), 1048576);
        assert_eq!(result.stderr.len(), 1048576);
        assert_eq!(result.status.code(), Some(7));
    }
    #[test]
    fn status_only_command_ignores_log_volume_and_retains_timeout() {
        let result = timed_status(
            "3s",
            "/bin/sh",
            &[
                "-c",
                "head -c 1048577 /dev/zero; head -c 1048577 /dev/zero >&2; exit 7",
            ],
        )
        .unwrap();
        assert_eq!(result.code(), Some(7));
        let result = timed_status("0.1s", "/bin/sh", &["-c", "sleep 1"]).unwrap();
        assert_eq!(result.code(), Some(124));
        let output = timed_command("0.1s", "/bin/sh", &["-c", "sleep 1"]).unwrap();
        assert_eq!(output.status.code(), Some(124));
    }
}
