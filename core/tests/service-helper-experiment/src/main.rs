//! One socket-activated request, only in a marked disposable no-NIC ALT VM.
//! Not installed or advertised by Stratum's agent or package.
use std::{
    collections::BTreeMap,
    fs::{self, OpenOptions},
    io::{Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{
            fs::{MetadataExt, OpenOptionsExt},
            net::UnixStream,
        },
    },
    path::Path,
    process::{Command, Stdio},
    time::{Duration, Instant},
};
use stratum_service_helper_experiment::{
    execute, parse_request, Journal, Observation, Op, Policy, Request, Result, State, MAX_FRAME,
    MAX_POLICY, UNIT,
};
const ROOT: &str = "/var/lib/stratum-service-helper-experiment";
const UNIT_FILE: &str = "/etc/systemd/system/stratum-service-control-fixture.service";
const UNIT_CONTENT:&[u8]=b"[Unit]\nDescription=Disposable Stratum service-control fixture\n[Service]\nType=simple\nExecStart=/usr/bin/sleep infinity\n";
const RETAINER: &str = "stratum-service-control-fixture-retain.target";
const RETAINER_FILE: &str = "/etc/systemd/system/stratum-service-control-fixture-retain.target";
const RETAINER_CONTENT: &[u8] = b"[Unit]\nDescription=Disposable Stratum service-control retention\nWants=stratum-service-control-fixture.service\nAfter=stratum-service-control-fixture.service\n";
const OUTPUT_LIMIT: usize = 4096;
const SYSTEMCTL: &str = "/usr/bin/systemctl";

fn safe_dir(path: &Path, private: bool) -> Result<()> {
    let meta = fs::symlink_metadata(path).map_err(|_| "unsafe_directory")?;
    if !meta.is_dir()
        || meta.uid() != 0
        || meta.mode() & 0o022 != 0
        || (private && meta.mode() & 0o777 != 0o700)
    {
        return Err("unsafe_directory");
    }
    Ok(())
}
fn root_path(path: &Path) -> Result<()> {
    let mut current = path;
    loop {
        safe_dir(current, false)?;
        match current.parent() {
            Some(parent) => current = parent,
            None => break,
        }
    }
    Ok(())
}
fn safe_file(path: &Path, private: bool, limit: u64) -> Result<Vec<u8>> {
    let parent = path.parent().ok_or("unsafe_file")?;
    root_path(parent)?;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .map_err(|_| "unsafe_file")?;
    let meta = file.metadata().map_err(|_| "unsafe_file")?;
    if !meta.is_file()
        || meta.uid() != 0
        || meta.nlink() != 1
        || meta.mode() & 0o022 != 0
        || (private && meta.mode() & 0o777 != 0o600)
        || meta.len() > limit
    {
        return Err("unsafe_file");
    }
    let mut bytes = Vec::new();
    file.take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "unsafe_file")?;
    if bytes.len() as u64 > limit {
        return Err("unsafe_file");
    }
    Ok(bytes)
}
fn bounded_pipe(mut pipe: impl Read) -> std::io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    (&mut pipe)
        .take((OUTPUT_LIMIT + 1) as u64)
        .read_to_end(&mut bytes)?;
    Ok(bytes)
}
fn command(seconds: &str, path: &str, args: &[&str]) -> Result<String> {
    let mut child = Command::new("/usr/bin/timeout")
        .args(["--kill-after=2s", seconds, path])
        .args(args)
        .env_clear()
        .env("LC_ALL", "C")
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|_| "command_failed")?;
    let stdout = child.stdout.take().ok_or("command_failed")?;
    let stderr = child.stderr.take().ok_or("command_failed")?;
    let out = std::thread::spawn(move || bounded_pipe(stdout));
    let err = std::thread::spawn(move || bounded_pipe(stderr));
    let status = child.wait().map_err(|_| "command_failed")?;
    let stdout = out
        .join()
        .map_err(|_| "command_failed")?
        .map_err(|_| "command_failed")?;
    let stderr = err
        .join()
        .map_err(|_| "command_failed")?
        .map_err(|_| "command_failed")?;
    if !status.success() || stdout.len() > OUTPUT_LIMIT || !stderr.is_empty() {
        return Err("command_failed");
    }
    String::from_utf8(stdout).map_err(|_| "command_failed")
}
fn ensure_fixture() -> Result<()> {
    if unsafe { libc::getuid() } != 0 || unsafe { libc::geteuid() } != 0 {
        return Err("root_required");
    }
    let os = fs::read_to_string("/etc/os-release").map_err(|_| "not_fixture")?;
    if !os
        .lines()
        .any(|l| l == "ALT_BRANCH_ID=p11" || l == "ALT_BRANCH_ID=\"p11\"")
    {
        return Err("not_fixture");
    }
    let args = fs::read_to_string("/proc/cmdline").map_err(|_| "not_fixture")?;
    if !args
        .split_whitespace()
        .any(|v| v == "stratum_service_helper_fixture=1")
    {
        return Err("not_fixture");
    }
    if command(
        "5s",
        "/usr/bin/findmnt",
        &["-n", "-o", "SOURCE,FSTYPE", "/"],
    )?
    .split_whitespace()
    .collect::<Vec<_>>()
        != ["/dev/vda", "ext4"]
    {
        return Err("not_fixture");
    }
    let net = fs::read_dir("/sys/class/net")
        .map_err(|_| "not_fixture")?
        .map(|v| v.map(|d| d.file_name()))
        .collect::<std::io::Result<Vec<_>>>()
        .map_err(|_| "not_fixture")?;
    if net.len() != 1 || net[0] != "lo" {
        return Err("not_fixture");
    }
    root_path(Path::new(ROOT))?;
    safe_dir(Path::new(ROOT), true)?;
    Ok(())
}
fn peer_uid(sock: &UnixStream) -> Result<u32> {
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: live socket and correctly sized writable credentials buffer.
    let rc = unsafe {
        libc::getsockopt(
            sock.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast(),
            &mut len,
        )
    };
    if rc != 0 || len as usize != std::mem::size_of::<libc::ucred>() {
        return Err("peer_denied");
    }
    Ok(cred.uid)
}
fn frame(sock: &mut UnixStream) -> Result<Vec<u8>> {
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut bytes = Vec::new();
    loop {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .ok_or("invalid_frame")?;
        if remaining.is_zero() {
            return Err("invalid_frame");
        }
        sock.set_read_timeout(Some(remaining))
            .map_err(|_| "invalid_frame")?;
        let mut buf = [0u8; 256];
        let n = sock.read(&mut buf).map_err(|_| "invalid_frame")?;
        if n == 0 {
            break;
        }
        bytes.extend_from_slice(&buf[..n]);
        if bytes.len() > MAX_FRAME {
            return Err("invalid_frame");
        }
    }
    Ok(bytes)
}
fn properties(raw: &str) -> Result<BTreeMap<&str, &str>> {
    let mut props = BTreeMap::new();
    for line in raw.lines() {
        let (k, v) = line.split_once('=').ok_or("ambiguous_unit")?;
        if props.insert(k, v).is_some() {
            return Err("ambiguous_unit");
        }
    }
    Ok(props)
}
fn parse_retainer(raw: &str) -> Result<()> {
    let props = properties(raw)?;
    let fields = [
        "Id",
        "Names",
        "LoadState",
        "ActiveState",
        "SubState",
        "FragmentPath",
        "DropInPaths",
        "NeedDaemonReload",
        "Job",
        "Wants",
    ];
    if props.len() != fields.len()
        || fields.iter().any(|key| !props.contains_key(key))
        || props["Id"] != RETAINER
        || props["Names"] != RETAINER
        || props["LoadState"] != "loaded"
        || props["ActiveState"] != "active"
        || props["SubState"] != "active"
        || props["FragmentPath"] != RETAINER_FILE
        || !props["DropInPaths"].is_empty()
        || props["NeedDaemonReload"] != "no"
        || !matches!(props["Job"], "0" | "")
        || props["Wants"] != UNIT
    {
        return Err("retainer_unavailable");
    }
    Ok(())
}
fn verify_retainer() -> Result<()> {
    if safe_file(Path::new(RETAINER_FILE), false, 1024)? != RETAINER_CONTENT {
        return Err("retainer_denied");
    }
    let raw = command(
        "5s",
        SYSTEMCTL,
        &[
            "--system",
            "show",
            "--no-pager",
            "--all",
            "--property=Id",
            "--property=Names",
            "--property=LoadState",
            "--property=ActiveState",
            "--property=SubState",
            "--property=FragmentPath",
            "--property=DropInPaths",
            "--property=NeedDaemonReload",
            "--property=Job",
            "--property=Wants",
            "--",
            RETAINER,
        ],
    )?;
    parse_retainer(&raw)
}
fn parse_show(raw: &str, boot: &str) -> Result<Observation> {
    let props = properties(raw)?;
    let fields = [
        "Id",
        "Names",
        "LoadState",
        "ActiveState",
        "SubState",
        "InvocationID",
        "StateChangeTimestampMonotonic",
        "FragmentPath",
        "DropInPaths",
        "NeedDaemonReload",
        "Job",
    ];
    if props.len() != fields.len() || fields.iter().any(|key| !props.contains_key(key)) {
        return Err("ambiguous_unit");
    }
    if props["Id"] != UNIT
        || props["Names"] != UNIT
        || props["LoadState"] != "loaded"
        || props["FragmentPath"] != UNIT_FILE
        || !props["DropInPaths"].is_empty()
        || props["NeedDaemonReload"] != "no"
        || !matches!(props["Job"], "0" | "")
    {
        return Err("ambiguous_unit");
    }
    let state = match (props["ActiveState"], props["SubState"]) {
        ("active", "running") => State::Active,
        ("inactive", "dead") => State::Inactive,
        _ => return Err("ambiguous_unit"),
    };
    let invocation = match props["InvocationID"] {
        "" | "00000000000000000000000000000000" => "-",
        value => value,
    };
    // A zero timestamp means systemd may have dropped the unit object and
    // reconstructed it. It cannot distinguish inactive generations (ABA).
    // A marked lab retainer pins it; never claim the reset value as success.
    let observation = Observation::parse(&[
        boot,
        match state {
            State::Active => "active",
            State::Inactive => "inactive",
        },
        invocation,
        props["StateChangeTimestampMonotonic"],
    ])?;
    if observation.changed == 0 {
        return Err("lost_unit_observation");
    }
    Ok(observation)
}
fn observe() -> Result<Observation> {
    if safe_file(Path::new(UNIT_FILE), false, 1024)? != UNIT_CONTENT {
        return Err("unit_contents_denied");
    }
    verify_retainer()?;
    let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .map_err(|_| "boot_unavailable")?
        .trim()
        .replace('-', "");
    let raw = command(
        "5s",
        SYSTEMCTL,
        &[
            "--system",
            "show",
            "--no-pager",
            "--all",
            "--property=Id",
            "--property=Names",
            "--property=LoadState",
            "--property=ActiveState",
            "--property=SubState",
            "--property=InvocationID",
            "--property=StateChangeTimestampMonotonic",
            "--property=FragmentPath",
            "--property=DropInPaths",
            "--property=NeedDaemonReload",
            "--property=Job",
            "--",
            UNIT,
        ],
    )?;
    let observed = parse_show(&raw, &boot)?;
    verify_retainer()?;
    Ok(observed)
}
fn invoke(op: Op) -> Result<()> {
    let _ = command(
        "15s",
        SYSTEMCTL,
        &[
            "--system",
            "--no-ask-password",
            "--job-mode=fail",
            op.verb(),
            "--",
            UNIT,
        ],
    )?;
    Ok(())
}
fn trusted_clock() -> Result<(String, stratum_service_lease::Clock)> {
    fn clock(id: libc::clockid_t) -> Result<i64> {
        let mut t = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: writable initialized timespec and constant valid clock ID.
        if unsafe { libc::clock_gettime(id, &mut t) } != 0
            || t.tv_sec < 0
            || !(0..1_000_000_000).contains(&t.tv_nsec)
        {
            return Err("lease_clock_denied");
        }
        Ok(t.tv_sec)
    }
    let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .map_err(|_| "boot_unavailable")?
        .trim()
        .replace('-', "");
    let boottime = clock(libc::CLOCK_BOOTTIME)?;
    let unix = clock(libc::CLOCK_REALTIME)?;
    Ok((boot, stratum_service_lease::Clock { unix, boottime }))
}
fn handle(sock: &mut UnixStream) -> Result<String> {
    let root = Path::new(ROOT);
    let policy = Policy::parse(&safe_file(
        &root.join("policy.tsv"),
        true,
        MAX_POLICY as u64,
    )?)?;
    policy.authorize_peer(peer_uid(sock)?)?;
    match parse_request(&frame(sock)?)? {
        Request::Observe => Ok(format!("OK\t{}\n", observe()?.encode())),
        Request::Control(request) => {
            let journal = Journal::open(&root.join("journal"), 0)?;
            let outcome = execute(&journal, &policy, &request, trusted_clock, observe, invoke)?;
            eprintln!(
                "service-helper experiment: action {} {} {}",
                request.id,
                request.op.verb(),
                match outcome {
                    stratum_service_helper_experiment::Outcome::Done(_) => "done",
                    stratum_service_helper_experiment::Outcome::Uncertain => "uncertain",
                }
            );
            Ok(outcome.encode())
        }
    }
}
fn main() {
    if let Err(code) = ensure_fixture() {
        eprintln!("service-helper experiment: {code}");
        std::process::exit(1);
    }
    // SAFETY: systemd Accept=yes service has one connected AF_UNIX socket
    // on stdin. Peer credentials are checked before frame parsing.
    let mut sock = unsafe { UnixStream::from_raw_fd(0) };
    if sock
        .set_write_timeout(Some(Duration::from_secs(2)))
        .is_err()
    {
        return;
    }
    let response = match handle(&mut sock) {
        Ok(reply) => reply,
        Err(code) => {
            eprintln!("service-helper experiment: {code}");
            format!("ERR\t{code}\n")
        }
    };
    let _ = sock.write_all(response.as_bytes());
}
#[cfg(test)]
mod tests {
    use super::*;
    fn show() -> String {
        format!("Id={UNIT}\nNames={UNIT}\nLoadState=loaded\nActiveState=active\nSubState=running\nInvocationID={}\nStateChangeTimestampMonotonic=99\nFragmentPath={UNIT_FILE}\nDropInPaths=\nNeedDaemonReload=no\nJob=0\n","11".repeat(16))
    }
    #[test]
    fn retainer_must_be_exact_active_and_reference_only_fixture() {
        let valid=format!("Id={RETAINER}\nNames={RETAINER}\nLoadState=loaded\nActiveState=active\nSubState=active\nFragmentPath={RETAINER_FILE}\nDropInPaths=\nNeedDaemonReload=no\nJob=\nWants={UNIT}\n");
        assert!(parse_retainer(&valid).is_ok());
        assert!(
            parse_retainer(&valid.replace("ActiveState=active", "ActiveState=inactive")).is_err()
        );
        assert!(
            parse_retainer(&valid.replace(&format!("Wants={UNIT}"), "Wants=sshd.service")).is_err()
        );
        assert!(parse_show(
            &show().replace(
                "StateChangeTimestampMonotonic=99",
                "StateChangeTimestampMonotonic=0"
            ),
            &"22".repeat(16)
        )
        .is_err());
    }
    #[test]
    fn strict_observation_rejects_alias_pending_dropins_and_transition() {
        let boot = "22".repeat(16);
        let valid = show();
        assert!(parse_show(&valid, &boot).is_ok());
        for (old, new) in [
            ("Job=0", "Job=4"),
            ("NeedDaemonReload=no", "NeedDaemonReload=yes"),
            (
                "DropInPaths=",
                "DropInPaths=/etc/systemd/system/override.conf",
            ),
            ("SubState=running", "SubState=start"),
            ("LoadState=loaded", "LoadState=masked"),
            (
                "Id=stratum-service-control-fixture.service",
                "Id=sshd.service",
            ),
            (
                "Names=stratum-service-control-fixture.service",
                "Names=stratum-service-control-fixture.service alias.service",
            ),
        ] {
            assert!(parse_show(&valid.replace(old, new), &boot).is_err());
        }
    }
}
