//! Fixed local root peer protocol, only for the marked disposable lab helper.
//! No shell, arbitrary path, retry, or fallback.
use crate::service_operations_contract::{
    id_valid, Command, Denial, Observation, Report, State, Verb, UNIT,
};
use std::{
    fs,
    io::{Read, Write},
    net::Shutdown,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::{
            fs::{FileTypeExt, MetadataExt},
            net::UnixStream,
        },
    },
    path::Path,
    time::{Duration, Instant},
};

const SOCKET: &str = "/run/stratum-service-helper-experiment.sock";
const MAX: usize = stratum_service_lease::MAX_FRAME;
type Result<T> = std::result::Result<T, &'static str>;

fn protected_socket() -> Result<fs::Metadata> {
    let path = Path::new(SOCKET);
    let mut parent = path.parent();
    while let Some(dir) = parent {
        let m = fs::symlink_metadata(dir).map_err(|_| "unsafe helper directory")?;
        if !m.is_dir() || m.uid() != 0 || m.mode() & 0o022 != 0 {
            return Err("unsafe helper directory");
        }
        parent = dir.parent();
    }
    let m = fs::symlink_metadata(path).map_err(|_| "helper socket unavailable")?;
    if !m.file_type().is_socket() || m.uid() != 0 || m.mode() & 0o777 != 0o660 || m.nlink() != 1 {
        return Err("unsafe helper socket");
    }
    Ok(m)
}

fn connect() -> Result<UnixStream> {
    let before = protected_socket()?;
    // Linux AF_UNIX nonblocking connect rejects backlog pressure instead of
    // waiting indefinitely. No next connection attempt.
    let fd = unsafe {
        libc::socket(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            0,
        )
    };
    if fd < 0 {
        return Err("helper socket unavailable");
    }
    // SAFETY: ownership of freshly opened descriptor.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    // SAFETY: zeroed plain sockaddr_un, fixed NUL-terminated pathname shorter than sun_path.
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (dst, src) in addr.sun_path.iter_mut().zip(SOCKET.bytes()) {
        *dst = src as libc::c_char;
    }
    // SAFETY: descriptor valid; fully initialized sockaddr_un.
    if unsafe {
        libc::connect(
            fd.as_raw_fd(),
            (&addr as *const libc::sockaddr_un).cast(),
            std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t,
        )
    } != 0
    {
        return Err("helper socket unavailable");
    }
    let sock = UnixStream::from(fd);
    let after = protected_socket()?;
    if (before.dev(), before.ino()) != (after.dev(), after.ino()) {
        return Err("helper socket changed");
    }
    let mut cred = libc::ucred {
        pid: 0,
        uid: u32::MAX,
        gid: u32::MAX,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: live connected socket and initialized writable credentials buffer.
    if unsafe {
        libc::getsockopt(
            sock.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast(),
            &mut len,
        )
    } != 0
        || len as usize != std::mem::size_of::<libc::ucred>()
        || cred.uid != 0
        || cred.pid <= 0
    {
        return Err("helper peer is not root");
    }
    sock.set_nonblocking(false)
        .map_err(|_| "helper socket unavailable")?;
    Ok(sock)
}
fn exchange(mut sock: UnixStream, frame: &str, budget: Duration) -> Result<String> {
    if frame.len() > MAX {
        return Err("invalid helper frame");
    }
    let deadline = Instant::now()
        .checked_add(budget)
        .ok_or("helper deadline")?;
    sock.set_write_timeout(Some(Duration::from_secs(2)))
        .map_err(|_| "helper I/O failed")?;
    sock.write_all(frame.as_bytes())
        .map_err(|_| "helper I/O failed")?;
    sock.shutdown(Shutdown::Write)
        .map_err(|_| "helper I/O failed")?;
    let mut bytes = Vec::new();
    loop {
        let left = deadline
            .checked_duration_since(Instant::now())
            .filter(|v| !v.is_zero())
            .ok_or("helper deadline")?;
        sock.set_read_timeout(Some(left))
            .map_err(|_| "helper I/O failed")?;
        let mut buffer = [0; MAX + 1];
        let n = sock.read(&mut buffer).map_err(|_| "helper I/O failed")?;
        if n == 0 {
            break;
        }
        bytes.extend_from_slice(&buffer[..n]);
        if bytes.len() > MAX {
            return Err("oversized helper response");
        }
    }
    let raw = String::from_utf8(bytes).map_err(|_| "invalid helper response")?;
    if !raw.ends_with('\n') || raw[..raw.len() - 1].contains('\n') {
        return Err("invalid helper response");
    }
    Ok(raw)
}

fn parse_observation(raw: &str) -> Result<Observation> {
    let fields: Vec<_> = raw
        .strip_suffix('\n')
        .ok_or("invalid helper observation")?
        .split('\t')
        .collect();
    let ["OK", boot, state, invocation, changed] = fields.as_slice() else {
        return Err("invalid helper observation");
    };
    let state = match *state {
        "active" => State::Active,
        "inactive" => State::Inactive,
        _ => return Err("invalid helper observation"),
    };
    let value = changed
        .parse::<u64>()
        .map_err(|_| "invalid helper observation")?;
    if value.to_string() != *changed {
        return Err("invalid helper observation");
    }
    let observation = Observation {
        boot: (*boot).into(),
        state,
        invocation: if *invocation == "-" {
            None
        } else {
            Some((*invocation).into())
        },
        changed: value,
    };
    if !observation.valid() {
        return Err("invalid helper observation");
    }
    Ok(observation)
}
pub(super) fn observe() -> Result<Observation> {
    parse_observation(&exchange(
        connect()?,
        &format!("observe\t{UNIT}\n"),
        Duration::from_secs(22),
    )?)
}

fn frame(id: &str, command: &Command) -> Result<String> {
    if !id_valid(id) || !command.valid() {
        return Err("invalid service operation command");
    }
    let verb = match command.verb {
        Verb::Start => "start",
        Verb::Stop => "stop",
        Verb::Restart => "restart",
    };
    let state = match command.before.state {
        State::Active => "active",
        State::Inactive => "inactive",
    };
    Ok(format!(
        "control\t{id}\t{verb}\t{UNIT}\t{}\t{state}\t{}\t{}\n",
        command.before.boot,
        command.before.invocation.as_deref().unwrap_or("-"),
        command.before.changed
    ))
}
fn outcome(raw: &str, command: &Command) -> Report {
    match raw {
        "ERR\toperation_denied\n" => Report::Denied {
            reason: Denial::PolicyDenied,
        },
        "ERR\tstale_precondition\n" => Report::Denied {
            reason: Denial::StalePrecondition,
        },
        "ERR\tinvalid_precondition\n" => Report::Denied {
            reason: Denial::InvalidPrecondition,
        },
        _ => match parse_observation(raw) {
            Ok(after) if command.confirms(&after) => Report::Applied { after },
            // Unknown errors (including journal conflict, disconnect, malformed
            // or uncertain result) can never be a successful or definite denial.
            _ => Report::Uncertain,
        },
    }
}
pub(super) fn control(
    id: &str,
    command: &Command,
    signed: Option<&str>,
    budget: Duration,
) -> Report {
    let local = match signed {
        Some(exact) => Ok(exact.to_owned()),
        None => frame(id, command),
    };
    let result = local.and_then(|f| exchange(connect()?, &f, budget));
    match result {
        Ok(raw) => outcome(&raw, command),
        Err(_) => Report::Uncertain,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_frames_and_outcomes() {
        let before = parse_observation(&format!(
            "OK\t{}\tactive\t{}\t19\n",
            "11".repeat(16),
            "22".repeat(16)
        ))
        .unwrap();
        let command = Command {
            unit: UNIT.into(),
            verb: Verb::Restart,
            before,
        };
        let id = "ab".repeat(16);
        assert_eq!(
            frame(&id, &command).unwrap(),
            format!(
                "control\t{id}\trestart\t{UNIT}\t{}\tactive\t{}\t19\n",
                "11".repeat(16),
                "22".repeat(16)
            )
        );
        let after = format!("OK\t{}\tactive\t{}\t20\n", "11".repeat(16), "33".repeat(16));
        assert!(matches!(outcome(&after, &command), Report::Applied { .. }));
        for bad in [
            "UNCERTAIN\n",
            "ERR\taction_id_conflict\n",
            "ERR\tjournal_unavailable\n",
            "OK\n",
            &after.replace("20\n", "19\n"),
            &after.replace("active", "inactive\textra"),
        ] {
            assert_eq!(outcome(bad, &command), Report::Uncertain);
        }
        assert_eq!(
            outcome("ERR\tstale_precondition\n", &command),
            Report::Denied {
                reason: Denial::StalePrecondition
            }
        );
        assert!(parse_observation(&after.replace("20\n", "020\n")).is_err());
    }
    #[test]
    fn one_frame_over_socket_and_reject_trailing_reply() {
        let (a, mut b) = UnixStream::pair().unwrap();
        let t = std::thread::spawn(move || {
            let mut raw = String::new();
            b.read_to_string(&mut raw).unwrap();
            assert_eq!(raw, "observe\tstratum-service-control-fixture.service\n");
            b.write_all(b"UNCERTAIN\nextra\n").unwrap();
        });
        assert!(exchange(a, &format!("observe\t{UNIT}\n"), Duration::from_secs(2)).is_err());
        t.join().unwrap();
    }
}
