//! Host-only read of an explicit systemd service. The module receives typed
//! observations, never D-Bus handles, service-control permission or command text.
use std::path::Path;
use stratum_module_sdk::read_report::{self, Service, ServiceState};

const SYSTEMCTL: &str = "/usr/bin/systemctl";
const OUTPUT_LIMIT: usize = 1024;

pub(crate) fn available() -> bool {
    Path::new(SYSTEMCTL).is_file() && Path::new("/run/systemd/system").is_dir()
}

fn check_protocol(required: bool, supported: bool) -> Result<(), &'static str> {
    if required && !supported {
        Err("service observation protocol unavailable")
    } else {
        Ok(())
    }
}

/// Defense in depth against an unsupported assignment from the server, or
/// a service manager disappearing between the capability poll and execution.
pub(crate) fn require_protocol(required: bool) -> Result<(), &'static str> {
    check_protocol(required, !required || available())
}

fn classify(success: bool, stdout: &[u8], stderr: &[u8]) -> ServiceState {
    use ServiceState::*;
    if !success || !stderr.is_empty() || stdout.len() > OUTPUT_LIMIT {
        return QueryError;
    }
    let Ok(text) = std::str::from_utf8(stdout) else {
        return QueryError;
    };
    let (mut load, mut active) = (None, None);
    for line in text.lines() {
        let Some((key, value)) = line.split_once('=') else {
            return QueryError;
        };
        if value.is_empty() || !value.bytes().all(|b| b.is_ascii_lowercase() || b == b'-') {
            return QueryError;
        }
        match key {
            "LoadState" if load.is_none() => load = Some(value),
            "ActiveState" if active.is_none() => active = Some(value),
            _ => return QueryError,
        }
    }
    match (load, active) {
        (Some("not-found"), Some("inactive")) => Missing,
        (Some("loaded" | "masked" | "merged"), Some("active")) => Active,
        (Some("loaded" | "masked" | "merged"), Some("inactive")) => Inactive,
        (Some("loaded" | "masked" | "merged"), Some("failed")) => Failed,
        (Some(_), Some(_)) => Unknown,
        _ => QueryError,
    }
}

pub(crate) fn observe(name: &str) -> Result<Service, &'static str> {
    if !read_report::service_name(name) {
        return Err("invalid service name");
    }
    let state = if available() {
        // Fixed absolute command and fixed properties. '--' separates the
        // validated single unit from options; no shell or unit control.
        match super::timed_command(
            "5s",
            SYSTEMCTL,
            &[
                "show",
                "--no-pager",
                "--property=LoadState",
                "--property=ActiveState",
                "--",
                name,
            ],
        ) {
            Ok(output) => classify(output.status.success(), &output.stdout, &output.stderr),
            Err(_) => ServiceState::QueryError,
        }
    } else {
        ServiceState::QueryError
    };
    Ok(Service {
        name: name.into(),
        state,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use stratum_module_sdk::read_report::ServiceState::*;

    #[test]
    fn service_release_requires_local_platform_but_legacy_release_does_not() {
        assert!(check_protocol(false, false).is_ok());
        assert!(check_protocol(false, true).is_ok());
        assert!(check_protocol(true, true).is_ok());
        assert_eq!(
            check_protocol(true, false),
            Err("service observation protocol unavailable")
        );
    }

    #[test]
    fn systemctl_observation_distinguishes_active_failed_missing_and_unavailable() {
        for load_active in [
            ("loaded", "active", Active),
            ("loaded", "inactive", Inactive),
            ("loaded", "failed", Failed),
            ("not-found", "inactive", Missing),
            ("loaded", "activating", Unknown),
            ("masked", "inactive", Inactive),
            ("bad-setting", "inactive", Unknown),
            ("not-found", "active", Unknown),
        ] {
            let (load, state, wanted) = load_active;
            let value = format!("ActiveState={state}\nLoadState={load}\n");
            assert_eq!(
                classify(true, value.as_bytes(), b""),
                wanted,
                "{load}/{state}"
            );
        }
        for raw in [
            b"LoadState=loaded\n".as_slice(),
            b"LoadState=loaded\nActiveState=active\nActiveState=failed\n",
            b"LoadState=loaded\nActiveState=active\nCommand=unsafe\n",
            b"LoadState=\nActiveState=active\n",
            b"LoadState=loaded\nActiveState=\xff\n",
        ] {
            assert_eq!(classify(true, raw, b""), QueryError);
        }
        assert_eq!(
            classify(false, b"LoadState=loaded\nActiveState=active\n", b""),
            QueryError
        );
        assert_eq!(
            classify(true, b"LoadState=loaded\nActiveState=active\n", b"warning"),
            QueryError
        );
        assert_eq!(classify(true, &[b'x'; 1025], b""), QueryError);
    }
}
