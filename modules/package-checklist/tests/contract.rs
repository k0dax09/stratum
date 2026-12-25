use std::{
    io::Write,
    process::{Command, Output, Stdio},
};
use stratum_module_sdk::read_report::{
    OsRelease, Package, PackageState, Report, Request, Status, RESPONSE_LIMIT,
};
use PackageState::*;

const ID: &str = "package-checklist";

fn execute(input: &[u8]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_stratum-package-checklist"))
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    child.wait_with_output().unwrap()
}

fn packages(states: &[PackageState]) -> Vec<Package> {
    states
        .iter()
        .enumerate()
        .map(|(i, &state)| Package {
            name: format!("fixture-{i}-{}", "a".repeat(116)),
            state,
            version: (state == Installed).then(|| "1:2.0-alt1".into()),
        })
        .collect()
}

fn run(request: Request) -> Output {
    let mut bytes = Vec::new();
    request.write(&mut bytes).unwrap();
    execute(&bytes)
}

fn report(states: &[PackageState]) -> Report {
    let output = run(Request::new(ID, None, None, packages(states)).unwrap());
    assert!(output.status.success(), "{:?}", output.stderr);
    assert!(output.stderr.is_empty());
    assert!(output.stdout.len() <= RESPONSE_LIMIT);
    Report::read(output.stdout.as_slice(), ID).unwrap()
}

#[test]
fn three_distinct_states_and_exact_position_in_requested_order() {
    for (states, status) in [
        (vec![Installed], Status::Ok),
        (vec![Missing], Status::Critical),
        (vec![QueryError], Status::Warning),
        (
            vec![Installed, QueryError, Missing, Installed],
            Status::Critical,
        ),
        (vec![QueryError; 4], Status::Warning),
        (vec![Installed; 4], Status::Ok),
    ] {
        let r = report(&states);
        assert_eq!(r.status, status);
        let metric = |name| r.metrics.iter().find(|m| m.name == name).unwrap().value;
        assert_eq!(metric("requested"), states.len() as i64);
        for (state, name) in [
            (Installed, "installed"),
            (Missing, "missing"),
            (QueryError, "query_error"),
        ] {
            assert_eq!(
                metric(name),
                states.iter().filter(|&&s| s == state).count() as i64
            );
        }
        assert_eq!(r.labels.len(), states.len());
        for (i, (label, state)) in r.labels.iter().zip(states).enumerate() {
            assert_eq!(label.name, format!("package_{}", i + 1));
            assert_eq!(
                label.value,
                match state {
                    Installed => "installed",
                    Missing => "missing",
                    QueryError => "query_error",
                }
            );
        }
    }
}

#[test]
fn unrelated_or_missing_package_observations_refused() {
    let os = OsRelease {
        id: "altlinux".into(),
        version_id: None,
    };
    for values in [vec![], packages(&[Installed])] {
        let output = run(Request::new(ID, None, Some(os.clone()), values).unwrap());
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
    }
}

#[test]
fn malformed_duplicate_and_oversized_requests_rejected() {
    for bytes in [
        br#"{"id":"package-checklist","protocol":1,"schema":"read_report","inventory":null,"os_release":null,"packages":[]}"#.as_slice(),
        br#"{"id":"package-checklist","protocol":1,"schema":"read_report","inventory":null,"os_release":null,"packages":[{"name":"bash","state":"installed","version":null}]}"#.as_slice(),
        br#"{"id":"package-checklist","protocol":1,"schema":"read_report","inventory":null,"os_release":null,"packages":[{"name":"bash","state":"missing","version":null},{"name":"bash","state":"query_error","version":null}]}"#.as_slice(),
        br#"{"id":"other","protocol":1,"schema":"read_report","inventory":null,"os_release":null,"packages":[{"name":"bash","state":"installed","version":"1.0"}]}"#.as_slice(),
    ] {
        let output = execute(bytes);
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
    }
    assert!(!execute(&vec![b' '; 4097]).status.success());
}
