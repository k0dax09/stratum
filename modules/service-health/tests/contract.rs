use std::{
    io::Write,
    process::{Command, Output, Stdio},
};
use stratum_module_sdk::read_report::{
    OsRelease, Report, Request, Service, ServiceState, Status, RESPONSE_LIMIT,
};
use ServiceState::*;

const ID: &str = "service-health";
const STATES: [ServiceState; 6] = [Active, Inactive, Failed, Missing, Unknown, QueryError];
const METRICS: [&str; 6] = [
    "services_active",
    "services_inactive",
    "services_failed",
    "services_missing",
    "services_unknown",
    "services_query_error",
];

fn execute(input: &[u8]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_stratum-service-health"))
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    child.wait_with_output().unwrap()
}

fn observations(states: &[ServiceState]) -> Vec<Service> {
    states
        .iter()
        .enumerate()
        .map(|(i, &state)| Service {
            name: format!("fixture-{i}.service"),
            state,
        })
        .collect()
}

fn run(request: Request) -> Output {
    let mut bytes = Vec::new();
    request.write(&mut bytes).unwrap();
    execute(&bytes)
}

fn report(states: &[ServiceState]) -> Report {
    let output =
        run(Request::new_with_services(ID, None, None, vec![], observations(states)).unwrap());
    assert!(output.status.success(), "{:?}", output.stderr);
    assert!(output.stderr.is_empty());
    assert!(output.stdout.len() <= RESPONSE_LIMIT);
    Report::read(output.stdout.as_slice(), ID).unwrap()
}

fn metric(report: &Report, name: &str) -> i64 {
    report
        .metrics
        .iter()
        .find(|metric| metric.name == name)
        .unwrap()
        .value
}

#[test]
fn each_service_state_has_distinct_count_and_advisory_severity() {
    for (state, expected) in [
        (Active, Status::Ok),
        (Inactive, Status::Warning),
        (Failed, Status::Critical),
        (Missing, Status::Critical),
        (Unknown, Status::Warning),
        (QueryError, Status::Warning),
    ] {
        let r = report(&[state]);
        assert_eq!(r.status, expected);
        assert_eq!(metric(&r, "services_observed"), 1);
        for (&candidate, name) in STATES.iter().zip(METRICS) {
            assert_eq!(metric(&r, name), i64::from(candidate == state));
        }
    }
}

#[test]
fn mixed_services_preserve_counts_and_critical_precedence_in_any_order() {
    for states in [
        [Active, Unknown, Failed, QueryError],
        [Missing, Active, Inactive, Active],
        [QueryError, Failed, Unknown, Active],
    ] {
        let r = report(&states);
        assert_eq!(r.status, Status::Critical);
        assert_eq!(r.metrics.len(), 7);
        assert_eq!(metric(&r, "services_observed"), 4);
        for (&state, name) in STATES.iter().zip(METRICS) {
            assert_eq!(
                metric(&r, name),
                states.iter().filter(|&&s| s == state).count() as i64
            );
        }
    }
    assert_eq!(report(&[Active; 4]).status, Status::Ok);
    assert_eq!(
        report(&[Active, Inactive, Unknown, QueryError]).status,
        Status::Warning
    );
}

#[test]
fn no_service_observation_or_unrelated_observation_fails_without_output() {
    let os = OsRelease {
        id: "altlinux".into(),
        version_id: None,
    };
    for services in [vec![], observations(&[Active])] {
        let output =
            run(Request::new_with_services(ID, None, Some(os.clone()), vec![], services).unwrap());
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
    }
}

#[test]
fn invalid_wire_request_fails_without_output() {
    for bytes in [
        br#"{"id":"service-health","protocol":1,"schema":"read_report","inventory":null,"os_release":null,"packages":[],"services":[]}"#.as_slice(),
        br#"{"id":"service-health","protocol":1,"schema":"read_report","inventory":null,"os_release":null,"packages":[],"services":[{"name":"bad;service","state":"active"}]}"#.as_slice(),
        br#"{"id":"service-health","protocol":1,"schema":"read_report","inventory":null,"os_release":null,"packages":[],"services":[{"name":"a.service","state":"active"},{"name":"a.service","state":"failed"}]}"#.as_slice(),
        br#"{"id":"other","protocol":1,"schema":"read_report","inventory":null,"os_release":null,"packages":[],"services":[{"name":"a.service","state":"active"}]}"#.as_slice(),
        br#"{"id":"service-health","protocol":1,"schema":"read_report","inventory":null,"os_release":null,"packages":[],"services":[{"name":"a.service","state":"starting"}]}"#.as_slice(),
    ] {
        let output=execute(bytes);
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
    }
    let output = execute(&vec![b' '; 4097]);
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
}
