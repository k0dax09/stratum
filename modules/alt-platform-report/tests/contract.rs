use std::process::{Command, Output, Stdio};
use stratum_module_sdk::read_report::{
    Inventory, OsRelease, Report, Request, Status, RESPONSE_LIMIT,
};

const ID: &str = "alt-platform-report";

fn run(arch: Option<&str>, os: Option<(&str, Option<&str>)>) -> Output {
    let request = Request::new(
        ID,
        arch.map(|architecture| Inventory {
            architecture: architecture.into(),
            logical_cpus: 4,
            ram_bytes: 1024,
            root_total_bytes: 1024,
            root_available_bytes: 512,
        }),
        os.map(|(id, version_id)| OsRelease {
            id: id.into(),
            version_id: version_id.map(str::to_owned),
        }),
        vec![],
    )
    .unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_stratum-alt-platform-report"))
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    request.write(child.stdin.take().unwrap()).unwrap();
    child.wait_with_output().unwrap()
}

fn report(arch: &str, os: &str, version: Option<&str>) -> Report {
    let output = run(Some(arch), Some((os, version)));
    assert!(output.status.success(), "{:?}", output.stderr);
    assert!(output.stdout.len() <= RESPONSE_LIMIT);
    Report::read(output.stdout.as_slice(), ID).unwrap()
}

#[test]
fn baseline_and_exact_version_classification() {
    for version in ["11", "11.0", "11.3", "11.3.1"] {
        let r = report("x86_64", "altlinux", Some(version));
        assert_eq!(r.status, Status::Ok);
        assert!(r
            .labels
            .iter()
            .any(|l| l.name == "version_id" && l.value == version));
        assert_eq!(
            r.metrics
                .iter()
                .find(|m| m.name == "baseline_match")
                .unwrap()
                .value,
            1
        );
    }
    for version in [
        None,
        Some("10"),
        Some("110"),
        Some("11.beta"),
        Some("011"),
        Some("11.03"),
        Some("11."),
    ] {
        let r = report("x86_64", "altlinux", version);
        assert_eq!(r.status, Status::Warning, "{version:?}");
        assert_eq!(
            r.metrics
                .iter()
                .find(|m| m.name == "baseline_match")
                .unwrap()
                .value,
            0
        );
    }
}

#[test]
fn mismatches_are_advisory_not_an_update_grant() {
    for (arch, dist) in [("aarch64", "altlinux"), ("x86_64", "other")] {
        let r = report(arch, dist, Some("11"));
        assert_eq!(r.status, Status::Critical);
        assert_eq!(
            r.metrics
                .iter()
                .find(|m| m.name == "baseline_match")
                .unwrap()
                .value,
            0
        );
    }
}

#[test]
fn missing_required_observations_refused_without_report() {
    for output in [
        run(None, Some(("altlinux", Some("11")))),
        run(Some("x86_64"), None),
    ] {
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
    }
}

#[test]
fn long_version_stays_inside_report_contract() {
    let long = "1".repeat(128);
    let r = report("x86_64", "altlinux", Some(&long));
    assert_eq!(r.status, Status::Warning);
    assert!(!r.labels.iter().any(|l| l.name == "version_id"));
}

#[test]
fn maximum_valid_observation_labels_fit_wire_budget() {
    let r = report(&"a".repeat(32), &"b".repeat(64), Some(&"1".repeat(16)));
    assert_eq!(r.status, Status::Critical);
    assert!(r
        .labels
        .iter()
        .any(|l| l.name == "distribution" && l.value.len() == 64));
}
