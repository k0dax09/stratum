use std::{
    io::Write,
    process::{Command, Output, Stdio},
};
use stratum_module_sdk::read_report::{
    Inventory, OsRelease, Package, PackageState, Report, Request, Service, ServiceState, Status,
    RESPONSE_LIMIT,
};
const ID: &str = "maintenance-readiness";
fn request(
    available: u64,
    total: u64,
    packages: &[PackageState],
    services: &[ServiceState],
) -> Request {
    Request::new_with_services(
        ID,
        Some(Inventory {
            architecture: "x86_64".into(),
            logical_cpus: 4,
            ram_bytes: 1 << 30,
            root_total_bytes: total,
            root_available_bytes: available,
        }),
        None,
        packages
            .iter()
            .enumerate()
            .map(|(i, &state)| Package {
                name: format!("pkg{i}"),
                state,
                version: (state == PackageState::Installed).then(|| "1-alt1".into()),
            })
            .collect(),
        services
            .iter()
            .enumerate()
            .map(|(i, &state)| Service {
                name: format!("fixture{i}.service"),
                state,
            })
            .collect(),
    )
    .unwrap()
}
fn invoke(r: &Request) -> Output {
    let mut input = Vec::new();
    r.write(&mut input).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_stratum-maintenance-readiness"))
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(&input).unwrap();
    child.wait_with_output().unwrap()
}
fn report(r: &Request) -> Report {
    let output = invoke(r);
    assert!(output.status.success(), "{:?}", output.stderr);
    assert!(output.stderr.is_empty());
    assert!(output.stdout.len() <= RESPONSE_LIMIT);
    Report::read(output.stdout.as_slice(), ID).unwrap()
}
fn metric(report: &Report, name: &str) -> i64 {
    report
        .metrics
        .iter()
        .find(|m| m.name == name)
        .unwrap()
        .value
}
#[test]
fn combines_disk_packages_and_service_health_without_overclaiming() {
    use PackageState::{Installed, Missing, QueryError};
    use ServiceState::{Active, Failed, Inactive};
    let r = report(&request(
        400,
        1000,
        &[Installed, QueryError, Missing, Installed],
        &[Active, Inactive, Failed, ServiceState::Missing],
    ));
    assert_eq!(r.status, Status::Critical);
    for (name, value) in [
        ("root_available_bp", 4000),
        ("packages_requested", 4),
        ("packages_missing", 1),
        ("packages_unknown", 1),
        ("services_requested", 4),
        ("services_bad", 2),
        ("services_uncertain", 1),
    ] {
        assert_eq!(metric(&r, name), value);
    }
}
#[test]
fn thresholds_uncertainty_and_critical_take_precedence() {
    use PackageState::{Installed, Missing, QueryError};
    use ServiceState::{Active, Failed, Inactive, Unknown};
    for (available, packages, services, expected) in [
        (101, Installed, Active, Status::Ok),
        (100, Installed, Active, Status::Warning),
        (51, Installed, Active, Status::Warning),
        (50, Installed, Active, Status::Critical),
        (1000, QueryError, Active, Status::Warning),
        (1000, Installed, Inactive, Status::Warning),
        (1000, Installed, Unknown, Status::Warning),
        (1000, Missing, Unknown, Status::Critical),
        (1000, QueryError, Failed, Status::Critical),
    ] {
        assert_eq!(
            report(&request(available, 1000, &[packages], &[services])).status,
            expected
        );
    }
    let max = report(&request(u64::MAX, u64::MAX, &[Installed; 4], &[Active; 4]));
    assert_eq!(metric(&max, "root_available_bp"), 10000);
    assert_eq!(max.status, Status::Ok);
}
#[test]
fn all_three_observation_types_are_required_and_unrelated_os_rejected() {
    use PackageState::Installed;
    use ServiceState::Active;
    let full = request(500, 1000, &[Installed], &[Active]);
    let mut cases = vec![];
    let mut r = full.clone();
    r.inventory = None;
    cases.push(r);
    let mut r = full.clone();
    r.packages.clear();
    cases.push(r);
    let mut r = full.clone();
    r.services.clear();
    cases.push(r);
    let mut r = full;
    r.os_release = Some(OsRelease {
        id: "altlinux".into(),
        version_id: None,
    });
    cases.push(r);
    for r in cases {
        let out = invoke(&r);
        assert!(!out.status.success());
        assert!(out.stdout.is_empty());
    }
}
