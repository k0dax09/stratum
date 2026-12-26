use std::io::Write;
use std::process::{Command, Output, Stdio};
use stratum_module_sdk::read_report::{
    Inventory, OsRelease, Report, Request, Status, RESPONSE_LIMIT,
};

const ID: &str = "capacity-report";

fn execute(input: &[u8]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_stratum-capacity-report"))
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    child.wait_with_output().unwrap()
}

fn run(request: Request) -> Output {
    let mut bytes = Vec::new();
    request.write(&mut bytes).unwrap();
    execute(&bytes)
}

fn inventory(total: u64, available: u64) -> Inventory {
    Inventory {
        architecture: "x86_64".into(),
        logical_cpus: 4,
        ram_bytes: 8 * 1024 * 1024 * 1024,
        root_total_bytes: total,
        root_available_bytes: available,
    }
}

fn report(total: u64, available: u64) -> Report {
    let output = run(Request::new(ID, Some(inventory(total, available)), None, vec![]).unwrap());
    assert!(output.status.success(), "{:?}", output.stderr);
    assert!(output.stderr.is_empty());
    assert!(output.stdout.len() <= RESPONSE_LIMIT);
    Report::read(output.stdout.as_slice(), ID).unwrap()
}

#[test]
fn exact_free_space_boundaries_and_advisory_status() {
    for (available, expected) in [
        (0, Status::Critical),
        (500, Status::Critical),
        (501, Status::Warning),
        (1000, Status::Warning),
        (1001, Status::Ok),
        (10_000, Status::Ok),
    ] {
        let r = report(10_000, available);
        assert_eq!(r.status, expected, "available={available}");
        assert_eq!(
            r.metrics
                .iter()
                .find(|m| m.name == "root_available_bp")
                .unwrap()
                .value,
            available as i64
        );
    }
    // Crossing a threshold by less than one basis point must not be rounded
    // back into the more severe status.
    assert_eq!(report(1_000_000, 50_001).status, Status::Warning);
    assert_eq!(report(1_000_000, 100_001).status, Status::Ok);
}

#[test]
fn exact_capacity_metrics_and_architecture() {
    let mib = 1024 * 1024;
    let r = report(1000 * mib, 200 * mib);
    let expected = [
        ("logical_cpus", 4),
        ("ram_total_mib", 8192),
        ("root_total_mib", 1000),
        ("root_available_mib", 200),
        ("root_available_bp", 2000),
    ];
    assert_eq!(r.metrics.len(), expected.len());
    for (name, value) in expected {
        assert_eq!(
            r.metrics.iter().find(|m| m.name == name).unwrap().value,
            value
        );
    }
    assert_eq!(r.labels.len(), 1);
    assert_eq!(r.labels[0].name, "architecture");
    assert_eq!(r.labels[0].value, "x86_64");
}

#[test]
fn maximum_inventory_values_do_not_overflow_or_exceed_wire_budget() {
    let r = report(u64::MAX, u64::MAX - 1);
    assert_eq!(r.status, Status::Ok);
    assert_eq!(
        r.metrics
            .iter()
            .find(|m| m.name == "root_available_bp")
            .unwrap()
            .value,
        9999
    );
    assert_eq!(
        r.metrics
            .iter()
            .find(|m| m.name == "root_total_mib")
            .unwrap()
            .value,
        (u64::MAX / (1024 * 1024)) as i64
    );
}

#[test]
fn missing_inventory_and_invalid_request_fail_without_output() {
    let output = run(Request::new(
        ID,
        None,
        Some(OsRelease {
            id: "altlinux".into(),
            version_id: None,
        }),
        vec![],
    )
    .unwrap());
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    let output = execute(br#"{"id":"capacity-report","protocol":1,"schema":"read_report","inventory":{"architecture":"x86_64","logical_cpus":1,"ram_bytes":1,"root_total_bytes":0,"root_available_bytes":0},"os_release":null,"packages":[]}"#);
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    let output = run(Request::new("other", Some(inventory(100, 50)), None, vec![]).unwrap());
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
}
