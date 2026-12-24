use serde::Deserialize;
use stratum_module_sdk::read_report::{Report, Request};
#[derive(Deserialize)]
struct Vector {
    name: String,
    kind: String,
    input: String,
    valid: bool,
}
#[test]
fn read_report_vectors_are_shared() {
    let cases: Vec<Vector> =
        serde_json::from_str(include_str!("../conformance/read-report-vectors.json")).unwrap();
    for c in cases {
        let result = match c.kind.as_str() {
            "request" => Request::read(c.input.as_bytes(), "report").map(|_| ()),
            "response" => Report::read(c.input.as_bytes(), "report").map(|_| ()),
            _ => panic!("bad case kind"),
        };
        assert_eq!(result.is_ok(), c.valid, "{}: {:?}", c.name, result);
    }
}

#[test]
fn legacy_requests_omit_services_and_opt_in_requests_round_trip() {
    use stratum_module_sdk::read_report::{OsRelease, Service, ServiceState};
    let legacy = Request::new(
        "report",
        None,
        Some(OsRelease {
            id: "altlinux".into(),
            version_id: None,
        }),
        vec![],
    )
    .unwrap();
    let mut data = Vec::new();
    legacy.write(&mut data).unwrap();
    assert!(!String::from_utf8_lossy(&data).contains("services"));
    let extended = Request::new_with_services(
        "report",
        None,
        None,
        vec![],
        vec![Service {
            name: "sshd.service".into(),
            state: ServiceState::Active,
        }],
    )
    .unwrap();
    data.clear();
    extended.write(&mut data).unwrap();
    assert_eq!(Request::read(data.as_slice(), "report").unwrap(), extended);
}
