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
