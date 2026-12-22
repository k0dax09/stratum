use serde::Deserialize;
use stratum_module_sdk::{
    package_assess::{Request, Verdict},
    Envelope,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Vector {
    name: String,
    kind: String,
    input: String,
    valid: bool,
    verdict: Option<String>,
}

#[test]
fn shared_protocol_conformance() {
    let fixtures = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/conformance/vectors.json"
    ));
    let vectors: Vec<Vector> = serde_json::from_str(fixtures).expect("valid fixture JSON");
    assert!(!vectors.is_empty(), "no shared vectors");
    let mut failures = Vec::new();
    for vector in vectors {
        let bytes = vector.input.as_bytes();
        let actual = match vector.kind.as_str() {
            // The Rust codec decodes the envelope; the application then must
            // check all ping fields, including the independently expected ID.
            "ping" => Envelope::read(bytes)
                .map_err(|e| e.to_string())
                .and_then(|ping| {
                    if ping == Envelope::ping("probe") {
                        Ok(None)
                    } else {
                        Err("unexpected ping envelope".into())
                    }
                }),
            "package_request" => Request::read(bytes)
                .map(|request| Some(request.verdict()))
                .map_err(|e| e.to_string()),
            "verdict" => Verdict::read(bytes).map(Some).map_err(|e| e.to_string()),
            other => panic!("unknown fixture kind {other}"),
        };
        match (vector.valid, actual) {
            (false, Ok(_)) => failures.push(format!("{}: accepted invalid input", vector.name)),
            (true, Err(error)) => {
                failures.push(format!("{}: rejected valid input: {error}", vector.name))
            }
            (true, Ok(actual)) => {
                let actual =
                    actual.map(|value| serde_json::to_value(value).expect("serializable verdict"));
                let expected = vector.verdict.map(serde_json::Value::String);
                if actual != expected {
                    failures.push(format!(
                        "{}: expected {expected:?}, got {actual:?}",
                        vector.name
                    ));
                }
            }
            (false, Err(_)) => {}
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
