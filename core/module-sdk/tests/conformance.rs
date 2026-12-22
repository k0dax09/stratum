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

// Legacy os_release remains a distinct v1 wire format; no implicit wrapping.
#[test]
fn legacy_os_release_is_not_an_envelope_or_package_request() {
    use stratum_module_sdk::os_release::{read_observation, write_observation};
    let legacy = br#"{"id":"altlinux","version_id":"11"}"#;
    let observation = read_observation(legacy.as_slice()).unwrap();
    let mut output = Vec::new();
    write_observation(&mut output, &observation).unwrap();
    assert_eq!(output.strip_suffix(b"\n"), Some(legacy.as_slice()));
    assert!(Envelope::read(legacy.as_slice()).is_err());
    assert!(Request::read(legacy.as_slice()).is_err());
    assert!(read_observation(
        br#"{"id":"probe","protocol":1,"schema":"ping","payload":"ping"}"#.as_slice()
    )
    .is_err());
    assert!(read_observation(
        br#"{"package":"bash","desired_version":"1-alt1","observation":{"state":"missing"}}"#
            .as_slice()
    )
    .is_err());
}
