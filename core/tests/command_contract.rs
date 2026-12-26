//! Process-level CLI compatibility snapshot on an empty configuration.
use serde::Deserialize;
use std::process::Command;

#[derive(Deserialize)]
struct Case {
    args: Vec<String>,
    code: i32,
    stdout: String,
    stderr: String,
}

#[test]
fn command_errors_and_fail_closed_defaults_remain_compatible() {
    let cases: Vec<Case> =
        serde_json::from_str(include_str!("fixtures/command-contract.json")).unwrap();
    for case in cases {
        let output = Command::new(env!("CARGO_BIN_EXE_stratum-core"))
            .args(&case.args)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("LC_ALL", "C")
            .output()
            .unwrap();
        let expected = if !cfg!(feature = "postgres-storage")
            && case.args.first().is_some_and(|arg| arg == "migrate-sqlite")
        {
            "Error: \"migration requires the postgres-storage build feature\"\n"
        } else {
            &case.stderr
        };
        assert_eq!(output.status.code(), Some(case.code), "{:?}", case.args);
        assert_eq!(output.stdout, case.stdout.as_bytes(), "{:?}", case.args);
        assert_eq!(output.stderr, expected.as_bytes(), "{:?}", case.args);
    }
}
