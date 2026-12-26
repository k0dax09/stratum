//! The optional agent executable must preserve the existing shared CLI contract.
use serde::Deserialize;
use std::process::Command;

#[derive(Deserialize)]
struct Case {
    args: Vec<String>,
    code: i32,
    stdout: String,
    stderr: String,
}

const AGENT_COMMANDS: &[&str] = &[
    "agent-trust-plan",
    "agent-enroll",
    "agent-reissue",
    "agent-once",
    "agent-run",
    "agent-recovery-proof-submit",
    "agent-recovery-health-proof-submit",
    "agent-service-operation-observe",
    "agent-service-operation-run",
    "os-release-check",
    "snapshot-preflight",
    "script-check",
    "module-check",
    "module-package-assess",
];

#[test]
fn lean_agent_preserves_agent_contract_and_refuses_admin_commands() {
    let binary = env!("CARGO_BIN_EXE_stratum-agent");
    let cases: Vec<Case> =
        serde_json::from_str(include_str!("fixtures/command-contract.json")).unwrap();
    let mut shared = 0;
    let mut refused = 0;
    for case in cases {
        let output = Command::new(binary)
            .args(&case.args)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("LC_ALL", "C")
            .output()
            .unwrap();
        if case
            .args
            .first()
            .is_some_and(|arg| AGENT_COMMANDS.contains(&arg.as_str()))
        {
            shared += 1;
            assert_eq!(output.status.code(), Some(case.code), "{:?}", case.args);
            assert_eq!(output.stdout, case.stdout.as_bytes(), "{:?}", case.args);
            assert_eq!(output.stderr, case.stderr.as_bytes(), "{:?}", case.args);
        } else {
            refused += 1;
            assert_eq!(output.status.code(), Some(1), "{:?}", case.args);
            assert!(output.stdout.is_empty(), "{:?}", case.args);
            let stderr = String::from_utf8(output.stderr).unwrap();
            assert!(
                stderr.starts_with("Error: \"usage: stratum-agent {"),
                "{:?}: {stderr}",
                case.args
            );
            for forbidden in [
                "catalog-import",
                "server|",
                "migrate-sqlite",
                "support-export",
            ] {
                assert!(!stderr.contains(forbidden), "{:?}: {stderr}", case.args);
            }
        }
    }
    assert_eq!((shared, refused), (16, 18));
}
