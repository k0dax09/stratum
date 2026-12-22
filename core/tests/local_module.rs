#[test]
fn unlisted_module_is_rejected() {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_stratum-core"))
        .args(["module-check", "probe"])
        .env_clear()
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("module is not trusted"),
        "{out:?}"
    );
}

#[test]
fn invalid_manifests_fail_before_spawn() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("probe");
    std::fs::create_dir(&dir).unwrap();
    for (key, value) in [
        ("id", serde_json::json!("other")),
        ("schema", serde_json::json!("shell")),
        ("protocol", serde_json::json!(2)),
        ("permissions", serde_json::json!(["package.install"])),
    ] {
        let mut manifest: serde_json::Value =
            serde_json::from_str(include_str!("../modules/probe/manifest.json")).unwrap();
        manifest[key] = value;
        std::fs::write(dir.join("manifest.json"), manifest.to_string()).unwrap();
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_stratum-core"))
            .args(["module-check", "probe"])
            .env_clear()
            .env("STRATUM_MODULE_DIR", root.path())
            .env("STRATUM_TRUSTED_MODULES", "probe")
            .output()
            .unwrap();
        assert!(!out.status.success());
        assert!(String::from_utf8_lossy(&out.stderr).contains("unsupported module manifest"));
    }
}

#[test]
fn probe_reply_contract_distinguishes_wrong_and_invalid_messages() {
    use stratum_module_sdk::Envelope;

    let expected = Envelope::ping("fixture").pong();
    let cases = [
        (
            &br#"{"id":"fixture","protocol":1,"schema":"ping","payload":"pong"}"#[..],
            true,
        ),
        (
            &br#"{"id":"fixture","protocol":2,"schema":"ping","payload":"pong"}"#[..],
            false,
        ),
        (
            &br#"{"id":"fixture","protocol":1,"schema":"ping","payload":"not-pong"}"#[..],
            false,
        ),
    ];
    for (bytes, matches) in cases {
        assert_eq!(Envelope::read(bytes).unwrap() == expected, matches);
    }
    assert!(Envelope::read(&b"{"[..]).is_err());
    let oversized = vec![b' '; stratum_module_sdk::MESSAGE_LIMIT + 1];
    assert!(Envelope::read(oversized.as_slice()).is_err());
}
