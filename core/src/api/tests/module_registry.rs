use super::*;
use crate::{
    module_bundle::{self, Release, SignedRelease},
    modules::{
        registry_cache::Cache,
        registry_index::{self, tests as index_fixture},
        registry_transport::tests::serve_fixture,
    },
};
use ring::signature::{Ed25519KeyPair, KeyPair};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
fn packet(id: &str, publisher: &str, signer: &Ed25519KeyPair) -> (Value, Vec<u8>) {
    let artifact = b"print('probe')\n";
    let release = Release {
        id: id.into(),
        version: "1.0.0".into(),
        protocol: 1,
        schema: "ping".into(),
        platform: "linux-x86_64-python3".into(),
        publisher: publisher.into(),
        author: "Lab".into(),
        license: "Apache-2.0".into(),
        permissions: vec![],
        size: artifact.len() as u64,
        sha256: hex(&registry_index::hash(artifact)),
    };
    let signed = SignedRelease {
        signature: hex(signer
            .sign(&module_bundle::signing_bytes(&release))
            .as_ref()),
        release: release.clone(),
    };
    use base64::Engine;
    let body = serde_json::to_vec(&json!({"signed_release":signed,"artifact_base64":base64::engine::general_purpose::STANDARD.encode(artifact)})).unwrap();
    (
        json!({"id":id,"version":release.version,"publisher":publisher,"package_size":body.len(),
        "package_sha256":hex(&registry_index::hash(&body)),"artifact_sha256":release.sha256,"title":"Probe"}),
        body,
    )
}
fn reply(path: &str, body: &[u8]) -> (String, String) {
    (
        format!("GET {path} HTTP/1.1\r\n"),
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            std::str::from_utf8(body).unwrap()
        ),
    )
}
fn package_reply(entry: &Value, body: &[u8]) -> (String, String) {
    reply(
        &format!(
            "/packages/{}.stratummod",
            entry["package_sha256"].as_str().unwrap()
        ),
        body,
    )
}
fn selector(entry: &Value, sequence: u64) -> Value {
    json!({"sequence":sequence,"id":entry["id"],"version":entry["version"],"package_sha256":entry["package_sha256"]})
}
const REFRESH: &str = "/v1/module-registry/refresh";
const IMPORT: &str = "/v1/module-registry/import";
const PREVIEW: &str = "/v1/module-registry/import-preview";
const LIST: &str = "/v1/module-registry/releases";

#[tokio::test]
async fn registry_https_exact_selection_publisher_policy_and_no_dispatch() {
    let mut app = App::open(":memory:", ADMIN).unwrap();
    fixture(&app).await;
    for (method, path) in [("GET", LIST), ("POST", REFRESH), ("POST", PREVIEW)] {
        assert_eq!(
            request(&app, method, path, ADMIN, Value::Null, None)
                .await
                .0,
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(
            send(router(app.clone()), method, path, ADMIN, Value::Null, None)
                .await
                .0,
            StatusCode::FORBIDDEN
        );
    }

    let temp = tempfile::tempdir().unwrap();
    let catalog = temp.path().join("catalog");
    std::fs::create_dir(&catalog).unwrap();
    let publisher = Ed25519KeyPair::from_seed_unchecked(&[14; 32]).unwrap();
    let foreign = Ed25519KeyPair::from_seed_unchecked(&[15; 32]).unwrap();
    let registry = index_fixture::signer();
    let key = index_fixture::key(&registry);
    let (mut good, body) = packet("probe", "lab", &publisher);
    good["title"] = json!("Проверка пакетов");
    good["description"] = json!("Package presence");
    good["source_repo"] = json!("https://github.com/lab/probe");
    let (unknown, unknown_body) = packet("unknown", "foreign", &foreign);
    let (revoked, revoked_body) = packet("revoked", "lab", &publisher);
    let (tampered, mut tampered_body) = packet("tampered", "lab", &publisher);
    tampered_body[0] = b'[';
    // The registry can validly sign the exact digest of a malformed package.
    // A matching index hash must not replace the package's structural check.
    let (mut malformed, malformed_body) = packet("malformed", "lab", &publisher);
    let mut malformed_envelope: Value = serde_json::from_slice(&malformed_body).unwrap();
    malformed_envelope["artifact_base64"] = json!("invalid!");
    let malformed_body = serde_json::to_vec(&malformed_envelope).unwrap();
    malformed["package_size"] = json!(malformed_body.len());
    malformed["package_sha256"] = json!(hex(&registry_index::hash(&malformed_body)));
    let (mut mismatch, mismatch_body) = packet("mismatch", "lab", &publisher);
    mismatch["artifact_sha256"] = json!("fe".repeat(32));
    let now = registry_index::now().unwrap();
    let mut index = index_fixture::payload(7, now - 1, now + 100);
    index["releases"] = json!([
        good.clone(),
        unknown.clone(),
        revoked.clone(),
        tampered.clone(),
        malformed.clone(),
        mismatch.clone()
    ]);
    let bytes = index_fixture::sign(&index, &registry);
    let stale = index_fixture::sign(&index_fixture::payload(6, now - 1, now + 100), &registry);
    let equivocation =
        index_fixture::sign(&index_fixture::payload(7, now - 1, now + 100), &registry);
    let bad = index_fixture::sign(&index, &foreign);
    let future = index_fixture::sign(&index_fixture::payload(8, now + 100, now + 200), &registry);
    let (transport, server) = serve_fixture(vec![
        reply("/index-v1.json", &bytes),
        reply("/index-v1.json", &stale),
        reply("/index-v1.json", &equivocation),
        reply("/index-v1.json", &bad),
        reply("/index-v1.json", &future),
        package_reply(&tampered, &tampered_body),
        package_reply(&malformed, &malformed_body),
        package_reply(&mismatch, &mismatch_body),
        package_reply(&unknown, &unknown_body),
        package_reply(&revoked, &revoked_body),
        package_reply(&good, &body),
        package_reply(&good, &body),
    ])
    .await;
    let trust = crate::publisher_trust::TrustStore::parse(&serde_json::to_vec(&json!({
        "publishers":[{"id":"lab","public_key":hex(publisher.public_key().as_ref()),"ids":["probe","revoked","tampered","malformed","mismatch"]}],
        "revoked_module_ids":["revoked"],
        "retired_module_keys":[{"publisher":"lab","public_key":hex(foreign.public_key().as_ref()),"pins":[{"id":"malformed","version":"1.0.0","signed_sha256":"ab".repeat(32)}]}]
    })).unwrap()).unwrap();
    let cache_dir = tempfile::tempdir().unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(cache_dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let cache = cache_dir.path().join("index.json");
    Cache::initialize(&cache).unwrap();
    let inner = Arc::get_mut(&mut app.0).unwrap();
    inner.modules = Some(CatalogState::new(
        crate::module_catalog::Catalog::open_with_trust(&catalog, trust).unwrap(),
    ));
    inner.module_registry = Some(
        super::super::module_registry::Registry::open("test".into(), key, transport, &cache)
            .unwrap(),
    );
    // Admission remains separately opt-in.
    assert_eq!(
        request(&app, "POST", IMPORT, ADMIN, selector(&good, 7), None)
            .await
            .0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    Arc::get_mut(&mut app.0).unwrap().module_import_enabled = true;
    for token in [OPERATOR, VIEWER, DEVICE_A] {
        for (method, path, input) in [
            ("GET", LIST, Value::Null),
            ("POST", REFRESH, Value::Null),
            ("POST", IMPORT, selector(&good, 7)),
            ("POST", PREVIEW, selector(&good, 7)),
        ] {
            assert_eq!(
                request(&app, method, path, token, input, None).await.0,
                StatusCode::FORBIDDEN
            );
        }
    }
    let tasks_before = request(
        &app,
        "GET",
        "/v1/tasks?group=class-a",
        ADMIN,
        Value::Null,
        None,
    )
    .await
    .1;
    assert_eq!(
        request(&app, "GET", LIST, ADMIN, Value::Null, None).await.1["status"],
        "empty"
    );
    let (_, empty_filtered) = request(
        &app,
        "GET",
        &format!("{LIST}?id=probe"),
        ADMIN,
        Value::Null,
        None,
    )
    .await;
    assert_eq!(
        request(&app, "POST", PREVIEW, ADMIN, selector(&good, 7), None)
            .await
            .0,
        StatusCode::CONFLICT
    );
    assert_eq!(empty_filtered["status"], "empty");
    assert_eq!(empty_filtered["releases"], json!([]));
    assert!(empty_filtered["sequence"].is_null());
    let (status, view) = request(&app, "POST", REFRESH, ADMIN, Value::Null, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(view["sequence"], 7);
    assert_eq!(view["releases"].as_array().unwrap().len(), 6);
    assert_eq!(std::fs::read(&cache).unwrap(), bytes);
    // The preview reads only cached discovery and local publisher policy.
    // No fixture HTTP request is allocated for it.
    for (entry, policy) in [
        (&good, "identity_allowed"),
        (&unknown, "identity_not_allowed"),
        (&revoked, "revoked"),
        (&malformed, "identity_allowed"),
    ] {
        let (status, preview) =
            request(&app, "POST", PREVIEW, ADMIN, selector(entry, 7), None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(preview["sequence"], 7);
        assert_eq!(preview["entry"], *entry);
        assert_eq!(preview["catalog_status"], "absent");
        assert_eq!(preview["publisher_policy"], policy);
        assert_eq!(preview["package_verification"], "not_checked");
        assert_eq!(preview["import_enabled"], true);
        assert_eq!(
            preview["historical_version_reserved"],
            entry["id"] == "malformed"
        );
        assert!(preview["local_release"].is_null());
    }
    for (input, expected) in [
        (selector(&good, 6), StatusCode::CONFLICT),
        (
            json!({"sequence":7,"id":"probe","version":"1.0.0","package_sha256":"ff".repeat(32)}),
            StatusCode::CONFLICT,
        ),
        (
            json!({"sequence":0,"id":"probe","version":"1.0.0","package_sha256":"aa".repeat(32)}),
            StatusCode::BAD_REQUEST,
        ),
    ] {
        assert_eq!(
            request(&app, "POST", PREVIEW, ADMIN, input, None).await.0,
            expected
        );
    }
    assert_eq!(std::fs::read(&cache).unwrap(), bytes);
    assert!(app.module_catalog().unwrap().list().is_empty());
    for (query, expected) in [
        (
            "q=%D0%9F%D0%90%D0%9A%D0%95%D0%A2%D0%9E%D0%92",
            vec![good.clone()],
        ),
        (
            "q=PRESENCE&id=probe&publisher=lab&version=1.0.0",
            vec![good.clone()],
        ),
        ("q=github.com%2Flab%2Fprobe", vec![good.clone()]),
        ("id=unknown&publisher=foreign", vec![unknown.clone()]),
        ("q=presence&publisher=foreign", vec![]),
        ("id=absent", vec![]),
    ] {
        let (status, filtered) = request(
            &app,
            "GET",
            &format!("{LIST}?{query}"),
            ADMIN,
            Value::Null,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let mut wanted = view.clone();
        wanted["releases"] = json!(expected);
        assert_eq!(filtered, wanted, "{query}");
    }
    for query in [
        "q=",
        "q=%20x",
        "q=x%0A",
        "id=bad%2Fid",
        "version=1..2",
        "publisher=lab&publisher=foreign",
        "group=class-a",
        "schema=ping",
    ] {
        assert_eq!(
            request(
                &app,
                "GET",
                &format!("{LIST}?{query}"),
                ADMIN,
                Value::Null,
                None
            )
            .await
            .0,
            StatusCode::BAD_REQUEST,
            "{query}"
        );
    }
    assert_eq!(
        request(
            &app,
            "GET",
            &format!("{LIST}?id=probe"),
            VIEWER,
            Value::Null,
            None
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        request(&app, "GET", LIST, ADMIN, Value::Null, None).await.1,
        view
    );
    assert_eq!(std::fs::read(&cache).unwrap(), bytes);
    assert!(app.module_catalog().unwrap().list().is_empty());
    for expected in [
        StatusCode::CONFLICT,
        StatusCode::CONFLICT,
        StatusCode::BAD_GATEWAY,
        StatusCode::CONFLICT,
    ] {
        assert_eq!(
            request(&app, "POST", REFRESH, ADMIN, Value::Null, None)
                .await
                .0,
            expected
        );
    }
    assert_eq!(std::fs::read(&cache).unwrap(), bytes);
    assert_eq!(
        request(&app, "POST", IMPORT, ADMIN, selector(&good, 6), None)
            .await
            .0,
        StatusCode::CONFLICT
    );
    for (entry, status) in [
        (&tampered, StatusCode::BAD_GATEWAY),
        (&malformed, StatusCode::BAD_GATEWAY),
        (&mismatch, StatusCode::BAD_GATEWAY),
        (&unknown, StatusCode::BAD_REQUEST),
        (&revoked, StatusCode::BAD_REQUEST),
    ] {
        assert_eq!(
            request(&app, "POST", IMPORT, ADMIN, selector(entry, 7), None)
                .await
                .0,
            status
        );
    }
    assert!(app.module_catalog().unwrap().list().is_empty());
    assert_eq!(
        request(&app, "POST", IMPORT, ADMIN, selector(&good, 7), None)
            .await
            .0,
        StatusCode::CREATED
    );
    assert_eq!(
        request(&app, "POST", IMPORT, ADMIN, selector(&good, 7), None)
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(app.module_catalog().unwrap().list().len(), 1);
    let installed = app.module_catalog().unwrap();
    let signed = installed.get("probe", "1.0.0").unwrap();
    assert_eq!(installed.artifact(signed).unwrap(), b"print('probe')\n");
    let (status, preview) = request(&app, "POST", PREVIEW, ADMIN, selector(&good, 7), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(preview["catalog_status"], "matching_identity_and_artifact");
    assert_eq!(preview["package_verification"], "not_checked");
    assert_eq!(
        preview["local_release"],
        serde_json::to_value(&signed.release).unwrap()
    );
    // A different registry artifact digest cannot be treated as identical to a
    // locally verified release with the same module ID and version.
    let local_mismatch: Value = serde_json::from_slice(&mismatch_body).unwrap();
    assert_eq!(
        request(
            &app,
            "POST",
            "/v1/modules/import",
            ADMIN,
            local_mismatch,
            None
        )
        .await
        .0,
        StatusCode::CREATED
    );
    let (status, preview) =
        request(&app, "POST", PREVIEW, ADMIN, selector(&mismatch, 7), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        preview["catalog_status"],
        "conflicting_identity_or_artifact"
    );
    assert_ne!(
        preview["entry"]["artifact_sha256"],
        preview["local_release"]["sha256"]
    );
    assert_eq!(preview["package_verification"], "not_checked");
    let original: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        serde_json::to_value(signed).unwrap(),
        original["signed_release"]
    );
    assert_eq!(
        request(
            &app,
            "GET",
            "/v1/tasks?group=class-a",
            ADMIN,
            Value::Null,
            None
        )
        .await
        .1,
        tasks_before
    );
    server.await.unwrap();
    drop(app);
    let (_cache, index) = Cache::open(&cache, "test", &key).unwrap();
    assert_eq!(index.unwrap().sequence(), 7);
}

#[tokio::test]
async fn recovery_registry_replaced_durable_index_fail_closes_http_refresh() {
    let mut app = App::open(":memory:", ADMIN).unwrap();
    let signer = index_fixture::signer();
    let key = index_fixture::key(&signer);
    let now = registry_index::now().unwrap();
    let bytes =
        |seq| index_fixture::sign(&index_fixture::payload(seq, now - 1, now + 100), &signer);
    let (transport, server) = serve_fixture(vec![
        reply("/index-v1.json", &bytes(4)),
        reply("/index-v1.json", &bytes(5)),
    ])
    .await;
    let dir = tempfile::tempdir().unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let path = dir.path().join("index.json");
    Cache::initialize(&path).unwrap();
    Arc::get_mut(&mut app.0).unwrap().module_registry = Some(
        super::super::module_registry::Registry::open("test".into(), key, transport, &path, false)
            .unwrap(),
    );
    assert_eq!(
        request(&app, "POST", REFRESH, ADMIN, Value::Null, None)
            .await
            .0,
        StatusCode::OK
    );
    let replacement = dir.path().join("replacement.json");
    let newer = bytes(9);
    std::fs::write(&replacement, &newer).unwrap();
    std::fs::set_permissions(&replacement, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::rename(replacement, &path).unwrap();
    assert_eq!(
        request(&app, "POST", REFRESH, ADMIN, Value::Null, None)
            .await
            .0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(
        request(&app, "GET", LIST, ADMIN, Value::Null, None).await.0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(std::fs::read(&path).unwrap(), newer);
    server.await.unwrap();
    drop(app);
    let (_cache, index) = Cache::open(&path, "test", &key).unwrap();
    assert_eq!(index.unwrap().sequence(), 9);
}

/// Run after building the stock non-test stratum-core validator. This crosses
/// the Python maintainer and Rust consumer implementations, with real TLS.
#[tokio::test]
#[ignore = "requires built stock stratum-core; run explicit registry-builder acceptance"]
async fn registry_builder_static_tree_is_accepted_over_https() {
    use std::{os::unix::fs::PermissionsExt, path::PathBuf, process::Command};
    let core = PathBuf::from(std::env::var_os("STRATUM_CORE_BIN").expect("set stock verifier"));
    assert!(core.is_file());
    let sdk = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../sdk");
    let work = tempfile::tempdir().unwrap();
    let input = work.path().join("inputs");
    let output = work.path().join("static");
    let catalog = work.path().join("catalog");
    let cache_dir = work.path().join("cache");
    for dir in [&input, &catalog, &cache_dir] {
        std::fs::create_dir(dir).unwrap();
    }
    std::fs::set_permissions(&cache_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let publisher = Ed25519KeyPair::from_seed_unchecked(&[21; 32]).unwrap();
    let (mut entry, packet) = packet("probe", "lab", &publisher);
    std::fs::write(input.join("probe.stratummod"), &packet).unwrap();
    std::fs::write(
        input.join("registry-card.toml"),
        "title=\"Проба\"\ndescription=\"Reviewed build\"\n",
    )
    .unwrap();
    let now = registry_index::now().unwrap();
    let manifest = input.join("catalog.toml");
    std::fs::write(&manifest,format!(
        "registry_id=\"maintainer\"\nsequence=17\ngenerated_at={}\nexpires_at={}\n[publishers]\nlab=\"{}\"\n[[releases]]\npackage=\"probe.stratummod\"\ncard=\"registry-card.toml\"\n",
        now-1,now+120,hex(publisher.public_key().as_ref())
    )).unwrap();
    let key_path = work.path().join("registry.pem");
    assert!(Command::new("openssl")
        .args(["genpkey", "-algorithm", "Ed25519", "-out"])
        .arg(&key_path)
        .output()
        .unwrap()
        .status
        .success());
    let mut builder = Command::new("python3");
    for (name, _) in std::env::vars_os() {
        if name.to_string_lossy().starts_with("STRATUM_") {
            builder.env_remove(name);
        }
    }
    let built = builder
        .arg(sdk.join("build_registry.py"))
        .arg("--manifest")
        .arg(&manifest)
        .arg("--key")
        .arg(&key_path)
        .arg("--output")
        .arg(&output)
        .arg("--core-bin")
        .arg(&core)
        .output()
        .unwrap();
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let receipt: Value = serde_json::from_slice(&built.stdout).unwrap();
    let key =
        module_bundle::decode_hex::<32>(receipt["registry_public_key"].as_str().unwrap()).unwrap();
    let index = std::fs::read(output.join("index-v1.json")).unwrap();
    let verified = registry_index::VerifiedIndex::verify(&index, "maintainer", &key).unwrap();
    assert_eq!(verified.sequence(), 17);
    let bytes = std::fs::read(output.join("packages").join(format!(
        "{}.stratummod",
        entry["package_sha256"].as_str().unwrap()
    )))
    .unwrap();
    assert_eq!(bytes, packet);
    entry["title"] = json!("Проба");
    entry["description"] = json!("Reviewed build");
    let mut bad = bytes.clone();
    bad[0] = b'[';
    let (transport, server) = serve_fixture(vec![
        reply("/index-v1.json", &index),
        package_reply(&entry, &bad),
        package_reply(&entry, &bytes),
        package_reply(&entry, &bytes),
    ])
    .await;
    let mut app = App::open(":memory:", ADMIN).unwrap();
    fixture(&app).await;
    let trust = crate::publisher_trust::TrustStore::parse(&serde_json::to_vec(&json!({
        "publishers":[{"id":"lab","public_key":hex(publisher.public_key().as_ref()),"ids":["probe"]}]
    })).unwrap()).unwrap();
    let cache = cache_dir.join("index.json");
    Cache::initialize(&cache).unwrap();
    let inner = Arc::get_mut(&mut app.0).unwrap();
    inner.modules = Some(CatalogState::new(
        crate::module_catalog::Catalog::open_with_trust(&catalog, trust).unwrap(),
    ));
    inner.module_registry = Some(
        super::super::module_registry::Registry::open("maintainer".into(), key, transport, &cache)
            .unwrap(),
    );
    inner.module_import_enabled = true;
    let before = request(
        &app,
        "GET",
        "/v1/tasks?group=class-a",
        ADMIN,
        Value::Null,
        None,
    )
    .await
    .1;
    let (status, view) = request(&app, "POST", REFRESH, ADMIN, Value::Null, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(view["releases"], json!([entry.clone()]));
    assert_eq!(
        request(&app, "POST", IMPORT, ADMIN, selector(&entry, 17), None)
            .await
            .0,
        StatusCode::BAD_GATEWAY
    );
    assert!(app.module_catalog().unwrap().list().is_empty());
    assert_eq!(
        request(&app, "POST", IMPORT, ADMIN, selector(&entry, 17), None)
            .await
            .0,
        StatusCode::CREATED
    );
    assert_eq!(
        request(&app, "POST", IMPORT, ADMIN, selector(&entry, 17), None)
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        request(
            &app,
            "GET",
            "/v1/tasks?group=class-a",
            ADMIN,
            Value::Null,
            None
        )
        .await
        .1,
        before
    );
    server.await.unwrap();
}
