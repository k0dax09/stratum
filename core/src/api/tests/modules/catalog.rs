use super::*;

#[tokio::test]
async fn global_catalog_import_requires_admin_opt_in_and_preconfigured_trust() {
    use crate::module_bundle::{self, Release, SignedRelease};
    use ring::signature::{Ed25519KeyPair, KeyPair};
    let mut app = App::open(":memory:", ADMIN).unwrap();
    fixture(&app).await;
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("catalog");
    std::fs::create_dir(&root).unwrap();
    // fixture() does not clone App permanently.
    let key = Ed25519KeyPair::from_seed_unchecked(&[14; 32]).unwrap();
    let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let bytes = b"print('probe')\n";
    let release = Release {
        id: "probe".into(),
        version: "1.0.0".into(),
        protocol: 1,
        schema: "ping".into(),
        platform: "linux-x86_64-python3".into(),
        publisher: "lab".into(),
        author: "Lab".into(),
        license: "Apache-2.0".into(),
        permissions: vec![],
        size: bytes.len() as u64,
        sha256: hex(ring::digest::digest(&ring::digest::SHA256, bytes).as_ref()),
    };
    let signed = SignedRelease {
        release: release.clone(),
        signature: hex(key.sign(&module_bundle::signing_bytes(&release)).as_ref()),
    };
    Arc::get_mut(&mut app.0).unwrap().modules = Some(CatalogState::new(
        crate::module_catalog::Catalog::open(
            &root,
            "lab".into(),
            key.public_key().as_ref().try_into().unwrap(),
        )
        .unwrap(),
    ));
    // base64 for ASCII "print('probe')\n", generated in the final implementation by standard engine.
    let input = json!({"signed_release":signed,"artifact_base64":"cHJpbnQoJ3Byb2JlJykK"});
    assert_eq!(
        request(
            &app,
            "POST",
            "/v1/modules/import",
            ADMIN,
            input.clone(),
            None
        )
        .await
        .0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    // Axum uses a text body for JSON extraction failures; test status directly.
    async fn malformed_import(app: &App, token: &str) -> StatusCode {
        router(app.clone())
            .layer(Extension(SecureTransport))
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/modules/import")
                    .header(header::AUTHORIZATION, format!("Bearer {token}"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap()
            .status()
    }
    // Prove the application does not poll a forbidden request body at all.
    async fn unread_import(app: &App, token: &str) -> StatusCode {
        struct Unread;
        impl hyper::body::Body for Unread {
            type Data = axum::body::Bytes;
            type Error = std::convert::Infallible;
            fn poll_frame(
                self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>>
            {
                panic!("authorization must not poll the import body")
            }
        }
        router(app.clone())
            .layer(Extension(SecureTransport))
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/modules/import")
                    .header(header::AUTHORIZATION, format!("Bearer {token}"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::new(Unread))
                    .unwrap(),
            )
            .await
            .unwrap()
            .status()
    }
    // These parts-only checks must precede decoding a potentially large body.
    assert_eq!(
        malformed_import(&app, ADMIN).await,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(
        unread_import(&app, ADMIN).await,
        StatusCode::SERVICE_UNAVAILABLE
    );
    for token in [OPERATOR, VIEWER, DEVICE_A] {
        assert_eq!(malformed_import(&app, token).await, StatusCode::FORBIDDEN);
        assert_eq!(unread_import(&app, token).await, StatusCode::FORBIDDEN);
    }
    Arc::get_mut(&mut app.0).unwrap().module_import_enabled = true;
    let audit_dir = tempfile::tempdir_in(temp.path()).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(audit_dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let audit_path = audit_dir.path().canonicalize().unwrap().join("errors.json");
    use crate::modules::admission_journal::AdmissionJournal;
    AdmissionJournal::initialize(&audit_path).unwrap();
    Arc::get_mut(&mut app.0).unwrap().module_admission_journal =
        Some(AdmissionJournal::open(&audit_path).unwrap());
    for token in [OPERATOR, VIEWER, DEVICE_A] {
        assert_eq!(malformed_import(&app, token).await, StatusCode::FORBIDDEN);
        assert_eq!(unread_import(&app, token).await, StatusCode::FORBIDDEN);
    }
    assert_eq!(
        malformed_import(&app, ADMIN).await,
        StatusCode::UNPROCESSABLE_ENTITY
    );

    // An authorized but incomplete first upload may occupy one slot, not
    // permit a second large JSON body to be buffered while it is pending.
    struct PendingImport(Option<tokio::sync::oneshot::Sender<()>>);
    impl hyper::body::Body for PendingImport {
        type Data = axum::body::Bytes;
        type Error = std::convert::Infallible;
        fn poll_frame(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
            if let Some(ready) = self.0.take() {
                let _ = ready.send(());
            }
            std::task::Poll::Pending
        }
    }
    let (body_polled_tx, body_polled_rx) = tokio::sync::oneshot::channel();
    let first = router(app.clone())
        .layer(Extension(SecureTransport))
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/modules/import")
                .header(header::AUTHORIZATION, format!("Bearer {ADMIN}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::new(PendingImport(Some(body_polled_tx))))
                .unwrap(),
        );
    let first = tokio::spawn(first);
    tokio::time::timeout(std::time::Duration::from_secs(5), body_polled_rx)
        .await
        .expect("body was never polled")
        .unwrap();
    assert_eq!(unread_import(&app, ADMIN).await, StatusCode::CONFLICT);
    assert_eq!(unread_import(&app, VIEWER).await, StatusCode::FORBIDDEN);
    assert_eq!(
        request(&app, "GET", "/v1/modules", ADMIN, Value::Null, None).await,
        (StatusCode::OK, json!({"items":[]}))
    );
    first.abort();
    assert!(first.await.unwrap_err().is_cancelled());
    assert_eq!(
        malformed_import(&app, ADMIN).await,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    let (status, journal) = request(
        &app,
        "GET",
        "/v1/modules/admission-errors",
        ADMIN,
        Value::Null,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(journal["sequence"], 0);

    assert_eq!(
        request(
            &app,
            "POST",
            "/v1/modules/import",
            OPERATOR,
            input.clone(),
            None
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    // A different importer holding the write gate must not block readers
    // or overwrite the catalog. Use channels so no sleep/race is required.
    let other = app.clone();
    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let writer = std::thread::spawn(move || {
        let _gate = Arc::clone(&other.module_state().unwrap().import)
            .try_acquire_owned()
            .unwrap();
        ready_tx.send(()).unwrap();
        release_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .unwrap();
    });
    ready_rx
        .recv_timeout(std::time::Duration::from_secs(5))
        .unwrap();
    let read = request(&app, "GET", "/v1/modules", ADMIN, Value::Null, None).await;
    let concurrent = request(
        &app,
        "POST",
        "/v1/modules/import",
        ADMIN,
        input.clone(),
        None,
    )
    .await;
    release_tx.send(()).unwrap();
    writer.join().unwrap();
    assert_eq!(read, (StatusCode::OK, json!({"items":[]})));
    assert_eq!(concurrent.0, StatusCode::CONFLICT);
    assert!(!root.join("probe").exists());

    // A server-side catalog failure is not malformed client metadata.
    let unexpected = root.join("unexpected");
    std::fs::write(&unexpected, b"damaged catalog fixture").unwrap();
    let unavailable = request(
        &app,
        "POST",
        "/v1/modules/import",
        ADMIN,
        input.clone(),
        None,
    )
    .await;
    assert_eq!(unavailable.0, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        unavailable.1,
        json!({"error":"module catalog temporarily unavailable"})
    );
    assert_eq!(
        request(&app, "GET", "/v1/modules", ADMIN, Value::Null, None).await,
        (StatusCode::OK, json!({"items":[]}))
    );
    assert!(!root.join("probe").exists());
    assert_eq!(
        std::fs::read(&unexpected).unwrap(),
        b"damaged catalog fixture"
    );
    std::fs::remove_file(unexpected).unwrap();
    let locked = crate::modules::admission::lock_catalog(&root).unwrap();
    assert_eq!(
        request(
            &app,
            "POST",
            "/v1/modules/import",
            ADMIN,
            input.clone(),
            None
        )
        .await
        .0,
        StatusCode::CONFLICT
    );
    drop(locked);
    assert!(!root.join("probe").exists());

    let mut tampered = input.clone();
    tampered["artifact_base64"] = json!("dGFtcGVyZWQ=");
    assert_eq!(
        request(&app, "POST", "/v1/modules/import", ADMIN, tampered, None)
            .await
            .0,
        StatusCode::BAD_REQUEST
    );
    assert!(!root.join("probe").exists());
    let mut malformed_claim = input.clone();
    malformed_claim["signed_release"]["release"]["id"] = json!("../private");
    malformed_claim["signed_release"]["release"]["version"] = json!("bad/path");
    malformed_claim["signed_release"]["release"]["sha256"] = json!("0".repeat(64));
    assert_eq!(
        request(
            &app,
            "POST",
            "/v1/modules/import",
            ADMIN,
            malformed_claim,
            None
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    let previous_view = app.module_catalog().unwrap();
    assert!(previous_view.list().is_empty());
    assert_eq!(
        request(
            &app,
            "POST",
            "/v1/modules/import",
            ADMIN,
            input.clone(),
            None
        )
        .await
        .0,
        StatusCode::CREATED
    );
    assert_eq!(
        request(&app, "GET", "/v1/modules", ADMIN, Value::Null, None)
            .await
            .1,
        json!({"items":[release]})
    );
    assert!(previous_view.list().is_empty());
    assert_eq!(
        request(&app, "POST", "/v1/modules/import", ADMIN, input, None)
            .await
            .0,
        StatusCode::OK
    );
    let (status, receipts) = request(
        &app,
        "GET",
        "/v1/modules/admissions",
        ADMIN,
        Value::Null,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let items = receipts["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["source"], "https_admin");
    assert_eq!(items[0]["id"], "probe");
    assert_eq!(items[0]["sha256"], release.sha256);
    let journal_route = "/v1/modules/admission-errors";
    let (status, history) = request(&app, "GET", journal_route, ADMIN, Value::Null, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(history["sequence"], 4);
    assert_eq!(history["dropped"], 0);
    let errors = history["items"].as_array().unwrap();
    assert_eq!(
        errors
            .iter()
            .map(|event| event["kind"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["unavailable", "conflict", "rejected", "rejected"]
    );
    assert_eq!(
        errors[0]["claimed"],
        json!({"id":"probe","version":"1.0.0","sha256":release.sha256})
    );
    assert_eq!(
        errors[3]["claimed"],
        json!({"id":null,"version":null,"sha256":null})
    );
    assert!(!history
        .to_string()
        .contains(&hex(key.public_key().as_ref())));
    assert!(
        !history.to_string().contains("artifact_base64")
            && !history.to_string().contains("../private")
    );
    assert_eq!(
        serde_json::to_value(
            AdmissionJournal::open(&audit_path)
                .unwrap()
                .history()
                .unwrap()
        )
        .unwrap(),
        history
    );
    let valid_history = std::fs::read(&audit_path).unwrap();
    std::fs::write(&audit_path, b"{}\n").unwrap();
    let broken_request = json!({"signed_release":{"release":release,"signature":"cd".repeat(64)},"artifact_base64":"!"});
    let failed = request(
        &app,
        "POST",
        "/v1/modules/import",
        ADMIN,
        broken_request,
        None,
    )
    .await;
    assert_eq!(
        failed,
        (
            StatusCode::SERVICE_UNAVAILABLE,
            json!({"error":"module admission error journal unavailable; inspect catalog outcome"})
        )
    );
    assert_eq!(std::fs::read(&audit_path).unwrap(), b"{}\n");
    assert_eq!(
        request(&app, "GET", journal_route, ADMIN, Value::Null, None)
            .await
            .0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    std::fs::write(&audit_path, valid_history).unwrap();
    // Simulate startup with the deliberately revoked, retained key.
    let public = hex(key.public_key().as_ref());
    let deny = crate::publisher_trust::TrustStore::parse(
        &serde_json::to_vec(&json!({
            "publishers":[{"id":"lab","public_key":public,"ids":["probe"]}],
            "revoked_module_ids":["probe"]
        }))
        .unwrap(),
    )
    .unwrap();
    Arc::get_mut(&mut app.0).unwrap().modules = Some(CatalogState::new(
        crate::module_catalog::Catalog::open_with_trust(&root, deny).unwrap(),
    ));
    assert_eq!(
        request(&app, "GET", "/v1/modules", ADMIN, Value::Null, None).await,
        (StatusCode::OK, json!({"items":[]}))
    );
    assert_eq!(
        request(
            &app,
            "GET",
            "/v1/modules?q=probe&publisher=lab",
            ADMIN,
            Value::Null,
            None
        )
        .await,
        (StatusCode::OK, json!({"items":[]}))
    );
    let (revoked_status, revoked) =
        request(&app, "GET", "/v1/modules/revoked", ADMIN, Value::Null, None).await;
    assert_eq!(revoked_status, StatusCode::OK);
    assert_eq!(revoked["items"][0]["id"], "probe");
    assert_eq!(
        request(
            &app,
            "GET",
            "/v1/modules/revoked",
            OPERATOR,
            Value::Null,
            None
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        request(
            &app,
            "GET",
            "/v1/modules/admissions",
            ADMIN,
            Value::Null,
            None
        )
        .await
        .1,
        receipts
    );

    assert_eq!(
        request(
            &app,
            "GET",
            "/v1/modules/admissions",
            OPERATOR,
            Value::Null,
            None
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn global_import_accepts_bounded_artifact_above_ordinary_route_limit() {
    use crate::module_bundle::{self, Release, SignedRelease};
    use base64::Engine;
    use ring::signature::{Ed25519KeyPair, KeyPair};
    let mut app = App::open(":memory:", ADMIN).unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("catalog");
    std::fs::create_dir(&root).unwrap();
    let key = Ed25519KeyPair::from_seed_unchecked(&[15; 32]).unwrap();
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let mut bytes = b"print('probe')\n#".to_vec();
    bytes.resize(65536, b'x');
    let release = Release {
        id: "probe".into(),
        version: "2.0.0".into(),
        protocol: 1,
        schema: "ping".into(),
        platform: "linux-x86_64-python3".into(),
        publisher: "lab".into(),
        author: "Lab".into(),
        license: "Apache-2.0".into(),
        permissions: vec![],
        size: bytes.len() as u64,
        sha256: hex(ring::digest::digest(&ring::digest::SHA256, &bytes).as_ref()),
    };
    let signature = hex(key.sign(&module_bundle::signing_bytes(&release)).as_ref());
    let signed = SignedRelease { release, signature };
    let inner = Arc::get_mut(&mut app.0).unwrap();
    inner.modules = Some(CatalogState::new(
        crate::module_catalog::Catalog::open(
            &root,
            "lab".into(),
            key.public_key().as_ref().try_into().unwrap(),
        )
        .unwrap(),
    ));
    inner.module_import_enabled = true;
    let input = json!({"signed_release":signed,"artifact_base64":base64::engine::general_purpose::STANDARD.encode(&bytes)});
    assert_eq!(
        request(&app, "POST", "/v1/modules/import", ADMIN, input, None)
            .await
            .0,
        StatusCode::CREATED
    );
    assert_eq!(
        std::fs::read(root.join("probe/2.0.0/module")).unwrap(),
        bytes
    );
}

#[test]
fn catalog_readers_can_hold_independent_verified_snapshots() {
    use ring::signature::{Ed25519KeyPair, KeyPair};
    let mut app = App::open(":memory:", ADMIN).unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let key = Ed25519KeyPair::from_seed_unchecked(&[16; 32]).unwrap();
    Arc::get_mut(&mut app.0).unwrap().modules = Some(CatalogState::new(
        crate::module_catalog::Catalog::open(
            tmp.path(),
            "lab".into(),
            key.public_key().as_ref().try_into().unwrap(),
        )
        .unwrap(),
    ));
    let other = app.clone();
    let first = app.module_catalog().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    let reader = std::thread::spawn(move || {
        tx.send(other.module_catalog().unwrap().list().is_empty())
            .unwrap()
    });
    let result = rx.recv_timeout(std::time::Duration::from_secs(2));
    assert!(first.list().is_empty());
    drop(first);
    reader.join().unwrap();
    assert_eq!(
        result,
        Ok(true),
        "a second reader must not wait for the first snapshot"
    );
}

#[tokio::test]
async fn admission_error_history_is_admin_only_and_explicitly_optional() {
    let app = App::open(":memory:", ADMIN).unwrap();
    fixture(&app).await;
    let path = "/v1/modules/admission-errors";
    assert_eq!(
        request(&app, "GET", path, ADMIN, Value::Null, None).await.0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    for token in [OPERATOR, VIEWER, DEVICE_A] {
        assert_eq!(
            request(&app, "GET", path, token, Value::Null, None).await.0,
            StatusCode::FORBIDDEN
        );
    }
    assert_eq!(
        send(router(app.clone()), "GET", path, ADMIN, Value::Null, None)
            .await
            .0,
        StatusCode::FORBIDDEN
    );
}
