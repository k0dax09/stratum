use super::*;

#[tokio::test]
async fn script_catalog_uses_distinct_grant_and_lease_bound_artifacts() {
    use crate::script_release::{signing_bytes, ScriptRelease, SignedScript};
    use ring::signature::{Ed25519KeyPair, KeyPair};
    let mut app = App::open(":memory:", ADMIN).unwrap();
    assert_eq!(
        request(&app, "GET", "/v1/scripts", ADMIN, Value::Null, None)
            .await
            .0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("probe/1.0.0");
    std::fs::create_dir_all(&dir).unwrap();
    let bytes = b"echo fixture\n";
    let hex = |b: &[u8]| b.iter().map(|v| format!("{v:02x}")).collect::<String>();
    let release = ScriptRelease {
        id: "probe".into(),
        version: "1.0.0".into(),
        engine: "bash".into(),
        schema: "ping".into(),
        publisher: "lab".into(),
        author: "Lab".into(),
        license: "AGPL-3.0-only".into(),
        permissions: vec![],
        size: bytes.len() as u64,
        sha256: hex(digest::digest(&digest::SHA256, bytes).as_ref()),
    };
    let issuer = Ed25519KeyPair::from_seed_unchecked(&[8; 32]).unwrap();
    let key = issuer.public_key().as_ref().try_into().unwrap();
    let signed = SignedScript {
        script: release.clone(),
        signature: hex(issuer.sign(&signing_bytes(&release)).as_ref()),
    };
    std::fs::write(
        dir.join("script.json"),
        serde_json::to_vec(&signed).unwrap(),
    )
    .unwrap();
    std::fs::write(dir.join("script"), bytes).unwrap();
    Arc::get_mut(&mut app.0).unwrap().scripts =
        Some(crate::script_catalog::Catalog::open(tmp.path(), "lab".into(), key).unwrap());
    fixture(&app).await;
    assert_eq!(
        request(&app, "GET", "/v1/scripts", ADMIN, Value::Null, None).await,
        (StatusCode::OK, json!({"items":[release]}))
    );
    for token in [OPERATOR, VIEWER, DEVICE_A] {
        assert_eq!(
            request(&app, "GET", "/v1/scripts", token, Value::Null, None)
                .await
                .0,
            StatusCode::FORBIDDEN
        );
    }
    let base = json!({"id":"probe","version":"1.0.0","sha256":release.sha256,"group":"class-a","expected_devices":["pc-a"],"input":{"kind":"ping"}});
    assert_eq!(
        request(
            &app,
            "POST",
            "/v1/scripts/run",
            OPERATOR,
            base.clone(),
            Some("denied")
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(request(&app,"POST","/v1/tasks",OPERATOR,json!({"group":"class-a","expected_devices":["pc-a"],"action":{"type":"script_run","script":signed,"input":{"kind":"ping"}}}),Some("direct-denied")).await.0,StatusCode::FORBIDDEN);
    assert_eq!(
        request(
            &app,
            "POST",
            "/v1/scripts/run",
            ADMIN,
            base.clone(),
            Some("no-cap")
        )
        .await
        .0,
        StatusCode::CONFLICT
    );
    let (_, inv) = request(
        &app,
        "POST",
        "/v1/tasks",
        ADMIN,
        json!({"group":"class-a","action":{"type":"inventory"}}),
        Some("script-inventory"),
    )
    .await;
    let inv_id = inv["task_ids"][0].as_i64().unwrap();
    let (_, claim) = request(&app, "POST", "/v1/agent/claim", DEVICE_A, Value::Null, None).await;
    assert_eq!(claim["id"], inv_id);
    assert_eq!(request(&app,"POST",&format!("/v1/agent/tasks/{inv_id}/report"),DEVICE_A,json!({"attempt":1,"outcome":"applied","detail":json!({"architecture":"x86_64","script_run_protocol":1,"script_engines":["bash"]}).to_string()}),None).await.0,StatusCode::NO_CONTENT);
    let mut wrong = base.clone();
    wrong["input"] = json!({"kind":"package_assess","package":"bash","desired_version":"1"});
    assert_eq!(
        request(
            &app,
            "POST",
            "/v1/scripts/run",
            ADMIN,
            wrong,
            Some("wrong-schema")
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    let (status, receipt) = request(
        &app,
        "POST",
        "/v1/scripts/run",
        ADMIN,
        base.clone(),
        Some("run-script"),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(
        request(
            &app,
            "POST",
            "/v1/scripts/run",
            ADMIN,
            base,
            Some("run-script")
        )
        .await,
        (StatusCode::OK, receipt.clone())
    );
    let id = receipt["task_ids"][0].as_i64().unwrap();
    let path = format!("/v1/agent/script-artifacts/{id}?attempt=1");
    assert_eq!(
        request(&app, "GET", &path, DEVICE_A, Value::Null, None)
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    // Old installed-module capability is deliberately insufficient for scripts.
    let old = router(app.clone())
        .layer(Extension(SecureTransport))
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/agent/claim")
                .header(header::AUTHORIZATION, format!("Bearer {DEVICE_A}"))
                .header("x-stratum-module-install", "1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(old.status(), StatusCode::NO_CONTENT);
    let new = router(app.clone())
        .layer(Extension(SecureTransport))
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/agent/claim")
                .header(header::AUTHORIZATION, format!("Bearer {DEVICE_A}"))
                .header("x-stratum-script-run", "1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(new.status(), StatusCode::OK);
    let assignment: crate::contract::Assignment =
        serde_json::from_slice(&to_bytes(new.into_body(), 16384).await.unwrap()).unwrap();
    assert_eq!(assignment.id, id);
    assert_eq!(
        request(&app, "GET", &path, DEVICE_B, Value::Null, None)
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        request(
            &app,
            "GET",
            &format!("/v1/agent/script-artifacts/{id}?attempt=2"),
            DEVICE_A,
            Value::Null,
            None
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
    let raw = router(app.clone())
        .layer(Extension(SecureTransport))
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(&path)
                .header(header::AUTHORIZATION, format!("Bearer {DEVICE_A}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(raw.status(), StatusCode::OK);
    assert_eq!(
        to_bytes(raw.into_body(), 16384).await.unwrap().as_ref(),
        bytes
    );
    let report_path = format!("/v1/agent/tasks/{id}/report");
    assert_eq!(
        request(
            &app,
            "POST",
            &report_path,
            DEVICE_A,
            json!({"attempt":1,"outcome":"applied","detail":"fake success"}),
            None
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    let detail=json!({"script":"probe","version":"1.0.0","sha256":release.sha256,"result":{"kind":"ping","reply":stratum_module_sdk::Envelope::ping("probe").pong()}}).to_string();
    assert_eq!(
        request(
            &app,
            "POST",
            &report_path,
            DEVICE_A,
            json!({"attempt":1,"outcome":"applied","detail":detail}),
            None
        )
        .await
        .0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        request(&app, "GET", &path, DEVICE_A, Value::Null, None)
            .await
            .0,
        StatusCode::NOT_FOUND
    );
}
