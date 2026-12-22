use super::*;

#[tokio::test]
async fn signed_module_catalog_install_and_artifact_routes_are_scoped_and_lease_bound() {
    use crate::module_bundle::{signing_bytes, Release, SignedRelease};
    use ring::signature::{Ed25519KeyPair, KeyPair};
    let mut app = App::open(":memory:", ADMIN).unwrap();
    assert_eq!(
        request(&app, "GET", "/v1/modules", ADMIN, Value::Null, None)
            .await
            .0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("package-assess/1.0.0");
    std::fs::create_dir_all(&dir).unwrap();
    let mut binary = vec![0u8; 128];
    binary[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    binary[16..18].copy_from_slice(&2u16.to_le_bytes());
    binary[18..20].copy_from_slice(&62u16.to_le_bytes());
    binary[20..24].copy_from_slice(&1u32.to_le_bytes());
    binary[32..40].copy_from_slice(&64u64.to_le_bytes());
    binary[52..54].copy_from_slice(&64u16.to_le_bytes());
    binary[54..56].copy_from_slice(&56u16.to_le_bytes());
    binary[56..58].copy_from_slice(&1u16.to_le_bytes());
    binary[64..68].copy_from_slice(&1u32.to_le_bytes());
    let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let release = Release {
        id: "package-assess".into(),
        version: "1.0.0".into(),
        protocol: 1,
        schema: "package_assess".into(),
        platform: "linux-x86_64-static".into(),
        publisher: "lab".into(),
        author: "Lab".into(),
        license: "AGPL-3.0-only".into(),
        permissions: vec![],
        size: binary.len() as u64,
        sha256: hex(digest::digest(&digest::SHA256, &binary).as_ref()),
    };
    let signer = Ed25519KeyPair::from_seed_unchecked(&[9; 32]).unwrap();
    let public: [u8; 32] = signer.public_key().as_ref().try_into().unwrap();
    let signature = hex(signer.sign(&signing_bytes(&release)).as_ref());
    let signed = SignedRelease {
        release: release.clone(),
        signature,
    };
    std::fs::write(
        dir.join("release.json"),
        serde_json::to_vec(&signed).unwrap(),
    )
    .unwrap();
    std::fs::write(dir.join("module"), &binary).unwrap();
    Arc::get_mut(&mut app.0).unwrap().modules = Some(CatalogState::new(
        crate::module_catalog::Catalog::open(tmp.path(), "lab".into(), public).unwrap(),
    ));
    fixture(&app).await;
    for token in [OPERATOR, VIEWER, DEVICE_A] {
        assert_eq!(
            request(&app, "GET", "/v1/modules", token, Value::Null, None)
                .await
                .0,
            StatusCode::FORBIDDEN
        );
    }
    let (status, list) = request(&app, "GET", "/v1/modules", ADMIN, Value::Null, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(list, json!({"items":[release]}));
    for query in [
        "q=PACKAGE",
        "publisher=lab&schema=package_assess&platform=linux-x86_64-static",
        "id=package-assess&version=1.0.0",
        "q=AGPL",
    ] {
        assert_eq!(
            request(
                &app,
                "GET",
                &format!("/v1/modules?{query}"),
                ADMIN,
                Value::Null,
                None
            )
            .await,
            (StatusCode::OK, json!({"items":[release]})),
            "{query}"
        );
    }
    for query in [
        "q=does-not-exist",
        "publisher=other",
        "schema=ping",
        "capability=package.read",
        "q=PACKAGE&publisher=other",
    ] {
        assert_eq!(
            request(
                &app,
                "GET",
                &format!("/v1/modules?{query}"),
                ADMIN,
                Value::Null,
                None
            )
            .await,
            (StatusCode::OK, json!({"items":[]})),
            "{query}"
        );
    }
    for query in [
        "q=",
        "q=%00",
        "q=package&q=second",
        "schema=unrecognized",
        "unknown=thing",
        "platform=linux-x86_64-bash",
    ] {
        assert_eq!(
            request(
                &app,
                "GET",
                &format!("/v1/modules?{query}"),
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
            "/v1/modules?q=package",
            VIEWER,
            Value::Null,
            None
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );

    let input = json!({"id":"package-assess","version":"1.0.0","sha256":signed.release.sha256,
        "group":"class-a","expected_devices":["pc-a"]});
    assert_eq!(
        request(
            &app,
            "POST",
            "/v1/modules/install",
            OPERATOR,
            input.clone(),
            Some("deny")
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(request(&app,"POST","/v1/tasks",OPERATOR,json!({"group":"class-a","action":{"type":"module_install","release":signed},"expected_devices":["pc-a"]}),Some("deny")).await.0,StatusCode::FORBIDDEN);
    // An older agent never advertised installation protocol.
    assert_eq!(
        request(
            &app,
            "POST",
            "/v1/modules/install",
            ADMIN,
            input.clone(),
            Some("no-cap")
        )
        .await
        .0,
        StatusCode::CONFLICT
    );
    let (_, inventory_batch) = request(
        &app,
        "POST",
        "/v1/tasks",
        ADMIN,
        json!({"group":"class-a","action":{"type":"inventory"}}),
        Some("cap-inventory"),
    )
    .await;
    let inv_id = inventory_batch["task_ids"][0].as_i64().unwrap();
    let (status, inv) = request(&app, "POST", "/v1/agent/claim", DEVICE_A, Value::Null, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(inv["id"], inv_id);
    assert_eq!(request(&app,"POST",&format!("/v1/agent/tasks/{inv_id}/report"),DEVICE_A,
        json!({"attempt":inv["attempt"],"outcome":"applied","detail":json!({"architecture":"x86_64","module_install_protocol":1,"module_lifecycle_protocol":1}).to_string()}),None).await.0,StatusCode::NO_CONTENT);
    let mut wrong = input.clone();
    wrong["sha256"] = json!("11".repeat(32));
    assert_eq!(
        request(
            &app,
            "POST",
            "/v1/modules/install",
            ADMIN,
            wrong,
            Some("bad-digest")
        )
        .await
        .0,
        StatusCode::CONFLICT
    );
    let (status, receipt) = request(
        &app,
        "POST",
        "/v1/modules/install",
        ADMIN,
        input.clone(),
        Some("install-one"),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(
        request(
            &app,
            "POST",
            "/v1/modules/install",
            ADMIN,
            input,
            Some("install-one")
        )
        .await,
        (StatusCode::OK, receipt.clone())
    );
    let id = receipt["task_ids"][0].as_i64().unwrap();
    let batch = receipt["batch_id"].as_i64().unwrap();
    let (status, assigned) = request(
        &app,
        "GET",
        &format!("/v1/tasks?group=class-a&batch_id={batch}"),
        ADMIN,
        Value::Null,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(assigned.as_array().unwrap().len(), 1);
    assert_eq!(assigned[0]["id"], id);
    let path = format!("/v1/agent/module-artifacts/{id}?attempt=1");
    assert_eq!(
        request(&app, "GET", &path, DEVICE_A, Value::Null, None)
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        request(&app, "POST", "/v1/agent/claim", DEVICE_A, Value::Null, None)
            .await
            .0,
        StatusCode::NO_CONTENT
    );
    let claim = router(app.clone())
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
    assert_eq!(claim.status(), StatusCode::OK);
    let assignment: crate::contract::Assignment =
        serde_json::from_slice(&to_bytes(claim.into_body(), 16384).await.unwrap()).unwrap();
    assert_eq!(assignment.id, id);
    assert_eq!(
        assignment.action,
        Action::ModuleInstall {
            release: signed.clone()
        }
    );
    assert_eq!(
        request(&app, "GET", &path, DEVICE_B, Value::Null, None)
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        request(&app, "GET", &path, ADMIN, Value::Null, None)
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        request(
            &app,
            "GET",
            &format!("/v1/agent/module-artifacts/{id}?attempt=2"),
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
        binary
    );
    assert_eq!(
        request(
            &app,
            "POST",
            &format!("/v1/agent/tasks/{id}/report"),
            DEVICE_A,
            json!({"attempt":1,"outcome":"applied","detail":"fixture module installed"}),
            None
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(request(&app,"POST",&format!("/v1/agent/tasks/{id}/report"),DEVICE_A,
        json!({"attempt":1,"outcome":"applied","detail":json!({"module":signed.release.id,"version":signed.release.version,"sha256":signed.release.sha256,"installed":true,"result":"installed"}).to_string()}),None).await.0,StatusCode::NO_CONTENT);

    assert_eq!(
        request(&app, "GET", &path, DEVICE_A, Value::Null, None)
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    let pin = json!({"version":signed.release.version,"sha256":signed.release.sha256});
    let removal = json!({"id":signed.release.id,"previous":pin,"group":"class-a","expected_devices":["pc-a"]});
    assert_eq!(
        request(
            &app,
            "POST",
            "/v1/modules/remove",
            OPERATOR,
            removal.clone(),
            Some("remove-deny")
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    let (status, r) = request(
        &app,
        "POST",
        "/v1/modules/remove",
        ADMIN,
        removal.clone(),
        Some("remove-one"),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(
        request(
            &app,
            "POST",
            "/v1/modules/remove",
            ADMIN,
            removal,
            Some("remove-one")
        )
        .await,
        (StatusCode::OK, r.clone())
    );
    let task = r["task_ids"][0].as_i64().unwrap();
    let old_claim = router(app.clone())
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
    assert_eq!(old_claim.status(), StatusCode::NO_CONTENT);
    let lifecycle_claim = router(app.clone())
        .layer(Extension(SecureTransport))
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/agent/claim")
                .header(header::AUTHORIZATION, format!("Bearer {DEVICE_A}"))
                .header("x-stratum-module-lifecycle", "1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(lifecycle_claim.status(), StatusCode::OK);
    let a: crate::contract::Assignment =
        serde_json::from_slice(&to_bytes(lifecycle_claim.into_body(), 16384).await.unwrap())
            .unwrap();
    assert_eq!(a.id, task);
    assert_eq!(
        request(
            &app,
            "GET",
            &format!("/v1/agent/module-artifacts/{task}?attempt=1"),
            DEVICE_A,
            Value::Null,
            None
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
    let path = format!("/v1/agent/tasks/{task}/report");
    assert_eq!(
        request(
            &app,
            "POST",
            &path,
            DEVICE_A,
            json!({"attempt":1,"outcome":"applied","detail":"fake removal"}),
            None
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(request(&app,"POST",&path,DEVICE_A,json!({"attempt":1,"outcome":"applied","detail":json!({"module":signed.release.id,"previous":pin,"result":"removed"}).to_string()}),None).await.0,StatusCode::NO_CONTENT);
    let restore = json!({"id":signed.release.id,"version":signed.release.version,"sha256":signed.release.sha256,"group":"class-a","expected_devices":["pc-a"],"previous":pin,"restore":true});
    let (status, r) = request(
        &app,
        "POST",
        "/v1/modules/replace",
        ADMIN,
        restore,
        Some("restore-one"),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let task = r["task_ids"][0].as_i64().unwrap();
    let claim = router(app.clone())
        .layer(Extension(SecureTransport))
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/agent/claim")
                .header(header::AUTHORIZATION, format!("Bearer {DEVICE_A}"))
                .header("x-stratum-module-lifecycle", "1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(claim.status(), StatusCode::OK);
    let path = format!("/v1/agent/module-artifacts/{task}?attempt=1");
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
        binary
    );
    let path = format!("/v1/agent/tasks/{task}/report");
    assert_eq!(request(&app,"POST",&path,DEVICE_A,json!({"attempt":1,"outcome":"applied","detail":json!({"module":signed.release.id,"previous":pin,"current":pin,"restore":false,"result":"updated"}).to_string()}),None).await.0,StatusCode::BAD_REQUEST);
    assert_eq!(request(&app,"POST",&path,DEVICE_A,json!({"attempt":1,"outcome":"applied","detail":json!({"module":signed.release.id,"previous":pin,"current":pin,"restore":true,"result":"updated"}).to_string()}),None).await.0,StatusCode::NO_CONTENT);
    let (status, r) = request(
        &app,
        "POST",
        "/v1/modules/status",
        ADMIN,
        json!({"id":signed.release.id,"group":"class-a","expected_devices":["pc-a"]}),
        Some("status-one"),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let task = r["task_ids"][0].as_i64().unwrap();
    let claim = router(app.clone())
        .layer(Extension(SecureTransport))
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/agent/claim")
                .header(header::AUTHORIZATION, format!("Bearer {DEVICE_A}"))
                .header("x-stratum-module-lifecycle", "1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(claim.status(), StatusCode::OK);
    let path = format!("/v1/agent/tasks/{task}/report");
    assert_eq!(request(&app,"POST",&path,DEVICE_A,json!({"attempt":1,"outcome":"applied","detail":json!({"module":signed.release.id,"state":"installed","release":null}).to_string()}),None).await.0,StatusCode::BAD_REQUEST);
    assert_eq!(request(&app,"POST",&path,DEVICE_A,json!({"attempt":1,"outcome":"applied","detail":json!({"module":signed.release.id,"state":"installed","release":signed}).to_string()}),None).await.0,StatusCode::NO_CONTENT);
    let input = json!({"id":signed.release.id,"version":signed.release.version,"sha256":signed.release.sha256,"group":"class-a","expected_devices":["pc-a"],"input":{"kind":"package_assess","package":"bash","desired_version":"5.2.37-alt1"}});
    let (status, r) = request(
        &app,
        "POST",
        "/v1/modules/invoke",
        ADMIN,
        input,
        Some("invoke-one"),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let task = r["task_ids"][0].as_i64().unwrap();
    let claim = router(app.clone())
        .layer(Extension(SecureTransport))
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/agent/claim")
                .header(header::AUTHORIZATION, format!("Bearer {DEVICE_A}"))
                .header("x-stratum-module-lifecycle", "1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(claim.status(), StatusCode::OK);
    assert_eq!(
        request(
            &app,
            "GET",
            &format!("/v1/agent/module-artifacts/{task}?attempt=1"),
            DEVICE_A,
            Value::Null,
            None
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
    let path = format!("/v1/agent/tasks/{task}/report");
    let detail = json!({"module":signed.release.id,"current":pin,"result":{"kind":"package_assess","package":"bash","desired_version":"5.2.37-alt1","verdict":"match"}});
    let mut wrong = detail.clone();
    wrong["current"]["sha256"] = json!("11".repeat(32));
    assert_eq!(
        request(
            &app,
            "POST",
            &path,
            DEVICE_A,
            json!({"attempt":1,"outcome":"applied","detail":wrong.to_string()}),
            None
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        request(
            &app,
            "POST",
            &path,
            DEVICE_A,
            json!({"attempt":1,"outcome":"applied","detail":detail.to_string()}),
            None
        )
        .await
        .0,
        StatusCode::NO_CONTENT
    );
}

#[tokio::test]
async fn read_report_requires_declared_capabilities_and_new_claim_header() {
    use crate::module_bundle::{signing_bytes, Release, SignedRelease};
    use ring::signature::{Ed25519KeyPair, KeyPair};
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("health-report/1.0.0");
    std::fs::create_dir_all(&dir).unwrap();
    let bytes = b"print('fixture')\n";
    let hex = |b: &[u8]| b.iter().map(|v| format!("{v:02x}")).collect::<String>();
    let issuer = Ed25519KeyPair::from_seed_unchecked(&[22; 32]).unwrap();
    let release = Release {
        id: "health-report".into(),
        version: "1.0.0".into(),
        protocol: 1,
        schema: "read_report".into(),
        platform: "linux-x86_64-python3".into(),
        publisher: "lab".into(),
        author: "Lab".into(),
        license: "AGPL-3.0-only".into(),
        permissions: vec!["inventory.read".into(), "package.read".into()],
        size: bytes.len() as u64,
        sha256: hex(digest::digest(&digest::SHA256, bytes).as_ref()),
    };
    let signed = SignedRelease {
        signature: hex(issuer.sign(&signing_bytes(&release)).as_ref()),
        release: release.clone(),
    };
    std::fs::write(
        dir.join("release.json"),
        serde_json::to_vec(&signed).unwrap(),
    )
    .unwrap();
    std::fs::write(dir.join("module"), bytes).unwrap();
    let mut app = App::open(":memory:", ADMIN).unwrap();
    Arc::get_mut(&mut app.0).unwrap().modules = Some(CatalogState::new(
        crate::module_catalog::Catalog::open(
            tmp.path(),
            "lab".into(),
            issuer.public_key().as_ref().try_into().unwrap(),
        )
        .unwrap(),
    ));
    fixture(&app).await;
    assert_eq!(
        request(
            &app,
            "GET",
            "/v1/modules?capability=inventory.read&platform=linux-x86_64-python3",
            ADMIN,
            Value::Null,
            None
        )
        .await,
        (StatusCode::OK, json!({"items":[release]}))
    );
    assert_eq!(
        request(
            &app,
            "GET",
            "/v1/modules?capability=os_release.read",
            ADMIN,
            Value::Null,
            None
        )
        .await,
        (StatusCode::OK, json!({"items":[]}))
    );
    let target = json!({"group":"class-a","id":"health-report","version":"1.0.0","sha256":release.sha256,"expected_devices":["pc-a"]});
    for (key, protocol) in [("older", 0), ("newer", 1)] {
        let (_, r) = request(
            &app,
            "POST",
            "/v1/tasks",
            ADMIN,
            json!({"group":"class-a","action":{"type":"inventory"}}),
            Some(key),
        )
        .await;
        let id = r["task_ids"][0].as_i64().unwrap();
        let (status, claim) =
            request(&app, "POST", "/v1/agent/claim", DEVICE_A, Value::Null, None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(claim["id"], id);
        let detail = json!({"architecture":"x86_64","module_install_protocol":1,"module_install_platforms":["linux-x86_64-python3"],"module_lifecycle_protocol":1,"module_read_report_protocol":protocol});
        assert_eq!(
            request(
                &app,
                "POST",
                &format!("/v1/agent/tasks/{id}/report"),
                DEVICE_A,
                json!({"attempt":1,"outcome":"applied","detail":detail.to_string()}),
                None
            )
            .await
            .0,
            StatusCode::NO_CONTENT
        );
        if protocol == 0 {
            assert_eq!(
                request(
                    &app,
                    "POST",
                    "/v1/modules/install",
                    ADMIN,
                    target.clone(),
                    Some("old-agent")
                )
                .await
                .0,
                StatusCode::CONFLICT
            );
        }
    }
    let (status, r) = request(
        &app,
        "POST",
        "/v1/modules/install",
        ADMIN,
        target.clone(),
        Some("install-report"),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let task = r["task_ids"][0].as_i64().unwrap();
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
                .header("x-stratum-module-install", "1")
                .header("x-stratum-module-read-report", "1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(new.status(), StatusCode::OK);
    let assignment: crate::contract::Assignment =
        serde_json::from_slice(&to_bytes(new.into_body(), 16384).await.unwrap()).unwrap();
    assert_eq!(assignment.id, task);
    let detail = json!({"module":release.id,"version":release.version,"sha256":release.sha256,"installed":true,"result":"installed"});
    assert_eq!(
        request(
            &app,
            "POST",
            &format!("/v1/agent/tasks/{task}/report"),
            DEVICE_A,
            json!({"attempt":1,"outcome":"applied","detail":detail.to_string()}),
            None
        )
        .await
        .0,
        StatusCode::NO_CONTENT
    );
    let mut invoke = target.clone();
    invoke["input"] =
        json!({"kind":"read_report","inventory":false,"os_release":true,"packages":[]});
    assert_eq!(
        request(
            &app,
            "POST",
            "/v1/modules/invoke",
            ADMIN,
            invoke.clone(),
            Some("undeclared")
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    invoke["input"] =
        json!({"kind":"read_report","inventory":true,"os_release":false,"packages":["bash"]});
    let (status, r) = request(
        &app,
        "POST",
        "/v1/modules/invoke",
        ADMIN,
        invoke,
        Some("allowed"),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let task = r["task_ids"][0].as_i64().unwrap();
    let old = router(app.clone())
        .layer(Extension(SecureTransport))
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/agent/claim")
                .header(header::AUTHORIZATION, format!("Bearer {DEVICE_A}"))
                .header("x-stratum-module-lifecycle", "1")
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
                .header("x-stratum-module-lifecycle", "1")
                .header("x-stratum-module-read-report", "1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(new.status(), StatusCode::OK);
    assert_eq!(
        request(
            &app,
            "GET",
            &format!("/v1/agent/module-artifacts/{task}?attempt=1"),
            DEVICE_A,
            Value::Null,
            None
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
    let report = stratum_module_sdk::read_report::Report::new(
        "health-report",
        stratum_module_sdk::read_report::Status::Ok,
        "Read-only report",
        vec![],
        vec![],
    )
    .unwrap();
    let good = json!({"module":release.id,"current":{"version":release.version,"sha256":release.sha256},"result":{"kind":"read_report","report":report}});
    let mut bad = good.clone();
    bad["result"]["report"]["id"] = json!("other");
    assert_eq!(
        request(
            &app,
            "POST",
            &format!("/v1/agent/tasks/{task}/report"),
            DEVICE_A,
            json!({"attempt":1,"outcome":"applied","detail":bad.to_string()}),
            None
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        request(
            &app,
            "POST",
            &format!("/v1/agent/tasks/{task}/report"),
            DEVICE_A,
            json!({"attempt":1,"outcome":"applied","detail":good.to_string()}),
            None
        )
        .await
        .0,
        StatusCode::NO_CONTENT
    );
}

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
    Arc::get_mut(&mut app.0).unwrap().module_import_enabled = true;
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
        let _gate = other.module_state().unwrap().import.lock().unwrap();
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

    let mut tampered = input.clone();
    tampered["artifact_base64"] = json!("dGFtcGVyZWQ=");
    assert_eq!(
        request(&app, "POST", "/v1/modules/import", ADMIN, tampered, None)
            .await
            .0,
        StatusCode::BAD_REQUEST
    );
    assert!(!root.join("probe").exists());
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
async fn queued_module_invocation_cannot_be_delivered_without_current_trust() {
    use crate::module_bundle::{Release, SignedRelease};
    // Simulate an already persisted assignment from a prior configuration.
    // The new server has no catalog configured. No module may be delivered.
    let app = App::open(":memory:", ADMIN).unwrap();
    fixture(&app).await;
    let release = SignedRelease {
        release: Release {
            id: "probe".into(),
            version: "1.0.0".into(),
            protocol: 1,
            schema: "ping".into(),
            platform: "linux-x86_64-python3".into(),
            publisher: "lab".into(),
            author: "Lab".into(),
            license: "Apache-2.0".into(),
            permissions: vec![],
            size: 16,
            sha256: "a".repeat(64),
        },
        signature: "b".repeat(128),
    };
    let denied_id = {
        let db = app.db().unwrap();
        let action =
            json!({"type":"module_invoke","release":release,"input":{"kind":"ping"}}).to_string();
        db.execute("INSERT INTO batches(actor,request_key,group_id,action) VALUES ('admin','historical-revoked','class-a',?1)",[action]).unwrap();
        let batch = db.last_insert_rowid();
        db.execute(
            "INSERT INTO tasks(batch_id,device_id) VALUES (?1,'pc-a')",
            [batch],
        )
        .unwrap();
        let task = db.last_insert_rowid();
        db.execute("INSERT INTO batches(actor,request_key,group_id,action) VALUES ('admin','ordinary','class-a','{\"type\":\"inventory\"}')",[]).unwrap();
        let ordinary = db.last_insert_rowid();
        db.execute(
            "INSERT INTO tasks(batch_id,device_id) VALUES (?1,'pc-a')",
            [ordinary],
        )
        .unwrap();
        task
    };
    let claim = || {
        router(app.clone())
            .layer(Extension(SecureTransport))
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/agent/claim")
                    .header(header::AUTHORIZATION, format!("Bearer {DEVICE_A}"))
                    .header("x-stratum-module-lifecycle", "1")
                    .body(Body::empty())
                    .unwrap(),
            )
    };
    assert_eq!(claim().await.unwrap().status(), StatusCode::NO_CONTENT);
    {
        let db = app.db().unwrap();
        let (status, attempt, detail): (String, i64, String) = db
            .query_row(
                "SELECT status,attempt,detail FROM tasks WHERE id=?1",
                [denied_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!(status, "failed");
        assert_eq!(attempt, 0);
        assert!(detail.contains("no longer trusted"));
        let (actor, event): (String, String) = db
            .query_row(
                "SELECT actor,event FROM events WHERE object=?1 ORDER BY id DESC LIMIT 1",
                [denied_id.to_string()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(actor, "server/catalog");
        assert_eq!(event, "task.module_not_trusted");
    }
    let response = claim().await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), 8192)
        .await
        .unwrap();
    let assignment: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(assignment["action"]["type"], "inventory");
}

#[tokio::test]
async fn module_policy_history_is_global_admin_only_and_explicitly_unavailable_without_file() {
    let mut app = App::open(":memory:", ADMIN).unwrap();
    fixture(&app).await;
    assert_eq!(
        request(
            &app,
            "GET",
            "/v1/modules/trust-history",
            ADMIN,
            Value::Null,
            None
        )
        .await
        .0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(
        request(
            &app,
            "GET",
            "/v1/modules/trust-history",
            OPERATOR,
            Value::Null,
            None
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    use crate::publisher_trust::policy_document::PolicyDocument;
    let plain = json!({"publishers":[{"id":"lab","public_key":"1a".repeat(32),"ids":["probe"]}]});
    let document = PolicyDocument::parse(&serde_json::to_vec(&plain).unwrap()).unwrap();
    let mut candidate = plain;
    candidate["revoked_module_ids"] = json!(["probe"]);
    let candidate = PolicyDocument::parse(&serde_json::to_vec(&candidate).unwrap()).unwrap();
    let managed = document
        .updated(&candidate, "approved test revoke", 123)
        .unwrap();
    let inner = Arc::get_mut(&mut app.0).unwrap();
    inner.module_policy_history = Some(crate::modules::trust_apply::PolicyHistory::from_document(
        &managed,
    ));
    let (status, history) = request(
        &app,
        "GET",
        "/v1/modules/trust-history",
        ADMIN,
        Value::Null,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(history["revision"], 1);
    assert_eq!(history["items"][0]["reason"], "approved test revoke");
    assert_eq!(history["items"][0]["to_sha256"], candidate.policy_sha256());
    assert!(!history.to_string().contains(&"1a".repeat(32)));
}

#[tokio::test]
async fn policy_observation_is_scoped_and_reports_only_the_latest_receipted_inventory() {
    let mut app = App::open(":memory:", ADMIN).unwrap();
    fixture(&app).await;
    let policy = json!({"publishers":[{"id":"lab","public_key":"1a".repeat(32),"ids":["probe"]}]});
    let doc = crate::publisher_trust::policy_document::PolicyDocument::parse(
        &serde_json::to_vec(&policy).unwrap(),
    )
    .unwrap();
    let hash = doc.policy_sha256();
    let get = |group: &str| format!("/v1/modules/trust-status?group={group}");
    let (status, prior) = request(&app, "GET", &get("class-a"), OPERATOR, Value::Null, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(prior["server_policy_sha256"], Value::Null);
    assert_eq!(prior["items"][0]["status"], "not_reported");
    Arc::get_mut(&mut app.0).unwrap().module_policy_history = Some(
        crate::modules::trust_apply::PolicyHistory::from_document(&doc),
    );
    // A later successful receipt, not a higher task ID or failed task, is the observation.
    {
        let db = app.db().unwrap();
        db.execute_batch(
            "INSERT INTO batches(id,actor,request_key,group_id,action) VALUES
         (100,'admin','old','class-a','{\"type\":\"inventory\"}'),
         (101,'admin','new','class-a','{\"type\":\"inventory\"}'),
         (102,'admin','failed','class-a','{\"type\":\"inventory\"}');
         INSERT INTO tasks(id,batch_id,device_id,status,attempt,detail) VALUES
         (100,100,'pc-a','applied',1,'{}'),
         (101,101,'pc-a','applied',1,'{}'),
         (102,102,'pc-a','failed',1,'{}');
         INSERT INTO events(group_id,actor,event,object,attempt,at) VALUES
         ('class-a','agent/pc-a','task.applied','101',1,123),
         ('class-a','agent/pc-a','task.applied','100',1,124),
         ('class-a','agent/pc-a','task.failed','102',1,125);",
        )
        .unwrap();
        db.execute(
            "UPDATE tasks SET detail=?1 WHERE id=100",
            [
                json!({"module_trust":{"status":"file","policy_sha256":hash,"revision":0}})
                    .to_string(),
            ],
        )
        .unwrap();
        db.execute("UPDATE tasks SET detail=?1 WHERE id=101",[json!({"module_trust":{"status":"file","policy_sha256":"ff".repeat(32),"revision":9}}).to_string()]).unwrap();
    }
    let (status, value) = request(&app, "GET", &get("class-a"), VIEWER, Value::Null, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(value["server_policy_sha256"], hash);
    assert_eq!(value["items"].as_array().unwrap().len(), 1);
    assert_eq!(value["items"][0]["id"], "pc-a");
    assert_eq!(value["items"][0]["status"], "matches_server_policy");
    assert_eq!(value["items"][0]["inventory_received_at"], 124);
    assert_eq!(value["items"][0]["observed_revision"], 0);
    assert_eq!(
        request(&app, "GET", &get("class-b"), VIEWER, Value::Null, None)
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        request(&app, "GET", &get("class-a"), DEVICE_A, Value::Null, None)
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        request(&app, "GET", &get("missing"), ADMIN, Value::Null, None)
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    {
        let db = app.db().unwrap();
        db.execute(
            "UPDATE tasks SET detail=?1 WHERE id=100",
            [
                json!({"module_trust":{"status":"file","policy_sha256":"oops","revision":0}})
                    .to_string(),
            ],
        )
        .unwrap();
    }
    let (_, value) = request(&app, "GET", &get("class-a"), ADMIN, Value::Null, None).await;
    assert_eq!(value["items"][0]["status"], "invalid_report");
    assert_eq!(value["items"][0]["observed_policy_sha256"], Value::Null);
}
