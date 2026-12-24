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
    assert_eq!(
        request(
            &app,
            "POST",
            "/v1/modules/install-preview",
            OPERATOR,
            input.clone(),
            None
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        request(
            &app,
            "POST",
            "/v1/modules/install-preview",
            ADMIN,
            input.clone(),
            None
        )
        .await
        .0,
        StatusCode::CONFLICT
    );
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
    assert_eq!(
        send(
            router(app.clone()),
            "POST",
            "/v1/modules/install-preview",
            ADMIN,
            input.clone(),
            None
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    std::fs::write(dir.join("module"), b"tampered").unwrap();
    assert_eq!(
        request(
            &app,
            "POST",
            "/v1/modules/install-preview",
            ADMIN,
            input.clone(),
            None
        )
        .await
        .0,
        StatusCode::INTERNAL_SERVER_ERROR
    );
    std::fs::write(dir.join("module"), &binary).unwrap();
    let (status, preview) = request(
        &app,
        "POST",
        "/v1/modules/install-preview",
        ADMIN,
        input.clone(),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(preview["release"], json!(release));
    assert_eq!(preview["expected_devices"], json!(["pc-a"]));
    assert_eq!(preview["local_grants"], "not_checked");
    let count: i64 = app
        .db()
        .unwrap()
        .query_row("SELECT count(*) FROM batches", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count, 1);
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
    // A verified pin is not permission to serve a modified on-disk artifact.
    let file = dir.join("module");
    std::fs::write(&file, [&binary[..], b"x"].concat()).unwrap();
    assert_eq!(
        request(&app, "GET", &path, DEVICE_A, Value::Null, None)
            .await
            .0,
        StatusCode::INTERNAL_SERVER_ERROR
    );
    std::fs::write(&file, &binary).unwrap();

    // Simulate the bounded route with an existing fixture lease. Production
    // configuration refuses to enable while an old live artifact lease exists.
    Arc::get_mut(&mut app.0).unwrap().artifact_limiter =
        Some(artifact_transfer::ArtifactLimiter::new(1));
    assert_eq!(
        request(&app, "GET", &path, DEVICE_A, Value::Null, None)
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    let fetch = || {
        Request::builder()
            .method("GET")
            .uri(&path)
            .header(header::AUTHORIZATION, format!("Bearer {DEVICE_A}"))
            .header(crate::contract::ARTIFACT_RETRY_HEADER, "1")
            .body(Body::empty())
            .unwrap()
    };
    let held = router(app.clone())
        .layer(Extension(SecureTransport))
        .oneshot(fetch())
        .await
        .unwrap();
    assert_eq!(held.status(), StatusCode::OK);
    assert_eq!(
        request(&app, "GET", &path, DEVICE_B, Value::Null, None)
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    // Hold the first response body without consuming it. A second valid lease
    // request cannot buffer another artifact; its two-second wait is bounded.
    let busy = router(app.clone())
        .layer(Extension(SecureTransport))
        .oneshot(fetch())
        .await
        .unwrap();
    assert_eq!(busy.status(), StatusCode::SERVICE_UNAVAILABLE);
    let replay_input = json!({"group":"class-a", "id":release.id, "version":release.version,
                              "sha256":release.sha256, "expected_devices":["pc-a"]});
    let tasks_before = app
        .db()
        .unwrap()
        .query_row("SELECT count(*) FROM tasks", [], |r| r.get::<_, i64>(0))
        .unwrap();
    // An administrator must not bypass the same artifact budget by asking
    // for another hash verification while a response owns the only slot.
    assert_eq!(
        request(
            &app,
            "POST",
            "/v1/modules/install",
            ADMIN,
            replay_input.clone(),
            Some("install-one")
        )
        .await
        .0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(
        app.db()
            .unwrap()
            .query_row("SELECT count(*) FROM tasks", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        tasks_before
    );
    assert_eq!(
        to_bytes(held.into_body(), 16384).await.unwrap().as_ref(),
        binary
    );
    assert_eq!(
        request(
            &app,
            "POST",
            "/v1/modules/install",
            ADMIN,
            replay_input,
            Some("install-one")
        )
        .await,
        (StatusCode::OK, receipt.clone())
    );
    let next = router(app.clone())
        .layer(Extension(SecureTransport))
        .oneshot(fetch())
        .await
        .unwrap();
    assert_eq!(next.status(), StatusCode::OK);
    assert_eq!(
        to_bytes(next.into_body(), 16384).await.unwrap().as_ref(),
        binary
    );
    Arc::get_mut(&mut app.0).unwrap().artifact_limiter = None;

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
