use super::*;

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
async fn service_module_dispatch_and_fresh_claim_require_opt_in_protocol() {
    use crate::module_bundle::{signing_bytes, Release, SignedRelease};
    use ring::signature::{Ed25519KeyPair, KeyPair};
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("service-report/1.0.0");
    std::fs::create_dir_all(&dir).unwrap();
    let artifact = b"print('not executed by HTTP fixture')\n";
    let hex = |b: &[u8]| b.iter().map(|v| format!("{v:02x}")).collect::<String>();
    let key = Ed25519KeyPair::from_seed_unchecked(&[35; 32]).unwrap();
    let release = Release {
        id: "service-report".into(),
        version: "1.0.0".into(),
        protocol: 1,
        schema: "read_report".into(),
        platform: "linux-x86_64-python3".into(),
        publisher: "lab".into(),
        author: "Lab".into(),
        license: "Apache-2.0".into(),
        permissions: vec!["service.read".into()],
        size: artifact.len() as u64,
        sha256: hex(digest::digest(&digest::SHA256, artifact).as_ref()),
    };
    let signed = SignedRelease {
        signature: hex(key.sign(&signing_bytes(&release)).as_ref()),
        release: release.clone(),
    };
    std::fs::write(
        dir.join("release.json"),
        serde_json::to_vec(&signed).unwrap(),
    )
    .unwrap();
    std::fs::write(dir.join("module"), artifact).unwrap();
    let mut app = App::open(":memory:", ADMIN).unwrap();
    Arc::get_mut(&mut app.0).unwrap().modules = Some(CatalogState::new(
        crate::module_catalog::Catalog::open(
            tmp.path(),
            "lab".into(),
            key.public_key().as_ref().try_into().unwrap(),
        )
        .unwrap(),
    ));
    fixture(&app).await;
    let target = json!({"group":"class-a","id":release.id,"version":release.version,"sha256":release.sha256,"expected_devices":["pc-a"]});
    let mut invoke = target.clone();
    invoke["input"] = json!({"kind":"read_report","inventory":false,"os_release":false,"packages":[],"services":["sshd.service"]});
    let mut replace = target.clone();
    replace["previous"] = json!({"version":"0.9.0","sha256":"cd".repeat(32)});
    replace["restore"] = json!(false);
    for (name, advertised) in [("old", false), ("new", true)] {
        let (status, r) = request(
            &app,
            "POST",
            "/v1/tasks",
            ADMIN,
            json!({"group":"class-a","action":{"type":"inventory"}}),
            Some(name),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);
        let id = r["task_ids"][0].as_i64().unwrap();
        assert_eq!(
            request(&app, "POST", "/v1/agent/claim", DEVICE_A, Value::Null, None)
                .await
                .0,
            StatusCode::OK
        );
        let mut detail = json!({"architecture":"x86_64","module_install_protocol":1,"module_install_platforms":["linux-x86_64-python3"],"module_lifecycle_protocol":1,"module_read_report_protocol":1});
        if advertised {
            detail["module_service_report_protocol"] = json!(1);
        }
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
        if !advertised {
            for (path, key, body) in [
                ("/v1/modules/install", "old-install", target.clone()),
                ("/v1/modules/replace", "old-replace", replace.clone()),
                ("/v1/modules/invoke", "old-invoke", invoke.clone()),
            ] {
                assert_eq!(
                    request(&app, "POST", path, ADMIN, body, Some(key)).await.0,
                    StatusCode::CONFLICT
                );
            }
        }
    }
    async fn claim(
        app: &App,
        service: Option<&str>,
        read: bool,
    ) -> (StatusCode, Option<crate::contract::Assignment>) {
        let mut req = Request::builder()
            .method("POST")
            .uri("/v1/agent/claim")
            .header(header::AUTHORIZATION, format!("Bearer {DEVICE_A}"))
            .header("x-stratum-module-install", "1")
            .header("x-stratum-module-lifecycle", "1");
        if read {
            req = req.header("x-stratum-module-read-report", "1");
        }
        if let Some(service) = service {
            req = req.header("x-stratum-module-service-report", service);
        }
        let response = router(app.clone())
            .layer(Extension(SecureTransport))
            .oneshot(req.body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let selected = if status == StatusCode::OK {
            Some(
                serde_json::from_slice(&to_bytes(response.into_body(), 16384).await.unwrap())
                    .unwrap(),
            )
        } else {
            None
        };
        (status, selected)
    }
    let (status, r) = request(
        &app,
        "POST",
        "/v1/modules/install",
        ADMIN,
        target,
        Some("service-install"),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let id = r["task_ids"][0].as_i64().unwrap();
    assert_eq!(claim(&app, None, true).await.0, StatusCode::NO_CONTENT);
    assert_eq!(claim(&app, Some("0"), true).await.0, StatusCode::NO_CONTENT);
    assert_eq!(
        claim(&app, Some("1"), false).await.0,
        StatusCode::NO_CONTENT
    );
    let task = claim(&app, Some("1"), true).await.1.unwrap();
    assert_eq!((task.id, task.attempt), (id, 1));
    assert_eq!(
        task.action,
        Action::ModuleInstall {
            release: signed.clone()
        }
    );
    {
        let db = app.db().unwrap();
        db.execute("UPDATE tasks SET lease_until=0 WHERE id=?1", [id])
            .unwrap();
    }
    assert_eq!(claim(&app, None, true).await.0, StatusCode::NO_CONTENT);
    let task = claim(&app, Some("1"), true).await.1.unwrap();
    assert_eq!((task.id, task.attempt), (id, 2));
    let detail = json!({"module":release.id,"version":release.version,"sha256":release.sha256,"installed":true,"result":"installed"});
    assert_eq!(
        request(
            &app,
            "POST",
            &format!("/v1/agent/tasks/{id}/report"),
            DEVICE_A,
            json!({"attempt":2,"outcome":"applied","detail":detail.to_string()}),
            None
        )
        .await
        .0,
        StatusCode::NO_CONTENT
    );
    let (status, r) = request(
        &app,
        "POST",
        "/v1/modules/invoke",
        ADMIN,
        invoke,
        Some("service-observe"),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let id = r["task_ids"][0].as_i64().unwrap();
    assert_eq!(claim(&app, None, true).await.0, StatusCode::NO_CONTENT);
    let task = claim(&app, Some("1"), true).await.1.unwrap();
    assert_eq!((task.id, task.attempt), (id, 1));
    assert!(
        matches!(task.action,Action::ModuleInvoke{input:crate::module_bundle::InvokeInput::ReadReport{services,..},..} if services==["sshd.service"])
    );
    let report = stratum_module_sdk::read_report::Report::new(
        "service-report",
        stratum_module_sdk::read_report::Status::Ok,
        "Observed",
        vec![],
        vec![],
    )
    .unwrap();
    let detail = json!({"module":release.id,"current":{"version":release.version,"sha256":release.sha256},"result":{"kind":"read_report","report":report}});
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
}

#[tokio::test]
async fn managed_operations_require_https_without_disabling_ordinary_loopback_tasks() {
    let app = App::open(":memory:", ADMIN).unwrap();
    fixture(&app).await;
    for path in [
        "/v1/modules",
        "/v1/modules/revoked",
        "/v1/modules/admissions",
        "/v1/modules/trust-history",
        "/v1/modules/trust-status?group=class-a",
        "/v1/scripts",
    ] {
        assert_eq!(
            send(router(app.clone()), "GET", path, ADMIN, Value::Null, None)
                .await
                .0,
            StatusCode::FORBIDDEN,
            "{path}"
        );
    }
    let generic = json!({"group":"class-a","action":{"type":"module_status","id":"probe"},"expected_devices":["pc-a"]});
    let managed = json!({"group":"class-a","id":"probe","expected_devices":["pc-a"]});
    for (path, body) in [
        ("/v1/tasks", generic),
        ("/v1/modules/status", managed.clone()),
    ] {
        assert_eq!(
            send(
                router(app.clone()),
                "POST",
                path,
                ADMIN,
                body,
                Some("plaintext-module")
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );
    }
    // Ordinary loopback developer mode remains functional.
    let (status, inv) = send(
        router(app.clone()),
        "POST",
        "/v1/tasks",
        ADMIN,
        json!({"group":"class-a","action":{"type":"inventory"}}),
        Some("plain-inventory"),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let inv_id = inv["task_ids"][0].as_i64().unwrap();
    assert_eq!(
        send(
            router(app.clone()),
            "POST",
            "/v1/agent/claim",
            DEVICE_A,
            Value::Null,
            None
        )
        .await
        .0,
        StatusCode::OK
    );
    let detail = json!({"architecture":"x86_64","module_lifecycle_protocol":1});
    assert_eq!(
        send(
            router(app.clone()),
            "POST",
            &format!("/v1/agent/tasks/{inv_id}/report"),
            DEVICE_A,
            json!({"attempt":1,"outcome":"applied","detail":detail.to_string()}),
            None
        )
        .await
        .0,
        StatusCode::NO_CONTENT
    );
    // Maintenance does not require an active catalog, but does require HTTPS.
    let (status, batch) = request(
        &app,
        "POST",
        "/v1/modules/status",
        ADMIN,
        managed,
        Some("secure-maintenance"),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let task = batch["task_ids"][0].as_i64().unwrap();
    let claim = |secure: bool| {
        let route = router(app.clone());
        async move {
            let route = if secure {
                route.layer(Extension(SecureTransport))
            } else {
                route
            };
            route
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
                .unwrap()
        }
    };
    let plain = claim(false).await;
    assert_eq!(plain.status(), StatusCode::NO_CONTENT);
    let secure = claim(true).await;
    assert_eq!(secure.status(), StatusCode::OK);
    let assignment: crate::contract::Assignment =
        serde_json::from_slice(&to_bytes(secure.into_body(), 16384).await.unwrap()).unwrap();
    assert_eq!((assignment.id, assignment.attempt), (task, 1));
    let detail = json!({"module":"probe","state":"missing","release":null});
    let body = json!({"attempt":1,"outcome":"applied","detail":detail.to_string()});
    let report_path = format!("/v1/agent/tasks/{task}/report");
    assert_eq!(
        send(
            router(app.clone()),
            "POST",
            &report_path,
            DEVICE_A,
            body.clone(),
            None
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        request(&app, "POST", &report_path, DEVICE_A, body, None)
            .await
            .0,
        StatusCode::NO_CONTENT
    );
    let artifact = send(
        router(app.clone()),
        "GET",
        "/v1/agent/module-artifacts/1?attempt=1",
        DEVICE_A,
        Value::Null,
        None,
    )
    .await;
    assert_eq!(artifact.0, StatusCode::FORBIDDEN);
}
