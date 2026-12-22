// Runtime compatibility checks for the draft administrator UI subset.
use super::*;

#[tokio::test]
async fn draft_admin_subset_observes_wire_roles_jobs_and_inventory() {
    let app = App::open(":memory:", ADMIN).unwrap();
    fixture(&app).await;
    for (token, groups) in [
        (ADMIN, json!(["class-a", "class-b"])),
        (OPERATOR, json!(["class-a"])),
        (VIEWER, json!(["class-a"])),
    ] {
        assert_eq!(
            request(&app, "GET", "/v1/groups", token, Value::Null, None).await,
            (StatusCode::OK, groups),
        );
    }
    assert_eq!(
        request(&app, "GET", "/v1/groups", DEVICE_A, Value::Null, None).await,
        (StatusCode::FORBIDDEN, json!({"error":"access denied"})),
    );
    let detail_url = "/v1/devices/pc-a?group=class-a";
    assert_eq!(
        request(&app, "GET", detail_url, VIEWER, Value::Null, None).await,
        (
            StatusCode::OK,
            json!({
                "id":"pc-a", "group":"class-a", "last_seen_at":null,
                "last_known_os":null, "last_inventory":null
            })
        ),
    );
    assert_eq!(
        request(
            &app,
            "GET",
            "/v1/devices/pc-a?group=class-b",
            ADMIN,
            Value::Null,
            None
        )
        .await,
        (StatusCode::NOT_FOUND, json!({"error":"record not found"})),
    );
    let jobs = "/v1/tasks?group=class-a";
    let body = json!({
        "group":"class-a",
        "action":{"type":"package_check","package":"bash"},
        "expected_devices":["pc-a"]
    });
    assert_eq!(
        request(
            &app,
            "POST",
            "/v1/tasks",
            VIEWER,
            body.clone(),
            Some("package-ui")
        )
        .await
        .0,
        StatusCode::FORBIDDEN,
    );
    let (status, batch) = request(
        &app,
        "POST",
        "/v1/tasks",
        OPERATOR,
        body.clone(),
        Some("package-ui"),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(batch, json!({"batch_id":1, "task_ids":[1]}));
    assert_eq!(
        request(
            &app,
            "POST",
            "/v1/tasks",
            OPERATOR,
            body,
            Some("package-ui")
        )
        .await,
        (StatusCode::OK, batch),
    );
    let conflict = json!({"group":"class-a","action":{"type":"package_check","package":"other"}});
    assert_eq!(
        request(
            &app,
            "POST",
            "/v1/tasks",
            OPERATOR,
            conflict,
            Some("package-ui")
        )
        .await
        .0,
        StatusCode::CONFLICT,
    );
    assert_eq!(
        request(&app, "GET", jobs, VIEWER, Value::Null, None).await,
        (
            StatusCode::OK,
            json!([{
                "id":1, "batch_id":1, "device":"pc-a", "action":{"type":"package_check","package":"bash"},
                "status":"queued","attempt":0,"lease_until":null,"detail":null
            }])
        ),
    );
    let (_, lease) = request(&app, "POST", "/v1/agent/claim", DEVICE_A, Value::Null, None).await;
    let report = json!({"installed":true,"package":"bash","version":"5.2.15-alt1"}).to_string();
    assert_eq!(
        request(
            &app,
            "POST",
            "/v1/agent/tasks/1/report",
            DEVICE_A,
            json!({"attempt":lease["attempt"],"outcome":"applied","detail":report}),
            None
        )
        .await
        .0,
        StatusCode::NO_CONTENT,
    );
    let (_, rows) = request(&app, "GET", jobs, VIEWER, Value::Null, None).await;
    assert_eq!(rows[0]["status"], "applied");
    assert_eq!(rows[0]["detail"], report);
    assert!(rows[0]["detail"].is_string());

    let inventory = json!({"group":"class-a","action":{"type":"inventory"}});
    assert_eq!(
        request(
            &app,
            "POST",
            "/v1/tasks",
            ADMIN,
            inventory,
            Some("fixture-inventory")
        )
        .await
        .0,
        StatusCode::CREATED,
    );
    let (_, lease) = request(&app, "POST", "/v1/agent/claim", DEVICE_A, Value::Null, None).await;
    // The wire does not schema-validate parsed inventory.
    let observed = json!({"distribution":"altlinux","version":"11","future_field":1});
    assert_eq!(
        request(
            &app,
            "POST",
            "/v1/agent/tasks/2/report",
            DEVICE_A,
            json!({"attempt":lease["attempt"],"outcome":"applied","detail":observed.to_string()}),
            None
        )
        .await
        .0,
        StatusCode::NO_CONTENT,
    );
    let (_, detail) = request(&app, "GET", detail_url, VIEWER, Value::Null, None).await;
    assert_eq!(detail["last_inventory"], observed);
    assert!(detail["last_seen_at"].is_i64());
    let (_, recent) = request(
        &app,
        "GET",
        "/v1/tasks?group=class-a&recent=true&device=pc-a&after=0",
        VIEWER,
        Value::Null,
        None,
    )
    .await;
    assert_eq!(recent[0]["id"], 2);
    assert_eq!(recent[1]["id"], 1);
    let (_, after) = request(
        &app,
        "GET",
        "/v1/tasks?group=class-a&after=2",
        VIEWER,
        Value::Null,
        None,
    )
    .await;
    assert_eq!(after, json!([]));
}

#[tokio::test]
async fn draft_admin_subset_distinguishes_auth_and_extractor_errors() {
    let app = App::open(":memory:", ADMIN).unwrap();
    fixture(&app).await;
    for (method, uri, credential, content_type, body, status, response_type) in [
        ("GET", "/v1/groups", None, None, "", 401, "application/json"),
        (
            "GET",
            "/v1/devices",
            Some(ADMIN),
            None,
            "",
            400,
            "text/plain",
        ),
        (
            "POST",
            "/v1/tasks",
            Some(ADMIN),
            None,
            "{}",
            415,
            "text/plain",
        ),
        (
            "POST",
            "/v1/tasks",
            Some(ADMIN),
            Some("application/json"),
            "{",
            400,
            "text/plain",
        ),
        (
            "POST",
            "/v1/tasks",
            Some(ADMIN),
            Some("application/json"),
            "{}",
            422,
            "text/plain",
        ),
    ] {
        let mut req = Request::builder().method(method).uri(uri);
        if let Some(token) = credential {
            req = req.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        if let Some(ty) = content_type {
            req = req.header(header::CONTENT_TYPE, ty);
        }
        let result = router(app.clone())
            .oneshot(req.body(Body::from(body)).unwrap())
            .await
            .unwrap();
        assert_eq!(result.status().as_u16(), status);
        assert!(result.headers()[header::CONTENT_TYPE]
            .to_str()
            .unwrap()
            .starts_with(response_type));
        if status == 401 {
            assert_eq!(result.headers()[header::WWW_AUTHENTICATE], "Bearer");
        }
    }
}

#[tokio::test]
async fn device_read_storage_preserves_order_null_and_scope_errors() {
    let app = App::open(":memory:", ADMIN).unwrap();
    fixture(&app).await;
    {
        app.db()
            .unwrap()
            .execute_batch(
                "INSERT INTO groups VALUES ('a-empty');
             INSERT INTO devices(id, group_id,last_seen_at) VALUES
                ('aa-pc','class-a', 10), ('zz-pc','class-a',NULL);
             INSERT INTO batches(actor,request_key,group_id,action) VALUES
                ('admin','inventory','class-a','{\"type\":\"inventory\"}'),
                ('admin','os-release','class-a','{\"type\":\"os_release\"}'),
                ('admin','later-failed','class-a','{\"type\":\"inventory\"}');
             INSERT INTO tasks(batch_id,device_id,status,detail) VALUES
                (1,'pc-a','applied','{\"distribution\":\"altlinux\"}'),
                (2,'pc-a','applied','{\"id\":\"altlinux\"}'),
                (3,'pc-a','failed','ignored');",
            )
            .unwrap();
    }
    assert_eq!(
        request(&app, "GET", "/v1/groups", ADMIN, Value::Null, None).await,
        (StatusCode::OK, json!(["a-empty", "class-a", "class-b"]))
    );
    assert_eq!(
        request(
            &app,
            "GET",
            "/v1/devices?group=class-a",
            VIEWER,
            Value::Null,
            None
        )
        .await,
        (
            StatusCode::OK,
            json!([
                {"id":"aa-pc","last_seen_at":10},
                {"id":"pc-a","last_seen_at":null},
                {"id":"zz-pc","last_seen_at":null}
            ])
        )
    );
    assert_eq!(
        request(
            &app,
            "GET",
            "/v1/devices?group=a-empty",
            ADMIN,
            Value::Null,
            None
        )
        .await,
        (StatusCode::OK, json!([]))
    );
    for (path, actor, status, error) in [
        (
            "/v1/devices?group=unknown",
            ADMIN,
            StatusCode::NOT_FOUND,
            "record not found",
        ),
        (
            "/v1/devices?group=unknown",
            VIEWER,
            StatusCode::FORBIDDEN,
            "access denied",
        ),
        (
            "/v1/devices/pc-a?group=class-b",
            ADMIN,
            StatusCode::NOT_FOUND,
            "record not found",
        ),
        (
            "/v1/devices/pc-a?group=class-b",
            VIEWER,
            StatusCode::FORBIDDEN,
            "access denied",
        ),
        (
            "/v1/devices/%21?group=class-b",
            VIEWER,
            StatusCode::FORBIDDEN,
            "access denied",
        ),
        (
            "/v1/devices/%21?group=class-a",
            VIEWER,
            StatusCode::BAD_REQUEST,
            "invalid device identifier",
        ),
    ] {
        assert_eq!(
            request(&app, "GET", path, actor, Value::Null, None).await,
            (status, json!({"error":error}))
        );
    }
    let card = "/v1/devices/pc-a?group=class-a";
    assert_eq!(
        request(&app, "GET", card, VIEWER, Value::Null, None).await,
        (
            StatusCode::OK,
            json!({
                "id":"pc-a","group":"class-a","last_seen_at":null,
                "last_known_os":"{\"id\":\"altlinux\"}",
                "last_inventory":{"distribution":"altlinux"}
            })
        )
    );
    {
        app.db()
            .unwrap()
            .execute(
                "UPDATE tasks SET status='applied',detail='not JSON' WHERE batch_id=3",
                [],
            )
            .unwrap();
    }
    let (status, card) = request(&app, "GET", card, VIEWER, Value::Null, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(card["last_inventory"], Value::Null);
}
