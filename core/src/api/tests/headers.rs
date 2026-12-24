use super::*;

async fn request_headers(
    app: &App,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Value,
) -> StatusCode {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header(header::CONTENT_TYPE, "application/json");
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    let body = if body.is_null() {
        Body::empty()
    } else {
        Body::from(body.to_string())
    };
    router(app.clone())
        .layer(Extension(SecureTransport))
        .oneshot(request.body(body).unwrap())
        .await
        .unwrap()
        .status()
}

#[tokio::test]
async fn repeated_authorization_never_selects_first_credential() {
    let app = App::open(":memory:", ADMIN).unwrap();
    fixture(&app).await;
    let admin = format!("Bearer {ADMIN}");
    let viewer = format!("Bearer {VIEWER}");
    for (first, second) in [
        (admin.as_str(), viewer.as_str()),
        (viewer.as_str(), admin.as_str()),
        (admin.as_str(), admin.as_str()),
    ] {
        assert_eq!(
            request_headers(
                &app,
                "POST",
                "/v1/groups",
                &[("authorization", first), ("Authorization", second)],
                json!({"id":"extra-group"}),
            )
            .await,
            StatusCode::UNAUTHORIZED
        );
    }
    assert_eq!(
        request(
            &app,
            "POST",
            "/v1/groups",
            ADMIN,
            json!({"id":"extra-group"}),
            None,
        )
        .await
        .0,
        StatusCode::CREATED
    );
}

#[tokio::test]
async fn repeated_invitation_header_does_not_redeem_invitation() {
    let app = App::open(":memory:", ADMIN).unwrap();
    fixture(&app).await;
    let (status, invitation) = request(
        &app,
        "POST",
        "/v1/invitations",
        ADMIN,
        json!({"device":"pc-c","group":"class-a","ttl_seconds":300}),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let invite = invitation["token"].as_str().unwrap();
    let authorization = format!("Bearer {invite}");
    let body = json!({"token":"0123456789abcdef".repeat(4)});
    assert_eq!(
        request_headers(
            &app,
            "POST",
            "/v1/agent/enroll",
            &[
                ("authorization", &authorization),
                ("authorization", &authorization)
            ],
            body.clone(),
        )
        .await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        request(&app, "POST", "/v1/agent/enroll", invite, body, None)
            .await
            .0,
        StatusCode::CREATED
    );
}

#[tokio::test]
async fn repeated_idempotency_key_does_not_create_assignment_or_audit() {
    let app = App::open(":memory:", ADMIN).unwrap();
    fixture(&app).await;
    let authorization = format!("Bearer {OPERATOR}");
    let body = action("class-a", "header test");
    for other in ["assign", "different"] {
        assert_eq!(
            request_headers(
                &app,
                "POST",
                "/v1/tasks",
                &[
                    ("authorization", &authorization),
                    ("idempotency-key", "assign"),
                    ("Idempotency-Key", other),
                ],
                body.clone(),
            )
            .await,
            StatusCode::BAD_REQUEST
        );
    }
    let (_, tasks) = request(
        &app,
        "GET",
        "/v1/tasks?group=class-a",
        VIEWER,
        Value::Null,
        None,
    )
    .await;
    assert_eq!(tasks, json!([]));
    let (_, events) = request(
        &app,
        "GET",
        "/v1/events?group=class-a",
        VIEWER,
        Value::Null,
        None,
    )
    .await;
    assert!(!events
        .as_array()
        .unwrap()
        .iter()
        .any(|e| e["event"] == "batch.dispatched"));
    assert_eq!(
        request(
            &app,
            "POST",
            "/v1/tasks",
            OPERATOR,
            body.clone(),
            Some("assign")
        )
        .await,
        (StatusCode::CREATED, json!({"batch_id":1,"task_ids":[1]}))
    );
    assert_eq!(
        request(&app, "POST", "/v1/tasks", OPERATOR, body, Some("assign"))
            .await
            .0,
        StatusCode::OK
    );
}

#[tokio::test]
async fn repeated_capability_headers_do_not_claim_or_consume_attempt() {
    let app = App::open(":memory:", ADMIN).unwrap();
    fixture(&app).await;
    assert_eq!(
        request(
            &app,
            "POST",
            "/v1/tasks",
            OPERATOR,
            action("class-a", "header test"),
            Some("assign")
        )
        .await
        .0,
        StatusCode::CREATED
    );
    let authorization = format!("Bearer {DEVICE_A}");
    for name in [
        "x-stratum-module-install",
        "x-stratum-script-run",
        "x-stratum-module-lifecycle",
        "x-stratum-module-read-report",
        "x-stratum-module-service-report",
        crate::contract::ARTIFACT_RETRY_HEADER,
    ] {
        for other in ["0", "1"] {
            assert_eq!(
                request_headers(
                    &app,
                    "POST",
                    "/v1/agent/claim",
                    &[
                        ("authorization", &authorization),
                        (name, "1"),
                        (name, other)
                    ],
                    Value::Null,
                )
                .await,
                StatusCode::BAD_REQUEST,
                "{name} repeated with {other}"
            );
        }
    }
    let (_, events) = request(
        &app,
        "GET",
        "/v1/events?group=class-a",
        VIEWER,
        Value::Null,
        None,
    )
    .await;
    assert!(!events
        .as_array()
        .unwrap()
        .iter()
        .any(|e| e["event"] == "task.leased"));
    let (_, devices) = request(
        &app,
        "GET",
        "/v1/devices?group=class-a",
        VIEWER,
        Value::Null,
        None,
    )
    .await;
    assert_eq!(devices, json!([{"id":"pc-a","last_seen_at":null}]));
    let (status, task) =
        request(&app, "POST", "/v1/agent/claim", DEVICE_A, Value::Null, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(task["id"], 1);
    assert_eq!(task["attempt"], 1);
}
