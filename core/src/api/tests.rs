use super::*;
use axum::{
    body::{to_bytes, Body},
    http::Request,
    Extension,
};
use tower::ServiceExt;

const ADMIN: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const OPERATOR: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const VIEWER: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
const DEVICE_A: &str = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
const DEVICE_B: &str = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";

async fn request(
    app: &App,
    method: &str,
    path: &str,
    token: &str,
    body: Value,
    key: Option<&str>,
) -> (StatusCode, Value) {
    send(
        router(app.clone()).layer(Extension(SecureTransport)),
        method,
        path,
        token,
        body,
        key,
    )
    .await
}

async fn send(
    app: Router,
    method: &str,
    path: &str,
    token: &str,
    body: Value,
    key: Option<&str>,
) -> (StatusCode, Value) {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(key) = key {
        request = request.header("idempotency-key", key);
    }
    let body = if body.is_null() {
        Body::empty()
    } else {
        Body::from(body.to_string())
    };
    let response = app.oneshot(request.body(body).unwrap()).await.unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 128 * 1024).await.unwrap();
    let data = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap()
    };
    (status, data)
}

async fn fixture(app: &App) {
    for group in ["class-a", "class-b"] {
        assert_eq!(
            request(app, "POST", "/v1/groups", ADMIN, json!({"id": group}), None)
                .await
                .0,
            StatusCode::CREATED
        );
    }
    for (id, group, token) in [("pc-a", "class-a", DEVICE_A), ("pc-b", "class-b", DEVICE_B)] {
        assert_eq!(
            request(
                app,
                "POST",
                "/v1/devices",
                ADMIN,
                json!({"id": id, "group": group, "token": token}),
                None
            )
            .await
            .0,
            StatusCode::CREATED
        );
    }
    for (id, role, token) in [("alice", "operator", OPERATOR), ("bob", "viewer", VIEWER)] {
        assert_eq!(
            request(
                app,
                "POST",
                "/v1/operators",
                ADMIN,
                json!({"id": id, "role": role, "group": "class-a", "token": token}),
                None
            )
            .await
            .0,
            StatusCode::CREATED
        );
    }
}

fn action(group: &str, label: &str) -> Value {
    json!({"group": group, "action": {"type": "device_label", "label": label}})
}

#[tokio::test]
async fn role_and_group_boundaries_hold_on_public_routes() {
    let app = App::open(":memory:", ADMIN).unwrap();
    fixture(&app).await;
    assert_eq!(
        request(&app, "GET", "/v1/groups", "", Value::Null, None)
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        request(&app, "GET", "/v1/groups", VIEWER, Value::Null, None).await,
        (StatusCode::OK, json!(["class-a"]))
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
            json!([{"id": "pc-a", "last_seen_at": null}])
        )
    );
    for path in [
        "/v1/devices?group=class-b",
        "/v1/tasks?group=class-b",
        "/v1/events?group=class-b",
    ] {
        assert_eq!(
            request(&app, "GET", path, OPERATOR, Value::Null, None)
                .await
                .0,
            StatusCode::FORBIDDEN
        );
    }
    for (token, group) in [
        (VIEWER, "class-a"),
        (OPERATOR, "class-b"),
        (DEVICE_A, "class-a"),
    ] {
        assert_eq!(
            request(
                &app,
                "POST",
                "/v1/tasks",
                token,
                action(group, "new label"),
                Some("assign")
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );
    }
    for token in [ADMIN, OPERATOR, VIEWER] {
        assert_eq!(
            request(&app, "POST", "/v1/agent/claim", token, Value::Null, None)
                .await
                .0,
            StatusCode::FORBIDDEN
        );
    }
    assert_eq!(
        request(
            &app,
            "POST",
            "/v1/devices",
            ADMIN,
            json!({
                "id": "duplicate-token", "group": "class-a", "token": OPERATOR
            }),
            None
        )
        .await
        .0,
        StatusCode::CONFLICT
    );
    assert_eq!(
        request(
            &app,
            "GET",
            "/v1/devices?group=class-a",
            ADMIN,
            Value::Null,
            None
        )
        .await
        .1,
        json!([{"id": "pc-a", "last_seen_at": null}])
    );
}

#[tokio::test]
async fn queue_replays_after_restart_without_crossing_device_or_attempt_boundaries() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("core.sqlite");
    let path = path.to_str().unwrap();
    let app = App::open(path, ADMIN).unwrap();
    fixture(&app).await;
    let input = action("class-a", "first label");
    let first = request(
        &app,
        "POST",
        "/v1/tasks",
        OPERATOR,
        input.clone(),
        Some("assign-1"),
    )
    .await;
    assert_eq!(
        first,
        (StatusCode::CREATED, json!({"batch_id": 1, "task_ids": [1]}))
    );
    assert_eq!(
        request(
            &app,
            "POST",
            "/v1/tasks",
            OPERATOR,
            input.clone(),
            Some("assign-1")
        )
        .await,
        (StatusCode::OK, first.1.clone())
    );
    assert_eq!(
        request(
            &app,
            "POST",
            "/v1/tasks",
            OPERATOR,
            action("class-a", "another label"),
            Some("assign-1")
        )
        .await
        .0,
        StatusCode::CONFLICT
    );
    assert_eq!(
        request(
            &app,
            "POST",
            "/v1/tasks",
            OPERATOR,
            action("class-a", "second label"),
            Some("assign-2")
        )
        .await
        .0,
        StatusCode::CREATED
    );
    assert_eq!(
        request(&app, "POST", "/v1/agent/claim", DEVICE_B, Value::Null, None)
            .await
            .0,
        StatusCode::NO_CONTENT
    );
    let (first_claim, repeat_claim) = tokio::join!(
        request(&app, "POST", "/v1/agent/claim", DEVICE_A, Value::Null, None),
        request(&app, "POST", "/v1/agent/claim", DEVICE_A, Value::Null, None)
    );
    let (lease, unavailable) = if first_claim.0 == StatusCode::OK {
        (first_claim, repeat_claim)
    } else {
        (repeat_claim, first_claim)
    };
    assert_eq!(lease.1["id"], 1);
    assert_eq!(lease.1["attempt"], 1);
    assert_eq!(unavailable.0, StatusCode::NO_CONTENT);

    // Advance the stored lease boundary without waiting on the test clock.
    app.db()
        .unwrap()
        .execute("UPDATE tasks SET lease_until = 0 WHERE id = 1", [])
        .unwrap();
    drop(app);
    let app = App::open(path, ADMIN).unwrap();
    let (_, lease) = request(&app, "POST", "/v1/agent/claim", DEVICE_A, Value::Null, None).await;
    assert_eq!(lease["id"], 1);
    assert_eq!(lease["attempt"], 2);
    let path = "/v1/agent/tasks/1/report";
    let stale = json!({"attempt": 1, "outcome": "applied", "detail": "first label"});
    let current = json!({"attempt": 2, "outcome": "applied", "detail": "first label"});
    assert_eq!(
        request(&app, "POST", path, DEVICE_B, current.clone(), None)
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        request(&app, "POST", path, DEVICE_A, stale, None).await.0,
        StatusCode::CONFLICT
    );
    for _ in 0..2 {
        assert_eq!(
            request(&app, "POST", path, DEVICE_A, current.clone(), None)
                .await
                .0,
            StatusCode::NO_CONTENT
        );
    }
    let (_, next) = request(&app, "POST", "/v1/agent/claim", DEVICE_A, Value::Null, None).await;
    assert_eq!(next["id"], 2);
    assert_eq!(
        request(
            &app,
            "POST",
            "/v1/agent/tasks/2/report",
            DEVICE_A,
            json!({"attempt": 1, "outcome": "failed", "detail": "synthetic failure"}),
            None
        )
        .await
        .0,
        StatusCode::NO_CONTENT
    );
    let (_, tasks) = request(
        &app,
        "GET",
        "/v1/tasks?group=class-a",
        VIEWER,
        Value::Null,
        None,
    )
    .await;
    assert_eq!(tasks[0]["status"], "applied");
    assert_eq!(tasks[1]["status"], "failed");
    let (_, events) = request(
        &app,
        "GET",
        "/v1/events?group=class-a",
        VIEWER,
        Value::Null,
        None,
    )
    .await;
    let event_types: Vec<_> = events
        .as_array()
        .unwrap()
        .iter()
        .map(|event| event["event"].as_str().unwrap())
        .collect();
    assert_eq!(
        event_types,
        [
            "group.created",
            "device.registered",
            "operator.registered",
            "operator.registered",
            "batch.dispatched",
            "batch.dispatched",
            "task.leased",
            "task.leased",
            "task.applied",
            "task.leased",
            "task.failed"
        ]
    );
}

#[tokio::test]
async fn invitation_requires_tls_and_can_only_enroll_its_bound_device_once() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("core.sqlite");
    let path = path.to_str().unwrap();
    let app = App::open(path, ADMIN).unwrap();
    fixture(&app).await;
    let input = json!({"device": "pc-c", "group": "class-a", "ttl_seconds": 300});
    let invitations = "/v1/invitations";
    let enroll = "/v1/agent/enroll";
    let token = "0123456789abcdef".repeat(4);
    let key = json!({"token": token});
    assert_eq!(
        request(&app, "POST", invitations, OPERATOR, input.clone(), None)
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        request(
            &app,
            "POST",
            invitations,
            ADMIN,
            json!({"device": "other", "group": "class-a", "ttl_seconds": 0}),
            None
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    let (status, data) = request(&app, "POST", invitations, ADMIN, input.clone(), None).await;
    assert_eq!(status, StatusCode::CREATED);
    let invite = data["token"].as_str().unwrap();
    assert!(valid_token(invite));
    assert_eq!(
        request(&app, "POST", "/v1/agent/claim", invite, Value::Null, None)
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        send(
            router(app.clone()),
            "POST",
            enroll,
            invite,
            key.clone(),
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
            enroll,
            invite,
            json!({"token": DEVICE_A}),
            None
        )
        .await
        .0,
        StatusCode::CONFLICT
    );
    assert_eq!(
        request(&app, "POST", enroll, invite, json!({"token": invite}), None)
            .await
            .0,
        StatusCode::CONFLICT
    );
    assert_eq!(
        request(&app, "POST", enroll, invite, key.clone(), None)
            .await
            .0,
        StatusCode::CREATED
    );
    drop(app);

    let app = App::open(path, ADMIN).unwrap();
    assert_eq!(
        request(&app, "POST", enroll, invite, key.clone(), None)
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        request(
            &app,
            "POST",
            enroll,
            invite,
            json!({"token": "0".repeat(64)}),
            None
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        request(&app, "POST", invitations, ADMIN, input, None)
            .await
            .0,
        StatusCode::CONFLICT
    );
    assert_eq!(
        request(&app, "POST", "/v1/agent/claim", &token, Value::Null, None)
            .await
            .0,
        StatusCode::NO_CONTENT
    );
    let (_, devices) = request(
        &app,
        "GET",
        "/v1/devices?group=class-a",
        ADMIN,
        Value::Null,
        None,
    )
    .await;
    assert_eq!(devices[1]["id"], "pc-c");
    let (_, devices) = request(
        &app,
        "GET",
        "/v1/devices?group=class-b",
        ADMIN,
        Value::Null,
        None,
    )
    .await;
    assert_eq!(devices, json!([{"id": "pc-b", "last_seen_at": null}]));

    let (_, expired) = request(
        &app,
        "POST",
        invitations,
        ADMIN,
        json!({"device": "pc-d", "group": "class-b", "ttl_seconds": 300}),
        None,
    )
    .await;
    app.db()
        .unwrap()
        .execute("UPDATE invitations SET expires_at = unixepoch()", [])
        .unwrap();
    assert_eq!(
        request(&app, "POST", enroll, invite, key, None).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        request(
            &app,
            "POST",
            enroll,
            expired["token"].as_str().unwrap(),
            json!({"token": "0".repeat(64)}),
            None
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    let (_, events) = request(
        &app,
        "GET",
        "/v1/events?group=class-a",
        ADMIN,
        Value::Null,
        None,
    )
    .await;
    let enrollment: Vec<_> = events
        .as_array()
        .unwrap()
        .iter()
        .filter(|event| event["event"] == "device.enrolled")
        .collect();
    assert_eq!(enrollment.len(), 1);
    assert_eq!(enrollment[0]["actor"], "agent/pc-c");
    assert!(events.to_string().find(invite).is_none());
}

#[tokio::test]
async fn revoked_key_cannot_receive_work_report_or_replay_enrollment() {
    let app = App::open(":memory:", ADMIN).unwrap();
    fixture(&app).await;
    let token = "0123456789abcdef".repeat(4);
    let (status, invitation) = request(
        &app,
        "POST",
        "/v1/invitations",
        ADMIN,
        json!({"device": "pc-c", "group": "class-a", "ttl_seconds": 300}),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let invite = invitation["token"].as_str().unwrap();
    let enroll = json!({"token": token});
    assert_eq!(
        request(
            &app,
            "POST",
            "/v1/agent/enroll",
            invite,
            enroll.clone(),
            None
        )
        .await
        .0,
        StatusCode::CREATED
    );
    assert_eq!(
        request(
            &app,
            "POST",
            "/v1/tasks",
            OPERATOR,
            action("class-a", "first label"),
            Some("assign-1")
        )
        .await
        .0,
        StatusCode::CREATED
    );
    let (status, lease) = request(&app, "POST", "/v1/agent/claim", &token, Value::Null, None).await;
    assert_eq!(status, StatusCode::OK);
    let revoke = "/v1/devices/pc-c/key";
    assert_eq!(
        request(&app, "DELETE", revoke, OPERATOR, Value::Null, None)
            .await
            .0,
        StatusCode::FORBIDDEN
    );

    // Authenticate before revocation, then run the handler after revocation commits.
    let (mut parts, _) = Request::builder()
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(())
        .unwrap()
        .into_parts();
    let screened_claim = Actor::from_request_parts(&mut parts, &app).await.unwrap();
    let screened_report = Actor::from_request_parts(&mut parts, &app).await.unwrap();
    for _ in 0..2 {
        assert_eq!(
            request(&app, "DELETE", revoke, ADMIN, Value::Null, None)
                .await
                .0,
            StatusCode::NO_CONTENT
        );
    }
    let task_id = lease["id"].as_i64().unwrap();
    let report_path = format!("/v1/agent/tasks/{task_id}/report");
    let payload =
        json!({"attempt": lease["attempt"], "outcome": "applied", "detail": "synthetic label"});
    assert_eq!(
        request(&app, "POST", &report_path, &token, payload.clone(), None)
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        request(&app, "POST", "/v1/agent/claim", &token, Value::Null, None)
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        claim(screened_claim, State(app.clone()), HeaderMap::new())
            .await
            .unwrap_err()
            .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        report(
            screened_report,
            State(app.clone()),
            Path(task_id),
            Json(serde_json::from_value(payload).unwrap())
        )
        .await
        .unwrap_err()
        .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        request(&app, "POST", "/v1/agent/enroll", invite, enroll, None)
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        request(
            &app,
            "POST",
            "/v1/devices",
            ADMIN,
            json!({"id": "pc-d", "group": "class-a", "token": token}),
            None
        )
        .await
        .0,
        StatusCode::CONFLICT
    );
    let (_, tasks) = request(
        &app,
        "GET",
        "/v1/tasks?group=class-a",
        ADMIN,
        Value::Null,
        None,
    )
    .await;
    assert_eq!(tasks[1]["status"], "leased");
    let (_, events) = request(
        &app,
        "GET",
        "/v1/events?group=class-a",
        ADMIN,
        Value::Null,
        None,
    )
    .await;
    let revocations: Vec<_> = events
        .as_array()
        .unwrap()
        .iter()
        .filter(|event| event["event"] == "device.key_revoked")
        .collect();
    assert_eq!(revocations.len(), 1);
    assert_eq!(revocations[0]["object"], "pc-c");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reissue_keeps_the_device_and_fences_old_credentials_and_attempts() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("core.sqlite");
    let path = path.to_str().unwrap();
    let app = App::open(path, ADMIN).unwrap();
    fixture(&app).await;
    // Simulate reopening a database with the original identity uniqueness constraint.
    app.db()
        .unwrap()
        .execute_batch(
            "CREATE UNIQUE INDEX identity_names ON identities(
                 CASE role WHEN 'agent' THEN 'agent' ELSE 'operator' END, id
             )",
        )
        .unwrap();
    drop(app);
    let app = App::open(path, ADMIN).unwrap();
    let reissue = "/v1/devices/pc-a/key/reissue";
    let revoke = "/v1/devices/pc-a/key";
    let enroll = "/v1/agent/enroll";
    let claim = "/v1/agent/claim";
    let ttl = json!({"ttl_seconds": 300});
    for (actor, path, status) in [
        (OPERATOR, reissue, StatusCode::FORBIDDEN),
        (ADMIN, reissue, StatusCode::CONFLICT),
        (
            ADMIN,
            "/v1/devices/missing/key/reissue",
            StatusCode::NOT_FOUND,
        ),
    ] {
        assert_eq!(
            request(&app, "POST", path, actor, ttl.clone(), None)
                .await
                .0,
            status
        );
    }

    for label in ["in-flight", "pending"] {
        assert_eq!(
            request(
                &app,
                "POST",
                "/v1/tasks",
                OPERATOR,
                action("class-a", label),
                Some(label)
            )
            .await
            .0,
            StatusCode::CREATED
        );
    }
    let (status, lease) = request(&app, "POST", claim, DEVICE_A, Value::Null, None).await;
    assert_eq!(status, StatusCode::OK);
    let task_path = format!("/v1/agent/tasks/{}/report", lease["id"]);
    let old_report = json!({"attempt": lease["attempt"], "outcome": "applied", "detail": "label"});
    let (_, original_devices) = request(
        &app,
        "GET",
        "/v1/devices?group=class-a",
        ADMIN,
        Value::Null,
        None,
    )
    .await;
    assert_eq!(
        request(&app, "DELETE", revoke, ADMIN, Value::Null, None)
            .await
            .0,
        StatusCode::NO_CONTENT
    );

    let mut tickets = Vec::new();
    for _ in 0..2 {
        let (status, body) = request(&app, "POST", reissue, ADMIN, ttl.clone(), None).await;
        assert_eq!(status, StatusCode::CREATED);
        tickets.push(body["token"].as_str().unwrap().to_owned());
    }
    let [superseded, invitation] = tickets.as_slice() else {
        unreachable!()
    };
    let keys = ["0".repeat(64), "1".repeat(64)];
    assert_eq!(
        request(
            &app,
            "POST",
            enroll,
            superseded,
            json!({"token": keys[0]}),
            None
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        request(
            &app,
            "POST",
            enroll,
            invitation,
            json!({"token": DEVICE_A}),
            None
        )
        .await
        .0,
        StatusCode::CONFLICT
    );

    let other_app = App::open(path, ADMIN).unwrap();
    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    let contenders = [app.clone(), other_app]
        .into_iter()
        .zip(&keys)
        .map(|(app, key)| {
            let token = invitation.clone();
            let body = json!({"token": key});
            let barrier = barrier.clone();
            tokio::spawn(async move {
                barrier.wait().await;
                request(&app, "POST", enroll, &token, body, None).await.0
            })
        })
        .collect::<Vec<_>>();
    let mut statuses = Vec::new();
    for contender in contenders {
        statuses.push(contender.await.unwrap());
    }
    let winner = match statuses.as_slice() {
        [StatusCode::CREATED, StatusCode::UNAUTHORIZED] => &keys[0],
        [StatusCode::UNAUTHORIZED, StatusCode::CREATED] => &keys[1],
        _ => panic!("unexpected redemption statuses: {statuses:?}"),
    };
    drop(app);
    let app = App::open(path, ADMIN).unwrap();

    let (_, devices) = request(
        &app,
        "GET",
        "/v1/devices?group=class-a",
        ADMIN,
        Value::Null,
        None,
    )
    .await;
    assert_eq!(devices, original_devices);
    assert_eq!(
        request(
            &app,
            "POST",
            enroll,
            invitation,
            json!({"token": winner}),
            None
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        request(&app, "POST", claim, DEVICE_A, Value::Null, None)
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        request(&app, "POST", &task_path, DEVICE_A, old_report.clone(), None)
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        request(&app, "POST", &task_path, winner, old_report.clone(), None)
            .await
            .0,
        StatusCode::CONFLICT
    );
    assert_eq!(
        request(&app, "POST", claim, DEVICE_B, Value::Null, None)
            .await
            .0,
        StatusCode::NO_CONTENT
    );
    let (status, replacement_lease) = request(&app, "POST", claim, winner, Value::Null, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(replacement_lease["id"], lease["id"]);
    assert_eq!(
        replacement_lease["attempt"],
        lease["attempt"].as_i64().unwrap() + 1
    );
    assert_eq!(
        request(&app, "POST", &task_path, winner, old_report.clone(), None)
            .await
            .0,
        StatusCode::CONFLICT
    );
    let mut replacement_report = old_report;
    replacement_report["attempt"] = replacement_lease["attempt"].clone();
    assert_eq!(
        request(&app, "POST", &task_path, winner, replacement_report, None)
            .await
            .0,
        StatusCode::NO_CONTENT
    );
    let (status, pending) = request(&app, "POST", claim, winner, Value::Null, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(pending["action"]["label"], "pending");
    assert_eq!(pending["attempt"], 1);

    assert_eq!(
        request(&app, "DELETE", revoke, ADMIN, Value::Null, None)
            .await
            .0,
        StatusCode::NO_CONTENT
    );
    for ticket in [superseded, invitation] {
        assert_eq!(
            request(&app, "POST", enroll, ticket, json!({"token": winner}), None)
                .await
                .0,
            StatusCode::UNAUTHORIZED
        );
    }
    let (_, events) = request(
        &app,
        "GET",
        "/v1/events?group=class-a",
        ADMIN,
        Value::Null,
        None,
    )
    .await;
    let replacements: Vec<_> = events
        .as_array()
        .unwrap()
        .iter()
        .filter(|event| event["event"] == "device.key_reissued")
        .collect();
    assert_eq!(replacements.len(), 1);
    assert_eq!(replacements[0]["object"], "pc-a");
    assert_eq!(replacements[0]["actor"], "agent/pc-a");
    assert!(!events.to_string().contains(invitation));
}

#[tokio::test]
async fn guarded_dispatch_rejects_mismatched_group_and_replay_targets() {
    let app = App::open(":memory:", ADMIN).unwrap();
    fixture(&app).await;
    let path = "/v1/tasks";
    let mut body = action("class-a", "guard test");
    body["expected_devices"] = json!(["pc-a", "pc-b"]);
    assert_eq!(
        request(
            &app,
            "POST",
            path,
            OPERATOR,
            body.clone(),
            Some("guard-test")
        )
        .await
        .0,
        StatusCode::CONFLICT
    );
    assert_eq!(
        request(
            &app,
            "GET",
            "/v1/tasks?group=class-a",
            OPERATOR,
            Value::Null,
            None
        )
        .await,
        (StatusCode::OK, json!([]))
    );
    body["expected_devices"] = json!(["pc-a"]);
    let (created_status, created) = request(
        &app,
        "POST",
        path,
        OPERATOR,
        body.clone(),
        Some("guard-test"),
    )
    .await;
    assert_eq!(created_status, StatusCode::CREATED);
    assert_eq!(created["task_ids"].as_array().unwrap().len(), 1);
    assert_eq!(
        request(
            &app,
            "POST",
            path,
            OPERATOR,
            body.clone(),
            Some("guard-test")
        )
        .await,
        (StatusCode::OK, created)
    );
    body["expected_devices"] = json!(["pc-b"]);
    assert_eq!(
        request(&app, "POST", path, OPERATOR, body, Some("guard-test"))
            .await
            .0,
        StatusCode::CONFLICT
    );
}

#[path = "admin_openapi_tests.rs"]
mod admin_openapi;

#[tokio::test]
async fn exact_install_preserves_version_and_catalog_scope() {
    let app = App::open(":memory:", ADMIN).unwrap();
    fixture(&app).await;
    assert_eq!(
        request(
            &app,
            "PUT",
            "/v1/packages?group=class-a",
            OPERATOR,
            json!({"packages":["fixture"]}),
            None
        )
        .await
        .0,
        StatusCode::OK
    );
    let action = |name: &str, version: &str| json!({"group":"class-a","expected_devices":["pc-a"],"action":{"type":"package_list_install_exact","packages":[{"name":name,"version":version}]}});
    assert_eq!(
        request(
            &app,
            "POST",
            "/v1/tasks",
            OPERATOR,
            action("other", "1.0-alt1"),
            Some("mismatch-pin")
        )
        .await
        .0,
        StatusCode::CONFLICT
    );
    let (status, receipt) = request(
        &app,
        "POST",
        "/v1/tasks",
        OPERATOR,
        action("fixture", "1.0-alt1"),
        Some("exact-pin"),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(
        request(
            &app,
            "POST",
            "/v1/tasks",
            OPERATOR,
            action("fixture", "1.0-alt2"),
            Some("exact-pin")
        )
        .await
        .0,
        StatusCode::CONFLICT
    );
    let (status, assignment) =
        request(&app, "POST", "/v1/agent/claim", DEVICE_A, Value::Null, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(assignment["id"], receipt["task_ids"][0]);
    assert_eq!(
        assignment["action"],
        action("fixture", "1.0-alt1")["action"]
    );
}

#[tokio::test]
async fn exact_update_preserves_source_target_and_snapshot_on_claim() {
    let app = App::open(":memory:", ADMIN).unwrap();
    fixture(&app).await;
    assert_eq!(
        request(
            &app,
            "PUT",
            "/v1/packages?group=class-a",
            OPERATOR,
            json!({"packages":["fixture"]}),
            None
        )
        .await
        .0,
        StatusCode::OK
    );
    let body = |snapshot: &str| json!({"group":"class-a","expected_devices":["pc-a"],"action":{"type":"package_update_exact","update":{"name":"fixture","from_version":"1.0-alt1","version":"2.0-alt1","snapshot_id":snapshot}}});
    let first = "1234567890abcdef1234567890abcdef";
    let second = "abcdef1234567890abcdef1234567890";
    let (status, receipt) = request(
        &app,
        "POST",
        "/v1/tasks",
        OPERATOR,
        body(first),
        Some("update-pin"),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(
        request(
            &app,
            "POST",
            "/v1/tasks",
            OPERATOR,
            body(second),
            Some("update-pin")
        )
        .await
        .0,
        StatusCode::CONFLICT
    );
    let (status, assignment) =
        request(&app, "POST", "/v1/agent/claim", DEVICE_A, Value::Null, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(assignment["id"], receipt["task_ids"][0]);
    assert_eq!(assignment["action"], body(first)["action"]);
}

// A receipt identifies one guest snapshot, not a group of machines.
#[tokio::test]
async fn update_dispatch_requires_one_explicit_snapshot_target() {
    let app = App::open(":memory:", ADMIN).unwrap();
    fixture(&app).await;
    assert_eq!(
        request(
            &app,
            "PUT",
            "/v1/packages?group=class-a",
            OPERATOR,
            json!({"packages":["fixture"]}),
            None
        )
        .await
        .0,
        StatusCode::OK
    );
    let base = json!({"group":"class-a","action":{"type":"package_update_exact","update":{"name":"fixture","from_version":"1.0-alt1","version":"2.0-alt1","snapshot_id":"1234567890abcdef1234567890abcdef"}}});
    assert_eq!(
        request(
            &app,
            "POST",
            "/v1/tasks",
            OPERATOR,
            base.clone(),
            Some("missing-target")
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    let mut many = base.clone();
    many["expected_devices"] = json!(["pc-a", "pc-other"]);
    assert_eq!(
        request(
            &app,
            "POST",
            "/v1/tasks",
            OPERATOR,
            many,
            Some("multiple-targets")
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(request(&app,"POST","/v1/devices",ADMIN,json!({"id":"pc-other","group":"class-a","token":"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"}),None).await.0,StatusCode::CREATED);
    let mut single = base;
    single["expected_devices"] = json!(["pc-a"]);
    assert_eq!(
        request(
            &app,
            "POST",
            "/v1/tasks",
            OPERATOR,
            single,
            Some("changed-roster")
        )
        .await
        .0,
        StatusCode::CONFLICT
    );
    let (status, rows) = request(
        &app,
        "GET",
        "/v1/tasks?group=class-a",
        OPERATOR,
        Value::Null,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(rows, json!([]));
}

#[tokio::test]
async fn package_assessment_dispatch_is_typed_and_group_scoped() {
    let app = App::open(":memory:", ADMIN).unwrap();
    fixture(&app).await;
    let body = json!({"group":"class-a","expected_devices":["pc-a"],"action":{"type":"package_assess","package":"bash","desired_version":"5.2.15-alt1"}});
    assert_eq!(
        request(
            &app,
            "POST",
            "/v1/tasks",
            VIEWER,
            body.clone(),
            Some("viewer-assess")
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    let mut off_group = body.clone();
    off_group["group"] = json!("class-b");
    off_group["expected_devices"] = json!(["pc-b"]);
    assert_eq!(
        request(
            &app,
            "POST",
            "/v1/tasks",
            OPERATOR,
            off_group,
            Some("forbidden-assess")
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    let mut bad = body.clone();
    bad["action"]["desired_version"] = json!("version /tmp");
    assert_eq!(
        request(&app, "POST", "/v1/tasks", OPERATOR, bad, Some("bad-assess"))
            .await
            .0,
        StatusCode::BAD_REQUEST
    );
    let (status, receipt) = request(
        &app,
        "POST",
        "/v1/tasks",
        OPERATOR,
        body.clone(),
        Some("assessment"),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, assignment) =
        request(&app, "POST", "/v1/agent/claim", DEVICE_A, Value::Null, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(assignment["id"], receipt["task_ids"][0]);
    assert_eq!(assignment["action"], body["action"]);
    assert_eq!(
        request(&app, "POST", "/v1/agent/claim", DEVICE_B, Value::Null, None)
            .await
            .0,
        StatusCode::NO_CONTENT
    );
}

#[tokio::test]
async fn group_update_binds_each_snapshot_and_dispatches_all_or_none() {
    let app = App::open(":memory:", ADMIN).unwrap();
    fixture(&app).await;
    let extra_token = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
    assert_eq!(
        request(
            &app,
            "POST",
            "/v1/devices",
            ADMIN,
            json!({"id":"pc-other","group":"class-a","token":extra_token}),
            None
        )
        .await
        .0,
        StatusCode::CREATED
    );
    assert_eq!(
        request(
            &app,
            "PUT",
            "/v1/packages?group=class-a",
            OPERATOR,
            json!({"packages":["fixture"]}),
            None
        )
        .await
        .0,
        StatusCode::OK
    );
    let a = "1234567890abcdef1234567890abcdef";
    let b = "abcdef1234567890abcdef1234567890";
    let mut body = json!({"group":"class-a","expected_devices":["pc-other","pc-a"],"action":{"type":"package_update_group_exact","update":{"name":"fixture","from_version":"1.0-alt1","version":"2.0-alt1","targets":[{"device_id":"pc-other","snapshot_id":b},{"device_id":"pc-a","snapshot_id":a}]}}});
    let mut duplicate = body.clone();
    duplicate["action"]["update"]["targets"][0]["snapshot_id"] = json!(a.to_ascii_uppercase());
    assert_eq!(
        request(
            &app,
            "POST",
            "/v1/tasks",
            OPERATOR,
            duplicate,
            Some("duplicate-receipt")
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    let mut missing = body.clone();
    missing["action"]["update"]["targets"] = json!([{"device_id":"pc-a","snapshot_id":a}]);
    assert_eq!(
        request(
            &app,
            "POST",
            "/v1/tasks",
            OPERATOR,
            missing,
            Some("missing-receipt")
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    let mut wrong = body.clone();
    wrong["action"]["update"]["targets"][0]["device_id"] = json!("pc-b");
    assert_eq!(
        request(
            &app,
            "POST",
            "/v1/tasks",
            OPERATOR,
            wrong,
            Some("wrong-target")
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        request(
            &app,
            "GET",
            "/v1/tasks?group=class-a",
            OPERATOR,
            Value::Null,
            None
        )
        .await,
        (StatusCode::OK, json!([]))
    );
    let (status, receipt) = request(
        &app,
        "POST",
        "/v1/tasks",
        OPERATOR,
        body.clone(),
        Some("group-update"),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(receipt["task_ids"].as_array().unwrap().len(), 2);
    body["action"]["update"]["targets"]
        .as_array_mut()
        .unwrap()
        .reverse();
    assert_eq!(
        request(
            &app,
            "POST",
            "/v1/tasks",
            OPERATOR,
            body.clone(),
            Some("group-update")
        )
        .await,
        (StatusCode::OK, receipt.clone())
    );
    let mut altered = body;
    altered["action"]["update"]["targets"][0]["snapshot_id"] =
        json!("0123456789abcdef0123456789abcdef");
    assert_eq!(
        request(
            &app,
            "POST",
            "/v1/tasks",
            OPERATOR,
            altered,
            Some("group-update")
        )
        .await
        .0,
        StatusCode::CONFLICT
    );
    for (token, sid) in [(DEVICE_A, a), (extra_token, b)] {
        let (status, task) =
            request(&app, "POST", "/v1/agent/claim", token, Value::Null, None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            task["action"],
            json!({"type":"package_update_exact","update":{"name":"fixture","from_version":"1.0-alt1","version":"2.0-alt1","snapshot_id":sid}})
        );
    }
    assert_eq!(
        request(&app, "POST", "/v1/agent/claim", DEVICE_B, Value::Null, None)
            .await
            .0,
        StatusCode::NO_CONTENT
    );
    let (_, rows) = request(
        &app,
        "GET",
        "/v1/tasks?group=class-a",
        OPERATOR,
        Value::Null,
        None,
    )
    .await;
    assert_eq!(rows.as_array().unwrap().len(), 2);
    assert_eq!(rows[0]["action"]["update"]["snapshot_id"], a);
    assert_eq!(rows[1]["action"]["update"]["snapshot_id"], b);
}

#[tokio::test]
async fn cancel_batch_is_atomic_before_first_claim_and_never_requeues() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("cancel.sqlite");
    let app = App::open(db_path.to_str().unwrap(), ADMIN).unwrap();
    fixture(&app).await;
    let extra = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
    assert_eq!(
        request(
            &app,
            "POST",
            "/v1/devices",
            ADMIN,
            json!({"id":"pc-other","group":"class-a","token":extra}),
            None
        )
        .await
        .0,
        StatusCode::CREATED
    );
    let body = action("class-a", "cancel-me");
    let (status, receipt) = request(
        &app,
        "POST",
        "/v1/tasks",
        OPERATOR,
        body.clone(),
        Some("cancel-test"),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let batch = receipt["batch_id"].as_i64().unwrap();
    let path = format!("/v1/batches/{batch}/cancel?group=class-a");
    for token in [VIEWER, DEVICE_A] {
        assert_eq!(
            request(&app, "POST", &path, token, Value::Null, None)
                .await
                .0,
            StatusCode::FORBIDDEN
        );
    }
    assert_eq!(
        request(
            &app,
            "POST",
            &format!("/v1/batches/{batch}/cancel?group=class-b"),
            ADMIN,
            Value::Null,
            None
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
    app.db()
        .unwrap()
        .execute_batch(
            "CREATE TRIGGER deny_cancel BEFORE INSERT ON events WHEN NEW.event='batch.cancelled'
        BEGIN SELECT RAISE(ABORT, 'test audit refusal'); END;",
        )
        .unwrap();
    assert_eq!(
        request(&app, "POST", &path, OPERATOR, Value::Null, None)
            .await
            .0,
        StatusCode::INTERNAL_SERVER_ERROR
    );
    assert_eq!(
        app.db()
            .unwrap()
            .query_row(
                "SELECT count(*) FROM tasks WHERE batch_id=?1 AND status='queued' AND attempt=0",
                [batch],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        2
    );
    app.db()
        .unwrap()
        .execute_batch("DROP TRIGGER deny_cancel;")
        .unwrap();
    assert_eq!(
        request(&app, "POST", &path, OPERATOR, Value::Null, None).await,
        (StatusCode::OK, receipt.clone())
    );
    drop(app);
    let app = App::open(db_path.to_str().unwrap(), ADMIN).unwrap();

    assert_eq!(
        request(&app, "POST", &path, OPERATOR, Value::Null, None).await,
        (StatusCode::OK, receipt.clone())
    );
    assert_eq!(
        request(
            &app,
            "POST",
            "/v1/tasks",
            OPERATOR,
            body,
            Some("cancel-test")
        )
        .await,
        (StatusCode::OK, receipt)
    );
    for token in [DEVICE_A, extra] {
        assert_eq!(
            request(&app, "POST", "/v1/agent/claim", token, Value::Null, None)
                .await
                .0,
            StatusCode::NO_CONTENT
        );
    }
    let (_, rows) = request(
        &app,
        "GET",
        "/v1/tasks?group=class-a",
        OPERATOR,
        Value::Null,
        None,
    )
    .await;
    assert_eq!(rows.as_array().unwrap().len(), 2);
    for row in rows.as_array().unwrap() {
        assert_eq!(row["status"], "failed");
        assert_eq!(row["attempt"], 0);
        assert_eq!(row["detail"], "cancelled before first claim");
    }
    let (_, events) = request(
        &app,
        "GET",
        "/v1/events?group=class-a",
        OPERATOR,
        Value::Null,
        None,
    )
    .await;
    assert_eq!(
        events
            .as_array()
            .unwrap()
            .iter()
            .filter(|x| x["event"] == "batch.cancelled")
            .count(),
        1
    );
    let (status, second) = request(
        &app,
        "POST",
        "/v1/tasks",
        OPERATOR,
        action("class-a", "in-flight"),
        Some("cancel-late"),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(
        request(&app, "POST", "/v1/agent/claim", DEVICE_A, Value::Null, None)
            .await
            .0,
        StatusCode::OK
    );
    let late = format!(
        "/v1/batches/{}/cancel?group=class-a",
        second["batch_id"].as_i64().unwrap()
    );
    assert_eq!(
        request(&app, "POST", &late, OPERATOR, Value::Null, None)
            .await
            .0,
        StatusCode::CONFLICT
    );
    let (status, assignment) =
        request(&app, "POST", "/v1/agent/claim", extra, Value::Null, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(assignment["id"], second["task_ids"][1]);
}

#[tokio::test]
async fn server_rollout_registry_is_opt_in_immutable_and_persistently_stopped() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("registry.sqlite");
    let app = App::open(path.to_str().unwrap(), ADMIN).unwrap();
    fixture(&app).await;
    assert_eq!(
        request(
            &app,
            "POST",
            "/v1/groups",
            ADMIN,
            json!({"id":"prod"}),
            None
        )
        .await
        .0,
        StatusCode::CREATED
    );
    assert_eq!(request(&app,"POST","/v1/devices",ADMIN,json!({"id":"pc-prod","group":"prod","token":"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"}),None).await.0,StatusCode::CREATED);
    for group in ["class-a", "class-b", "prod"] {
        assert_eq!(
            request(
                &app,
                "PUT",
                &format!("/v1/packages?group={group}"),
                ADMIN,
                json!({"packages":["fixture"]}),
                None
            )
            .await
            .0,
            StatusCode::OK
        );
    }
    let body = json!({"id":"release-1","plan":{
        "name":"fixture","from_version":"1.0-alt1","version":"2.0-alt1",
        "test":{"group":"class-a","targets":[{"device_id":"pc-a","snapshot_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}]},
        "pilot":{"group":"class-b","targets":[{"device_id":"pc-b","snapshot_id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}]},
        "production":{"group":"prod","targets":[{"device_id":"pc-prod","snapshot_id":"cccccccccccccccccccccccccccccccc"}]}
    }});
    assert_eq!(
        request(&app, "POST", "/v1/rollouts", ADMIN, body.clone(), None)
            .await
            .0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    app.db()
        .unwrap()
        .execute_batch(include_str!("../../deploy/rollout-schema-sqlite.sql"))
        .unwrap();
    assert_eq!(
        request(&app, "POST", "/v1/rollouts", OPERATOR, body.clone(), None)
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    // The maximum supported roster exceeds the generic 16 KiB body cap.
    // A syntactically valid maximum-size plan reaches the roster check, not 413.
    let mut large = body.clone();
    for (offset, stage) in ["test", "pilot", "production"].iter().enumerate() {
        large["plan"][stage]["targets"] = json!((0..200)
            .map(|i| json!({
                "device_id":format!("long-device-{offset}-{i:03}-{}", "x".repeat(42)),
                "snapshot_id":format!("{:032x}",offset*200+i)
            }))
            .collect::<Vec<_>>());
    }
    assert!(large.to_string().len() > 16 * 1024);
    assert_eq!(
        request(&app, "POST", "/v1/rollouts", ADMIN, large, None)
            .await
            .0,
        StatusCode::CONFLICT
    );
    let mut wrong = body.clone();
    wrong["plan"]["test"]["targets"][0]["device_id"] = json!("unknown");
    assert_eq!(
        request(&app, "POST", "/v1/rollouts", ADMIN, wrong, None)
            .await
            .0,
        StatusCode::CONFLICT
    );
    app.db().unwrap().execute_batch("CREATE TRIGGER registry_audit_fail BEFORE INSERT ON events WHEN NEW.event='rollout.created' BEGIN SELECT RAISE(ABORT, 'audit denied'); END;").unwrap();
    assert_eq!(
        request(&app, "POST", "/v1/rollouts", ADMIN, body.clone(), None)
            .await
            .0,
        StatusCode::INTERNAL_SERVER_ERROR
    );
    assert_eq!(
        request(
            &app,
            "GET",
            "/v1/rollouts/release-1",
            ADMIN,
            Value::Null,
            None
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
    app.db()
        .unwrap()
        .execute_batch("DROP TRIGGER registry_audit_fail")
        .unwrap();
    let (status, first) = request(&app, "POST", "/v1/rollouts", ADMIN, body.clone(), None).await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(first["phase"], "open");
    assert_eq!(
        request(&app, "POST", "/v1/rollouts", ADMIN, body.clone(), None).await,
        (StatusCode::OK, first.clone())
    );
    let mut changed = body.clone();
    changed["plan"]["version"] = json!("3.0-alt1");
    assert_eq!(
        request(&app, "POST", "/v1/rollouts", ADMIN, changed, None)
            .await
            .0,
        StatusCode::CONFLICT
    );
    assert_eq!(
        request(
            &app,
            "GET",
            "/v1/rollouts/release-1",
            VIEWER,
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
            "/v1/rollouts/release-1",
            ADMIN,
            Value::Null,
            None
        )
        .await,
        (StatusCode::OK, first)
    );
    app.db().unwrap().execute_batch("CREATE TRIGGER stop_audit_fail BEFORE INSERT ON events WHEN NEW.event='rollout.stopped' BEGIN SELECT RAISE(ABORT, 'audit denied'); END;").unwrap();
    assert_eq!(
        request(
            &app,
            "POST",
            "/v1/rollouts/release-1/stop",
            ADMIN,
            json!({"reason":"bad audit"}),
            None
        )
        .await
        .0,
        StatusCode::INTERNAL_SERVER_ERROR
    );
    let (_, open) = request(
        &app,
        "GET",
        "/v1/rollouts/release-1",
        ADMIN,
        Value::Null,
        None,
    )
    .await;
    assert_eq!(open["phase"], "open");
    app.db()
        .unwrap()
        .execute_batch("DROP TRIGGER stop_audit_fail")
        .unwrap();
    let (status, stopped) = request(
        &app,
        "POST",
        "/v1/rollouts/release-1/stop",
        ADMIN,
        json!({"reason":"recovery needed"}),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(stopped["phase"], "stopped");
    assert_eq!(stopped["reason"], "recovery needed");
    drop(app);
    let app = App::open(path.to_str().unwrap(), ADMIN).unwrap();
    assert_eq!(
        request(
            &app,
            "GET",
            "/v1/rollouts/release-1",
            ADMIN,
            Value::Null,
            None
        )
        .await,
        (StatusCode::OK, stopped.clone())
    );
    assert_eq!(
        request(
            &app,
            "POST",
            "/v1/rollouts/release-1/stop",
            ADMIN,
            json!({"reason":"second"}),
            None
        )
        .await,
        (StatusCode::OK, stopped)
    );
    let (status, replayed) = request(&app, "POST", "/v1/rollouts", ADMIN, body, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(replayed["phase"], "stopped");
    assert_eq!(replayed["reason"], "recovery needed");
    for group in ["class-a", "class-b", "prod"] {
        assert_eq!(
            request(
                &app,
                "GET",
                &format!("/v1/tasks?group={group}"),
                ADMIN,
                Value::Null,
                None
            )
            .await,
            (StatusCode::OK, json!([]))
        );
        let (_, events) = request(
            &app,
            "GET",
            &format!("/v1/events?group={group}"),
            ADMIN,
            Value::Null,
            None,
        )
        .await;
        for kind in ["rollout.created", "rollout.stopped"] {
            assert_eq!(
                events
                    .as_array()
                    .unwrap()
                    .iter()
                    .filter(|row| row["event"] == kind)
                    .count(),
                1
            );
        }
    }
}

#[tokio::test]
async fn server_owned_test_stage_stop_fences_claims_and_persists_receipt() {
    exercise_server_owned_stage(false).await;
}
#[tokio::test]
async fn recovery_challenge_binds_exact_uncertain_task_and_is_replay_safe() {
    exercise_server_owned_stage(true).await;
}
async fn exercise_server_owned_stage(challenge: bool) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("stage.sqlite");
    let app = App::open(path.to_str().unwrap(), ADMIN).unwrap();
    fixture(&app).await;
    let extra = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
    let prod = "1111111111111111111111111111111111111111111111111111111111111111";
    assert_eq!(
        request(
            &app,
            "POST",
            "/v1/groups",
            ADMIN,
            json!({"id":"prod"}),
            None
        )
        .await
        .0,
        StatusCode::CREATED
    );
    for (id, group, token) in [("pc-other", "class-a", extra), ("pc-prod", "prod", prod)] {
        assert_eq!(
            request(
                &app,
                "POST",
                "/v1/devices",
                ADMIN,
                json!({"id":id,"group":group,"token":token}),
                None
            )
            .await
            .0,
            StatusCode::CREATED
        );
    }
    for group in ["class-a", "class-b", "prod"] {
        assert_eq!(
            request(
                &app,
                "PUT",
                &format!("/v1/packages?group={group}"),
                ADMIN,
                json!({"packages":["fixture"]}),
                None
            )
            .await
            .0,
            StatusCode::OK
        );
    }
    app.db()
        .unwrap()
        .execute_batch(include_str!("../../deploy/rollout-schema-sqlite.sql"))
        .unwrap();
    let body = json!({"id":"stage-1","plan":{"name":"fixture","from_version":"1.0-alt1","version":"2.0-alt1",
        "test":{"group":"class-a","targets":[{"device_id":"pc-a","snapshot_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},{"device_id":"pc-other","snapshot_id":"dddddddddddddddddddddddddddddddd"}]},
        "pilot":{"group":"class-b","targets":[{"device_id":"pc-b","snapshot_id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}]},
        "production":{"group":"prod","targets":[{"device_id":"pc-prod","snapshot_id":"cccccccccccccccccccccccccccccccc"}]}}});
    assert_eq!(
        request(&app, "POST", "/v1/rollouts", ADMIN, body.clone(), None)
            .await
            .0,
        StatusCode::CREATED
    );
    let submit = "/v1/rollouts/stage-1/stages/test/submit";
    let get_stage = "/v1/rollouts/stage-1/stages/test";
    let approve = json!({"approve":"test"});
    assert_eq!(
        request(&app, "POST", submit, ADMIN, approve.clone(), None)
            .await
            .0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    app.db()
        .unwrap()
        .execute_batch(include_str!("../../deploy/rollout-stage-schema-sqlite.sql"))
        .unwrap();
    assert_eq!(
        request(&app, "POST", submit, OPERATOR, approve.clone(), None)
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        request(
            &app,
            "POST",
            submit,
            ADMIN,
            json!({"approve":"pilot"}),
            None
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        request(&app, "POST", submit, ADMIN, approve.clone(), None)
            .await
            .0,
        StatusCode::CONFLICT
    );
    for token in [DEVICE_A, extra] {
        assert_eq!(
            request(&app, "POST", "/v1/agent/claim", token, Value::Null, None)
                .await
                .0,
            StatusCode::NO_CONTENT
        );
    }
    app.db().unwrap().execute_batch("CREATE TRIGGER fail_stage BEFORE INSERT ON rollout_stages BEGIN SELECT RAISE(ABORT,'failed link'); END;").unwrap();
    assert_eq!(
        request(&app, "POST", submit, ADMIN, approve.clone(), None)
            .await
            .0,
        StatusCode::INTERNAL_SERVER_ERROR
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
        .await,
        (StatusCode::OK, json!([]))
    );
    app.db()
        .unwrap()
        .execute_batch("DROP TRIGGER fail_stage")
        .unwrap();
    let (status, receipt) = request(&app, "POST", submit, ADMIN, approve.clone(), None).await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(receipt["task_ids"].as_array().unwrap().len(), 2);
    assert_eq!(
        request(&app, "POST", submit, ADMIN, approve.clone(), None).await,
        (StatusCode::OK, receipt.clone())
    );
    drop(app);
    let app = App::open(path.to_str().unwrap(), ADMIN).unwrap();
    assert_eq!(
        request(&app, "GET", get_stage, ADMIN, Value::Null, None).await,
        (StatusCode::OK, receipt.clone())
    );
    let (status, assignment) =
        request(&app, "POST", "/v1/agent/claim", DEVICE_A, Value::Null, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        assignment["action"]["update"]["snapshot_id"],
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    );
    let challenge_url = "/v1/rollouts/stage-1/recovery/challenges";
    let challenge_body = json!({"task_id":assignment["id"]});
    if challenge {
        assert_eq!(
            request(
                &app,
                "POST",
                challenge_url,
                ADMIN,
                challenge_body.clone(),
                None
            )
            .await
            .0,
            StatusCode::SERVICE_UNAVAILABLE
        );
        for migration in [
            include_str!("../../deploy/rollout-probe-schema-sqlite.sql"),
            include_str!("../../deploy/recovery-schema-sqlite.sql"),
        ] {
            app.db().unwrap().execute_batch(migration).unwrap();
        }
        assert_eq!(
            request(
                &app,
                "POST",
                challenge_url,
                ADMIN,
                challenge_body.clone(),
                None
            )
            .await
            .0,
            StatusCode::CONFLICT
        );
        assert_eq!(
            request(
                &app,
                "POST",
                challenge_url,
                OPERATOR,
                challenge_body.clone(),
                None
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );
    }
    let (status, stopped) = request(
        &app,
        "POST",
        "/v1/rollouts/stage-1/stop",
        ADMIN,
        json!({"reason":"freeze"}),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(stopped["phase"], "stopped");
    let (status, recovery) = request(
        &app,
        "GET",
        "/v1/rollouts/stage-1/recovery",
        ADMIN,
        Value::Null,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(recovery["phase"], "stopped");
    let entries = recovery["tasks"].as_array().unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0]["disposition"], "issued_live");
    assert_eq!(
        entries[0]["snapshot_id"],
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    );
    assert_eq!(entries[1]["disposition"], "not_issued");
    if challenge {
        assert_eq!(
            request(
                &app,
                "POST",
                challenge_url,
                ADMIN,
                challenge_body.clone(),
                None
            )
            .await
            .0,
            StatusCode::CONFLICT
        );
        assert_eq!(
            request(
                &app,
                "POST",
                challenge_url,
                ADMIN,
                json!({"task_id":entries[1]["task_id"]}),
                None
            )
            .await
            .0,
            StatusCode::CONFLICT
        );
    }

    assert_eq!(
        request(
            &app,
            "GET",
            "/v1/rollouts/stage-1/recovery",
            OPERATOR,
            Value::Null,
            None
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );

    assert_eq!(
        request(&app, "POST", submit, ADMIN, approve, None).await.0,
        StatusCode::CONFLICT
    );
    assert_eq!(
        request(&app, "POST", "/v1/agent/claim", extra, Value::Null, None)
            .await
            .0,
        StatusCode::NO_CONTENT
    );
    let (_, rows) = request(
        &app,
        "GET",
        "/v1/tasks?group=class-a",
        ADMIN,
        Value::Null,
        None,
    )
    .await;
    assert_eq!(rows[0]["status"], "leased");
    assert_eq!(rows[1]["status"], "failed");
    assert_eq!(rows[1]["attempt"], 0);
    app.db()
        .unwrap()
        .execute(
            "UPDATE tasks SET lease_until=unixepoch()-1 WHERE id=?1",
            [assignment["id"].as_i64().unwrap()],
        )
        .unwrap();
    assert_eq!(
        request(&app, "POST", "/v1/agent/claim", DEVICE_A, Value::Null, None)
            .await
            .0,
        StatusCode::NO_CONTENT
    );
    let (_, recovery) = request(
        &app,
        "GET",
        "/v1/rollouts/stage-1/recovery",
        ADMIN,
        Value::Null,
        None,
    )
    .await;
    assert_eq!(recovery["tasks"][0]["disposition"], "uncertain_fenced");
    assert_eq!(recovery["tasks"][0]["from_version"], "1.0-alt1");
    assert_eq!(recovery["tasks"][0]["version"], "2.0-alt1");
    if challenge {
        assert_eq!(
            request(
                &app,
                "POST",
                challenge_url,
                ADMIN,
                challenge_body.clone(),
                None
            )
            .await
            .0,
            StatusCode::CONFLICT
        );
        assert_eq!(
            request(
                &app,
                "PUT",
                "/v1/devices/pc-a/recovery-key",
                ADMIN,
                json!({"public_key":crate::recovery_proof::test_public_key(7)}),
                None
            )
            .await
            .0,
            StatusCode::CREATED
        );
        assert_eq!(
            request(
                &app,
                "POST",
                challenge_url,
                ADMIN,
                json!({"task_id":999999}),
                None
            )
            .await
            .0,
            StatusCode::NOT_FOUND
        );
        app.db().unwrap().execute_batch("CREATE TRIGGER deny_challenge_audit BEFORE INSERT ON events WHEN NEW.event='recovery.challenge_issued' BEGIN SELECT RAISE(ABORT,'fixture'); END;").unwrap();
        assert_eq!(
            request(
                &app,
                "POST",
                challenge_url,
                ADMIN,
                challenge_body.clone(),
                None
            )
            .await
            .0,
            StatusCode::INTERNAL_SERVER_ERROR
        );
        assert_eq!(
            app.db()
                .unwrap()
                .query_row("SELECT count(*) FROM recovery_challenges", [], |r| r
                    .get::<_, i64>(0))
                .unwrap(),
            0
        );
        app.db()
            .unwrap()
            .execute_batch("DROP TRIGGER deny_challenge_audit")
            .unwrap();
        let (status, first) = request(
            &app,
            "POST",
            challenge_url,
            ADMIN,
            challenge_body.clone(),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);
        for (k, v) in [
            ("rollout_id", json!("stage-1")),
            ("task_id", assignment["id"].clone()),
            ("attempt", assignment["attempt"].clone()),
            ("device", json!("pc-a")),
            ("package", json!("fixture")),
            ("from_version", json!("1.0-alt1")),
            ("target_version", json!("2.0-alt1")),
            ("snapshot_id", json!("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")),
        ] {
            assert_eq!(first[k], v);
        }
        assert_eq!(first["nonce"].as_str().unwrap().len(), 64);
        assert_eq!(
            first["expires_at"].as_i64().unwrap() - first["issued_at"].as_i64().unwrap(),
            300
        );
        assert_eq!(
            request(
                &app,
                "POST",
                challenge_url,
                ADMIN,
                challenge_body.clone(),
                None
            )
            .await,
            (StatusCode::OK, first.clone())
        );
        let mut expired = first.clone();
        expired["issued_at"] = json!(1);
        expired["expires_at"] = json!(301);
        app.db().unwrap().execute("UPDATE recovery_challenges SET payload=?1,issued_at=1,expires_at=301 WHERE nonce=?2",params![expired.to_string(),first["nonce"].as_str().unwrap()]).unwrap();
        let (status, second) = request(
            &app,
            "POST",
            challenge_url,
            ADMIN,
            challenge_body.clone(),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);
        assert_ne!(second["nonce"], first["nonce"]);
        assert_eq!(
            app.db()
                .unwrap()
                .query_row("SELECT count(*) FROM recovery_challenges", [], |r| r
                    .get::<_, i64>(0))
                .unwrap(),
            2
        );
        let proof_url = "/v1/agent/recovery-proofs";
        let proof_for = |value: Value, seed: u8, bad_version: bool| {
            serde_json::to_value(crate::recovery_proof::test_signed_proof(
                serde_json::from_value(value).unwrap(),
                seed,
                bad_version,
            ))
            .unwrap()
        };
        let good = proof_for(second.clone(), 7, false);
        assert_eq!(
            request(&app, "POST", proof_url, ADMIN, good.clone(), None)
                .await
                .0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            request(&app, "POST", proof_url, DEVICE_B, good.clone(), None)
                .await
                .0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            request(
                &app,
                "POST",
                proof_url,
                DEVICE_A,
                proof_for(expired, 7, false),
                None
            )
            .await
            .0,
            StatusCode::CONFLICT
        );
        assert_eq!(
            request(
                &app,
                "POST",
                proof_url,
                DEVICE_A,
                proof_for(second.clone(), 8, false),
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
                proof_url,
                DEVICE_A,
                proof_for(second.clone(), 7, true),
                None
            )
            .await
            .0,
            StatusCode::BAD_REQUEST
        );
        let mut altered = second.clone();
        altered["target_version"] = json!("3.0-alt1");
        assert_eq!(
            request(
                &app,
                "POST",
                proof_url,
                DEVICE_A,
                proof_for(altered, 7, false),
                None
            )
            .await
            .0,
            StatusCode::BAD_REQUEST
        );
        app.db().unwrap().execute_batch("CREATE TRIGGER deny_proof_audit BEFORE INSERT ON events WHEN NEW.event='recovery.proof_verified' BEGIN SELECT RAISE(ABORT,'fixture'); END;").unwrap();
        assert_eq!(
            request(&app, "POST", proof_url, DEVICE_A, good.clone(), None)
                .await
                .0,
            StatusCode::INTERNAL_SERVER_ERROR
        );
        assert_eq!(
            app.db()
                .unwrap()
                .query_row("SELECT count(*) FROM recovery_proofs", [], |r| r
                    .get::<_, i64>(0))
                .unwrap(),
            0
        );
        app.db()
            .unwrap()
            .execute_batch("DROP TRIGGER deny_proof_audit")
            .unwrap();
        let (status, accepted) =
            request(&app, "POST", proof_url, DEVICE_A, good.clone(), None).await;
        assert_eq!(status, StatusCode::CREATED);
        assert_eq!(accepted["nonce"], second["nonce"]);
        assert_eq!(accepted["task_id"], second["task_id"]);
        assert_eq!(accepted["fence_cleared"], false);
        let proof_view_url = format!(
            "/v1/rollouts/stage-1/recovery/proofs/{}",
            second["task_id"].as_i64().unwrap()
        );
        assert_eq!(
            request(&app, "GET", &proof_view_url, VIEWER, Value::Null, None)
                .await
                .0,
            StatusCode::FORBIDDEN
        );
        let (status, view) = request(&app, "GET", &proof_view_url, ADMIN, Value::Null, None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(view["receipt"], accepted);
        assert_eq!(view["device"], "pc-a");
        assert_eq!(view["restored_version"], "1.0-alt1");
        assert_eq!(view["disposition"], "uncertain_fenced");
        assert_eq!(view["snapshot_id"], second["snapshot_id"]);
        assert!(view.get("signature").is_none());
        app.db()
            .unwrap()
            .execute(
                "UPDATE recovery_proofs SET proof='{}' WHERE nonce=?1",
                [second["nonce"].as_str().unwrap()],
            )
            .unwrap();
        assert_eq!(
            request(&app, "GET", &proof_view_url, ADMIN, Value::Null, None)
                .await
                .0,
            StatusCode::INTERNAL_SERVER_ERROR
        );

        assert_eq!(
            request(&app, "POST", proof_url, DEVICE_A, good, None)
                .await
                .0,
            StatusCode::CONFLICT
        );
        assert_eq!(
            app.db()
                .unwrap()
                .query_row(
                    "SELECT count(*) FROM events WHERE event='recovery.proof_verified'",
                    [],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
            1
        );

        assert_eq!(
            request(
                &app,
                "POST",
                challenge_url,
                ADMIN,
                challenge_body.clone(),
                None
            )
            .await
            .0,
            StatusCode::CONFLICT
        );
        assert_eq!(
            app.db()
                .unwrap()
                .query_row(
                    "SELECT count(*) FROM events WHERE event='recovery.challenge_issued'",
                    [],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
            2
        );
    }

    let (status, _) = request(
        &app,
        "POST",
        "/v1/tasks",
        ADMIN,
        action("class-a", "later"),
        Some("later"),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(
        request(&app, "POST", "/v1/agent/claim", DEVICE_A, Value::Null, None)
            .await
            .0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        request(
            &app,
            "POST",
            "/v1/rollouts/stage-1/stages/pilot/submit",
            ADMIN,
            json!({"approve":"pilot"}),
            None
        )
        .await
        .0,
        StatusCode::CONFLICT
    );
}

#[tokio::test]
async fn server_rollout_requires_fresh_exact_probes_before_pilot_and_production() {
    exercise_fresh_exact_probes(false).await;
}
#[tokio::test]
async fn recovery_schema_preserves_fresh_exact_rollout_gates() {
    exercise_fresh_exact_probes(true).await;
}
async fn exercise_fresh_exact_probes(recovery: bool) {
    let app = App::open(":memory:", ADMIN).unwrap();
    fixture(&app).await;
    let prod = "1111111111111111111111111111111111111111111111111111111111111111";
    assert_eq!(
        request(
            &app,
            "POST",
            "/v1/groups",
            ADMIN,
            json!({"id":"prod"}),
            None
        )
        .await
        .0,
        StatusCode::CREATED
    );
    assert_eq!(
        request(
            &app,
            "POST",
            "/v1/devices",
            ADMIN,
            json!({"id":"pc-prod","group":"prod","token":prod}),
            None
        )
        .await
        .0,
        StatusCode::CREATED
    );
    for group in ["class-a", "class-b", "prod"] {
        assert_eq!(
            request(
                &app,
                "PUT",
                &format!("/v1/packages?group={group}"),
                ADMIN,
                json!({"packages":["fixture"]}),
                None
            )
            .await
            .0,
            StatusCode::OK
        );
    }
    app.db()
        .unwrap()
        .execute_batch(include_str!("../../deploy/rollout-schema-sqlite.sql"))
        .unwrap();
    app.db()
        .unwrap()
        .execute_batch(include_str!("../../deploy/rollout-stage-schema-sqlite.sql"))
        .unwrap();
    app.db()
        .unwrap()
        .execute_batch(include_str!("../../deploy/rollout-probe-schema-sqlite.sql"))
        .unwrap();
    if recovery {
        app.db()
            .unwrap()
            .execute_batch(include_str!("../../deploy/recovery-schema-sqlite.sql"))
            .unwrap();
    }
    let body = json!({"id":"fresh","plan":{"name":"fixture","from_version":"1.0-alt1","version":"2.0-alt1",
        "test":{"group":"class-a","targets":[{"device_id":"pc-a","snapshot_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}]},
        "pilot":{"group":"class-b","targets":[{"device_id":"pc-b","snapshot_id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}]},
        "production":{"group":"prod","targets":[{"device_id":"pc-prod","snapshot_id":"cccccccccccccccccccccccccccccccc"}]}}});
    assert_eq!(
        request(&app, "POST", "/v1/rollouts", ADMIN, body.clone(), None)
            .await
            .0,
        StatusCode::CREATED
    );
    for token in [DEVICE_A, DEVICE_B, prod] {
        assert_eq!(
            request(&app, "POST", "/v1/agent/claim", token, Value::Null, None)
                .await
                .0,
            StatusCode::NO_CONTENT
        );
    }
    let test = "/v1/rollouts/fresh/stages/test/submit";
    let pilot = "/v1/rollouts/fresh/stages/pilot/submit";
    let production = "/v1/rollouts/fresh/stages/production/submit";
    assert_eq!(
        request(&app, "POST", pilot, ADMIN, json!({"approve":"pilot"}), None)
            .await
            .0,
        StatusCode::CONFLICT
    );
    assert_eq!(
        request(&app, "POST", test, ADMIN, json!({"approve":"test"}), None)
            .await
            .0,
        StatusCode::CREATED
    );
    let (_, assignment) =
        request(&app, "POST", "/v1/agent/claim", DEVICE_A, Value::Null, None).await;
    async fn report_version(app: &App, token: &str, assignment: &Value, version: &str) {
        let path = format!(
            "/v1/agent/tasks/{}/report",
            assignment["id"].as_i64().unwrap()
        );
        assert_eq!(request(app,"POST",&path,token,json!({"attempt":assignment["attempt"],"outcome":"applied","detail":json!([{"package":"fixture","installed":true,"version":version}]).to_string()}),None).await.0,StatusCode::NO_CONTENT);
    }
    report_version(&app, DEVICE_A, &assignment, "2.0-alt1").await;
    // A group catalog drift blocks opening the next stage even when history is green.
    assert_eq!(
        request(
            &app,
            "PUT",
            "/v1/packages?group=class-a",
            ADMIN,
            json!({"packages":["other"]}),
            None
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        request(&app, "POST", pilot, ADMIN, json!({"approve":"pilot"}), None)
            .await
            .0,
        StatusCode::CONFLICT
    );
    assert_eq!(
        request(
            &app,
            "PUT",
            "/v1/packages?group=class-a",
            ADMIN,
            json!({"packages":["fixture"]}),
            None
        )
        .await
        .0,
        StatusCode::OK
    );

    let (status, pending) =
        request(&app, "POST", pilot, ADMIN, json!({"approve":"pilot"}), None).await;
    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(pending["state"], "awaiting_fresh_checks");
    assert_eq!(
        request(&app, "POST", pilot, ADMIN, json!({"approve":"pilot"}), None).await,
        (StatusCode::ACCEPTED, pending.clone())
    );
    let (_, probe) = request(&app, "POST", "/v1/agent/claim", DEVICE_A, Value::Null, None).await;
    assert_eq!(probe["action"]["type"], "package_list_check");
    report_version(&app, DEVICE_A, &probe, "1.0-alt1").await;
    assert_eq!(
        request(&app, "POST", pilot, ADMIN, json!({"approve":"pilot"}), None)
            .await
            .0,
        StatusCode::CONFLICT
    );
    assert_eq!(
        request(
            &app,
            "GET",
            "/v1/tasks?group=class-b",
            ADMIN,
            Value::Null,
            None
        )
        .await,
        (StatusCode::OK, json!([]))
    );
    app.db()
        .unwrap()
        .execute_batch("UPDATE rollout_probes SET created_at=unixepoch()-121")
        .unwrap();
    let (status, new_pending) =
        request(&app, "POST", pilot, ADMIN, json!({"approve":"pilot"}), None).await;
    assert_eq!(status, StatusCode::ACCEPTED);
    assert_ne!(new_pending, pending);
    let (_, new_probe) =
        request(&app, "POST", "/v1/agent/claim", DEVICE_A, Value::Null, None).await;
    assert_ne!(new_probe["id"], probe["id"]);
    report_version(&app, DEVICE_A, &new_probe, "2.0-alt1").await;
    assert_eq!(
        request(&app, "POST", pilot, ADMIN, json!({"approve":"pilot"}), None)
            .await
            .0,
        StatusCode::CREATED
    );
    let (_, assignment) =
        request(&app, "POST", "/v1/agent/claim", DEVICE_B, Value::Null, None).await;
    assert_eq!(assignment["action"]["type"], "package_update_exact");
    report_version(&app, DEVICE_B, &assignment, "2.0-alt1").await;
    let (status, pending) = request(
        &app,
        "POST",
        production,
        ADMIN,
        json!({"approve":"production"}),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(pending["probes"].as_array().unwrap().len(), 2);
    let (_, probe_a) = request(&app, "POST", "/v1/agent/claim", DEVICE_A, Value::Null, None).await;
    report_version(&app, DEVICE_A, &probe_a, "2.0-alt1").await;
    assert_eq!(
        request(
            &app,
            "POST",
            production,
            ADMIN,
            json!({"approve":"production"}),
            None
        )
        .await
        .0,
        StatusCode::ACCEPTED
    );
    let (_, probe_b) = request(&app, "POST", "/v1/agent/claim", DEVICE_B, Value::Null, None).await;
    report_version(&app, DEVICE_B, &probe_b, "2.0-alt1").await;
    assert_eq!(
        request(
            &app,
            "POST",
            production,
            ADMIN,
            json!({"approve":"production"}),
            None
        )
        .await
        .0,
        StatusCode::CREATED
    );
    assert_eq!(
        request(
            &app,
            "POST",
            "/v1/rollouts/fresh/stop",
            ADMIN,
            json!({"reason":"test"}),
            None
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        request(&app, "POST", "/v1/agent/claim", prod, Value::Null, None)
            .await
            .0,
        StatusCode::NO_CONTENT
    );
    let mut another = body;
    another["id"] = json!("probe-stop");
    assert_eq!(
        request(&app, "POST", "/v1/rollouts", ADMIN, another, None)
            .await
            .0,
        StatusCode::CREATED
    );
    assert_eq!(
        request(
            &app,
            "POST",
            "/v1/rollouts/probe-stop/stages/test/submit",
            ADMIN,
            json!({"approve":"test"}),
            None
        )
        .await
        .0,
        StatusCode::CREATED
    );
    let (_, assignment) =
        request(&app, "POST", "/v1/agent/claim", DEVICE_A, Value::Null, None).await;
    report_version(&app, DEVICE_A, &assignment, "2.0-alt1").await;
    assert_eq!(
        request(
            &app,
            "POST",
            "/v1/rollouts/probe-stop/stages/pilot/submit",
            ADMIN,
            json!({"approve":"pilot"}),
            None
        )
        .await
        .0,
        StatusCode::ACCEPTED
    );
    let (_, probe) = request(&app, "POST", "/v1/agent/claim", DEVICE_A, Value::Null, None).await;
    assert_eq!(probe["action"]["type"], "package_list_check");
    assert_eq!(
        request(
            &app,
            "POST",
            "/v1/rollouts/probe-stop/stop",
            ADMIN,
            json!({"reason":"stop probe"}),
            None
        )
        .await
        .0,
        StatusCode::OK
    );
    let path = format!("/v1/agent/tasks/{}/report", probe["id"].as_i64().unwrap());
    assert_eq!(request(&app,"POST",&path,DEVICE_A,json!({"attempt":probe["attempt"],"outcome":"applied","detail":json!([{"package":"fixture","installed":true,"version":"2.0-alt1"}]).to_string()}),None).await.0,StatusCode::CONFLICT);
    assert_eq!(
        request(
            &app,
            "POST",
            "/v1/rollouts/probe-stop/stages/pilot/submit",
            ADMIN,
            json!({"approve":"pilot"}),
            None
        )
        .await
        .0,
        StatusCode::CONFLICT
    );
    assert_eq!(
        request(&app, "POST", "/v1/agent/claim", DEVICE_A, Value::Null, None)
            .await
            .0,
        StatusCode::NO_CONTENT
    );
}

#[test]
fn sqlite_recovery_schema_refuses_partial_and_unversioned_storage() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("server.sqlite");
    let name = path.to_str().unwrap();
    drop(App::open(name, ADMIN).unwrap());
    let db = Connection::open(name).unwrap();
    db.execute_batch("CREATE TABLE recovery_provider_keys(device_id TEXT);")
        .unwrap();
    assert!(App::open(name, ADMIN).is_err());
    db.execute_batch("DROP TABLE recovery_provider_keys; PRAGMA user_version=5;")
        .unwrap();
    assert!(App::open(name, ADMIN).is_err());
    db.execute_batch("PRAGMA user_version=0;").unwrap();
    for migration in [
        include_str!("../../deploy/rollout-schema-sqlite.sql"),
        include_str!("../../deploy/rollout-stage-schema-sqlite.sql"),
        include_str!("../../deploy/rollout-probe-schema-sqlite.sql"),
        include_str!("../../deploy/recovery-schema-sqlite.sql"),
    ] {
        db.execute_batch(migration).unwrap();
    }
    assert!(App::open(name, ADMIN).is_ok());
    db.execute_batch("DROP TABLE recovery_proofs;").unwrap();
    assert!(App::open(name, ADMIN).is_err());
    db.execute_batch("PRAGMA user_version=6;").unwrap();
    assert!(App::open(name, ADMIN).is_err());
}

#[tokio::test]
async fn recovery_key_is_admin_only_pinned_to_active_device_and_audited() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("server.sqlite");
    let name = path.to_str().unwrap();
    let app = App::open(name, ADMIN).unwrap();
    fixture(&app).await;
    let url = "/v1/devices/pc-a/recovery-key";
    let key = json!({"public_key":"ab".repeat(32)});
    assert_eq!(
        request(&app, "PUT", url, ADMIN, key.clone(), None).await.0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    for migration in [
        include_str!("../../deploy/rollout-schema-sqlite.sql"),
        include_str!("../../deploy/rollout-stage-schema-sqlite.sql"),
        include_str!("../../deploy/rollout-probe-schema-sqlite.sql"),
        include_str!("../../deploy/recovery-schema-sqlite.sql"),
    ] {
        app.db().unwrap().execute_batch(migration).unwrap();
    }
    for token in [OPERATOR, VIEWER, DEVICE_A] {
        assert_eq!(
            request(&app, "PUT", url, token, key.clone(), None).await.0,
            StatusCode::FORBIDDEN
        );
    }
    for invalid in ["00".repeat(32), "AB".repeat(32), "ab".repeat(31)] {
        assert_eq!(
            request(&app, "PUT", url, ADMIN, json!({"public_key":invalid}), None)
                .await
                .0,
            StatusCode::BAD_REQUEST
        );
    }
    assert_eq!(
        request(
            &app,
            "PUT",
            "/v1/devices/missing/recovery-key",
            ADMIN,
            key.clone(),
            None
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
    app.db().unwrap().execute_batch("CREATE TRIGGER deny_recovery_audit BEFORE INSERT ON events WHEN NEW.event='recovery.key_registered' BEGIN SELECT RAISE(ABORT,'fixture'); END;").unwrap();
    assert_eq!(
        request(&app, "PUT", url, ADMIN, key.clone(), None).await.0,
        StatusCode::INTERNAL_SERVER_ERROR
    );
    assert_eq!(
        app.db()
            .unwrap()
            .query_row("SELECT count(*) FROM recovery_provider_keys", [], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        0
    );
    app.db()
        .unwrap()
        .execute_batch("DROP TRIGGER deny_recovery_audit")
        .unwrap();
    let (status, created) = request(&app, "PUT", url, ADMIN, key.clone(), None).await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(created["public_key"], key["public_key"]);
    assert_eq!(
        request(
            &app,
            "PUT",
            "/v1/devices/pc-b/recovery-key",
            ADMIN,
            key.clone(),
            None
        )
        .await
        .0,
        StatusCode::CONFLICT
    );
    drop(app);
    let app = App::open(name, ADMIN).unwrap();
    assert_eq!(
        request(&app, "PUT", url, ADMIN, key.clone(), None).await,
        (StatusCode::OK, created)
    );
    assert_eq!(
        request(
            &app,
            "PUT",
            url,
            ADMIN,
            json!({"public_key":"cd".repeat(32)}),
            None
        )
        .await
        .0,
        StatusCode::CONFLICT
    );
    app.db().unwrap().execute_batch("INSERT INTO revoked_agent_keys SELECT digest FROM identities WHERE id='pc-b' AND role='agent'").unwrap();
    assert_eq!(
        request(
            &app,
            "PUT",
            "/v1/devices/pc-b/recovery-key",
            ADMIN,
            json!({"public_key":"cd".repeat(32)}),
            None
        )
        .await
        .0,
        StatusCode::CONFLICT
    );
    assert_eq!(
        app.db()
            .unwrap()
            .query_row(
                "SELECT count(*) FROM events WHERE event='recovery.key_registered'",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        1
    );
    assert_eq!(
        app.db()
            .unwrap()
            .query_row("SELECT count(*) FROM tasks", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        0
    );
}

#[tokio::test]
async fn rollout_list_is_admin_only_bounded_and_cursor_stable() {
    let app = App::open(":memory:", ADMIN).unwrap();
    assert_eq!(
        request(&app, "GET", "/v1/rollouts", ADMIN, Value::Null, None)
            .await
            .0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    fixture(&app).await;
    app.db()
        .unwrap()
        .execute_batch(include_str!("../../deploy/rollout-schema-sqlite.sql"))
        .unwrap();
    assert_eq!(
        request(&app, "GET", "/v1/rollouts", OPERATOR, Value::Null, None)
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        request(
            &app,
            "GET",
            "/v1/rollouts?before_at=10",
            ADMIN,
            Value::Null,
            None
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    let plan = json!({"name":"fixture","from_version":"1.0-alt1","version":"2.0-alt1",
        "test":{"group":"class-a","targets":[{"device_id":"pc-a","snapshot_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}]},
        "pilot":{"group":"class-b","targets":[{"device_id":"pc-b","snapshot_id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}]},
        "production":{"group":"prod","targets":[{"device_id":"pc-c","snapshot_id":"cccccccccccccccccccccccccccccccc"}]}});
    {
        let db = app.db().unwrap();
        for i in (0..53).rev() {
            db.execute(
                "INSERT INTO rollout_plans(id,plan,created_at) VALUES(?1,?2,10)",
                params![format!("plan-{i:02}"), plan.to_string()],
            )
            .unwrap();
        }
        db.execute("UPDATE rollout_plans SET phase='stopped',reason='fixture',stopped_at=11 WHERE id='plan-00'",[]).unwrap();
    }
    let (status, first) = request(&app, "GET", "/v1/rollouts", ADMIN, Value::Null, None).await;
    assert_eq!(status, StatusCode::OK);
    let items = first["items"].as_array().unwrap();
    assert_eq!(items.len(), 50);
    assert_eq!(items[0]["id"], "plan-00");
    assert_eq!(items[0]["phase"], "stopped");
    assert_eq!(items[0]["reason"], "fixture");
    assert_eq!(items[0]["package"], "fixture");
    assert!(items[0].get("plan").is_none());
    assert_eq!(items[49]["id"], "plan-49");
    assert_eq!(first["next"], json!({"before_at":10,"before_id":"plan-49"}));
    let (_, second) = request(
        &app,
        "GET",
        "/v1/rollouts?before_at=10&before_id=plan-49",
        ADMIN,
        Value::Null,
        None,
    )
    .await;
    assert_eq!(
        second["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| i["id"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["plan-50", "plan-51", "plan-52"]
    );
    assert!(second["next"].is_null());
    assert_eq!(
        app.db()
            .unwrap()
            .query_row("SELECT count(*) FROM tasks", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        0
    );
}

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
    Arc::get_mut(&mut app.0).unwrap().modules =
        Some(crate::module_catalog::Catalog::open(tmp.path(), "lab".into(), public).unwrap());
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
    Arc::get_mut(&mut app.0).unwrap().modules = Some(
        crate::module_catalog::Catalog::open(
            tmp.path(),
            "lab".into(),
            issuer.public_key().as_ref().try_into().unwrap(),
        )
        .unwrap(),
    );
    fixture(&app).await;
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
