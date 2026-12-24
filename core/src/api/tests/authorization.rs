use super::*;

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
async fn invitation_replay_rejects_mismatched_redeemed_identity() {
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
    let key = "0123456789abcdef".repeat(4);
    assert_eq!(
        request(
            &app,
            "POST",
            "/v1/agent/enroll",
            invite,
            json!({"token":key}),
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
            "/v1/agent/enroll",
            invite,
            json!({"token":key}),
            None
        )
        .await
        .0,
        StatusCode::OK
    );
    // Simulate an inconsistent stored redemption. This is not creatable via
    // the public API, but must not acknowledge a credential from another group.
    app.db()
        .unwrap()
        .execute(
            "UPDATE invitations SET redeemed_digest=?1 WHERE digest=?2",
            params![fingerprint(DEVICE_B).as_ref(), fingerprint(invite).as_ref()],
        )
        .unwrap();
    assert_eq!(
        request(
            &app,
            "POST",
            "/v1/agent/enroll",
            invite,
            json!({"token":DEVICE_B}),
            None
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        request(&app, "POST", "/v1/agent/claim", DEVICE_B, Value::Null, None)
            .await
            .0,
        StatusCode::NO_CONTENT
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
        claim(
            screened_claim,
            State(app.clone()),
            Some(Extension(SecureTransport)),
            HeaderMap::new()
        )
        .await
        .unwrap_err()
        .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        report(
            screened_report,
            State(app.clone()),
            Some(Extension(SecureTransport)),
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
