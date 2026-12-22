use super::*;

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
