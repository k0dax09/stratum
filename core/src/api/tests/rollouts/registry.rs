use super::*;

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
        .execute_batch(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/deploy/rollout-schema-sqlite.sql"
        )))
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
        .execute_batch(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/deploy/rollout-schema-sqlite.sql"
        )))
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
