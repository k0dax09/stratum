use super::*;

#[tokio::test]
async fn server_rollout_requires_fresh_exact_probes_before_pilot_and_production() {
    exercise_fresh_exact_probes(false, false).await;
}
#[tokio::test]
async fn recovery_schema_preserves_fresh_exact_rollout_gates() {
    exercise_fresh_exact_probes(true, false).await;
}
#[tokio::test]
async fn experimental_health_storage_preserves_fresh_exact_rollout_gates() {
    exercise_fresh_exact_probes(true, true).await;
}
async fn exercise_fresh_exact_probes(recovery: bool, health: bool) {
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
        .execute_batch(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/deploy/rollout-schema-sqlite.sql"
        )))
        .unwrap();
    app.db()
        .unwrap()
        .execute_batch(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/deploy/rollout-stage-schema-sqlite.sql"
        )))
        .unwrap();
    app.db()
        .unwrap()
        .execute_batch(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/deploy/rollout-probe-schema-sqlite.sql"
        )))
        .unwrap();
    if recovery {
        app.db()
            .unwrap()
            .execute_batch(include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/deploy/recovery-schema-sqlite.sql"
            )))
            .unwrap();
    }
    if health {
        app.db()
            .unwrap()
            .execute_batch(include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/deploy/recovery-health-schema-sqlite.sql"
            )))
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
