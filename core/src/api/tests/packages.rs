use super::*;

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
