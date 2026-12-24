use super::*;

fn signed(id: &str, version: &str, digest: &str) -> Value {
    json!({"release":{"id":id,"version":version,"protocol":1,"schema":"ping",
        "platform":"linux-x86_64-static","publisher":"lab","author":"Lab",
        "license":"Apache-2.0","permissions":[],"size":128,"sha256":digest},
        "signature":"cd".repeat(64)})
}

#[tokio::test]
async fn module_observations_are_historical_scoped_and_receipt_ordered() {
    let app = App::open(":memory:", ADMIN).unwrap();
    fixture(&app).await;
    let get = |group: &str, id: &str| format!("/v1/modules/observations?group={group}&id={id}");
    let (status, empty) = request(
        &app,
        "GET",
        &get("class-a", "probe"),
        VIEWER,
        Value::Null,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        empty,
        json!({"group":"class-a","module":"probe","items":[{"id":"pc-a","last_seen_at":null,"latest_task":null,"observation":null}]})
    );
    let sha = "ab".repeat(32);
    let install = json!({"type":"module_install","release":signed("probe","1.0.0",&sha)});
    let install_receipt = json!({"module":"probe","version":"1.0.0","sha256":sha,"installed":true,"result":"installed"});
    let status_action = json!({"type":"module_status","id":"probe"});
    let missing = json!({"module":"probe","state":"missing","release":null});
    let remove =
        json!({"type":"module_remove","id":"probe","previous":{"version":"1.0.0","sha256":sha}});
    {
        let db = app.db().unwrap();
        db.execute_batch(
            "INSERT INTO groups(id) VALUES ('empty');
            INSERT INTO devices(id,group_id,last_seen_at) VALUES ('pc-c','class-a',99);",
        )
        .unwrap();
        for (id, group, device, action, state, attempt, detail) in [
            (
                100,
                "class-a",
                "pc-a",
                install,
                "applied",
                1,
                install_receipt,
            ),
            (
                101,
                "class-a",
                "pc-a",
                status_action.clone(),
                "applied",
                2,
                missing.clone(),
            ),
            (
                102,
                "class-a",
                "pc-a",
                status_action.clone(),
                "applied",
                1,
                missing.clone(),
            ),
            (
                103,
                "class-a",
                "pc-a",
                status_action.clone(),
                "applied",
                2,
                missing.clone(),
            ),
            (
                104,
                "class-a",
                "pc-a",
                remove,
                "failed",
                1,
                json!("opaque failure"),
            ),
            (
                200,
                "class-a",
                "pc-a",
                json!({"type":"module_status","id":"other"}),
                "applied",
                1,
                json!({"module":"other","state":"missing","release":null}),
            ),
            (300, "class-b", "pc-b", status_action, "applied", 1, missing),
        ] {
            db.execute("INSERT INTO batches(id,actor,request_key,group_id,action) VALUES (?1,'admin',?2,?3,?4)",params![id,format!("obs-{id}"),group, action.to_string()]).unwrap();
            db.execute("INSERT INTO tasks(id,batch_id,device_id,status,attempt,detail) VALUES (?1,?1,?2,?3,?4,?5)",params![id,device,state,attempt,detail.to_string()]).unwrap();
        }
        db.execute_batch(
            "INSERT INTO events(group_id,actor,event,object,attempt,at) VALUES
            ('class-a','agent/pc-a','task.applied','101',2,123),
            ('class-a','agent/pc-a','task.applied','100',1,124),
            ('class-a','agent/pc-b','task.applied','102',1,125),
            ('class-a','agent/pc-a','task.applied','103',1,126),
            ('class-a','agent/pc-a','task.failed','104',1,127),
            ('class-a','agent/pc-a','task.applied','200',1,128),
            ('class-b','agent/pc-b','task.applied','300',1,129);",
        )
        .unwrap();
    }
    for token in [ADMIN, OPERATOR, VIEWER] {
        let (status, value) = request(
            &app,
            "GET",
            &get("class-a", "probe"),
            token,
            Value::Null,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            value,
            json!({"group":"class-a","module":"probe","items":[
            {"id":"pc-a","last_seen_at":null,"latest_task":{"id":104,"status":"failed"},
             "observation":{"task_id":100,"received_at":124,"source":"module_install","state":"installed","version":"1.0.0","sha256":sha}},
            {"id":"pc-c","last_seen_at":99,"latest_task":null,"observation":null}]})
        );
        assert!(!value.to_string().contains(&"cd".repeat(64)));
    }
    for (token, group) in [(VIEWER, "class-b"), (DEVICE_A, "class-a")] {
        assert_eq!(
            request(&app, "GET", &get(group, "probe"), token, Value::Null, None)
                .await
                .0,
            StatusCode::FORBIDDEN
        );
    }
    assert_eq!(
        send(
            router(app.clone()),
            "GET",
            &get("class-a", "probe"),
            ADMIN,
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
            &get("missing", "probe"),
            ADMIN,
            Value::Null,
            None
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        request(
            &app,
            "GET",
            &get("empty", "probe"),
            ADMIN,
            Value::Null,
            None
        )
        .await,
        (
            StatusCode::OK,
            json!({"group":"empty","module":"probe","items":[]})
        )
    );
    for path in [
        get("class-a", "os-release"),
        get("class-a", "bad%2Fid"),
        format!("{}&other=x", get("class-a", "probe")),
        format!("{}&id=other", get("class-a", "probe")),
    ] {
        assert_eq!(
            request(&app, "GET", &path, ADMIN, Value::Null, None)
                .await
                .0,
            StatusCode::BAD_REQUEST,
            "{path}"
        );
    }
    {
        let db = app.db().unwrap();
        db.execute("UPDATE tasks SET detail='{}' WHERE id=100", [])
            .unwrap();
    }
    let (_, value) = request(
        &app,
        "GET",
        &get("class-a", "probe"),
        ADMIN,
        Value::Null,
        None,
    )
    .await;
    assert_eq!(value["items"][0]["observation"]["state"], "invalid_report");
    assert_eq!(value["items"][0]["observation"]["sha256"], Value::Null);
    let db = app.db().unwrap();
    assert_eq!(
        db.query_row("SELECT count(*) FROM tasks", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        7
    );
}
