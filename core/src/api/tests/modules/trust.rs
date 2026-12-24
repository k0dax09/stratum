use super::*;

#[tokio::test]
async fn module_policy_history_is_global_admin_only_and_explicitly_unavailable_without_file() {
    let mut app = App::open(":memory:", ADMIN).unwrap();
    fixture(&app).await;
    assert_eq!(
        request(
            &app,
            "GET",
            "/v1/modules/trust-history",
            ADMIN,
            Value::Null,
            None
        )
        .await
        .0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(
        request(
            &app,
            "GET",
            "/v1/modules/trust-history",
            OPERATOR,
            Value::Null,
            None
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    use crate::publisher_trust::policy_document::PolicyDocument;
    let plain = json!({"publishers":[{"id":"lab","public_key":"1a".repeat(32),"ids":["probe"]}]});
    let document = PolicyDocument::parse(&serde_json::to_vec(&plain).unwrap()).unwrap();
    let mut candidate = plain;
    candidate["revoked_module_ids"] = json!(["probe"]);
    let candidate = PolicyDocument::parse(&serde_json::to_vec(&candidate).unwrap()).unwrap();
    let managed = document
        .updated(&candidate, "approved test revoke", 123)
        .unwrap();
    let inner = Arc::get_mut(&mut app.0).unwrap();
    inner.module_policy_history = Some(crate::modules::trust_apply::PolicyHistory::from_document(
        &managed,
    ));
    let (status, history) = request(
        &app,
        "GET",
        "/v1/modules/trust-history",
        ADMIN,
        Value::Null,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(history["revision"], 1);
    assert_eq!(history["items"][0]["reason"], "approved test revoke");
    assert_eq!(history["items"][0]["to_sha256"], candidate.policy_sha256());
    assert!(!history.to_string().contains(&"1a".repeat(32)));
}

#[tokio::test]
async fn policy_observation_is_scoped_and_reports_only_the_latest_receipted_inventory() {
    let mut app = App::open(":memory:", ADMIN).unwrap();
    fixture(&app).await;
    let policy = json!({"publishers":[{"id":"lab","public_key":"1a".repeat(32),"ids":["probe"]}]});
    let doc = crate::publisher_trust::policy_document::PolicyDocument::parse(
        &serde_json::to_vec(&policy).unwrap(),
    )
    .unwrap();
    let hash = doc.policy_sha256();
    let get = |group: &str| format!("/v1/modules/trust-status?group={group}");
    let (status, prior) = request(&app, "GET", &get("class-a"), OPERATOR, Value::Null, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(prior["server_policy_sha256"], Value::Null);
    assert_eq!(prior["items"][0]["status"], "not_reported");
    Arc::get_mut(&mut app.0).unwrap().module_policy_history = Some(
        crate::modules::trust_apply::PolicyHistory::from_document(&doc),
    );
    // A later successful receipt, not a higher task ID or failed task, is the observation.
    {
        let db = app.db().unwrap();
        db.execute_batch(
            "INSERT INTO batches(id,actor,request_key,group_id,action) VALUES
         (100,'admin','old','class-a','{\"type\":\"inventory\"}'),
         (101,'admin','new','class-a','{\"type\":\"inventory\"}'),
         (102,'admin','failed','class-a','{\"type\":\"inventory\"}');
         INSERT INTO tasks(id,batch_id,device_id,status,attempt,detail) VALUES
         (100,100,'pc-a','applied',1,'{}'),
         (101,101,'pc-a','applied',1,'{}'),
         (102,102,'pc-a','failed',1,'{}');
         INSERT INTO events(group_id,actor,event,object,attempt,at) VALUES
         ('class-a','agent/pc-a','task.applied','101',1,123),
         ('class-a','agent/pc-a','task.applied','100',1,124),
         ('class-a','agent/pc-a','task.failed','102',1,125);",
        )
        .unwrap();
        db.execute(
            "UPDATE tasks SET detail=?1 WHERE id=100",
            [
                json!({"module_trust":{"status":"file","policy_sha256":hash,"revision":0}})
                    .to_string(),
            ],
        )
        .unwrap();
        db.execute("UPDATE tasks SET detail=?1 WHERE id=101",[json!({"module_trust":{"status":"file","policy_sha256":"ff".repeat(32),"revision":9}}).to_string()]).unwrap();
    }
    let (status, value) = request(&app, "GET", &get("class-a"), VIEWER, Value::Null, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(value["server_policy_sha256"], hash);
    assert_eq!(value["items"].as_array().unwrap().len(), 1);
    assert_eq!(value["items"][0]["id"], "pc-a");
    assert_eq!(value["items"][0]["status"], "matches_server_policy");
    assert_eq!(value["items"][0]["inventory_received_at"], 124);
    assert_eq!(value["items"][0]["observed_revision"], 0);
    assert_eq!(
        request(&app, "GET", &get("class-b"), VIEWER, Value::Null, None)
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        request(&app, "GET", &get("class-a"), DEVICE_A, Value::Null, None)
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        request(&app, "GET", &get("missing"), ADMIN, Value::Null, None)
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    {
        let db = app.db().unwrap();
        db.execute(
            "UPDATE tasks SET detail=?1 WHERE id=100",
            [
                json!({"module_trust":{"status":"file","policy_sha256":"oops","revision":0}})
                    .to_string(),
            ],
        )
        .unwrap();
    }
    let (_, value) = request(&app, "GET", &get("class-a"), ADMIN, Value::Null, None).await;
    assert_eq!(value["items"][0]["status"], "invalid_report");
    assert_eq!(value["items"][0]["observed_policy_sha256"], Value::Null);
}
