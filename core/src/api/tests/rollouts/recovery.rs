use super::*;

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
        include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/deploy/rollout-schema-sqlite.sql"
        )),
        include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/deploy/rollout-stage-schema-sqlite.sql"
        )),
        include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/deploy/rollout-probe-schema-sqlite.sql"
        )),
        include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/deploy/recovery-schema-sqlite.sql"
        )),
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
        include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/deploy/rollout-schema-sqlite.sql"
        )),
        include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/deploy/rollout-stage-schema-sqlite.sql"
        )),
        include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/deploy/rollout-probe-schema-sqlite.sql"
        )),
        include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/deploy/recovery-schema-sqlite.sql"
        )),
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
    // Upgrade explicitly; v5 recovery registration remains available at v6.
    let upgrade = Connection::open(name).unwrap();
    upgrade
        .execute_batch(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/deploy/recovery-health-schema-sqlite.sql"
        )))
        .unwrap();
    drop(upgrade);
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
