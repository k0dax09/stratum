use super::*;

#[tokio::test]
async fn server_owned_test_stage_stop_fences_claims_and_persists_receipt() {
    exercise_server_owned_stage(false, false).await;
}
#[tokio::test]
async fn recovery_challenge_binds_exact_uncertain_task_and_is_replay_safe() {
    exercise_server_owned_stage(true, false).await;
}
#[tokio::test]
async fn experimental_health_storage_preserves_recovery_proof_replay_and_fence() {
    exercise_server_owned_stage(true, true).await;
}
async fn exercise_server_owned_stage(challenge: bool, health: bool) {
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
        .execute_batch(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/deploy/rollout-schema-sqlite.sql"
        )))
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
        .execute_batch(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/deploy/rollout-stage-schema-sqlite.sql"
        )))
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
        if health {
            app.db()
                .unwrap()
                .execute_batch(include_str!(concat!(
                    env!("CARGO_MANIFEST_DIR"),
                    "/deploy/recovery-health-schema-sqlite.sql"
                )))
                .unwrap();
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
        if health {
            assert_eq!(
                request(
                    &app,
                    "POST",
                    "/v1/rollouts/stage-1/recovery/health-challenges",
                    ADMIN,
                    json!({"task_id":second["task_id"]}),
                    None
                )
                .await
                .0,
                StatusCode::CONFLICT
            );
        }

        // The stock recovery client already requires pinned HTTPS. Raw
        // developer HTTP must not bypass that boundary or consume the proof.
        assert_eq!(
            send(
                router(app.clone()),
                "POST",
                proof_url,
                DEVICE_A,
                good.clone(),
                None
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            app.db()
                .unwrap()
                .query_row("SELECT count(*) FROM recovery_proofs", [], |row| row
                    .get::<_, i64>(0))
                .unwrap(),
            0
        );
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

        let health_url = "/v1/rollouts/stage-1/recovery/health-challenges";
        let health_body = json!({"task_id": second["task_id"]});
        if health {
            for token in [VIEWER, OPERATOR, DEVICE_A] {
                assert_eq!(
                    request(&app, "POST", health_url, token, health_body.clone(), None)
                        .await
                        .0,
                    StatusCode::FORBIDDEN
                );
            }
            let (code, fresh) =
                request(&app, "POST", health_url, ADMIN, health_body.clone(), None).await;
            assert_eq!(code, StatusCode::CREATED);
            assert_eq!(fresh["recovery_nonce"], second["nonce"]);
            assert_eq!(fresh["restored_uuid"], view["restored_uuid"]);
            assert_eq!(fresh["task_id"], second["task_id"]);
            assert_eq!(fresh["attempt"], second["attempt"]);
            assert_ne!(fresh["nonce"], second["nonce"]);
            assert_eq!(
                fresh["expires_at"].as_i64().unwrap() - fresh["issued_at"].as_i64().unwrap(),
                120
            );
            assert!(fresh.get("credential").is_none());
            assert_eq!(
                request(&app, "POST", health_url, ADMIN, health_body.clone(), None).await,
                (StatusCode::OK, fresh.clone())
            );
            let health_proof_url = "/v1/agent/recovery-health-proofs";
            // Two live challenges are deliberately ambiguous, not "last wins".
            app.db().unwrap().execute(
                "INSERT INTO recovery_health_challenges SELECT ?1,recovery_nonce,prior_accepted_at,payload,issued_at,expires_at FROM recovery_health_challenges WHERE nonce=?2",
                params!["77".repeat(32),fresh["nonce"].as_str().unwrap()]
            ).unwrap();
            assert_eq!(
                request(&app, "POST", health_url, ADMIN, health_body.clone(), None)
                    .await
                    .0,
                StatusCode::CONFLICT
            );
            app.db()
                .unwrap()
                .execute(
                    "DELETE FROM recovery_health_challenges WHERE nonce=?1",
                    ["77".repeat(32)],
                )
                .unwrap();
            // Expired challenge may be renewed, but never used for a receipt.
            app.db()
                .unwrap()
                .execute(
                    "UPDATE recovery_health_challenges SET expires_at=issued_at+1 WHERE nonce=?1",
                    [fresh["nonce"].as_str().unwrap()],
                )
                .unwrap();
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            let (status, renewed) =
                request(&app, "POST", health_url, ADMIN, health_body.clone(), None).await;
            assert_eq!(status, StatusCode::CREATED);
            assert_ne!(renewed["nonce"], fresh["nonce"]);
            let stale_nonce = fresh["nonce"].clone();
            let fresh = renewed;

            let challenge: crate::recovery::health::HealthChallenge =
                serde_json::from_value(fresh).unwrap();
            let original: crate::recovery_proof::Proof =
                serde_json::from_value(good.clone()).unwrap();
            let mut observation = original.observation;
            observation.boot_id = "66".repeat(16);
            let sign = |seed: u8, obs: &crate::recovery_proof::Observation| {
                let key =
                    ring::signature::Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap();
                let signature = key
                    .sign(&crate::recovery::health::signing_bytes(&challenge, obs))
                    .as_ref()
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>();
                json!({"challenge":challenge,"observation":obs,"signature":signature})
            };
            let signed = sign(7, &observation);
            let mut stale = signed.clone();
            stale["challenge"]["nonce"] = stale_nonce;
            assert_eq!(
                request(&app, "POST", health_proof_url, DEVICE_A, stale, None)
                    .await
                    .0,
                StatusCode::CONFLICT
            );

            assert_eq!(
                send(
                    router(app.clone()),
                    "POST",
                    health_proof_url,
                    DEVICE_A,
                    signed.clone(),
                    None
                )
                .await
                .0,
                StatusCode::FORBIDDEN
            );
            let mut altered = signed.clone();
            altered["challenge"]["attempt"] = json!(999);
            assert_eq!(
                request(&app, "POST", health_proof_url, DEVICE_A, altered, None)
                    .await
                    .0,
                StatusCode::BAD_REQUEST
            );
            let mut altered = signed.clone();
            altered["challenge"]["restored_uuid"] = json!("ff".repeat(16));
            assert_eq!(
                request(&app, "POST", health_proof_url, DEVICE_A, altered, None)
                    .await
                    .0,
                StatusCode::BAD_REQUEST
            );
            // Adding a second active identity is ambiguous, even for a valid token.
            let other = vec![171u8; 32];
            app.db().unwrap().execute("INSERT INTO identities(digest,id,role,group_id) VALUES(?1,'pc-a','agent','class-a')",[&other]).unwrap();
            assert_eq!(
                request(&app, "POST", health_url, ADMIN, health_body.clone(), None)
                    .await
                    .0,
                StatusCode::CONFLICT
            );
            assert_eq!(
                request(
                    &app,
                    "POST",
                    health_proof_url,
                    DEVICE_A,
                    signed.clone(),
                    None
                )
                .await
                .0,
                StatusCode::CONFLICT
            );
            app.db()
                .unwrap()
                .execute("DELETE FROM identities WHERE digest=?1", [&other])
                .unwrap();
            // Re-enrolment cannot transfer a still-live challenge to a new credential.
            let replacement_token = "ab".repeat(32);
            let replacement = crate::api::auth::fingerprint(&replacement_token);
            let previous = crate::api::auth::fingerprint(DEVICE_A);
            app.db().unwrap().execute("INSERT INTO identities(digest,id,role,group_id) VALUES(?1,'pc-a','agent','class-a')",[replacement.as_ref()]).unwrap();
            app.db()
                .unwrap()
                .execute(
                    "INSERT INTO revoked_agent_keys(digest) VALUES(?1)",
                    [previous.as_ref()],
                )
                .unwrap();
            assert_eq!(
                request(
                    &app,
                    "POST",
                    health_proof_url,
                    DEVICE_A,
                    signed.clone(),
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
                    health_proof_url,
                    &replacement_token,
                    signed.clone(),
                    None
                )
                .await
                .0,
                StatusCode::CONFLICT
            );
            assert_eq!(
                request(&app, "POST", health_url, ADMIN, health_body.clone(), None)
                    .await
                    .0,
                StatusCode::CONFLICT
            );
            app.db()
                .unwrap()
                .execute(
                    "DELETE FROM revoked_agent_keys WHERE digest=?1",
                    [previous.as_ref()],
                )
                .unwrap();
            app.db()
                .unwrap()
                .execute(
                    "DELETE FROM identities WHERE digest=?1",
                    [replacement.as_ref()],
                )
                .unwrap();
            // Even valid proof does not survive a failed audit insert.
            app.db().unwrap().execute_batch("CREATE TRIGGER deny_health_audit BEFORE INSERT ON events WHEN NEW.event='recovery.health_proof_verified' BEGIN SELECT RAISE(ABORT,'fixture'); END;").unwrap();
            assert_eq!(
                request(
                    &app,
                    "POST",
                    health_proof_url,
                    DEVICE_A,
                    signed.clone(),
                    None
                )
                .await
                .0,
                StatusCode::INTERNAL_SERVER_ERROR
            );
            assert_eq!(
                app.db()
                    .unwrap()
                    .query_row("SELECT count(*) FROM recovery_health_proofs", [], |r| r
                        .get::<_, i64>(0))
                    .unwrap(),
                0
            );
            app.db()
                .unwrap()
                .execute_batch("DROP TRIGGER deny_health_audit")
                .unwrap();

            assert_eq!(
                request(&app, "POST", health_proof_url, ADMIN, signed.clone(), None)
                    .await
                    .0,
                StatusCode::FORBIDDEN
            );
            assert_eq!(
                request(
                    &app,
                    "POST",
                    health_proof_url,
                    DEVICE_B,
                    signed.clone(),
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
                    health_proof_url,
                    DEVICE_A,
                    sign(8, &observation),
                    None
                )
                .await
                .0,
                StatusCode::BAD_REQUEST
            );
            let mut wrong = observation.clone();
            wrong.version = "2.0-alt1".into();
            assert_eq!(
                request(
                    &app,
                    "POST",
                    health_proof_url,
                    DEVICE_A,
                    sign(7, &wrong),
                    None
                )
                .await
                .0,
                StatusCode::BAD_REQUEST
            );
            let (code, receipt) = request(
                &app,
                "POST",
                health_proof_url,
                DEVICE_A,
                signed.clone(),
                None,
            )
            .await;
            assert_eq!(code, StatusCode::CREATED);
            assert_eq!(receipt["nonce"], challenge.nonce);
            assert_eq!(receipt["fence_cleared"], false);
            assert_eq!(
                request(&app, "POST", health_proof_url, DEVICE_A, signed, None)
                    .await
                    .0,
                StatusCode::CONFLICT
            );
            assert_eq!(
                request(&app, "POST", health_url, ADMIN, health_body.clone(), None)
                    .await
                    .0,
                StatusCode::CONFLICT
            );
        } else {
            assert_eq!(
                request(&app, "POST", health_url, ADMIN, health_body.clone(), None)
                    .await
                    .0,
                StatusCode::SERVICE_UNAVAILABLE
            );
        }
        app.db()
            .unwrap()
            .execute(
                "UPDATE recovery_proofs SET proof='{}' WHERE nonce=?1",
                [second["nonce"].as_str().unwrap()],
            )
            .unwrap();
        if health {
            assert_eq!(
                request(&app, "POST", health_url, ADMIN, health_body, None)
                    .await
                    .0,
                StatusCode::INTERNAL_SERVER_ERROR
            );
        }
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
