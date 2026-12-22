//! Read-only comparison with the server's loaded policy. An inventory receipt
//! is an observation, not attestation or proof that a policy is still active.
use super::*;
use storage::PolicyObservationRow;

#[derive(Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
enum Observation {
    File {
        policy_sha256: String,
        revision: u64,
    },
    LegacySingleKey,
    NotConfigured,
    Unavailable,
}

fn classify(
    detail: Option<&str>,
    expected: Option<&str>,
) -> (&'static str, Option<String>, Option<u64>) {
    let Some(detail) = detail else {
        return ("not_reported", None, None);
    };
    let Ok(value) = serde_json::from_str::<Value>(detail) else {
        return ("invalid_report", None, None);
    };
    if !value.is_object() {
        return ("invalid_report", None, None);
    }
    let Some(observed) = value.get("module_trust") else {
        return ("not_reported", None, None);
    };
    match serde_json::from_value(observed.clone()) {
        Ok(Observation::File {
            policy_sha256,
            revision,
        }) if policy_sha256.len() == 64
            && policy_sha256
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            && policy_sha256.bytes().any(|b| b != b'0') =>
        {
            let status = match expected {
                Some(hash) if hash == policy_sha256 => "matches_server_policy",
                Some(_) => "different_policy",
                None => "server_policy_unavailable",
            };
            (status, Some(policy_sha256), Some(revision))
        }
        Ok(Observation::LegacySingleKey) => ("legacy_single_key", None, None),
        Ok(Observation::NotConfigured) => ("not_configured", None, None),
        Ok(Observation::Unavailable) => ("unavailable", None, None),
        _ => ("invalid_report", None, None),
    }
}

pub(super) async fn status(
    actor: Actor,
    State(app): State<App>,
    Query(scope): Query<GroupQuery>,
) -> Result<Json<Value>, ApiError> {
    actor.operator_group(&scope.group, false)?;
    if !valid_id(&scope.group) {
        return Err(ApiError::bad("invalid group identifier"));
    }
    let rows: Option<Vec<PolicyObservationRow>>;
    #[cfg(feature = "postgres-storage")]
    if let Some(db) = app.pg().await? {
        rows = storage::postgres::policy_observations(&db, &scope.group).await?;
    } else {
        rows = storage::policy_observations(&*app.db()?, &scope.group)?;
    }
    #[cfg(not(feature = "postgres-storage"))]
    {
        rows = storage::policy_observations(&*app.db()?, &scope.group)?;
    }
    let rows = rows.ok_or_else(ApiError::missing)?;
    let expected = app.0.module_policy_history.as_ref().map(|h| h.digest());
    let items:Vec<_>=rows.into_iter().map(|row|{
        let (state,hash,revision)=classify(row.detail.as_deref(),expected);
        json!({"id":row.id,"last_seen_at":row.last_seen_at,"inventory_received_at":row.received_at,
               "status":state,"observed_policy_sha256":hash,"observed_revision":revision})
    }).collect();
    Ok(Json(
        json!({"group":scope.group,"server_policy_sha256":expected,"items":items}),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_status_does_not_treat_missing_or_untrusted_observation_as_matching() {
        let hash = "ab".repeat(32);
        let file =
            json!({"module_trust":{"status":"file","policy_sha256":hash,"revision":0}}).to_string();
        assert_eq!(classify(Some(&file), None).0, "server_policy_unavailable");
        assert_eq!(
            classify(Some(&file), Some(&"ff".repeat(32))).0,
            "different_policy"
        );
        for state in ["legacy_single_key", "not_configured", "unavailable"] {
            let data = json!({"module_trust":{"status":state}}).to_string();
            assert_eq!(classify(Some(&data), Some(&hash)).0, state);
        }
        for detail in [
            "null",
            "[]",
            r#"{"module_trust":null}"#,
            r#"{"module_trust":{"status":"file","policy_sha256":"bad","revision":0}}"#,
        ] {
            assert_eq!(classify(Some(detail), Some(&hash)).0, "invalid_report");
        }
        assert_eq!(classify(Some("{}"), Some(&hash)).0, "not_reported");
    }
}
