//! Shared module installation API; uses the ordinary transactional task queue.
use super::*;

pub(super) const UNAVAILABLE: ApiError = ApiError(
    StatusCode::SERVICE_UNAVAILABLE,
    "module catalog not configured",
);

pub(super) async fn list(actor: Actor, State(app): State<App>) -> Result<Json<Value>, ApiError> {
    actor.admin()?;
    let catalog = app.module_catalog()?;
    Ok(Json(json!({"items":catalog.list()})))
}

pub(super) async fn revoked(actor: Actor, State(app): State<App>) -> Result<Json<Value>, ApiError> {
    actor.admin()?;
    Ok(Json(json!({"items": app.module_catalog()?.revoked()})))
}

pub(super) async fn trust_history(
    actor: Actor,
    State(app): State<App>,
) -> Result<Json<Value>, ApiError> {
    actor.admin()?;
    let history = app.0.module_policy_history.as_ref().ok_or(ApiError(
        StatusCode::SERVICE_UNAVAILABLE,
        "module policy file history unavailable",
    ))?;
    Ok(Json(json!(history)))
}

pub(super) async fn admissions(
    actor: Actor,
    State(app): State<App>,
) -> Result<Json<Value>, ApiError> {
    actor.admin()?;
    Ok(Json(json!({"items": app.module_catalog()?.admissions()})))
}

fn pinned_release(
    app: &App,
    id: &str,
    version: &str,
    sha256: &str,
) -> Result<crate::module_bundle::SignedRelease, ApiError> {
    let catalog = app.module_catalog()?;
    let selected = catalog.get(id, version).ok_or_else(ApiError::missing)?;
    if selected.release.sha256 != sha256 {
        return Err(ApiError::conflict(
            "module release digest changed; refresh catalog",
        ));
    }
    Ok(selected.clone())
}

pub(super) const MAX_IMPORT_BODY: usize = 12 * 1024 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ImportInput {
    signed_release: crate::module_bundle::SignedRelease,
    artifact_base64: String,
}

pub(super) async fn import(
    actor: Actor,
    State(app): State<App>,
    Json(input): Json<ImportInput>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    actor.admin()?;
    if !app.0.module_import_enabled {
        return Err(ApiError(
            StatusCode::SERVICE_UNAVAILABLE,
            "online catalog import not enabled",
        ));
    }

    // Signature verification, catalog rescans, fsync and atomic publication
    // can block on disk. Do not hold a reader lock or a Tokio worker.
    let receipt = tokio::task::spawn_blocking(move || import_release(&app, input))
        .await
        .map_err(ApiError::internal)??;
    let status = if receipt.status == "imported" {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    Ok((status, Json(json!(receipt))))
}

fn import_release(
    app: &App,
    input: ImportInput,
) -> Result<crate::modules::admission::Admission, ApiError> {
    use base64::Engine;
    use std::sync::TryLockError;
    let state = app.module_state()?;
    let _import = match state.import.try_lock() {
        Ok(guard) => guard,
        Err(TryLockError::WouldBlock) => {
            return Err(ApiError::conflict("another catalog import is active"))
        }
        Err(TryLockError::Poisoned(_)) => {
            return Err(ApiError::internal("module catalog import lock"))
        }
    };
    let limit = crate::module_bundle::MAX_ARTIFACT.div_ceil(3) * 4;
    if input.artifact_base64.len() > limit {
        return Err(ApiError::bad("artifact too large"));
    }
    let artifact = base64::engine::general_purpose::STANDARD
        .decode(input.artifact_base64)
        .map_err(|_| ApiError::bad("invalid artifact encoding"))?;
    if artifact.len() > crate::module_bundle::MAX_ARTIFACT {
        return Err(ApiError::bad("artifact too large"));
    }
    let catalog = app.module_catalog()?;
    let root = catalog.root().to_path_buf();
    let trust = catalog.trust_store();
    let mut receipt = crate::modules::admission::admit_signed(
        &root,
        trust.clone(),
        input.signed_release,
        artifact,
        true,
        crate::module_catalog::AdmissionSource::HttpsAdmin,
    )
    .map_err(|e| {
        if e.contains("already registered")
            || e.contains("another catalog import")
            || e.contains("destination appeared")
        {
            ApiError::conflict(e)
        } else {
            ApiError::bad(e)
        }
    })?;
    // Reopen and verify every catalog entry before publishing the new view.
    // The old verified catalog remains usable if the refresh fails.
    let refreshed = crate::module_catalog::Catalog::open_with_trust(&root, trust)
        .map_err(ApiError::internal)?;
    *state
        .current
        .write()
        .map_err(|_| ApiError::internal("module catalog snapshot lock"))? = Arc::new(refreshed);
    receipt.restart_required = false;
    eprintln!(
        "module catalog import: {} {} {} by {}",
        receipt.status, receipt.id, receipt.version, receipt.publisher
    );
    Ok(receipt)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct InstallInput {
    id: String,
    version: String,
    sha256: String,
    group: String,
    expected_devices: Vec<String>,
}
pub(super) async fn install(
    actor: Actor,
    State(app): State<App>,
    headers: HeaderMap,
    Json(input): Json<InstallInput>,
) -> Result<(StatusCode, Json<storage::DispatchResult>), ApiError> {
    actor.admin()?;
    let release = pinned_release(&app, &input.id, &input.version, &input.sha256)?;
    dispatch(
        actor,
        State(app),
        headers,
        Json(storage::DispatchInput {
            group: input.group,
            action: Action::ModuleInstall { release },
            expected_devices: Some(input.expected_devices),
        }),
    )
    .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Attempt {
    attempt: i64,
}

pub(super) async fn artifact(
    actor: Actor,
    State(app): State<App>,
    Path(task_id): Path<i64>,
    Query(attempt): Query<Attempt>,
) -> Result<Response, ApiError> {
    let (device, group, credential) = actor.agent()?;
    if task_id <= 0 || attempt.attempt <= 0 {
        return Err(ApiError::bad("invalid module assignment"));
    }
    let action = read_assigned_action(
        &app,
        device,
        group,
        credential.as_ref(),
        task_id,
        attempt.attempt,
    )
    .await?;
    let release = match action {
        Action::ModuleInstall { release } | Action::ModuleReplace { release, .. } => release,
        _ => return Err(ApiError::missing()),
    };
    let bytes = app
        .module_catalog()?
        .artifact(&release)
        .map_err(ApiError::internal)?;
    Ok((
        [
            (header::CONTENT_TYPE, "application/octet-stream"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        bytes,
    )
        .into_response())
}

pub(super) async fn read_assigned_action(
    app: &App,
    device: &str,
    group: &str,
    credential: &[u8],
    task: i64,
    attempt: i64,
) -> Result<Action, ApiError> {
    #[cfg(feature = "postgres-storage")]
    if let Some(db) = app.pg().await? {
        let row=db.query_opt("SELECT b.action FROM tasks t JOIN batches b ON b.id=t.batch_id WHERE t.id=$1 AND t.device_id=$2 AND b.group_id=$3 AND t.status='leased' AND t.attempt=$4 AND t.lease_until>floor(extract(epoch FROM clock_timestamp()))::bigint AND EXISTS(SELECT 1 FROM identities i WHERE i.digest=$5 AND i.role='agent' AND i.id=$2 AND i.group_id=$3 AND NOT EXISTS(SELECT 1 FROM revoked_agent_keys r WHERE r.digest=i.digest))",&[&task,&device,&group,&attempt,&credential]).await.map_err(ApiError::internal)?.ok_or_else(ApiError::missing)?;
        return decode_action(&row.try_get::<_, String>(0).map_err(ApiError::internal)?);
    }
    let db = app.db()?;
    let payload:String=db.query_row("SELECT b.action FROM tasks t JOIN batches b ON b.id=t.batch_id WHERE t.id=?1 AND t.device_id=?2 AND b.group_id=?3 AND t.status='leased' AND t.attempt=?4 AND t.lease_until>unixepoch() AND EXISTS(SELECT 1 FROM identities i WHERE i.digest=?5 AND i.role='agent' AND i.id=?2 AND i.group_id=?3 AND NOT EXISTS(SELECT 1 FROM revoked_agent_keys r WHERE r.digest=i.digest))",params![task,device,group,attempt,credential],|r|r.get(0)).optional()?.ok_or_else(ApiError::missing)?;
    decode_action(&payload)
}
fn decode_action(payload: &str) -> Result<Action, ApiError> {
    serde_json::from_str::<Action>(payload).map_err(ApiError::internal)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ReplaceInput {
    id: String,
    version: String,
    sha256: String,
    group: String,
    expected_devices: Vec<String>,
    previous: crate::module_bundle::ReleasePin,
    restore: bool,
}
pub(super) async fn replace(
    actor: Actor,
    State(app): State<App>,
    headers: HeaderMap,
    Json(input): Json<ReplaceInput>,
) -> Result<(StatusCode, Json<storage::DispatchResult>), ApiError> {
    actor.admin()?;
    let release = pinned_release(&app, &input.id, &input.version, &input.sha256)?;
    dispatch(
        actor,
        State(app),
        headers,
        Json(storage::DispatchInput {
            group: input.group,
            action: Action::ModuleReplace {
                release,
                previous: input.previous,
                restore: input.restore,
            },
            expected_devices: Some(input.expected_devices),
        }),
    )
    .await
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RemoveInput {
    id: String,
    previous: crate::module_bundle::ReleasePin,
    group: String,
    expected_devices: Vec<String>,
}
pub(super) async fn remove(
    actor: Actor,
    State(app): State<App>,
    headers: HeaderMap,
    Json(input): Json<RemoveInput>,
) -> Result<(StatusCode, Json<storage::DispatchResult>), ApiError> {
    actor.admin()?;
    dispatch(
        actor,
        State(app),
        headers,
        Json(storage::DispatchInput {
            group: input.group,
            action: Action::ModuleRemove {
                id: input.id,
                previous: input.previous,
            },
            expected_devices: Some(input.expected_devices),
        }),
    )
    .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct StatusInput {
    id: String,
    group: String,
    expected_devices: Vec<String>,
}
pub(super) async fn status(
    actor: Actor,
    State(app): State<App>,
    headers: HeaderMap,
    Json(input): Json<StatusInput>,
) -> Result<(StatusCode, Json<storage::DispatchResult>), ApiError> {
    actor.admin()?;
    dispatch(
        actor,
        State(app),
        headers,
        Json(storage::DispatchInput {
            group: input.group,
            action: Action::ModuleStatus { id: input.id },
            expected_devices: Some(input.expected_devices),
        }),
    )
    .await
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct InvokeInput {
    id: String,
    version: String,
    sha256: String,
    group: String,
    expected_devices: Vec<String>,
    input: crate::module_bundle::InvokeInput,
}
pub(super) async fn invoke(
    actor: Actor,
    State(app): State<App>,
    headers: HeaderMap,
    Json(input): Json<InvokeInput>,
) -> Result<(StatusCode, Json<storage::DispatchResult>), ApiError> {
    actor.admin()?;
    let release = pinned_release(&app, &input.id, &input.version, &input.sha256)?;
    dispatch(
        actor,
        State(app),
        headers,
        Json(storage::DispatchInput {
            group: input.group,
            action: Action::ModuleInvoke {
                release,
                input: input.input,
            },
            expected_devices: Some(input.expected_devices),
        }),
    )
    .await
}
