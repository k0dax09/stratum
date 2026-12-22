//! Shared module installation API; uses the ordinary transactional task queue.
use super::*;
use crate::module_bundle::SignedRelease;

pub(super) const UNAVAILABLE: ApiError = ApiError(
    StatusCode::SERVICE_UNAVAILABLE,
    "module catalog not configured",
);

pub(super) fn compatible(detail: Option<&str>) -> bool {
    detail
        .and_then(|s| serde_json::from_str::<Value>(s).ok())
        .is_some_and(|v| {
            v.get("architecture").and_then(Value::as_str) == Some("x86_64")
                && v.get("module_install_protocol").and_then(Value::as_u64) == Some(1)
        })
}

pub(super) async fn list(actor: Actor, State(app): State<App>) -> Result<Json<Value>, ApiError> {
    actor.admin()?;
    let catalog = app.0.modules.as_ref().ok_or(UNAVAILABLE)?;
    Ok(Json(json!({"items":catalog.list()})))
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
    let catalog = app.0.modules.as_ref().ok_or(UNAVAILABLE)?;
    let selected = catalog
        .get(&input.id, &input.version)
        .ok_or_else(ApiError::missing)?;
    if selected.release.sha256 != input.sha256 {
        return Err(ApiError::conflict(
            "module release digest changed; refresh catalog",
        ));
    }
    let release = selected.clone();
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
    let catalog = app.0.modules.as_ref().ok_or(UNAVAILABLE)?;
    let release = read_assigned_release(
        &app,
        device,
        group,
        credential.as_ref(),
        task_id,
        attempt.attempt,
    )
    .await?;
    let bytes = catalog.artifact(&release).map_err(ApiError::internal)?;
    Ok((
        [
            (header::CONTENT_TYPE, "application/octet-stream"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        bytes,
    )
        .into_response())
}

async fn read_assigned_release(
    app: &App,
    device: &str,
    group: &str,
    credential: &[u8],
    task: i64,
    attempt: i64,
) -> Result<SignedRelease, ApiError> {
    #[cfg(feature = "postgres-storage")]
    if let Some(db) = app.pg().await? {
        let row=db.query_opt("SELECT b.action FROM tasks t JOIN batches b ON b.id=t.batch_id WHERE t.id=$1 AND t.device_id=$2 AND b.group_id=$3 AND t.status='leased' AND t.attempt=$4 AND t.lease_until>floor(extract(epoch FROM clock_timestamp()))::bigint AND EXISTS(SELECT 1 FROM identities i WHERE i.digest=$5 AND i.role='agent' AND i.id=$2 AND i.group_id=$3 AND NOT EXISTS(SELECT 1 FROM revoked_agent_keys r WHERE r.digest=i.digest))",&[&task,&device,&group,&attempt,&credential]).await.map_err(ApiError::internal)?.ok_or_else(ApiError::missing)?;
        return decode_action(&row.try_get::<_, String>(0).map_err(ApiError::internal)?);
    }
    let db = app.db()?;
    let payload:String=db.query_row("SELECT b.action FROM tasks t JOIN batches b ON b.id=t.batch_id WHERE t.id=?1 AND t.device_id=?2 AND b.group_id=?3 AND t.status='leased' AND t.attempt=?4 AND t.lease_until>unixepoch() AND EXISTS(SELECT 1 FROM identities i WHERE i.digest=?5 AND i.role='agent' AND i.id=?2 AND i.group_id=?3 AND NOT EXISTS(SELECT 1 FROM revoked_agent_keys r WHERE r.digest=i.digest))",params![task,device,group,attempt,credential],|r|r.get(0)).optional()?.ok_or_else(ApiError::missing)?;
    decode_action(&payload)
}
fn decode_action(payload: &str) -> Result<SignedRelease, ApiError> {
    match serde_json::from_str::<Action>(payload).map_err(ApiError::internal)? {
        Action::ModuleInstall { release } => Ok(release),
        _ => Err(ApiError::missing()),
    }
}
