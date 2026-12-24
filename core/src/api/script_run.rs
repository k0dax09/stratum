//! Separate automation API using the existing transactional task queue.
use super::*;
use crate::script_release::ScriptInput;
pub(super) const UNAVAILABLE: ApiError = ApiError(
    StatusCode::SERVICE_UNAVAILABLE,
    "script catalog not configured",
);
pub(super) async fn list(actor: Actor, State(app): State<App>) -> Result<Json<Value>, ApiError> {
    actor.admin()?;
    let catalog = app.0.scripts.as_ref().ok_or(UNAVAILABLE)?;
    Ok(Json(json!({"items":catalog.list()})))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RunInput {
    id: String,
    version: String,
    sha256: String,
    group: String,
    expected_devices: Vec<String>,
    input: ScriptInput,
}
pub(super) async fn run(
    actor: Actor,
    State(app): State<App>,
    headers: HeaderMap,
    Json(input): Json<RunInput>,
) -> Result<(StatusCode, Json<storage::DispatchResult>), ApiError> {
    actor.admin()?;
    let selected = app
        .0
        .scripts
        .as_ref()
        .ok_or(UNAVAILABLE)?
        .get(&input.id, &input.version)
        .ok_or_else(ApiError::missing)?;
    if selected.script.sha256 != input.sha256 {
        return Err(ApiError::conflict("script digest changed; refresh catalog"));
    }
    let script = selected.clone();
    dispatch_checked(
        actor,
        State(app),
        headers,
        Json(storage::DispatchInput {
            group: input.group,
            action: Action::ScriptRun {
                script,
                input: input.input,
            },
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
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let (device, group, credential) = actor.agent()?;
    if task_id <= 0 || attempt.attempt <= 0 {
        return Err(ApiError::bad("invalid script assignment"));
    }
    app.0.scripts.as_ref().ok_or(UNAVAILABLE)?;
    let action = artifact_transfer::read_assigned_action(
        &app,
        device,
        group,
        credential.as_ref(),
        task_id,
        attempt.attempt,
    )
    .await?;
    let Action::ScriptRun { script, .. } = &action else {
        return Err(ApiError::missing());
    };
    let script = script.clone();
    let slot = artifact_transfer::reserve(&app, &headers).await?;
    let bounded = slot.is_some();
    if bounded {
        artifact_transfer::ensure_assigned_action(
            &app,
            device,
            group,
            credential.as_ref(),
            task_id,
            attempt.attempt,
            &action,
        )
        .await?;
    }
    let read_app = app.clone();
    let bytes = artifact_transfer::read_verified(slot, move || {
        read_app
            .0
            .scripts
            .as_ref()
            .ok_or(UNAVAILABLE)?
            .artifact(&script)
            .map_err(ApiError::internal)
    })
    .await?;
    if bounded {
        artifact_transfer::ensure_assigned_action(
            &app,
            device,
            group,
            credential.as_ref(),
            task_id,
            attempt.attempt,
            &action,
        )
        .await?;
    }
    Ok((
        [
            (header::CONTENT_TYPE, "application/octet-stream"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        bytes,
    )
        .into_response())
}
