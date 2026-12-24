//! Managed module lifecycle requests and artifact delivery.
use super::artifact_transfer::{ensure_assigned_action, read_assigned_action};
use super::*;

pub(super) const UNAVAILABLE: ApiError = ApiError(
    StatusCode::SERVICE_UNAVAILABLE,
    "module catalog not configured",
);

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
    dispatch_checked(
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

#[derive(serde::Serialize)]
pub(super) struct InstallPreview {
    group: String,
    expected_devices: Vec<String>,
    release: crate::module_bundle::Release,
    status: &'static str,
    required_local_grant: &'static str,
    local_grants: &'static str,
    claim_capabilities: &'static str,
}

pub(super) async fn preview_install(
    actor: Actor,
    State(app): State<App>,
    Json(input): Json<InstallInput>,
) -> Result<Json<InstallPreview>, ApiError> {
    actor.admin()?;
    let release = pinned_release(&app, &input.id, &input.version, &input.sha256)?;
    let mut request = storage::DispatchRequest::new(storage::DispatchInput {
        group: input.group,
        action: Action::ModuleInstall {
            release: release.clone(),
        },
        expected_devices: Some(input.expected_devices),
    })?;
    // Exact same trusted artifact and current inventory rules as dispatch,
    // but no writer gate, idempotency reservation, batch, task or audit row.
    super::task_routes::verify_install(&app, &release, request.input.expected_devices.as_deref())
        .await?;
    request.artifact_retry_required = app.0.artifact_limiter.is_some();
    #[cfg(feature = "postgres-storage")]
    if let Some(mut db) = app.pg().await? {
        storage::postgres::preview_install(&mut db, &request).await?;
    } else {
        storage::sqlite_tasks::preview_install(&mut *app.db()?, &request)?;
    }
    #[cfg(not(feature = "postgres-storage"))]
    storage::sqlite_tasks::preview_install(&mut *app.db()?, &request)?;
    Ok(Json(InstallPreview {
        group: request.input.group,
        expected_devices: request
            .input
            .expected_devices
            .ok_or_else(|| ApiError::bad("missing roster"))?,
        release: release.release,
        status: "checked_at_snapshot",
        required_local_grant: "module.install",
        local_grants: "not_checked",
        claim_capabilities: "not_checked",
    }))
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
    let release = match &action {
        Action::ModuleInstall { release } | Action::ModuleReplace { release, .. } => {
            release.clone()
        }
        _ => return Err(ApiError::missing()),
    };
    let slot = artifact_transfer::reserve(&app, &headers).await?;
    let bounded = slot.is_some();
    if bounded {
        ensure_assigned_action(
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
    let catalog = app.module_catalog()?;
    let bytes = artifact_transfer::read_verified(slot, move || {
        catalog.artifact(&release).map_err(ApiError::internal)
    })
    .await?;
    if bounded {
        ensure_assigned_action(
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
    dispatch_checked(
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
    dispatch_checked(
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
    dispatch_checked(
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
    dispatch_checked(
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
