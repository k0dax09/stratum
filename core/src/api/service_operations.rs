//! Explicit HTTPS-only lab transport for the independent one-shot repository.
//! Only explicit lab stock agent commands consume these assignments.
use super::*;
use storage::{service_operations as ops, TaskAgent};

pub(super) struct Experiment {
    issued_epoch: tokio::sync::Mutex<Option<String>>,
    signer: Option<super::service_lease_signer::Signer>,
}
impl Experiment {
    pub(super) fn new(signer: Option<super::service_lease_signer::Signer>) -> Self {
        Self {
            issued_epoch: tokio::sync::Mutex::new(None),
            signer,
        }
    }
}

const DISABLED: ApiError = ApiError(
    StatusCode::SERVICE_UNAVAILABLE,
    "service operation experiment disabled or epoch not activated",
);

fn experiment(app: &App) -> Result<&Experiment, ApiError> {
    app.0.service_operations.as_ref().ok_or(DISABLED)
}
async fn active(app: &App) -> Result<String, ApiError> {
    experiment(app)?
        .issued_epoch
        .lock()
        .await
        .clone()
        .ok_or(DISABLED)
}
// Pure runtime snapshot, never activate or settle a record for visibility.
pub(super) async fn observed_epoch(app: &App) -> Option<String> {
    match &app.0.service_operations {
        Some(experiment) => experiment.issued_epoch.lock().await.clone(),
        None => None,
    }
}
fn exact_epoch(expected: &str, supplied: &str) -> Result<(), ApiError> {
    if expected != supplied {
        return Err(ApiError::conflict("service operation epoch changed"));
    }
    Ok(())
}
fn valid_operation_id(id: &str) -> Result<(), ApiError> {
    if !ops::id_valid(id) {
        return Err(ApiError::bad("invalid service operation ID"));
    }
    Ok(())
}

// Each PG adapter and SQLite adapter holds the same transaction-level pin.
// SQLite's shared async state machine has no asynchronous IO; dispatch it on
// the blocking pool rather than hold rusqlite's non-Send guard in an HTTP future.
macro_rules! storage_call {
    ($app:expr, $function:ident $(,$arg:expr)*) => {{
        #[cfg(feature = "postgres-storage")]
        if let Some(mut db) = $app.pg().await? {
            return ops::pg::$function(&mut db $(,$arg)*).await;
        }
        let app = $app.clone();
        let runtime = tokio::runtime::Handle::current();
        tokio::task::spawn_blocking(move || {
            let mut db = app.db()?;
            runtime.block_on(ops::sqlite::$function(&mut db $(,$arg)*))
        })
        .await
        .map_err(ApiError::internal)?

    }};
}

// Serialize only explicit views; Record includes a private digest.
fn view(row: ops::Record) -> Value {
    let phase = row.phase();
    json!(ops::RecordView {
        id: row.id,
        epoch: row.epoch,
        device: row.device,
        group: row.group,
        command: row.command,
        created_at: row.created_at,
        phase,
        issue: row.issue,
        terminal: row.terminal
    })
}

pub(super) async fn activate(
    actor: Actor,
    State(app): State<App>,
    body: axum::body::Bytes,
) -> Result<Json<Value>, ApiError> {
    actor.admin()?;
    if !body.is_empty() {
        return Err(ApiError::bad("epoch activation takes no body"));
    }
    let mut state = experiment(&app)?.issued_epoch.lock().await;
    if let Some(epoch) = &*state {
        return Ok(Json(json!({"epoch":epoch})));
    }
    let mut bytes = [0u8; 16];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| ApiError::internal("service operation epoch generation failed"))?;
    let epoch: String = bytes.iter().map(|v| format!("{v:02x}")).collect();
    activate_storage(&app, epoch.clone()).await?;
    *state = Some(epoch.clone());
    Ok(Json(json!({"epoch":epoch})))
}
async fn activate_storage(app: &App, epoch: String) -> Result<(), ApiError> {
    storage_call!(app, activate_epoch, &epoch)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Admission {
    id: String,
    epoch: String,
    device: String,
    group: String,
    command: ops::Command,
}
pub(super) async fn admit(
    actor: Actor,
    State(app): State<App>,
    Json(input): Json<Admission>,
) -> Result<Json<Value>, ApiError> {
    actor.admin()?;
    let epoch = active(&app).await?;
    exact_epoch(&epoch, &input.epoch)?;
    let row = enqueue_storage(&app, epoch, input).await?;
    Ok(Json(view(row)))
}
async fn enqueue_storage(
    app: &App,
    epoch: String,
    input: Admission,
) -> Result<ops::Record, ApiError> {
    storage_call!(
        app,
        enqueue_operation_pinned,
        &epoch,
        &input.id,
        &input.device,
        &input.group,
        &input.command
    )
}

pub(super) async fn inspect(
    actor: Actor,
    State(app): State<App>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    actor.admin()?;
    valid_operation_id(&id)?;
    let epoch = active(&app).await?;
    let row = inspect_storage(&app, epoch, id).await?;
    Ok(Json(view(row)))
}
async fn inspect_storage(app: &App, epoch: String, id: String) -> Result<ops::Record, ApiError> {
    storage_call!(app, inspect_operation_pinned, &epoch, &id)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Claim {
    epoch: String,
    authorization_profile: Option<String>,
}
pub(super) async fn claim(
    actor: Actor,
    State(app): State<App>,
    Path(id): Path<String>,
    Json(input): Json<Claim>,
) -> Result<Response, ApiError> {
    actor.agent()?;
    valid_operation_id(&id)?;
    let epoch = active(&app).await?;
    exact_epoch(&epoch, &input.epoch)?;
    // Decide mode before touching the one-shot issue row; neither old stock
    // clients nor a mistakenly downgraded signed agent consume an assignment.
    let signed = experiment(&app)?.signer.is_some();
    if (signed && input.authorization_profile.as_deref() != Some("signed-v1"))
        || (!signed && input.authorization_profile.is_some())
    {
        return Err(ApiError::conflict(
            "service operation lease profile mismatch",
        ));
    }
    let assignment = claim_storage(&app, actor, epoch, id).await?;
    Ok(match assignment {
        Some(a) => {
            // Storage committed a single issue. Any signing failure is an
            // issued operation without an assignment; never undo or reissue.
            let mut wire = ops::AssignmentWire {
                id: a.id,
                epoch: a.epoch,
                device: a.device,
                group: a.group,
                command: a.command,
                issued_at: a.issue.issued_at,
                deadline: a.issue.deadline,
                authorization: None,
            };
            if let Some(signer) = &experiment(&app)?.signer {
                wire.authorization = Some(signer.sign(&wire).map_err(ApiError::internal)?);
            }
            Json(wire).into_response()
        }
        None => StatusCode::NO_CONTENT.into_response(),
    })
}
async fn claim_storage(
    app: &App,
    actor: Actor,
    epoch: String,
    id: String,
) -> Result<Option<ops::Assignment>, ApiError> {
    // Construct borrowed TaskAgent inside each backend call, retaining authenticated
    // identity only in the owned Actor across the blocking boundary.
    #[cfg(feature = "postgres-storage")]
    if let Some(mut db) = app.pg().await? {
        let (device, group, key) = actor.agent()?;
        let audit = actor.audit_id();
        return ops::pg::issue_operation_pinned(
            &mut db,
            &epoch,
            &id,
            &TaskAgent {
                device,
                group,
                credential: key.as_ref(),
                audit_actor: &audit,
            },
        )
        .await;
    }
    let app = app.clone();
    let runtime = tokio::runtime::Handle::current();
    tokio::task::spawn_blocking(move || {
        let (device, group, key) = actor.agent()?;
        let audit = actor.audit_id();
        let mut db = app.db()?;
        runtime.block_on(ops::sqlite::issue_operation_pinned(
            &mut db,
            &epoch,
            &id,
            &TaskAgent {
                device,
                group,
                credential: key.as_ref(),
                audit_actor: &audit,
            },
        ))
    })
    .await
    .map_err(ApiError::internal)?
}
pub(super) async fn report(
    actor: Actor,
    State(app): State<App>,
    Json(input): Json<ops::ReceiptInput>,
) -> Result<Json<Value>, ApiError> {
    actor.agent()?;
    let epoch = active(&app).await?;
    exact_epoch(&epoch, &input.epoch)?;
    let row = report_storage(&app, actor, epoch, input).await?;
    Ok(Json(view(row)))
}
async fn report_storage(
    app: &App,
    actor: Actor,
    epoch: String,
    input: ops::ReceiptInput,
) -> Result<ops::Record, ApiError> {
    #[cfg(feature = "postgres-storage")]
    if let Some(mut db) = app.pg().await? {
        let (device, group, key) = actor.agent()?;
        let audit = actor.audit_id();
        return ops::pg::accept_receipt_pinned(
            &mut db,
            &epoch,
            &TaskAgent {
                device,
                group,
                credential: key.as_ref(),
                audit_actor: &audit,
            },
            &input,
        )
        .await;
    }
    let app = app.clone();
    let runtime = tokio::runtime::Handle::current();
    tokio::task::spawn_blocking(move || {
        let (device, group, key) = actor.agent()?;
        let audit = actor.audit_id();
        let mut db = app.db()?;
        runtime.block_on(ops::sqlite::accept_receipt_pinned(
            &mut db,
            &epoch,
            &TaskAgent {
                device,
                group,
                credential: key.as_ref(),
                audit_actor: &audit,
            },
            &input,
        ))
    })
    .await
    .map_err(ApiError::internal)?
}
