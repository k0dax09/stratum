use std::{
    sync::{Arc, Mutex, MutexGuard},
    time::Duration,
};

use axum::{
    extract::{DefaultBodyLimit, FromRequestParts, Path, Query, State},
    http::{header, request::Parts, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{delete, get, post},
    Json, Router,
};
use ring::{
    digest, hmac,
    rand::{SecureRandom, SystemRandom},
};
use rusqlite::{params, Connection, ErrorCode, OptionalExtension, TransactionBehavior};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::contract::{Action, Assignment, Report, Role};

mod catalog;
mod enrollment;

#[derive(Clone, Copy)]
pub struct SecureTransport;

const LEASE_SECONDS: i64 = 30;

#[derive(Clone)]
pub struct App(Arc<Inner>);

struct Inner {
    db: Mutex<Connection>,
    auth_key: hmac::Key,
    admin_tag: hmac::Tag,
}

impl App {
    pub fn open(path: &str, admin_token: &str) -> Result<Self, Box<dyn std::error::Error>> {
        if !valid_token(admin_token) {
            return Err("admin token must contain 64 hexadecimal characters".into());
        }
        let db = Connection::open(path)?;
        db.busy_timeout(Duration::from_secs(5))?;
        db.execute_batch(include_str!("schema.sql"))?;
        let already_registered: bool = db.query_row(
            "SELECT EXISTS(SELECT 1 FROM identities WHERE digest = ?1
                           UNION ALL SELECT 1 FROM invitations WHERE digest = ?1)",
            [fingerprint(admin_token).as_ref()],
            |row| row.get(0),
        )?;
        if already_registered {
            return Err("admin token is already assigned to an identity".into());
        }
        let mut secret = [0; 32];
        SystemRandom::new()
            .fill(&mut secret)
            .map_err(|_| "failed to initialize local authentication")?;
        let auth_key = hmac::Key::new(hmac::HMAC_SHA256, &secret);
        let admin_tag = hmac::sign(&auth_key, admin_token.as_bytes());
        Ok(Self(Arc::new(Inner {
            db: Mutex::new(db),
            auth_key,
            admin_tag,
        })))
    }

    fn db(&self) -> Result<MutexGuard<'_, Connection>, ApiError> {
        self.0
            .db
            .lock()
            .map_err(|_| ApiError::internal("database mutex"))
    }

    fn is_admin(&self, token: &str) -> bool {
        hmac::verify(
            &self.0.auth_key,
            token.as_bytes(),
            self.0.admin_tag.as_ref(),
        )
        .is_ok()
    }
}

pub fn router(app: App) -> Router {
    Router::new()
        .route("/v1/groups", get(groups).post(create_group))
        .route("/v1/devices", get(devices).post(register_device))
        .route("/v1/devices/{id}", get(device))
        .route("/v1/devices/{id}/key", delete(enrollment::revoke))
        .route("/v1/devices/{id}/key/reissue", post(enrollment::reissue))
        .route("/v1/invitations", post(enrollment::create_invitation))
        .route("/v1/packages", get(catalog::list).put(catalog::replace))
        .route("/v1/operators", post(register_operator))
        .route("/v1/tasks", get(tasks).post(dispatch))
        .route("/v1/events", get(events))
        .route("/v1/agent/enroll", post(enrollment::enroll))
        .route("/v1/agent/claim", post(claim))
        .route("/v1/agent/tasks/{id}/report", post(report))
        .layer(DefaultBodyLimit::max(16 * 1024))
        .with_state(app)
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

pub fn valid_token(token: &str) -> bool {
    token.len() == 64 && token.bytes().all(|b| b.is_ascii_hexdigit())
}

fn fingerprint(token: &str) -> digest::Digest {
    digest::digest(&digest::SHA256, token.as_bytes())
}

#[derive(Debug)]
struct ApiError(StatusCode, &'static str);

impl ApiError {
    fn internal(error: impl std::fmt::Display) -> Self {
        eprintln!("Stratum Core: {error}");
        Self(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
    }

    fn bad(message: &'static str) -> Self {
        Self(StatusCode::BAD_REQUEST, message)
    }

    fn conflict(message: &'static str) -> Self {
        Self(StatusCode::CONFLICT, message)
    }

    fn unauthorized() -> Self {
        Self(StatusCode::UNAUTHORIZED, "invalid bearer credential")
    }

    fn forbidden() -> Self {
        Self(StatusCode::FORBIDDEN, "access denied")
    }

    fn missing() -> Self {
        Self(StatusCode::NOT_FOUND, "record not found")
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let mut response = (self.0, Json(json!({ "error": self.1 }))).into_response();
        if self.0 == StatusCode::UNAUTHORIZED {
            response
                .headers_mut()
                .insert(header::WWW_AUTHENTICATE, "Bearer".parse().unwrap());
        }
        response
    }
}

impl From<rusqlite::Error> for ApiError {
    fn from(error: rusqlite::Error) -> Self {
        Self::internal(error)
    }
}

fn registration_error(error: rusqlite::Error) -> ApiError {
    if error.sqlite_error_code() == Some(ErrorCode::ConstraintViolation) {
        ApiError::conflict("identifier or credential is already registered")
    } else {
        error.into()
    }
}

enum Actor {
    Admin,
    Scoped {
        id: String,
        role: String,
        group: String,
        credential: digest::Digest,
    },
}

impl Actor {
    fn admin(&self) -> Result<(), ApiError> {
        matches!(self, Self::Admin)
            .then_some(())
            .ok_or_else(ApiError::forbidden)
    }

    fn operator_group(&self, target: &str, write: bool) -> Result<(), ApiError> {
        match self {
            Self::Admin => Ok(()),
            Self::Scoped { role, group, .. }
                if group == target && (role == "operator" || (!write && role == "viewer")) =>
            {
                Ok(())
            }
            _ => Err(ApiError::forbidden()),
        }
    }

    fn agent(&self) -> Result<(&str, &str, &digest::Digest), ApiError> {
        match self {
            Self::Scoped {
                id,
                role,
                group,
                credential,
            } if role == "agent" => Ok((id, group, credential)),
            _ => Err(ApiError::forbidden()),
        }
    }

    fn audit_id(&self) -> String {
        match self {
            Self::Admin => "admin".into(),
            Self::Scoped { id, role, .. } if role == "agent" => format!("agent/{id}"),
            Self::Scoped { id, .. } => format!("operator/{id}"),
        }
    }
}

impl FromRequestParts<App> for Actor {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, app: &App) -> Result<Self, Self::Rejection> {
        let token = bearer_token(&parts.headers)?;

        if app.is_admin(token) {
            return Ok(Self::Admin);
        }
        let credential = fingerprint(token);
        app.db()?
            .query_row(
                "SELECT id, role, group_id FROM identities WHERE digest = ?1
                 AND NOT EXISTS (SELECT 1 FROM revoked_agent_keys WHERE digest = ?1)",
                [credential.as_ref()],
                |row| {
                    Ok(Self::Scoped {
                        id: row.get(0)?,
                        role: row.get(1)?,
                        group: row.get(2)?,
                        credential,
                    })
                },
            )
            .optional()?
            .ok_or_else(ApiError::unauthorized)
    }
}

fn bearer_token(headers: &HeaderMap) -> Result<&str, ApiError> {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .filter(|token| valid_token(token))
        .ok_or_else(ApiError::unauthorized)
}

fn event(
    db: &Connection,
    group: &str,
    actor: &Actor,
    kind: &str,
    object: &str,
    attempt: Option<i64>,
) -> Result<(), ApiError> {
    db.execute(
        "INSERT INTO events (group_id, actor, event, object, attempt) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![group, actor.audit_id(), kind, object, attempt],
    )?;
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GroupInput {
    id: String,
}

async fn create_group(
    actor: Actor,
    State(app): State<App>,
    Json(input): Json<GroupInput>,
) -> Result<StatusCode, ApiError> {
    actor.admin()?;
    if !valid_id(&input.id) {
        return Err(ApiError::bad("invalid group identifier"));
    }
    let mut db = app.db()?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute("INSERT INTO groups (id) VALUES (?1)", [&input.id])
        .map_err(registration_error)?;
    event(&tx, &input.id, &actor, "group.created", &input.id, None)?;
    tx.commit()?;
    Ok(StatusCode::CREATED)
}

async fn groups(actor: Actor, State(app): State<App>) -> Result<Json<Vec<String>>, ApiError> {
    let ids = match actor {
        Actor::Admin => {
            let db = app.db()?;
            let mut query = db.prepare("SELECT id FROM groups ORDER BY id")?;
            let rows = query.query_map([], |row| row.get(0))?;
            rows.collect::<Result<_, _>>()?
        }
        Actor::Scoped { group, role, .. } if role != "agent" => vec![group],
        _ => return Err(ApiError::forbidden()),
    };
    Ok(Json(ids))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeviceInput {
    id: String,
    group: String,
    token: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OperatorInput {
    id: String,
    group: String,
    token: String,
    role: Role,
}

async fn register_device(
    actor: Actor,
    State(app): State<App>,
    Json(input): Json<DeviceInput>,
) -> Result<StatusCode, ApiError> {
    register(app, actor, input.id, input.group, input.token, "agent")
}

async fn register_operator(
    actor: Actor,
    State(app): State<App>,
    Json(input): Json<OperatorInput>,
) -> Result<StatusCode, ApiError> {
    register(
        app,
        actor,
        input.id,
        input.group,
        input.token,
        input.role.as_str(),
    )
}

fn register(
    app: App,
    actor: Actor,
    id: String,
    group: String,
    token: String,
    role: &str,
) -> Result<StatusCode, ApiError> {
    actor.admin()?;
    if !valid_id(&id) || !valid_id(&group) || !valid_token(&token) {
        return Err(ApiError::bad("invalid identifier or credential format"));
    }
    if app.is_admin(&token) {
        return Err(ApiError::conflict("credential is already assigned"));
    }
    let mut db = app.db()?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    require_group(&tx, &group)?;
    let credential = fingerprint(&token);
    enrollment::require_unreserved_key(&tx, &credential)?;
    let kind = if role == "agent" {
        tx.execute(
            "INSERT INTO devices (id, group_id) VALUES (?1, ?2)",
            params![id, group],
        )
        .map_err(registration_error)?;
        "device.registered"
    } else {
        "operator.registered"
    };
    tx.execute(
        "INSERT INTO identities (digest, id, role, group_id) VALUES (?1, ?2, ?3, ?4)",
        params![credential.as_ref(), id, role, group],
    )
    .map_err(registration_error)?;
    event(&tx, &group, &actor, kind, &id, None)?;
    tx.commit()?;
    Ok(StatusCode::CREATED)
}

fn require_group(db: &Connection, group: &str) -> Result<(), ApiError> {
    db.query_row("SELECT id FROM groups WHERE id = ?1", [group], |_| Ok(()))
        .optional()?
        .ok_or_else(ApiError::missing)
}

#[derive(Deserialize)]
struct GroupQuery {
    group: String,
    #[serde(default)]
    after: i64,
}

async fn devices(
    actor: Actor,
    State(app): State<App>,
    Query(scope): Query<GroupQuery>,
) -> Result<Json<Vec<Value>>, ApiError> {
    actor.operator_group(&scope.group, false)?;
    let db = app.db()?;
    require_group(&db, &scope.group)?;
    let mut query =
        db.prepare("SELECT id, last_seen_at FROM devices WHERE group_id = ?1 ORDER BY id")?;
    let rows = query.query_map([scope.group], |row| {
        Ok(json!({ "id": row.get::<_, String>(0)?, "last_seen_at": row.get::<_, Option<i64>>(1)? }))
    })?;
    Ok(Json(rows.collect::<Result<_, _>>()?))
}

async fn device(
    actor: Actor,
    State(app): State<App>,
    Path(id): Path<String>,
    Query(scope): Query<GroupQuery>,
) -> Result<Json<Value>, ApiError> {
    actor.operator_group(&scope.group, false)?;
    if !valid_id(&id) {
        return Err(ApiError::bad("invalid device identifier"));
    }
    let db = app.db()?;
    let last_seen_at: Option<i64> = db
        .query_row(
            "SELECT last_seen_at FROM devices WHERE id = ?1 AND group_id = ?2",
            params![id, scope.group],
            |row| row.get(0),
        )
        .optional()?
        .ok_or_else(ApiError::missing)?;
    let latest_observation = |action| -> Result<Option<String>, ApiError> {
        Ok(db
            .query_row(
                "SELECT detail FROM tasks JOIN batches ON batches.id = tasks.batch_id
                 WHERE device_id = ?1 AND group_id = ?2 AND status = 'applied'
                 AND json_extract(action, '$.type') = ?3
                 ORDER BY tasks.id DESC LIMIT 1",
                params![id, scope.group, action],
                |row| row.get(0),
            )
            .optional()?
            .flatten())
    };
    let last_known_os = latest_observation("os_release")?;
    let last_inventory = latest_observation("inventory")?
        .and_then(|detail| serde_json::from_str::<Value>(&detail).ok());
    Ok(Json(json!({
        "id": id,
        "group": scope.group,
        "last_seen_at": last_seen_at,
        "last_known_os": last_known_os,
        "last_inventory": last_inventory,
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DispatchInput {
    group: String,
    action: Action,
    expected_devices: Option<Vec<String>>,
}

async fn dispatch(
    actor: Actor,
    State(app): State<App>,
    headers: HeaderMap,
    Json(input): Json<DispatchInput>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    actor.operator_group(&input.group, true)?;
    let key = headers
        .get("idempotency-key")
        .and_then(|value| value.to_str().ok())
        .filter(|key| valid_id(key))
        .ok_or_else(|| ApiError::bad("invalid or missing idempotency key"))?;
    if !valid_id(&input.group) || !input.action.validate() {
        return Err(ApiError::bad("invalid group identifier or action payload"));
    }
    let expected = if let Some(mut ids) = input.expected_devices {
        ids.sort_unstable();
        if ids.is_empty()
            || ids.iter().any(|id| !valid_id(id))
            || ids.windows(2).any(|pair| pair[0] == pair[1])
        {
            return Err(ApiError::bad("invalid expected device set"));
        }
        Some(ids)
    } else {
        None
    };
    let action = serde_json::to_string(&input.action).map_err(ApiError::internal)?;
    let mut db = app.db()?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    require_group(&tx, &input.group)?;
    let existing = tx
        .query_row(
            "SELECT id, group_id, action FROM batches WHERE actor = ?1 AND request_key = ?2",
            params![actor.audit_id(), key],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                ))
            },
        )
        .optional()?;
    let (status, batch_id) = if let Some((id, group, stored_action)) = existing {
        if group != input.group || stored_action != action {
            return Err(ApiError::conflict(
                "idempotency key was used with a different request",
            ));
        }
        if let Some(expected) = &expected {
            let mut query =
                tx.prepare("SELECT device_id FROM tasks WHERE batch_id = ?1 ORDER BY device_id")?;
            let rows = query.query_map([id], |row| row.get::<_, String>(0))?;
            if &rows.collect::<Result<Vec<_>, _>>()? != expected {
                return Err(ApiError::conflict(
                    "existing batch differs from expected devices",
                ));
            }
        }
        (StatusCode::OK, id)
    } else {
        if let Some(expected) = &expected {
            let mut query = tx.prepare("SELECT id FROM devices WHERE group_id = ?1 ORDER BY id")?;
            let rows = query.query_map([&input.group], |row| row.get::<_, String>(0))?;
            if &rows.collect::<Result<Vec<_>, _>>()? != expected {
                return Err(ApiError::conflict("group differs from expected devices"));
            }
        }
        if let Action::PackageListCheck { packages } | Action::PackageListInstall { packages } =
            &input.action
        {
            if catalog::read(&tx, &input.group)? != *packages {
                return Err(ApiError::conflict(
                    "group package list changed; refresh it before assigning",
                ));
            }
        }
        tx.execute(
            "INSERT INTO batches (actor, request_key, group_id, action) VALUES (?1, ?2, ?3, ?4)",
            params![actor.audit_id(), key, input.group, action],
        )?;
        let id = tx.last_insert_rowid();
        let count = tx.execute(
            "INSERT INTO tasks (batch_id, device_id) SELECT ?1, id FROM devices
             WHERE group_id = ?2 ORDER BY id",
            params![id, input.group],
        )?;
        if count == 0 {
            return Err(ApiError::conflict("group has no registered devices"));
        }
        event(
            &tx,
            &input.group,
            &actor,
            "batch.dispatched",
            &id.to_string(),
            None,
        )?;
        (StatusCode::CREATED, id)
    };
    let task_ids = {
        let mut query = tx.prepare("SELECT id FROM tasks WHERE batch_id = ?1 ORDER BY id")?;
        let rows = query.query_map([batch_id], |row| row.get::<_, i64>(0))?;
        rows.collect::<Result<Vec<_>, _>>()?
    };
    tx.commit()?;
    Ok((
        status,
        Json(json!({ "batch_id": batch_id, "task_ids": task_ids })),
    ))
}

#[derive(Deserialize)]
struct TaskQuery {
    group: String,
    #[serde(default)]
    after: i64,
    device: Option<String>,
    #[serde(default)]
    recent: bool,
}

async fn tasks(
    actor: Actor,
    State(app): State<App>,
    Query(scope): Query<TaskQuery>,
) -> Result<Json<Vec<Value>>, ApiError> {
    actor.operator_group(&scope.group, false)?;
    if scope.device.as_deref().is_some_and(|id| !valid_id(id)) {
        return Err(ApiError::bad("invalid device identifier"));
    }
    let db = app.db()?;
    require_group(&db, &scope.group)?;
    let order = if scope.recent {
        "DESC LIMIT 5"
    } else {
        "ASC LIMIT 200"
    };
    let mut query = db.prepare(&format!(
        "SELECT tasks.id, batch_id, device_id, action, status, attempt, lease_until, detail
         FROM tasks JOIN batches ON batches.id = tasks.batch_id
         WHERE group_id = ?1 AND tasks.id > ?2 AND (?3 IS NULL OR device_id = ?3)
         ORDER BY tasks.id {order}",
    ))?;
    let rows = query.query_map(params![scope.group, scope.after, scope.device], |row| {
        Ok((
            row.get::<_, i64>(0)?,
            row.get::<_, i64>(1)?,
            row.get::<_, String>(2)?,
            row.get::<_, String>(3)?,
            row.get::<_, String>(4)?,
            row.get::<_, i64>(5)?,
            row.get::<_, Option<i64>>(6)?,
            row.get::<_, Option<String>>(7)?,
        ))
    })?;
    let mut results = Vec::new();
    for row in rows {
        let (id, batch_id, device, stored_action, status, attempt, lease_until, detail) = row?;
        let action: Action = serde_json::from_str(&stored_action).map_err(ApiError::internal)?;
        results.push(json!({
            "id": id, "batch_id": batch_id, "device": device, "action": action,
            "status": status, "attempt": attempt, "lease_until": lease_until, "detail": detail,
        }));
    }
    Ok(Json(results))
}

async fn events(
    actor: Actor,
    State(app): State<App>,
    Query(scope): Query<GroupQuery>,
) -> Result<Json<Vec<Value>>, ApiError> {
    actor.operator_group(&scope.group, false)?;
    let db = app.db()?;
    require_group(&db, &scope.group)?;
    let mut query = db.prepare(
        "SELECT id, actor, event, object, attempt, at FROM events
         WHERE group_id = ?1 AND id > ?2 ORDER BY id LIMIT 200",
    )?;
    let rows = query.query_map(params![scope.group, scope.after], |row| {
        Ok(json!({
            "id": row.get::<_, i64>(0)?, "actor": row.get::<_, String>(1)?,
            "event": row.get::<_, String>(2)?, "object": row.get::<_, String>(3)?,
            "attempt": row.get::<_, Option<i64>>(4)?, "at": row.get::<_, i64>(5)?,
        }))
    })?;
    Ok(Json(rows.collect::<Result<_, _>>()?))
}

async fn claim(actor: Actor, State(app): State<App>) -> Result<Response, ApiError> {
    let (device, group, credential) = actor.agent()?;
    let mut db = app.db()?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    enrollment::require_active_key(&tx, credential)?;
    let now: i64 = tx.query_row("SELECT unixepoch()", [], |row| row.get(0))?;
    tx.execute(
        "UPDATE devices SET last_seen_at = ?1 WHERE id = ?2",
        params![now, device],
    )?;
    let next = tx
        .query_row(
            "SELECT tasks.id, attempt, lease_until, action
         FROM tasks JOIN batches ON batches.id = tasks.batch_id
         WHERE device_id = ?1 AND status IN ('queued', 'leased') ORDER BY tasks.id LIMIT 1",
            [device],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, Option<i64>>(2)?,
                    row.get::<_, String>(3)?,
                ))
            },
        )
        .optional()?;
    let Some((id, previous_attempt, previous_lease, payload)) = next else {
        tx.commit()?;
        return Ok(StatusCode::NO_CONTENT.into_response());
    };
    if previous_lease.is_some_and(|until| until > now) {
        tx.commit()?;
        return Ok(StatusCode::NO_CONTENT.into_response());
    }

    let action: Action = serde_json::from_str(&payload).map_err(ApiError::internal)?;
    let attempt = previous_attempt
        .checked_add(1)
        .ok_or_else(|| ApiError::internal("attempt overflow"))?;
    let lease_until = now
        + match action {
            Action::PackageListInstall { .. } => 1800,
            Action::PackageListCheck { .. } => 150,
            _ => LEASE_SECONDS,
        };
    tx.execute(
        "UPDATE tasks SET status = 'leased', attempt = ?1, lease_until = ?2 WHERE id = ?3",
        params![attempt, lease_until, id],
    )?;
    event(
        &tx,
        group,
        &actor,
        "task.leased",
        &id.to_string(),
        Some(attempt),
    )?;
    tx.commit()?;
    Ok(Json(Assignment {
        id,
        attempt,
        lease_until,
        action,
    })
    .into_response())
}

async fn report(
    actor: Actor,
    State(app): State<App>,
    Path(id): Path<i64>,
    Json(input): Json<Report>,
) -> Result<StatusCode, ApiError> {
    let (device, group, credential) = actor.agent()?;
    if input.attempt <= 0 || input.detail.len() > 4096 {
        return Err(ApiError::bad("invalid report fields"));
    }
    let mut db = app.db()?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    enrollment::require_active_key(&tx, credential)?;
    let row = tx.query_row(
        "SELECT status, attempt, detail, lease_until > unixepoch() FROM tasks WHERE id = ?1 AND device_id = ?2",
        params![id, device],
        |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?, row.get::<_, Option<String>>(2)?, row.get::<_, Option<bool>>(3)?)),
    ).optional()?.ok_or_else(ApiError::missing)?;
    let (status, attempt, detail, lease_live) = row;
    let outcome = input.outcome.as_str();
    if attempt == input.attempt && status == outcome && detail.as_deref() == Some(&input.detail) {
        return Ok(StatusCode::NO_CONTENT);
    }
    if status != "leased" || attempt != input.attempt || lease_live != Some(true) {
        return Err(ApiError::conflict(
            "report does not match the current lease",
        ));
    }
    tx.execute(
        "UPDATE tasks SET status = ?1, detail = ?2, lease_until = NULL WHERE id = ?3",
        params![outcome, input.detail, id],
    )?;
    tx.execute(
        "UPDATE devices SET last_seen_at = unixepoch() WHERE id = ?1",
        [device],
    )?;
    let kind = if outcome == "applied" {
        "task.applied"
    } else {
        "task.failed"
    };
    event(&tx, group, &actor, kind, &id.to_string(), Some(attempt))?;
    tx.commit()?;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests;
