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

use crate::contract::{Action, Report, Role};

mod catalog;
mod enrollment;
mod module_install;
#[cfg(feature = "postgres-storage")]
mod postgres_runtime;
mod recovery;
mod rollout_plan;
mod script_run;
mod storage;

#[derive(Clone, Copy)]
pub struct SecureTransport;

#[derive(Clone)]
pub struct App(Arc<Inner>);

struct Inner {
    db: Backend,
    auth_key: hmac::Key,
    admin_tag: hmac::Tag,
    modules: Option<crate::module_catalog::Catalog>,
    scripts: Option<crate::script_catalog::Catalog>,
}

enum Backend {
    Sqlite(Mutex<Connection>),
    #[cfg(feature = "postgres-storage")]
    Postgres(tokio::sync::Mutex<tokio_postgres::Client>),
}

// Recovery state cannot be silently created or interpreted on older/future
// databases. The existing base SQLite schema is still user_version=0.
fn validate_sqlite_recovery_schema(db: &Connection) -> Result<(), Box<dyn std::error::Error>> {
    let version: i64 = db.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    if !matches!(version, 0..=5) {
        return Err("unsupported SQLite server schema version".into());
    }
    for (table, fields) in [
        (
            "recovery_provider_keys",
            &["device_id", "public_key", "registered_at"][..],
        ),
        (
            "recovery_challenges",
            &[
                "nonce",
                "task_id",
                "attempt",
                "device_id",
                "rollout_id",
                "payload",
                "issued_at",
                "expires_at",
            ][..],
        ),
        (
            "recovery_proofs",
            &["nonce", "task_id", "attempt", "proof", "accepted_at"][..],
        ),
    ] {
        let kind: Option<String> = db
            .query_row(
                "SELECT type FROM sqlite_schema WHERE name=?1",
                [table],
                |r| r.get(0),
            )
            .optional()?;
        if version < 5 {
            if kind.is_some() {
                return Err("unversioned SQLite recovery registry".into());
            }
            continue;
        }
        if kind.as_deref() != Some("table") {
            return Err("missing SQLite v5 recovery table".into());
        }
        let mut stmt = db.prepare("SELECT name FROM pragma_table_info(?1)")?;
        let columns = stmt
            .query_map([table], |r| r.get::<_, String>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        if columns.len() != fields.len() || !fields.iter().all(|f| columns.iter().any(|c| c == f)) {
            return Err("inconsistent SQLite v5 recovery registry".into());
        }
    }
    Ok(())
}

impl App {
    pub fn open(path: &str, admin_token: &str) -> Result<Self, Box<dyn std::error::Error>> {
        if !valid_token(admin_token) {
            return Err("admin token must contain 64 hexadecimal characters".into());
        }
        let db = Connection::open(path)?;
        db.busy_timeout(Duration::from_secs(5))?;
        validate_sqlite_recovery_schema(&db)?;
        db.execute_batch(include_str!("schema.sql"))?;
        if storage::credential_reserved(&db, fingerprint(admin_token).as_ref())? {
            return Err("admin token is already assigned to an identity".into());
        }
        Self::with_backend(Backend::Sqlite(Mutex::new(db)), admin_token)
    }

    fn with_backend(db: Backend, admin_token: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let mut secret = [0; 32];
        SystemRandom::new()
            .fill(&mut secret)
            .map_err(|_| "failed to initialize local authentication")?;
        let auth_key = hmac::Key::new(hmac::HMAC_SHA256, &secret);
        let admin_tag = hmac::sign(&auth_key, admin_token.as_bytes());
        Ok(Self(Arc::new(Inner {
            db,
            auth_key,
            admin_tag,
            modules: None,
            scripts: None,
        })))
    }

    fn db(&self) -> Result<MutexGuard<'_, Connection>, ApiError> {
        match &self.0.db {
            Backend::Sqlite(db) => db.lock().map_err(|_| ApiError::internal("database mutex")),
            #[cfg(feature = "postgres-storage")]
            Backend::Postgres(_) => Err(ApiError::postgres()),
        }
    }

    pub async fn configured(
        admin_token: &str,
        bind: std::net::IpAddr,
        tls: bool,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let mut app = match std::env::var("STRATUM_CORE_BACKEND") {
            Err(std::env::VarError::NotPresent) => {
                Self::open(&std::env::var("STRATUM_CORE_DB")?, admin_token)
            }
            Ok(mode) if mode == "sqlite" => {
                Self::open(&std::env::var("STRATUM_CORE_DB")?, admin_token)
            }
            Ok(mode) if mode == "postgres" => {
                let private_opt_in =
                    std::env::var("STRATUM_CORE_PG_ALLOW_PRIVATE_HTTPS").as_deref() == Ok("1");
                if !postgres_listener_allowed(bind, tls, private_opt_in) {
                    return Err("PostgreSQL requires HTTPS on loopback or an explicit private IPv4 listener".into());
                }
                #[cfg(feature = "postgres-storage")]
                {
                    Self::open_postgres(admin_token).await
                }
                #[cfg(not(feature = "postgres-storage"))]
                {
                    Err("PostgreSQL opt-in requires the postgres-storage build feature".into())
                }
            }
            _ => Err("STRATUM_CORE_BACKEND must be sqlite or postgres".into()),
        }?;
        let root = std::env::var_os("STRATUM_CORE_MODULE_CATALOG_DIR");
        let trust = crate::publisher_trust::TrustStore::configured(
            "STRATUM_CORE_MODULE_TRUST_FILE",
            "STRATUM_CORE_MODULE_PUBLISHER",
            "STRATUM_CORE_MODULE_PUBLISHER_KEY",
        )?;
        match (root, trust) {
            (None, None) => {}
            (Some(root), Some(trust)) if tls => {
                let catalog = crate::module_catalog::Catalog::open_with_trust(
                    std::path::Path::new(&root),
                    trust,
                )?;
                Arc::get_mut(&mut app.0)
                    .ok_or("module catalog must be configured before serving")?
                    .modules = Some(catalog);
            }
            _ => {
                return Err(
                    "module catalog needs directory, explicit publisher trust and HTTPS".into(),
                )
            }
        }
        let root = std::env::var_os("STRATUM_CORE_SCRIPT_CATALOG_DIR");
        let trust = crate::publisher_trust::TrustStore::configured(
            "STRATUM_CORE_SCRIPT_TRUST_FILE",
            "STRATUM_CORE_SCRIPT_PUBLISHER",
            "STRATUM_CORE_SCRIPT_PUBLISHER_KEY",
        )?;
        match (root, trust) {
            (None, None) => {}
            (Some(root), Some(trust)) if tls => {
                let catalog = crate::script_catalog::Catalog::open_with_trust(
                    std::path::Path::new(&root),
                    trust,
                )?;
                Arc::get_mut(&mut app.0)
                    .ok_or("script catalog must be configured before serving")?
                    .scripts = Some(catalog);
            }
            _ => {
                return Err(
                    "script catalog needs directory, explicit publisher trust and HTTPS".into(),
                )
            }
        }
        Ok(app)
    }

    async fn read_card(
        &self,
        id: &str,
        group: &str,
    ) -> Result<Option<storage::DeviceCard>, ApiError> {
        #[cfg(feature = "postgres-storage")]
        if let Some(db) = self.pg().await? {
            return Ok(storage::postgres::device_card(&*db, id, group).await?);
        }
        let db = self.db()?;
        Ok(storage::device_card(&db, id, group)?)
    }

    async fn scoped_identity(
        &self,
        credential: &digest::Digest,
    ) -> Result<Option<storage::ScopedIdentity>, ApiError> {
        #[cfg(feature = "postgres-storage")]
        if let Some(db) = self.pg().await? {
            return Ok(storage::postgres::active_identity(&db, credential.as_ref()).await?);
        }
        let db = self.db()?;
        Ok(storage::active_identity(&db, credential.as_ref())?)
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

fn postgres_listener_allowed(bind: std::net::IpAddr, tls: bool, private_opt_in: bool) -> bool {
    tls && (bind.is_loopback()
        || private_opt_in && matches!(bind,std::net::IpAddr::V4(ip) if ip.is_private()))
}

#[cfg(test)]
#[test]
fn postgres_network_requires_tls_and_explicit_concrete_private_ipv4() {
    fn allowed(address: &str, tls: bool, opt: bool) -> bool {
        postgres_listener_allowed(address.parse().unwrap(), tls, opt)
    }
    assert!(allowed("127.0.0.1", true, false));
    assert!(allowed("::1", true, false));
    assert!(!allowed("192.168.231.1", true, false));
    assert!(!allowed("192.168.231.1", false, true));
    assert!(allowed("192.168.231.1", true, true));
    for ip in ["0.0.0.0", "::", "169.254.1.5", "192.0.2.10", "fd00::1"] {
        assert!(!allowed(ip, true, true));
    }
}

pub fn router(app: App) -> Router {
    Router::new()
        .route("/v1/groups", get(groups).post(create_group))
        .route("/v1/devices", get(devices).post(register_device))
        .route("/v1/devices/{id}", get(device))
        .route("/v1/devices/{id}/key", delete(enrollment::revoke))
        .route("/v1/devices/{id}/key/reissue", post(enrollment::reissue))
        .route(
            "/v1/devices/{id}/recovery-key",
            axum::routing::put(recovery::register_key),
        )
        .route("/v1/invitations", post(enrollment::create_invitation))
        .route("/v1/packages", get(catalog::list).put(catalog::replace))
        .route("/v1/operators", post(register_operator))
        .route("/v1/tasks", get(tasks).post(dispatch))
        .route("/v1/scripts", get(script_run::list))
        .route("/v1/scripts/run", post(script_run::run))
        .route(
            "/v1/agent/script-artifacts/{task_id}",
            get(script_run::artifact),
        )
        .route("/v1/modules", get(module_install::list))
        .route("/v1/modules/install", post(module_install::install))
        .route("/v1/modules/replace", post(module_install::replace))
        .route("/v1/modules/remove", post(module_install::remove))
        .route("/v1/modules/status", post(module_install::status))
        .route("/v1/modules/invoke", post(module_install::invoke))
        .route(
            "/v1/agent/module-artifacts/{task_id}",
            get(module_install::artifact),
        )
        .route("/v1/batches/{id}/cancel", post(cancel_batch))
        .route(
            "/v1/rollouts",
            get(rollout_plan::list)
                .post(rollout_plan::create)
                .layer(DefaultBodyLimit::max(128 * 1024)),
        )
        .route("/v1/rollouts/{id}", get(rollout_plan::get))
        .route("/v1/rollouts/{id}/stop", post(rollout_plan::stop))
        .route("/v1/rollouts/{id}/recovery", get(rollout_plan::recovery))
        .route(
            "/v1/rollouts/{id}/recovery/proofs/{task_id}",
            get(recovery::inspect_proof),
        )
        .route(
            "/v1/rollouts/{id}/recovery/challenges",
            post(recovery::issue_challenge),
        )
        .route(
            "/v1/rollouts/{id}/stages/{stage}",
            get(rollout_plan::get_stage),
        )
        .route(
            "/v1/rollouts/{id}/stages/{stage}/submit",
            post(rollout_plan::submit_stage),
        )
        .route("/v1/events", get(events))
        .route("/v1/agent/enroll", post(enrollment::enroll))
        .route("/v1/agent/claim", post(claim))
        .route("/v1/agent/recovery-proofs", post(recovery::accept_proof))
        .route("/v1/agent/tasks/{id}/report", post(report))
        .layer(DefaultBodyLimit::max(16 * 1024))
        .with_state(app)
}

pub(crate) fn valid_id(id: &str) -> bool {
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
        let identity = app
            .scoped_identity(&credential)
            .await?
            .ok_or_else(ApiError::unauthorized)?;
        Ok(Self::Scoped {
            id: identity.id,
            role: identity.role,
            group: identity.group,
            credential,
        })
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
    storage::write_event(db, group, &actor.audit_id(), kind, object, attempt)?;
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
    #[cfg(feature = "postgres-storage")]
    if let Some(mut db) = app.pg().await? {
        storage::postgres::create_group(&mut db, input).await?;
        return Ok(StatusCode::CREATED);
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
            #[cfg(feature = "postgres-storage")]
            if let Some(db) = app.pg().await? {
                return Ok(Json(storage::postgres::list_groups(&db).await?));
            }
            let db = app.db()?;
            storage::list_groups(&db)?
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
    actor.admin()?;
    #[cfg(feature = "postgres-storage")]
    if let Some(mut db) = app.pg().await? {
        storage::postgres::register_device(&mut db, input, |token| app.is_admin(token)).await?;
        return Ok(StatusCode::CREATED);
    }
    register(app, actor, input.id, input.group, input.token, "agent")
}

async fn register_operator(
    actor: Actor,
    State(app): State<App>,
    Json(input): Json<OperatorInput>,
) -> Result<StatusCode, ApiError> {
    actor.admin()?;
    #[cfg(feature = "postgres-storage")]
    if let Some(mut db) = app.pg().await? {
        storage::postgres::register_operator(&mut db, input, |token| app.is_admin(token)).await?;
        return Ok(StatusCode::CREATED);
    }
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
    storage::group_exists(db, group)?
        .then_some(())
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
) -> Result<Json<Vec<storage::DeviceSummary>>, ApiError> {
    actor.operator_group(&scope.group, false)?;
    #[cfg(feature = "postgres-storage")]
    if let Some(db) = app.pg().await? {
        return storage::postgres::list_devices(&db, &scope.group)
            .await?
            .map(Json)
            .ok_or_else(ApiError::missing);
    }
    let db = app.db()?;
    storage::list_devices(&db, &scope.group)?
        .map(Json)
        .ok_or_else(ApiError::missing)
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
    let card = app
        .read_card(&id, &scope.group)
        .await?
        .ok_or_else(ApiError::missing)?;
    let last_inventory = card
        .inventory_detail
        .and_then(|detail| serde_json::from_str::<Value>(&detail).ok());
    Ok(Json(json!({
        "id": id,
        "group": scope.group,
        "last_seen_at": card.last_seen_at,
        "last_known_os": card.last_known_os,
        "last_inventory": last_inventory,
    })))
}

async fn dispatch(
    actor: Actor,
    State(app): State<App>,
    headers: HeaderMap,
    Json(input): Json<storage::DispatchInput>,
) -> Result<(StatusCode, Json<storage::DispatchResult>), ApiError> {
    actor.operator_group(&input.group, true)?;
    if let Action::ModuleInstall { release } = &input.action {
        actor.admin()?;
        let catalog = app.0.modules.as_ref().ok_or(module_install::UNAVAILABLE)?;
        if catalog.get(&release.release.id, &release.release.version) != Some(release) {
            return Err(ApiError::conflict(
                "module release is not in trusted catalog",
            ));
        }
        if !matches!(input.expected_devices.as_ref(),Some(ids) if (1..=64).contains(&ids.len())) {
            return Err(ApiError::bad(
                "module installation requires explicit group roster (1–64 devices)",
            ));
        }
        // Verify the artifact before queuing; the agent independently verifies again.
        catalog.artifact(release).map_err(ApiError::internal)?;
    }
    if matches!(
        &input.action,
        Action::ModuleReplace { .. }
            | Action::ModuleRemove { .. }
            | Action::ModuleStatus { .. }
            | Action::ModuleInvoke { .. }
    ) {
        actor.admin()?;
        if !matches!(input.expected_devices.as_ref(),Some(ids) if (1..=64).contains(&ids.len())) {
            return Err(ApiError::bad(
                "module lifecycle requires explicit group roster (1–64 devices)",
            ));
        }
        if let Action::ModuleReplace { release, .. } | Action::ModuleInvoke { release, .. } =
            &input.action
        {
            let catalog = app.0.modules.as_ref().ok_or(module_install::UNAVAILABLE)?;
            if catalog.get(&release.release.id, &release.release.version) != Some(release) {
                return Err(ApiError::conflict(
                    "module release is not in trusted catalog",
                ));
            }
            catalog.artifact(release).map_err(ApiError::internal)?;
        }
    }
    if let Action::ScriptRun { script, .. } = &input.action {
        actor.admin()?;
        let catalog = app.0.scripts.as_ref().ok_or(script_run::UNAVAILABLE)?;
        if catalog.get(&script.script.id, &script.script.version) != Some(script) {
            return Err(ApiError::conflict(
                "script release is not in trusted catalog",
            ));
        }
        if !matches!(input.expected_devices.as_ref(),Some(ids) if (1..=64).contains(&ids.len())) {
            return Err(ApiError::bad(
                "script execution requires explicit group roster (1–64 devices)",
            ));
        }
        catalog.artifact(script).map_err(ApiError::internal)?;
    }
    let key = headers
        .get("idempotency-key")
        .and_then(|value| value.to_str().ok())
        .filter(|key| valid_id(key))
        .ok_or_else(|| ApiError::bad("invalid or missing idempotency key"))?;
    let request = storage::DispatchRequest::new(input)?;
    #[cfg(feature = "postgres-storage")]
    if let Some(mut db) = app.pg().await? {
        let (created, batch) =
            storage::postgres::dispatch(&mut db, actor.pg_writer()?, key, &request).await?;
        return Ok((
            if created {
                StatusCode::CREATED
            } else {
                StatusCode::OK
            },
            Json(batch),
        ));
    }
    let mut db = app.db()?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let (status, receipt) = dispatch_locked(&tx, &actor, key, request)?;
    tx.commit()?;
    Ok((status, Json(receipt)))
}

fn dispatch_locked(
    tx: &rusqlite::Transaction<'_>,
    actor: &Actor,
    key: &str,
    request: storage::DispatchRequest,
) -> Result<(StatusCode, storage::DispatchResult), ApiError> {
    let action = request.canonical_action;
    let input = request.input;
    let expected = input.expected_devices.as_ref();
    require_group(tx, &input.group)?;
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
        if let Some(expected) = expected {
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
        if let Some(expected) = expected {
            let mut query = tx.prepare("SELECT id FROM devices WHERE group_id = ?1 ORDER BY id")?;
            let rows = query.query_map([&input.group], |row| row.get::<_, String>(0))?;
            if &rows.collect::<Result<Vec<_>, _>>()? != expected {
                return Err(ApiError::conflict("group differs from expected devices"));
            }
        }
        if let Action::ModuleInstall { release } = &input.action {
            for id in expected.ok_or_else(|| ApiError::bad("module install requires roster"))? {
                let detail = storage::device_card(tx, id, &input.group)?
                    .and_then(|card| card.inventory_detail);
                if !module_install::compatible(
                    detail.as_deref(),
                    &release.release.platform,
                    &release.release.schema,
                ) {
                    return Err(ApiError::conflict(
                        "module installation requires compatible agent inventory",
                    ));
                }
            }
        }
        if matches!(
            &input.action,
            Action::ModuleReplace { .. }
                | Action::ModuleRemove { .. }
                | Action::ModuleStatus { .. }
                | Action::ModuleInvoke { .. }
        ) {
            let platform = match &input.action {
                Action::ModuleReplace { release, .. } | Action::ModuleInvoke { release, .. } => {
                    Some((
                        release.release.platform.as_str(),
                        release.release.schema.as_str(),
                    ))
                }
                _ => None,
            };
            for id in expected.ok_or_else(|| ApiError::bad("module lifecycle requires roster"))? {
                let detail =
                    storage::device_card(tx, id, &input.group)?.and_then(|c| c.inventory_detail);
                if !module_install::lifecycle_compatible(detail.as_deref(), platform) {
                    return Err(ApiError::conflict(
                        "module lifecycle requires compatible agent inventory",
                    ));
                }
            }
        }
        if let Action::ScriptRun { script, .. } = &input.action {
            for id in expected.ok_or_else(|| ApiError::bad("script run requires roster"))? {
                let detail =
                    storage::device_card(tx, id, &input.group)?.and_then(|c| c.inventory_detail);
                if !script_run::compatible(detail.as_deref(), &script.script.engine) {
                    return Err(ApiError::conflict(
                        "script execution requires compatible agent inventory",
                    ));
                }
            }
        }
        if let Some(packages) = input.action.catalog_packages() {
            if catalog::read(tx, &input.group)? != packages {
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
            tx,
            &input.group,
            actor,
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
    Ok((status, storage::DispatchResult { batch_id, task_ids }))
}

async fn cancel_batch(
    actor: Actor,
    State(app): State<App>,
    Path(id): Path<i64>,
    Query(scope): Query<GroupQuery>,
) -> Result<Json<storage::DispatchResult>, ApiError> {
    actor.operator_group(&scope.group, true)?;
    if id <= 0 || !valid_id(&scope.group) {
        return Err(ApiError::bad("invalid batch or group identifier"));
    }
    #[cfg(feature = "postgres-storage")]
    if let Some(mut db) = app.pg().await? {
        return Ok(Json(
            storage::postgres::cancel_batch(&mut db, actor.pg_writer()?, &scope.group, id).await?,
        ));
    }
    let mut db = app.db()?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if tx
        .query_row(
            "SELECT id FROM batches WHERE id=?1 AND group_id=?2",
            params![id, scope.group],
            |row| row.get::<_, i64>(0),
        )
        .optional()?
        .is_none()
    {
        return Err(ApiError::missing());
    }
    let rows = {
        let mut query = tx.prepare(
            "SELECT id,status,attempt,lease_until,detail FROM tasks WHERE batch_id=?1 ORDER BY id",
        )?;
        let rows = query.query_map([id], |row| {
            Ok(storage::CancelTask {
                id: row.get(0)?,
                status: row.get(1)?,
                attempt: row.get(2)?,
                lease_until: row.get(3)?,
                detail: row.get(4)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>()?
    };
    match storage::cancel_state(&rows) {
        storage::CancelState::Ready => {
            tx.execute(
                "UPDATE tasks SET status='failed', detail=?1 WHERE batch_id=?2",
                params![storage::CANCELLED_DETAIL, id],
            )?;
            event(
                &tx,
                &scope.group,
                &actor,
                "batch.cancelled",
                &id.to_string(),
                None,
            )?;
        }
        storage::CancelState::AlreadyCancelled => {}
        storage::CancelState::Conflict => return Err(ApiError::conflict(storage::CANCEL_CONFLICT)),
    }
    let task_ids = rows.into_iter().map(|row| row.id).collect();
    tx.commit()?;
    Ok(Json(storage::DispatchResult {
        batch_id: id,
        task_ids,
    }))
}

#[derive(Deserialize)]
struct TaskQuery {
    group: String,
    #[serde(default)]
    after: i64,
    device: Option<String>,
    batch_id: Option<i64>,
    #[serde(default)]
    recent: bool,
}

async fn tasks(
    actor: Actor,
    State(app): State<App>,
    Query(scope): Query<TaskQuery>,
) -> Result<Json<Vec<storage::TaskSummary>>, ApiError> {
    actor.operator_group(&scope.group, false)?;
    if scope.device.as_deref().is_some_and(|id| !valid_id(id))
        || scope.batch_id.is_some_and(|id| id <= 0)
    {
        return Err(ApiError::bad("invalid device or batch identifier"));
    }
    #[cfg(feature = "postgres-storage")]
    if let Some(db) = app.pg().await? {
        return Ok(Json(storage::postgres::list_tasks(&db, scope).await?));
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
         WHERE group_id = ?1 AND tasks.id > ?2 AND (?3 IS NULL OR device_id = ?3) AND (?4 IS NULL OR batch_id=?4)
         ORDER BY tasks.id {order}",
    ))?;
    let rows = query.query_map(
        params![scope.group, scope.after, scope.device, scope.batch_id],
        |row| {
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
        },
    )?;
    let mut results = Vec::new();
    for row in rows {
        let (id, batch_id, device, stored_action, status, attempt, lease_until, detail) = row?;
        let action: Action = serde_json::from_str(&stored_action).map_err(ApiError::internal)?;
        let action = action
            .for_device(&device)
            .ok_or_else(|| ApiError::internal("missing snapshot target for task"))?;
        results.push(storage::TaskSummary {
            id,
            batch_id,
            device,
            action,
            status,
            attempt,
            lease_until,
            detail,
        });
    }
    Ok(Json(results))
}

async fn events(
    actor: Actor,
    State(app): State<App>,
    Query(scope): Query<GroupQuery>,
) -> Result<Json<Vec<storage::AuditRecord>>, ApiError> {
    actor.operator_group(&scope.group, false)?;
    #[cfg(feature = "postgres-storage")]
    if let Some(db) = app.pg().await? {
        return Ok(Json(storage::postgres::list_events(&db, scope).await?));
    }
    let db = app.db()?;
    require_group(&db, &scope.group)?;
    let mut query = db.prepare(
        "SELECT id, actor, event, object, attempt, at FROM events
         WHERE group_id = ?1 AND id > ?2 ORDER BY id LIMIT 200",
    )?;
    let rows = query.query_map(params![scope.group, scope.after], |row| {
        Ok(storage::AuditRecord {
            id: row.get(0)?,
            actor: row.get(1)?,
            event: row.get(2)?,
            object: row.get(3)?,
            attempt: row.get(4)?,
            at: row.get(5)?,
        })
    })?;
    Ok(Json(rows.collect::<Result<_, _>>()?))
}

impl From<storage::TaskError> for ApiError {
    fn from(error: storage::TaskError) -> Self {
        match error {
            storage::TaskError::Sql(error) => error.into(),
            #[cfg(feature = "postgres-storage")]
            storage::TaskError::Pg(error) => Self::postgres_sql(&error),
            storage::TaskError::InvalidAction(error) => Self::internal(error),
            storage::TaskError::InvalidModuleReceipt => {
                Self::bad("module or script receipt does not match assignment")
            }
            storage::TaskError::MissingSnapshotTarget => {
                Self::internal("missing snapshot target for task")
            }
            storage::TaskError::AttemptOverflow => Self::internal("attempt overflow"),
            storage::TaskError::InactiveKey => Self::unauthorized(),
            storage::TaskError::Missing => Self::missing(),
            storage::TaskError::LeaseConflict => {
                Self::conflict("report does not match the current lease")
            }
        }
    }
}

async fn claim(
    actor: Actor,
    State(app): State<App>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let capable = headers
        .get("x-stratum-module-install")
        .is_some_and(|v| v == "1");
    let report_capable = headers
        .get("x-stratum-module-read-report")
        .is_some_and(|v| v == "1");
    let lifecycle_capable = headers
        .get("x-stratum-module-lifecycle")
        .is_some_and(|v| v == "1");
    let script_capable = headers
        .get("x-stratum-script-run")
        .is_some_and(|v| v == "1");
    let (device, group, credential) = actor.agent()?;
    let audit_actor = actor.audit_id();
    let agent = storage::TaskAgent {
        device,
        group,
        credential: credential.as_ref(),
        audit_actor: &audit_actor,
    };
    #[cfg(feature = "postgres-storage")]
    if let Some(mut db) = app.pg().await? {
        return Ok(
            match storage::postgres::claim_task_capable(
                &mut db,
                agent,
                capable,
                script_capable,
                lifecycle_capable,
                report_capable,
            )
            .await?
            {
                Some(assignment) => Json(assignment).into_response(),
                None => StatusCode::NO_CONTENT.into_response(),
            },
        );
    }
    let mut db = app.db()?;
    Ok(
        match storage::claim_task(
            &mut db,
            agent,
            capable,
            script_capable,
            lifecycle_capable,
            report_capable,
        )? {
            Some(assignment) => Json(assignment).into_response(),
            None => StatusCode::NO_CONTENT.into_response(),
        },
    )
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
    let audit_actor = actor.audit_id();
    let agent = storage::TaskAgent {
        device,
        group,
        credential: credential.as_ref(),
        audit_actor: &audit_actor,
    };
    #[cfg(feature = "postgres-storage")]
    if let Some(mut db) = app.pg().await? {
        storage::postgres::report_task(&mut db, agent, id, input).await?;
        return Ok(StatusCode::NO_CONTENT);
    }
    let mut db = app.db()?;
    storage::report_task(&mut db, agent, id, input)?;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests;
