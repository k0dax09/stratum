use std::{
    sync::{Arc, Mutex, MutexGuard, RwLock},
    time::Duration,
};

use axum::{
    extract::{DefaultBodyLimit, Path, Query, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{delete, get, post},
    Json, Router,
};
use ring::{
    digest, hmac,
    rand::{SecureRandom, SystemRandom},
};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::contract::Action;
#[cfg(test)]
use axum::extract::FromRequestParts;

mod auth;
mod catalog;
mod enrollment;
mod error;
mod module_catalog_view;
mod module_install;
mod policy_status;
#[cfg(feature = "postgres-storage")]
mod postgres_runtime;
mod recovery;
mod registry;
mod rollout_plan;
mod script_run;
mod storage;
mod task_routes;

use auth::{bearer_token, fingerprint, Actor};
use error::{registration_error, ApiError};
use registry::{require_group, GroupQuery};
use task_routes::dispatch;
#[cfg(test)]
use task_routes::{claim, report};

#[derive(Clone, Copy)]
pub struct SecureTransport;

#[derive(Clone)]
pub struct App(Arc<Inner>);

struct Inner {
    db: Backend,
    auth_key: hmac::Key,
    admin_tag: hmac::Tag,
    modules: Option<CatalogState>,
    module_import_enabled: bool,
    _module_policy_lock: Option<std::fs::File>,
    module_policy_history: Option<crate::modules::trust_apply::PolicyHistory>,
    scripts: Option<crate::script_catalog::Catalog>,
}

// Readers hold immutable verified snapshots, not a lock over filesystem I/O.
// Only one import publishes a new view at a time; existing readers finish
// using the exact release metadata they already selected.
struct CatalogState {
    current: RwLock<Arc<crate::module_catalog::Catalog>>,
    import: Mutex<()>,
}

impl CatalogState {
    fn new(catalog: crate::module_catalog::Catalog) -> Self {
        Self {
            current: RwLock::new(Arc::new(catalog)),
            import: Mutex::new(()),
        }
    }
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
        db.execute_batch(crate::db::SQLITE_SCHEMA)?;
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
            module_import_enabled: false,
            _module_policy_lock: None,
            module_policy_history: None,
            scripts: None,
        })))
    }

    fn module_state(&self) -> Result<&CatalogState, ApiError> {
        self.0.modules.as_ref().ok_or(module_install::UNAVAILABLE)
    }

    fn module_catalog(&self) -> Result<Arc<crate::module_catalog::Catalog>, ApiError> {
        self.module_state()?
            .current
            .read()
            .map(|view| Arc::clone(&view))
            .map_err(|_| ApiError::internal("module catalog snapshot lock"))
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
        let trust = if let Some(policy_path) = std::env::var_os("STRATUM_CORE_MODULE_TRUST_FILE") {
            if std::env::var_os("STRATUM_CORE_MODULE_PUBLISHER").is_some()
                || std::env::var_os("STRATUM_CORE_MODULE_PUBLISHER_KEY").is_some()
            {
                return Err(
                    "configure either a publisher policy file or one publisher and key".into(),
                );
            }
            use crate::publisher_trust::policy_document::{self, PolicyDocument};
            let path = std::path::Path::new(&policy_path);
            let lock = policy_document::lock_directory(path, false)?;
            let document = PolicyDocument::read(path)?;
            let trust = document.trust()?;
            let inner = Arc::get_mut(&mut app.0)
                .ok_or("module policy must be configured before serving")?;
            inner.module_policy_history = Some(
                crate::modules::trust_apply::PolicyHistory::from_document(&document),
            );
            inner._module_policy_lock = Some(lock);
            Some(trust)
        } else {
            crate::publisher_trust::TrustStore::configured(
                "STRATUM_CORE_MODULE_TRUST_FILE",
                "STRATUM_CORE_MODULE_PUBLISHER",
                "STRATUM_CORE_MODULE_PUBLISHER_KEY",
            )?
        };
        match (root, trust) {
            (None, None) => {}
            (Some(root), Some(trust)) if tls => {
                let catalog = crate::module_catalog::Catalog::open_with_trust(
                    std::path::Path::new(&root),
                    trust,
                )?;
                Arc::get_mut(&mut app.0)
                    .ok_or("module catalog must be configured before serving")?
                    .modules = Some(CatalogState::new(catalog));
            }
            _ => {
                return Err(
                    "module catalog needs directory, explicit publisher trust and HTTPS".into(),
                )
            }
        }
        match std::env::var("STRATUM_CORE_MODULE_IMPORT").as_deref() {
            Ok("1") if tls && app.0.modules.is_some() => {
                Arc::get_mut(&mut app.0)
                    .ok_or("catalog import must be configured before serving")?
                    .module_import_enabled = true;
            }
            Err(std::env::VarError::NotPresent) | Ok("0") => {}
            _ => {
                return Err(
                    "module import needs explicit opt-in, configured catalog and HTTPS".into(),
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
        .route(
            "/v1/groups",
            get(registry::groups).post(registry::create_group),
        )
        .route(
            "/v1/devices",
            get(registry::devices).post(registry::register_device),
        )
        .route("/v1/devices/{id}", get(registry::device))
        .route("/v1/devices/{id}/key", delete(enrollment::revoke))
        .route("/v1/devices/{id}/key/reissue", post(enrollment::reissue))
        .route(
            "/v1/devices/{id}/recovery-key",
            axum::routing::put(recovery::register_key),
        )
        .route("/v1/invitations", post(enrollment::create_invitation))
        .route("/v1/packages", get(catalog::list).put(catalog::replace))
        .route("/v1/operators", post(registry::register_operator))
        .route("/v1/tasks", get(task_routes::tasks).post(dispatch))
        .route("/v1/scripts", get(script_run::list))
        .route("/v1/scripts/run", post(script_run::run))
        .route(
            "/v1/agent/script-artifacts/{task_id}",
            get(script_run::artifact),
        )
        .route("/v1/modules", get(module_catalog_view::list))
        .route("/v1/modules/revoked", get(module_catalog_view::revoked))
        .route(
            "/v1/modules/trust-history",
            get(module_catalog_view::trust_history),
        )
        .route("/v1/modules/trust-status", get(policy_status::status))
        .route(
            "/v1/modules/admissions",
            get(module_catalog_view::admissions),
        )
        .route(
            "/v1/modules/import",
            post(module_install::import)
                .layer(DefaultBodyLimit::max(module_install::MAX_IMPORT_BODY)),
        )
        .route("/v1/modules/install", post(module_install::install))
        .route("/v1/modules/replace", post(module_install::replace))
        .route("/v1/modules/remove", post(module_install::remove))
        .route("/v1/modules/status", post(module_install::status))
        .route("/v1/modules/invoke", post(module_install::invoke))
        .route(
            "/v1/agent/module-artifacts/{task_id}",
            get(module_install::artifact),
        )
        .route("/v1/batches/{id}/cancel", post(task_routes::cancel_batch))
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
        .route("/v1/events", get(task_routes::events))
        .route("/v1/agent/enroll", post(enrollment::enroll))
        .route("/v1/agent/claim", post(task_routes::claim))
        .route("/v1/agent/recovery-proofs", post(recovery::accept_proof))
        .route("/v1/agent/tasks/{id}/report", post(task_routes::report))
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

#[cfg(test)]
mod tests;
