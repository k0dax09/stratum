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

mod artifact_transfer;
mod auth;
mod catalog;
mod enrollment;
mod error;
mod headers;
mod module_catalog_view;
mod module_import;
mod module_install;
mod module_observations;
mod module_registry;
mod policy_status;
#[cfg(feature = "postgres-storage")]
mod postgres_runtime;
mod reconciliation;
mod recovery;
mod recovery_health;
mod registry;
mod rollout_plan;
mod script_run;
pub(crate) mod service_lease_signer;
mod service_operations;
mod storage;
mod task_routes;

use auth::{bearer_token, fingerprint, Actor};
use error::{registration_error, ApiError};
use registry::{require_group, GroupQuery};
#[cfg(test)]
use task_routes::{claim, report};
use task_routes::{dispatch, dispatch_checked};

#[derive(Clone, Copy)]
pub struct SecureTransport;

#[derive(Clone)]
pub struct App(Arc<Inner>);

struct Inner {
    db: Backend,
    service_operations: Option<service_operations::Experiment>,
    auth_key: hmac::Key,
    admin_tag: hmac::Tag,
    modules: Option<CatalogState>,
    module_import_enabled: bool,
    module_registry: Option<module_registry::Registry>,
    module_admission_journal: Option<crate::modules::admission_journal::AdmissionJournal>,
    _module_policy_lock: Option<std::fs::File>,
    module_policy_history: Option<crate::modules::trust_apply::PolicyHistory>,
    scripts: Option<crate::script_catalog::Catalog>,
    artifact_limiter: Option<artifact_transfer::ArtifactLimiter>,
}

// Readers hold immutable verified snapshots, not a lock over filesystem I/O.
// One import owns an upload slot from before body decoding through atomic
// publication; existing readers finish using their verified snapshot.
struct CatalogState {
    current: RwLock<Arc<crate::module_catalog::Catalog>>,
    import: Arc<tokio::sync::Semaphore>,
}

impl CatalogState {
    fn new(catalog: crate::module_catalog::Catalog) -> Self {
        Self {
            current: RwLock::new(Arc::new(catalog)),
            import: Arc::new(tokio::sync::Semaphore::new(1)),
        }
    }
}

enum Backend {
    Sqlite(Mutex<Connection>),
    #[cfg(feature = "postgres-storage")]
    Postgres(tokio::sync::Mutex<tokio_postgres::Client>),
}

impl App {
    pub fn open(path: &str, admin_token: &str) -> Result<Self, Box<dyn std::error::Error>> {
        if !valid_token(admin_token) {
            return Err("admin token must contain 64 hexadecimal characters".into());
        }
        let db = Connection::open(path)?;
        db.busy_timeout(Duration::from_secs(5))?;
        crate::db::sqlite_version::validate(&db)?;
        db.execute_batch(crate::db::SQLITE_SCHEMA)?;
        db.execute_batch(crate::db::SQLITE_DEVICE_GROUP_INDEX)?;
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
            service_operations: None,
            auth_key,
            admin_tag,
            modules: None,
            module_import_enabled: false,
            module_registry: None,
            module_admission_journal: None,
            _module_policy_lock: None,
            module_policy_history: None,
            scripts: None,
            artifact_limiter: None,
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
        let lease_key = std::env::var_os("STRATUM_CORE_SERVICE_OPERATION_LEASE_KEY_FILE");
        let service_experiment = match std::env::var("STRATUM_CORE_SERVICE_OPERATIONS_EXPERIMENT") {
            Err(std::env::VarError::NotPresent) if lease_key.is_none() => None,
            Ok(v) if v == "1" && tls && lease_key.is_none() => Some(service_operations::Experiment::new(None)),
            Ok(v) if v == "2" && tls && bind == std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST) => {
                let path=lease_key.ok_or("signed service operation experiment requires signing key file")?;
                let signer=service_lease_signer::Signer::load(std::path::Path::new(&path))?;
                Some(service_operations::Experiment::new(Some(signer)))
            }
            _ => return Err("service operation experiment requires explicit profile; signed mode requires loopback HTTPS and private lease key".into()),
        };
        Arc::get_mut(&mut app.0)
            .ok_or("service experiment must be configured before serving")?
            .service_operations = service_experiment;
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
        if let Some(path) = std::env::var_os("STRATUM_CORE_MODULE_IMPORT_AUDIT_FILE") {
            if !tls || !app.0.module_import_enabled {
                return Err("admission error journal requires enabled HTTPS module import".into());
            }
            let path = std::path::PathBuf::from(path);
            let catalog = app
                .module_catalog()
                .map_err(|_| "module catalog unavailable")?;
            if path.starts_with(catalog.root()) {
                return Err("admission error journal must be outside the catalog directory".into());
            }
            let journal = crate::modules::admission_journal::AdmissionJournal::open(&path)?;
            Arc::get_mut(&mut app.0)
                .ok_or("admission error journal must be configured before serving")?
                .module_admission_journal = Some(journal);
        }
        let configured_registry = module_registry::Registry::configured(&app, tls)?;
        Arc::get_mut(&mut app.0)
            .ok_or("registry must be configured before serving")?
            .module_registry = configured_registry;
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
        let limiter = artifact_transfer::ArtifactLimiter::configured(&app, tls).await?;
        Arc::get_mut(&mut app.0)
            .ok_or("artifact limiter must be configured before serving")?
            .artifact_limiter = limiter;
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

// Only the real TLS transport layer inserts this extension; request headers
// alone cannot signal a secure connection.
async fn require_https(
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> Result<Response, ApiError> {
    if request.extensions().get::<SecureTransport>().is_none() {
        return Err(ApiError::forbidden());
    }
    Ok(next.run(request).await)
}
fn managed_routes() -> Router<App> {
    Router::new()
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
        .route("/v1/modules/observations", get(module_observations::status))
        .route(
            "/v1/modules/update-candidates",
            get(module_observations::update_candidates),
        )
        .route(
            "/v1/modules/update-overview",
            get(module_observations::update_overview),
        )
        .route(
            "/v1/modules/admissions",
            get(module_catalog_view::admissions),
        )
        .route(
            "/v1/modules/admission-errors",
            get(module_catalog_view::admission_errors),
        )
        .route(
            "/v1/modules/import",
            post(module_import::import)
                .layer(DefaultBodyLimit::max(module_import::MAX_IMPORT_BODY)),
        )
        .route("/v1/module-registry/releases", get(module_registry::list))
        .route(
            "/v1/module-registry/refresh",
            post(module_registry::refresh),
        )
        .route(
            "/v1/module-registry/import-preview",
            post(module_registry::preview_import).layer(DefaultBodyLimit::max(2048)),
        )
        .route(
            "/v1/module-registry/import",
            post(module_registry::import).layer(DefaultBodyLimit::max(2048)),
        )
        .route("/v1/modules/install", post(module_install::install))
        .route(
            "/v1/modules/install-preview",
            post(module_install::preview_install),
        )
        .route("/v1/modules/replace", post(module_install::replace))
        .route("/v1/modules/remove", post(module_install::remove))
        .route("/v1/modules/status", post(module_install::status))
        .route("/v1/modules/invoke", post(module_install::invoke))
        .route(
            "/v1/agent/module-artifacts/{task_id}",
            get(module_install::artifact),
        )
        .route("/v1/reconciliation/fences", get(reconciliation::list))
        .route(
            "/v1/service-operations/epoch",
            post(service_operations::activate).layer(DefaultBodyLimit::max(256)),
        )
        .route(
            "/v1/service-operations",
            post(service_operations::admit).layer(DefaultBodyLimit::max(2048)),
        )
        .route(
            "/v1/service-operations/{id}",
            get(service_operations::inspect),
        )
        .route(
            "/v1/agent/service-operations/{id}/claim",
            post(service_operations::claim).layer(DefaultBodyLimit::max(256)),
        )
        .route(
            "/v1/agent/service-operations/receipt",
            post(service_operations::report).layer(DefaultBodyLimit::max(2048)),
        )
        .route_layer(axum::middleware::from_fn(require_https))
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
        .merge(managed_routes())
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
            "/v1/rollouts/{id}/recovery/health-challenges",
            post(recovery_health::issue_challenge),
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
        .route(
            "/v1/agent/recovery-proofs",
            post(recovery::accept_proof).layer(axum::middleware::from_fn(require_https)),
        )
        .route(
            "/v1/agent/recovery-health-proofs",
            post(recovery_health::accept_proof).layer(axum::middleware::from_fn(require_https)),
        )
        .route("/v1/agent/tasks/{id}/report", post(task_routes::report))
        .layer(DefaultBodyLimit::max(16 * 1024))
        .with_state(app)
}

pub(crate) use crate::identity::valid_id;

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
