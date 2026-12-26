use std::{
    sync::{Arc, Mutex, MutexGuard, RwLock},
    time::Duration,
};

use axum::{
    extract::{Path, Query, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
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
use axum::{extract::FromRequestParts, Router};

mod artifact_transfer;
mod auth;
mod catalog;
mod config;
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
mod routes;
mod script_run;
pub(crate) mod service_lease_signer;
mod service_operations;
mod storage;
mod task_routes;

use auth::{bearer_token, fingerprint, Actor};
use error::{registration_error, ApiError};
use registry::{require_group, GroupQuery};
pub use routes::router;
use task_routes::dispatch_checked;
#[cfg(test)]
use task_routes::{claim, report};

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
