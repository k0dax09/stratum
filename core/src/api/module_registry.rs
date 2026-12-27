//! Administrative discovery is distinct from catalog admission and dispatch.
use super::*;
use crate::modules::{
    package,
    registry_cache::Cache,
    registry_index::{self, SearchFilters, Selector, VerifiedIndex, MAX_INDEX},
    registry_transport::RegistryTransport,
};
use serde::Serialize;
use std::{io::Read, os::unix::fs::OpenOptionsExt, path::Path};

pub(super) struct Registry {
    id: String,
    key: [u8; 32],
    transport: RegistryTransport,
    cache: Cache,
    snapshot: RwLock<Snapshot>,
    // Serializes refresh/import across the entire network and admission
    // operation. Read-only views never require a network request.
    gate: Arc<tokio::sync::Semaphore>,
}

struct Snapshot {
    index: Option<VerifiedIndex>,
    uncertain: bool,
}
impl Registry {
    pub(super) fn configured(
        app: &App,
        tls: bool,
    ) -> Result<Option<Self>, Box<dyn std::error::Error>> {
        let vars = [
            "STRATUM_CORE_MODULE_REGISTRY_ID",
            "STRATUM_CORE_MODULE_REGISTRY_KEY",
            "STRATUM_CORE_MODULE_REGISTRY_ORIGIN",
            "STRATUM_CORE_MODULE_REGISTRY_CA",
            "STRATUM_CORE_MODULE_REGISTRY_CACHE",
        ];
        match std::env::var("STRATUM_CORE_MODULE_REGISTRY").as_deref() {
            Err(std::env::VarError::NotPresent) | Ok("0") => {
                if vars.iter().any(|var| std::env::var_os(var).is_some()) {
                    return Err("registry configuration requires explicit opt-in".into());
                }
                return Ok(None);
            }
            Ok("1") if tls => {}
            _ => return Err("module registry requires explicit opt-in and HTTPS".into()),
        }
        let catalog = app
            .module_catalog()
            .map_err(|_| "registry requires a configured catalog")?;
        let id = std::env::var(vars[0])?;
        if !crate::module_bundle::valid_id(&id) {
            return Err("invalid registry id".into());
        }
        let key = crate::module_bundle::decode_hex::<32>(&std::env::var(vars[1])?)
            .filter(|key| key != &[0; 32])
            .ok_or("invalid registry public key")?;
        if catalog.trust_store().contains_key(&key) {
            return Err("registry key must be distinct from publisher keys".into());
        }
        let origin = std::env::var(vars[2])?;
        let mut ca = Vec::new();
        let ca_file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(std::env::var_os(vars[3]).ok_or("registry CA missing")?)?;
        if !ca_file.metadata()?.is_file() {
            return Err("registry CA must be a regular PEM bundle".into());
        }
        ca_file.take(1024 * 1024 + 1).read_to_end(&mut ca)?;
        if ca.is_empty() || ca.len() > 1024 * 1024 {
            return Err("invalid registry CA bundle size".into());
        }
        let path =
            std::path::PathBuf::from(std::env::var_os(vars[4]).ok_or("registry cache missing")?);
        let parent = path.parent().ok_or("registry cache directory missing")?;
        if path.starts_with(catalog.root()) || catalog.root().starts_with(parent) {
            return Err(
                "registry cache requires a dedicated private directory outside catalog".into(),
            );
        }
        let transport = RegistryTransport::new(&origin, &ca)?;
        Ok(Some(Self::open(id, key, transport, &path)?))
    }

    pub(super) fn open(
        id: String,
        key: [u8; 32],
        transport: RegistryTransport,
        path: &Path,
    ) -> Result<Self, &'static str> {
        let (cache, index) = Cache::open(path, &id, &key)?;
        Ok(Self {
            id,
            key,
            transport,
            cache,
            snapshot: RwLock::new(Snapshot {
                index,
                uncertain: false,
            }),
            gate: Arc::new(tokio::sync::Semaphore::new(1)),
        })
    }
    fn obtain(&self) -> Result<tokio::sync::OwnedSemaphorePermit, ApiError> {
        self.gate
            .clone()
            .try_acquire_owned()
            .map_err(|_| ApiError::conflict("registry operation in progress"))
    }
    fn snapshot(&self) -> Result<std::sync::RwLockReadGuard<'_, Snapshot>, ApiError> {
        let state = self
            .snapshot
            .read()
            .map_err(|_| ApiError::internal("registry snapshot lock"))?;
        if state.uncertain {
            return Err(unavailable());
        }
        Ok(state)
    }
    fn view(&self, filters: &SearchFilters) -> Result<Response, ApiError> {
        let state = self.snapshot()?;
        let now = registry_index::now().map_err(ApiError::internal)?;
        Ok(match state.index.as_ref() {
            Some(index) => Json(index.projection(now, filters)).into_response(),
            None => Json(json!({
                "registry_id":self.id,"sequence":null,"generated_at":null,"expires_at":null,"status":"empty","releases":[]
            })).into_response(),
        })
    }
    fn accept(&self, bytes: &[u8]) -> Result<Json<Value>, ApiError> {
        let next = VerifiedIndex::verify(bytes, &self.id, &self.key).map_err(|_| upstream())?;
        let now = registry_index::now().map_err(ApiError::internal)?;
        let state = self.snapshot()?;
        if !next.fresh(now)
            || state
                .index
                .as_ref()
                .is_some_and(|previous| !next.can_advance(previous))
        {
            return Err(ApiError::conflict(
                "registry index is expired, stale, future or conflicting",
            ));
        }
        drop(state);
        let published = self.cache.publish(bytes);
        let mut state = self
            .snapshot
            .write()
            .map_err(|_| ApiError::internal("registry snapshot lock"))?;
        if published.is_err() {
            // Publication may have become durable despite a late fsync error.
            // Refuse all reads/imports until explicit restart re-verifies disk.
            state.uncertain = true;
            return Err(unavailable());
        }
        let result = next.view(now);
        state.index = Some(next);
        Ok(Json(result))
    }
    fn select(&self, selector: &Selector) -> Result<registry_index::Entry, ApiError> {
        let state = self.snapshot()?;
        let now = registry_index::now().map_err(ApiError::internal)?;
        state
            .index
            .as_ref()
            .and_then(|index| index.select(selector, now))
            .cloned()
            .ok_or_else(|| ApiError::conflict("registry selection is not in the fresh exact index"))
    }
}
fn unavailable() -> ApiError {
    ApiError(
        StatusCode::SERVICE_UNAVAILABLE,
        "module registry unavailable",
    )
}
fn upstream() -> ApiError {
    ApiError(
        StatusCode::BAD_GATEWAY,
        "registry response could not be verified",
    )
}
fn registry(app: &App) -> Result<&Registry, ApiError> {
    app.0.module_registry.as_ref().ok_or_else(unavailable)
}
pub(super) async fn list(
    actor: Actor,
    State(app): State<App>,
    filters: Result<Query<SearchFilters>, axum::extract::rejection::QueryRejection>,
) -> Result<Response, ApiError> {
    actor.admin()?;
    let Query(filters) = filters.map_err(|_| ApiError::bad("invalid registry search query"))?;
    if !filters.valid() {
        return Err(ApiError::bad("invalid registry search filter"));
    }
    registry(&app)?.view(&filters)
}
#[derive(Serialize)]
pub(super) struct RegistryImportPreview {
    sequence: u64,
    entry: registry_index::Entry,
    catalog_status: &'static str,
    local_release: Option<crate::module_bundle::Release>,
    publisher_policy: &'static str,
    historical_version_reserved: bool,
    import_enabled: bool,
    package_verification: &'static str,
}

/// Advisory comparison of a fresh signed discovery selection with the
/// currently loaded local catalog and policy. Never fetch package bytes, take
/// an admission slot, authorize a publisher signature, or queue a task.
pub(super) async fn preview_import(
    actor: Actor,
    State(app): State<App>,
    input: Result<Json<Selector>, axum::extract::rejection::JsonRejection>,
) -> Result<Json<RegistryImportPreview>, ApiError> {
    actor.admin()?;
    let service = registry(&app)?;
    let Json(selector) = input.map_err(|_| ApiError::bad("invalid registry selector"))?;
    if !selector.valid() {
        return Err(ApiError::bad("invalid registry selector"));
    }
    let entry = service.select(&selector)?;
    let catalog = app.module_catalog()?;
    let trust = catalog.trust_store();
    let local_release = catalog
        .get_for_verification(&entry.id, &entry.version)
        .map(|signed| signed.release.clone());
    let catalog_status = match &local_release {
        None => "absent",
        Some(local)
            if local.publisher == entry.publisher && local.sha256 == entry.artifact_sha256 =>
        {
            "matching_identity_and_artifact"
        }
        Some(_) => "conflicting_identity_or_artifact",
    };
    let publisher_policy = if trust.is_revoked(&entry.id) {
        "revoked"
    } else if trust.select(&entry.id, Some(&entry.publisher)).is_ok() {
        "identity_allowed"
    } else {
        "identity_not_allowed"
    };
    let historical_version_reserved = trust.is_historical_version(&entry.id, &entry.version);
    Ok(Json(RegistryImportPreview {
        sequence: selector.sequence,
        entry,
        catalog_status,
        local_release,
        publisher_policy,
        historical_version_reserved,
        import_enabled: app.0.module_import_enabled,
        package_verification: "not_checked",
    }))
}

pub(super) async fn refresh(actor: Actor, State(app): State<App>) -> Result<Json<Value>, ApiError> {
    actor.admin()?;
    let service = registry(&app)?;
    let gate = service.obtain()?;
    drop(service.snapshot()?);
    let bytes = service
        .transport
        .fetch_index(MAX_INDEX)
        .await
        .map_err(|_| upstream())?;
    // Keep the gate owned by the worker through synchronous verification/fsync,
    // even if the request disconnects.
    tokio::task::spawn_blocking(move || {
        let _gate = gate;
        registry(&app)?.accept(&bytes)
    })
    .await
    .map_err(ApiError::internal)?
}
pub(super) async fn import(
    module_import::ImportAuthorization(slot): module_import::ImportAuthorization,
    State(app): State<App>,
    input: Result<Json<Selector>, axum::extract::rejection::JsonRejection>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let service = registry(&app)?;
    let Json(selector) = input.map_err(|_| ApiError::bad("invalid registry selector"))?;
    if !selector.valid() {
        return Err(ApiError::bad("invalid registry selector"));
    }
    let gate = service.obtain()?;
    let entry = service.select(&selector)?;
    let bytes = service
        .transport
        .fetch_package(&entry.package_sha256, entry.package_size)
        .await
        .map_err(|_| upstream())?;
    let checked = tokio::task::spawn_blocking(move || {
        if bytes.len() != entry.package_size
            || Some(registry_index::hash(&bytes))
                != crate::module_bundle::decode_hex::<32>(&entry.package_sha256)
        {
            return Err(upstream());
        }
        let package = package::decode(&bytes).map_err(|_| upstream())?;
        let release = &package.signed_release().release;
        if release.id != entry.id
            || release.version != entry.version
            || release.publisher != entry.publisher
            || release.sha256 != entry.artifact_sha256
        {
            return Err(upstream());
        }
        Ok::<_, ApiError>((module_import::AdmissionInput::Package(package), gate, slot))
    })
    .await
    .map_err(ApiError::internal)??;
    let (input, gate, slot) = checked;
    // Explicit admission still uses the publisher policy, not the registry key.
    // Recheck freshness when the shared blocking admission worker actually
    // starts, and retain the registry slot until it finishes.
    module_import::import_with_guard(slot, app, input, move |app| {
        registry(app)?.select(&selector)?;
        Ok(gate)
    })
    .await
}
