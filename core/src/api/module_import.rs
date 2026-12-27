//! Online signed module admission, independent of lifecycle dispatch.
use super::*;
use crate::modules::{
    admission_journal::{ClaimedRelease, ErrorKind as JournalErrorKind},
    package::ValidatedPackage,
};
use axum::{extract::FromRequestParts, http::request::Parts};

pub(super) const MAX_IMPORT_BODY: usize = crate::modules::package::MAX_PACKAGE;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ImportInput {
    pub(super) signed_release: crate::module_bundle::SignedRelease,
    artifact_base64: String,
}

/// Direct JSON uploads have not been decoded yet. Registry packages carry
/// the exact decoded artifact already checked against the selected index.
pub(super) enum AdmissionInput {
    Upload(ImportInput),
    Package(ValidatedPackage),
}

impl AdmissionInput {
    fn signed_release(&self) -> &crate::module_bundle::SignedRelease {
        match self {
            Self::Upload(input) => &input.signed_release,
            Self::Package(package) => package.signed_release(),
        }
    }

    fn into_parts(self) -> Result<(crate::module_bundle::SignedRelease, Vec<u8>), ApiError> {
        use base64::Engine;
        match self {
            Self::Package(package) => Ok(package.into_parts()),
            Self::Upload(input) => {
                let limit = crate::module_bundle::MAX_ARTIFACT.div_ceil(3) * 4;
                if input.artifact_base64.len() > limit {
                    return Err(ApiError::bad("artifact too large"));
                }
                let artifact = base64::engine::general_purpose::STANDARD
                    .decode(input.artifact_base64)
                    .map_err(|_| ApiError::bad("invalid artifact encoding"))?;
                if artifact.len() > crate::module_bundle::MAX_ARTIFACT {
                    return Err(ApiError::bad("artifact too large"));
                }
                Ok((input.signed_release, artifact))
            }
        }
    }
}

/// Authorize and reserve the single upload slot before reading large JSON.
pub(super) struct ImportAuthorization(pub(super) tokio::sync::OwnedSemaphorePermit);
impl FromRequestParts<App> for ImportAuthorization {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, app: &App) -> Result<Self, Self::Rejection> {
        Actor::from_request_parts(parts, app).await?.admin()?;
        if !app.0.module_import_enabled {
            return Err(ApiError(
                StatusCode::SERVICE_UNAVAILABLE,
                "online catalog import not enabled",
            ));
        }
        let slot = Arc::clone(&app.module_state()?.import)
            .try_acquire_owned()
            .map_err(|error| match error {
                tokio::sync::TryAcquireError::NoPermits => {
                    ApiError::conflict("another catalog import is active")
                }
                tokio::sync::TryAcquireError::Closed => ApiError::internal("module import slot"),
            })?;
        Ok(Self(slot))
    }
}

pub(super) async fn import(
    ImportAuthorization(slot): ImportAuthorization,
    State(app): State<App>,
    Json(input): Json<ImportInput>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    import_with_guard(slot, app, AdmissionInput::Upload(input), |_| Ok(())).await
}

/// Keep admission's trust checks, journal, receipt and publication path shared.
/// External discovery can add an exact fresh-index precondition, returning a
/// guard that remains owned for the whole non-cancellable admission worker.
pub(super) async fn import_with_guard<T: Send + 'static>(
    slot: tokio::sync::OwnedSemaphorePermit,
    app: App,
    input: AdmissionInput,
    before: impl FnOnce(&App) -> Result<T, ApiError> + Send + 'static,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    // Signature verification, catalog rescans, fsync and atomic publication
    // can block on disk. Do not hold a reader lock or a Tokio worker.
    let receipt = tokio::task::spawn_blocking(move || {
        // Retain the slot even if the HTTP request is cancelled while the
        // blocking worker is completing publication or recording an error.
        let _slot = slot;
        let _guard = before(&app)?;
        let claimed = app
            .0
            .module_admission_journal
            .as_ref()
            .map(|_| ClaimedRelease::from_release(&input.signed_release().release));
        match import_release(&app, input) {
            Ok(receipt) => Ok(receipt),
            Err(failure) => {
                if let (Some(journal), Some(claimed)) = (&app.0.module_admission_journal, claimed) {
                    if let Err(error) = journal.record(failure.kind, claimed) {
                        eprintln!("module admission error journal write failed: {error}");
                        return Err(ApiError(
                            StatusCode::SERVICE_UNAVAILABLE,
                            "module admission error journal unavailable; inspect catalog outcome",
                        ));
                    }
                }
                Err(failure.api)
            }
        }
    })
    .await
    .map_err(ApiError::internal)??;
    let status = if receipt.status == "imported" {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    Ok((status, Json(json!(receipt))))
}

struct ImportFailure {
    api: ApiError,
    kind: JournalErrorKind,
}
impl From<ApiError> for ImportFailure {
    fn from(api: ApiError) -> Self {
        let kind = match api.0 {
            StatusCode::BAD_REQUEST => JournalErrorKind::Rejected,
            StatusCode::CONFLICT => JournalErrorKind::Conflict,
            StatusCode::SERVICE_UNAVAILABLE => JournalErrorKind::Unavailable,
            _ => JournalErrorKind::Internal,
        };
        Self { api, kind }
    }
}

fn admission_error(failure: crate::modules::admission::AdmissionFailure) -> ImportFailure {
    use crate::modules::admission::AdmissionFailureKind;
    match failure.kind {
        AdmissionFailureKind::Rejected => ApiError::bad(failure.message).into(),
        AdmissionFailureKind::Conflict => ApiError::conflict(failure.message).into(),
        AdmissionFailureKind::Unavailable => {
            eprintln!("module catalog admission unavailable: {}", failure.message);
            ApiError(
                StatusCode::SERVICE_UNAVAILABLE,
                "module catalog temporarily unavailable",
            )
            .into()
        }
        AdmissionFailureKind::Uncertain => {
            eprintln!(
                "module catalog admission outcome uncertain: {}",
                failure.message
            );
            ImportFailure {
                api: ApiError(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "module admission outcome uncertain; inspect catalog before retrying",
                ),
                kind: JournalErrorKind::Uncertain,
            }
        }
    }
}

fn refresh_error(error: impl std::fmt::Display) -> ImportFailure {
    eprintln!("module catalog view refresh failed after admission: {error}");
    ImportFailure {
        api: ApiError(
            StatusCode::SERVICE_UNAVAILABLE,
            "module catalog view unavailable after admission; inspect catalog before retrying",
        ),
        kind: JournalErrorKind::Uncertain,
    }
}

fn import_release(
    app: &App,
    input: AdmissionInput,
) -> Result<crate::modules::admission::Admission, ImportFailure> {
    let state = app.module_state()?;
    let (signed_release, artifact) = input.into_parts()?;
    let catalog = app.module_catalog()?;
    let root = catalog.root().to_path_buf();
    let trust = catalog.trust_store().clone();
    let mut receipt = crate::modules::admission::admit_signed(
        &root,
        trust.clone(),
        signed_release,
        artifact,
        true,
        crate::module_catalog::AdmissionSource::HttpsAdmin,
    )
    .map_err(admission_error)?;
    // Reopen and verify every catalog entry before publishing the new view.
    // The old verified catalog remains usable if the refresh fails.
    let refreshed =
        crate::module_catalog::Catalog::open_with_trust(&root, trust).map_err(refresh_error)?;
    *state
        .current
        .write()
        .map_err(|_| refresh_error("module catalog snapshot lock"))? = Arc::new(refreshed);
    receipt.restart_required = false;
    eprintln!(
        "module catalog import: {} {} {} by {}",
        receipt.status, receipt.id, receipt.version, receipt.publisher
    );
    Ok(receipt)
}
