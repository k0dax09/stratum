//! Signed module lifecycle and ephemeral script execution.
use crate::contract::{Assignment, ARTIFACT_RETRY_HEADER};
use reqwest::{blocking::Client, StatusCode, Url};
use std::{error::Error, io::Read};

/// A deferred download did not start local execution. Its poll fails
/// without a terminal report; the server may deliver a new lease later.
pub(super) enum ManagedFailure {
    Rejected(&'static str),
    Deferred(Box<dyn Error>),
}

impl From<&'static str> for ManagedFailure {
    fn from(reason: &'static str) -> Self {
        Self::Rejected(reason)
    }
}

pub(super) fn install_module(
    client: &Client,
    base: &Url,
    token: &str,
    assignment: &Assignment,
    signed: &crate::module_bundle::SignedRelease,
) -> Result<String, ManagedFailure> {
    use crate::module_bundle;
    if std::env::var("STRATUM_CORE_MODULE_INSTALL_GRANT").as_deref() != Ok("module.install") {
        return Err("module.install is not granted".into());
    }
    let allow = std::env::var("STRATUM_CORE_MODULE_INSTALL_ALLOWLIST")
        .map_err(|_| "module install allowlist not configured")?;
    if !allow.split(',').any(|id| id == signed.release.id) {
        return Err("module outside local install allowlist".into());
    }
    if !cfg!(all(target_os = "linux", target_arch = "x86_64"))
        || base.scheme() != "https"
        || assignment.id <= 0
        || assignment.attempt <= 0
    {
        return Err("module installation requires supported Linux and pinned HTTPS".into());
    }
    let trust = crate::publisher_trust::module_agent_trust()?;
    let (publisher, key) = trust.resolve_module_for_use(signed)?;
    crate::host::services::require_protocol(signed.release.requires_service_report())?;
    let runtime = module_bundle::RuntimeKind::from_platform(&signed.release.platform)
        .ok_or("unsupported module runtime")?;
    crate::module_runtime::resolve(runtime)?;
    let root = std::env::var_os("STRATUM_MANAGED_MODULE_DIR")
        .map(std::path::PathBuf::from)
        .ok_or("managed module root not configured")?;
    let bytes = download_artifact(
        client,
        base,
        token,
        assignment,
        signed.release.size,
        ArtifactKind::Module,
    )?;
    let result = module_bundle::install_bundle(&root, signed, &publisher, &key, &bytes)?;
    let verified = module_bundle::verify_installed_release_with_keys(
        &root,
        &signed.release.id,
        &signed.release.schema,
        &|release| trust.resolve_module_for_use(release),
    )?;
    if &verified.signed != signed {
        return Err("installed signed release differs from assignment".into());
    }
    serde_json::to_string(&module_bundle::InstallReceipt {
        module: signed.release.id.clone(),
        version: signed.release.version.clone(),
        sha256: signed.release.sha256.clone(),
        installed: true,
        result,
    })
    .map_err(|_| ManagedFailure::Rejected("cannot encode module install receipt"))
}

#[derive(Clone, Copy)]
enum ArtifactKind {
    Module,
    Script,
}

impl ArtifactKind {
    fn route(self) -> &'static str {
        match self {
            Self::Module => "module-artifacts",
            Self::Script => "script-artifacts",
        }
    }

    fn max_size(self) -> usize {
        match self {
            Self::Module => crate::module_bundle::MAX_ARTIFACT,
            Self::Script => crate::module_bundle::MAX_SCRIPT,
        }
    }

    fn rejected(self) -> &'static str {
        match self {
            Self::Module => "module download rejected or size mismatch",
            Self::Script => "script download rejected or size mismatch",
        }
    }

    fn invalid_endpoint(self) -> &'static str {
        match self {
            Self::Module => "invalid module artifact endpoint",
            Self::Script => "invalid script endpoint",
        }
    }

    fn read_failed(self) -> &'static str {
        match self {
            Self::Module => "module download failed before execution",
            Self::Script => "script download failed before execution",
        }
    }
}

fn deferred_status(status: StatusCode) -> bool {
    // Proxy timeouts and gateway failures occur before any local action.
    // Do not defer 500: the server uses it for an artifact whose verified
    // catalog bytes have changed; that existing terminal rejection stands.
    matches!(
        status,
        StatusCode::REQUEST_TIMEOUT
            | StatusCode::BAD_GATEWAY
            | StatusCode::GATEWAY_TIMEOUT
            | StatusCode::SERVICE_UNAVAILABLE
            | StatusCode::TOO_MANY_REQUESTS
            | StatusCode::UNAUTHORIZED
    )
}

fn download_artifact(
    client: &Client,
    base: &Url,
    token: &str,
    assignment: &Assignment,
    expected_size: u64,
    kind: ArtifactKind,
) -> Result<Vec<u8>, ManagedFailure> {
    let endpoint = base
        .join(&format!(
            "v1/agent/{}/{}?attempt={}",
            kind.route(),
            assignment.id,
            assignment.attempt
        ))
        .map_err(|_| kind.invalid_endpoint())?;
    let response = client
        .get(endpoint)
        .header(ARTIFACT_RETRY_HEADER, "1")
        .bearer_auth(token)
        .send()
        .map_err(|error| ManagedFailure::Deferred(error.into()))?;
    // Preserve the reqwest 401 so the outer agent loop can stop revoked
    // credentials immediately instead of reporting a terminal task result.
    if deferred_status(response.status()) {
        if let Err(error) = response.error_for_status_ref() {
            return Err(ManagedFailure::Deferred(error.into()));
        }
    }
    if response.status() != StatusCode::OK
        || response
            .content_length()
            .is_some_and(|len| len != expected_size)
    {
        return Err(ManagedFailure::Rejected(kind.rejected()));
    }
    read_artifact_body(response, expected_size, kind.max_size()).map_err(|error| match error {
        ArtifactBodyError::Size => ManagedFailure::Rejected(kind.rejected()),
        ArtifactBodyError::Read => ManagedFailure::Deferred(kind.read_failed().into()),
    })
}

#[derive(Debug, PartialEq, Eq)]
enum ArtifactBodyError {
    Size,
    Read,
}

fn read_artifact_body(
    reader: impl Read,
    expected_size: u64,
    max_size: usize,
) -> Result<Vec<u8>, ArtifactBodyError> {
    let expected = usize::try_from(expected_size).map_err(|_| ArtifactBodyError::Size)?;
    if expected == 0 || expected > max_size {
        return Err(ArtifactBodyError::Size);
    }
    // Even without Content-Length, never buffer up to the global maximum
    // for a much smaller signed artifact. Read one extra byte to prove EOF.
    let limit = expected.checked_add(1).ok_or(ArtifactBodyError::Size)?;
    let mut bytes = Vec::with_capacity(limit);
    reader
        .take(limit as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| ArtifactBodyError::Read)?;
    if bytes.len() != expected {
        return Err(ArtifactBodyError::Size);
    }
    Ok(bytes)
}

fn lifecycle_config(
    base: &Url,
    id: &str,
    grant_var: &str,
    grant: &str,
    allow_var: &str,
    verification_only: bool,
) -> Result<(std::path::PathBuf, crate::publisher_trust::TrustStore), &'static str> {
    if base.scheme() != "https" || !cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        return Err("module lifecycle requires supported Linux and pinned HTTPS");
    }
    if std::env::var(grant_var).as_deref() != Ok(grant) {
        return Err("module lifecycle grant missing");
    }
    if !std::env::var(allow_var)
        .unwrap_or_default()
        .split(',')
        .any(|entry| entry == id)
    {
        return Err("module lifecycle ID not in local allowlist");
    }
    let root = std::env::var_os("STRATUM_MANAGED_MODULE_DIR")
        .map(std::path::PathBuf::from)
        .ok_or("managed module root not configured")?;
    let trust = crate::publisher_trust::module_agent_trust()?;
    if verification_only {
        trust.select_for_verification(id, None)?;
    } else {
        trust.select(id, None)?;
    }
    Ok((root, trust))
}
pub(super) fn replace_module(
    client: &Client,
    base: &Url,
    token: &str,
    assignment: &Assignment,
    signed: &crate::module_bundle::SignedRelease,
    previous: &crate::module_bundle::ReleasePin,
    restore: bool,
) -> Result<String, ManagedFailure> {
    use crate::module_bundle;
    let (root, trust) = lifecycle_config(
        base,
        &signed.release.id,
        "STRATUM_CORE_MODULE_UPDATE_GRANT",
        "module.update",
        "STRATUM_CORE_MODULE_UPDATE_ALLOWLIST",
        false,
    )?;
    trust.resolve_module_for_use(signed)?;
    crate::host::services::require_protocol(signed.release.requires_service_report())?;
    crate::module_runtime::resolve(
        module_bundle::RuntimeKind::from_platform(&signed.release.platform)
            .ok_or("unsupported module runtime")?,
    )?;
    if assignment.id <= 0 || assignment.attempt <= 0 {
        return Err("invalid module lease".into());
    }
    let bytes = download_artifact(
        client,
        base,
        token,
        assignment,
        signed.release.size,
        ArtifactKind::Module,
    )?;
    let result = if restore {
        module_bundle::restore_bundle_with_keys(
            &root,
            previous,
            signed,
            &|r| trust.resolve_module_for_use(r),
            &bytes,
        )?
    } else {
        module_bundle::replace_bundle_with_keys(
            &root,
            previous,
            signed,
            &|r| trust.resolve_module_for_use(r),
            &bytes,
        )?
    };
    serde_json::to_string(&module_bundle::ReplaceReceipt {
        module: signed.release.id.clone(),
        previous: previous.clone(),
        current: module_bundle::ReleasePin::from_release(&signed.release),
        restore,
        result,
    })
    .map_err(|_| ManagedFailure::Rejected("cannot encode module lifecycle receipt"))
}
pub(super) fn remove_module(
    base: &Url,
    id: &str,
    previous: &crate::module_bundle::ReleasePin,
) -> Result<String, &'static str> {
    let (root, trust) = lifecycle_config(
        base,
        id,
        "STRATUM_CORE_MODULE_REMOVE_GRANT",
        "module.remove",
        "STRATUM_CORE_MODULE_REMOVE_ALLOWLIST",
        true,
    )?;
    let result = crate::module_bundle::remove_bundle_with_keys(&root, id, previous, &|r| {
        trust.resolve_module_for_verification(r)
    })?;
    serde_json::to_string(&crate::module_bundle::RemoveReceipt {
        module: id.into(),
        previous: previous.clone(),
        result,
    })
    .map_err(|_| "cannot encode module removal receipt")
}
pub(super) fn status_module(base: &Url, id: &str) -> Result<String, &'static str> {
    let (root, trust) = lifecycle_config(
        base,
        id,
        "STRATUM_CORE_MODULE_READ_GRANT",
        "module.read",
        "STRATUM_CORE_MODULE_READ_ALLOWLIST",
        true,
    )?;
    let receipt = crate::module_bundle::inspect_bundle_with_keys(&root, id, &|r| {
        trust.resolve_module_for_verification(r)
    })?;
    serde_json::to_string(&receipt).map_err(|_| "cannot encode module status")
}
pub(super) fn invoke_module(
    base: &Url,
    release: &crate::module_bundle::SignedRelease,
    input: &crate::module_bundle::InvokeInput,
) -> Result<String, &'static str> {
    let (root, trust) = lifecycle_config(
        base,
        &release.release.id,
        "STRATUM_CORE_MODULE_RUN_GRANT",
        "module.run",
        "STRATUM_CORE_MODULE_RUN_ALLOWLIST",
        false,
    )?;
    let receipt = crate::external_module::invoke_managed(&root, release, &trust, input)?;
    serde_json::to_string(&receipt).map_err(|_| "cannot encode module invocation receipt")
}
pub(super) fn run_script(
    client: &Client,
    base: &Url,
    token: &str,
    assignment: &Assignment,
    script: &crate::script_release::SignedScript,
    input: &crate::script_release::ScriptInput,
) -> Result<String, ManagedFailure> {
    if base.scheme() != "https" || assignment.id <= 0 || assignment.attempt <= 0 {
        return Err("script execution requires pinned HTTPS".into());
    }
    crate::script_release::preflight(script)?;
    let bytes = download_artifact(
        client,
        base,
        token,
        assignment,
        script.script.size,
        ArtifactKind::Script,
    )?;
    let receipt = crate::script_release::run(script, &bytes, input)?;
    serde_json::to_string(&receipt)
        .map_err(|_| ManagedFailure::Rejected("cannot encode script receipt"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{self, Cursor};

    #[test]
    fn only_retryable_download_statuses_defer_before_execution() {
        for status in [
            StatusCode::UNAUTHORIZED,
            StatusCode::TOO_MANY_REQUESTS,
            StatusCode::REQUEST_TIMEOUT,
            StatusCode::BAD_GATEWAY,
            StatusCode::SERVICE_UNAVAILABLE,
            StatusCode::GATEWAY_TIMEOUT,
        ] {
            assert!(deferred_status(status));
        }
        for status in [
            StatusCode::OK,
            StatusCode::BAD_REQUEST,
            StatusCode::FORBIDDEN,
            StatusCode::NOT_FOUND,
            StatusCode::INTERNAL_SERVER_ERROR,
        ] {
            assert!(!deferred_status(status));
        }
    }

    #[test]
    fn artifact_body_uses_exact_signed_size_instead_of_global_limit() {
        assert_eq!(
            read_artifact_body(&b"abc"[..], 3, 1024),
            Ok(b"abc".to_vec())
        );
        // An overlong chunked body must be rejected after just one extra
        // byte, regardless of the runtime-wide maximum or stream length.
        let mut overlong = io::repeat(b'x').take(1024);
        let result = read_artifact_body(&mut overlong, 3, 1024);
        assert_eq!(1024 - overlong.limit(), 4);
        assert_eq!(result, Err(ArtifactBodyError::Size));
        assert_eq!(
            read_artifact_body(&b"ab"[..], 3, 1024),
            Err(ArtifactBodyError::Size)
        );
        for size in [0, 1025, u64::MAX] {
            let mut unread = Cursor::new(b"abc");
            assert_eq!(
                read_artifact_body(&mut unread, size, 1024),
                Err(ArtifactBodyError::Size)
            );
            assert_eq!(unread.position(), 0);
        }
        assert_eq!(read_artifact_body(&b"abc"[..], 3, 3), Ok(b"abc".to_vec()));
    }

    #[test]
    fn artifact_body_preserves_read_error() {
        struct Broken;
        impl Read for Broken {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(io::Error::other("test read failure"))
            }
        }
        assert_eq!(
            read_artifact_body(Broken, 3, 1024),
            Err(ArtifactBodyError::Read)
        );
    }
}
