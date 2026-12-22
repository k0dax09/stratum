//! Signed module lifecycle and ephemeral script execution.
use crate::contract::Assignment;
use reqwest::{blocking::Client, StatusCode, Url};
use std::io::Read;

pub(super) fn install_module(
    client: &Client,
    base: &Url,
    token: &str,
    assignment: &Assignment,
    signed: &crate::module_bundle::SignedRelease,
) -> Result<String, &'static str> {
    use crate::module_bundle;
    if std::env::var("STRATUM_CORE_MODULE_INSTALL_GRANT").as_deref() != Ok("module.install") {
        return Err("module.install is not granted");
    }
    let allow = std::env::var("STRATUM_CORE_MODULE_INSTALL_ALLOWLIST")
        .map_err(|_| "module install allowlist not configured")?;
    if !allow.split(',').any(|id| id == signed.release.id) {
        return Err("module outside local install allowlist");
    }
    if !cfg!(all(target_os = "linux", target_arch = "x86_64"))
        || base.scheme() != "https"
        || assignment.id <= 0
        || assignment.attempt <= 0
    {
        return Err("module installation requires supported Linux and pinned HTTPS");
    }
    let trust = crate::publisher_trust::module_agent_trust()?;
    let (publisher, key) = trust.resolve_module_for_use(signed)?;
    let runtime = module_bundle::RuntimeKind::from_platform(&signed.release.platform)
        .ok_or("unsupported module runtime")?;
    crate::module_runtime::resolve(runtime)?;
    let root = std::env::var_os("STRATUM_MANAGED_MODULE_DIR")
        .map(std::path::PathBuf::from)
        .ok_or("managed module root not configured")?;
    let bytes = download_module(client, base, token, assignment, signed.release.size)?;
    let result = module_bundle::install_bundle(&root, signed, &publisher, &key, &bytes)?;
    let verified = module_bundle::verify_installed_release_with_keys(
        &root,
        &signed.release.id,
        &signed.release.schema,
        &|release| trust.resolve_module_for_use(release),
    )?;
    if &verified.signed != signed {
        return Err("installed signed release differs from assignment");
    }
    serde_json::to_string(&module_bundle::InstallReceipt {
        module: signed.release.id.clone(),
        version: signed.release.version.clone(),
        sha256: signed.release.sha256.clone(),
        installed: true,
        result,
    })
    .map_err(|_| "cannot encode module install receipt")
}

fn download_module(
    client: &Client,
    base: &Url,
    token: &str,
    assignment: &Assignment,
    expected_size: u64,
) -> Result<Vec<u8>, &'static str> {
    use crate::module_bundle;
    let endpoint = base
        .join(&format!(
            "v1/agent/module-artifacts/{}?attempt={}",
            assignment.id, assignment.attempt
        ))
        .map_err(|_| "invalid module artifact endpoint")?;
    let response = client
        .get(endpoint)
        .bearer_auth(token)
        .send()
        .map_err(|_| "module download failed")?;
    if response.status() != StatusCode::OK
        || response
            .content_length()
            .is_some_and(|size| size != expected_size)
    {
        return Err("module download rejected or size mismatch");
    }
    let mut bytes = Vec::new();
    response
        .take((module_bundle::MAX_ARTIFACT + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| "module download failed")?;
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
) -> Result<String, &'static str> {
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
    crate::module_runtime::resolve(
        module_bundle::RuntimeKind::from_platform(&signed.release.platform)
            .ok_or("unsupported module runtime")?,
    )?;
    if assignment.id <= 0 || assignment.attempt <= 0 {
        return Err("invalid module lease");
    }
    let bytes = download_module(client, base, token, assignment, signed.release.size)?;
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
    .map_err(|_| "cannot encode module lifecycle receipt")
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
) -> Result<String, &'static str> {
    if base.scheme() != "https" || assignment.id <= 0 || assignment.attempt <= 0 {
        return Err("script execution requires pinned HTTPS");
    }
    crate::script_release::preflight(script)?;
    let endpoint = base
        .join(&format!(
            "v1/agent/script-artifacts/{}?attempt={}",
            assignment.id, assignment.attempt
        ))
        .map_err(|_| "invalid script endpoint")?;
    let response = client
        .get(endpoint)
        .bearer_auth(token)
        .send()
        .map_err(|_| "script download failed")?;
    if response.status() != StatusCode::OK
        || response
            .content_length()
            .is_some_and(|n| n != script.script.size)
    {
        return Err("script download rejected or size mismatch");
    }
    let mut bytes = Vec::new();
    response
        .take((crate::module_bundle::MAX_SCRIPT + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| "script download failed")?;
    let receipt = crate::script_release::run(script, &bytes, input)?;
    serde_json::to_string(&receipt).map_err(|_| "cannot encode script receipt")
}
