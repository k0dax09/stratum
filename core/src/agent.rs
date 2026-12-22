use std::{error::Error, fs, io::Read, path::Path, time::Duration};

use reqwest::{blocking::Client, redirect::Policy, tls::Version, Certificate, StatusCode, Url};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};

use crate::{
    alt_packages,
    api::valid_token,
    contract::{Action, Assignment, Outcome, Report},
    external_module, inventory,
};

pub fn run_once(
    base: &str,
    token: &str,
    local_db: &str,
    ca_cert: Option<&Path>,
) -> Result<(), Box<dyn Error>> {
    let (base, client) = server_client(base, ca_cert)?;
    if !valid_token(token) {
        return Err("agent token must contain 64 hexadecimal characters".into());
    }
    poll(&client, &base, token, local_db)
}

pub fn run(
    base: &str,
    token: &str,
    local_db: &str,
    ca_cert: Option<&Path>,
) -> Result<(), Box<dyn Error>> {
    let (base, client) = server_client(base, ca_cert)?;
    if !valid_token(token) {
        return Err("agent token must contain 64 hexadecimal characters".into());
    }
    loop {
        if let Err(error) = poll(&client, &base, token, local_db) {
            if error
                .downcast_ref::<reqwest::Error>()
                .and_then(reqwest::Error::status)
                == Some(StatusCode::UNAUTHORIZED)
            {
                eprintln!("agent credential rejected (HTTP 401)");
                std::process::exit(77);
            }
            eprintln!("agent poll failed: {error}");
        }
        std::thread::sleep(Duration::from_secs(3));
    }
}

// Explicit one-shot transport only: no signing key, polling, or local state
// mutation. Provider signs separately; the server is the verifier.
fn parse_recovery_proof(input: impl Read) -> Result<crate::recovery_proof::Proof, Box<dyn Error>> {
    let mut bytes = Vec::new();
    input.take(16 * 1024 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > 16 * 1024 {
        return Err("oversized recovery proof".into());
    }
    let proof: crate::recovery_proof::Proof = serde_json::from_slice(&bytes)?;
    if !proof.challenge.valid_at(proof.challenge.issued_at) {
        return Err("invalid recovery challenge shape".into());
    }
    Ok(proof)
}

fn parse_recovery_receipt(
    input: impl Read,
    challenge: &crate::recovery_proof::Challenge,
) -> Result<crate::recovery_proof::ProofReceipt, Box<dyn Error>> {
    let mut bytes = Vec::new();
    input.take(4097).read_to_end(&mut bytes)?;
    if bytes.len() > 4096 {
        return Err("oversized recovery proof receipt".into());
    }
    let receipt: crate::recovery_proof::ProofReceipt = serde_json::from_slice(&bytes)?;
    if receipt.nonce != challenge.nonce
        || receipt.task_id != challenge.task_id
        || receipt.attempt != challenge.attempt
        || receipt.fence_cleared
        || !challenge.valid_at(receipt.accepted_at)
    {
        return Err("invalid or fence-changing recovery proof receipt".into());
    }
    Ok(receipt)
}

pub(crate) fn submit_recovery_proof(
    base: &str,
    token: &str,
    ca_cert: Option<&Path>,
    input: impl Read,
) -> Result<crate::recovery_proof::ProofReceipt, Box<dyn Error>> {
    if !valid_token(token) {
        return Err("agent token must contain 64 hexadecimal characters".into());
    }
    if Url::parse(base)?.scheme() != "https" || ca_cert.is_none() {
        return Err("recovery proof transport requires HTTPS and configured CA".into());
    }
    let proof = parse_recovery_proof(input)?;
    let (base, client) = server_client(base, ca_cert)?;
    let response = client
        .post(base.join("v1/agent/recovery-proofs")?)
        .bearer_auth(token)
        .json(&proof)
        .send()?
        .error_for_status()?;
    if response.status() != StatusCode::CREATED {
        return Err("unexpected recovery proof response".into());
    }
    parse_recovery_receipt(response, &proof.challenge)
}

fn poll(client: &Client, base: &Url, token: &str, local_db: &str) -> Result<(), Box<dyn Error>> {
    let response = client
        .post(base.join("v1/agent/claim")?)
        .header(
            "x-stratum-module-install",
            if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
                "1"
            } else {
                "0"
            },
        )
        .header("x-stratum-script-run", "1")
        .header("x-stratum-module-lifecycle", "1")
        .bearer_auth(token)
        .send()?;
    let response = response.error_for_status()?;
    let assignment: Assignment = match response.status() {
        StatusCode::OK => response.json()?,
        StatusCode::NO_CONTENT => {
            return Ok(());
        }
        status => return Err(format!("unexpected claim status: {status}").into()),
    };
    let (outcome, detail) = match &assignment.action {
        Action::DeviceLabel { .. } => (Outcome::Applied, apply(local_db, &assignment)?),
        Action::ModuleInstall { release } if assignment.action.validate() => {
            match install_module(client, base, token, &assignment, release) {
                Ok(report) => (Outcome::Applied, report),
                Err(error) => (Outcome::Failed, error.to_owned()),
            }
        }
        Action::ModuleReplace {
            release,
            previous,
            restore,
        } if assignment.action.validate() => match replace_module(
            client,
            base,
            token,
            &assignment,
            release,
            previous,
            *restore,
        ) {
            Ok(report) => (Outcome::Applied, report),
            Err(error) => (Outcome::Failed, error.into()),
        },
        Action::ModuleRemove { id, previous } if assignment.action.validate() => {
            match remove_module(base, id, previous) {
                Ok(report) => (Outcome::Applied, report),
                Err(error) => (Outcome::Failed, error.into()),
            }
        }
        Action::ModuleStatus { id } if assignment.action.validate() => {
            match status_module(base, id) {
                Ok(report) => (Outcome::Applied, report),
                Err(error) => (Outcome::Failed, error.into()),
            }
        }
        Action::ModuleInvoke { release, input } if assignment.action.validate() => {
            match invoke_module(base, release, input) {
                Ok(report) => (Outcome::Applied, report),
                Err(error) => (Outcome::Failed, error.into()),
            }
        }
        Action::ScriptRun { script, input } if assignment.action.validate() => {
            match run_script(client, base, token, &assignment, script, input) {
                Ok(report) => (Outcome::Applied, report),
                Err(error) => (Outcome::Failed, error.to_owned()),
            }
        }
        action if !action.validate() => (Outcome::Failed, "invalid assignment".into()),
        action => match inventory_or_package_action(action) {
            Ok(report) => report,
            Err(error) => (Outcome::Failed, error.to_owned()),
        },
    };
    let report = Report {
        attempt: assignment.attempt,
        outcome,
        detail,
    };
    let confirmation = client
        .post(base.join(&format!("v1/agent/tasks/{}/report", assignment.id))?)
        .bearer_auth(token)
        .json(&report)
        .send()?
        .error_for_status()?;
    if confirmation.status() != StatusCode::NO_CONTENT {
        return Err(format!("unexpected report status: {}", confirmation.status()).into());
    }
    println!(
        "task {} {}, attempt {}",
        assignment.id,
        outcome.as_str(),
        assignment.attempt
    );
    Ok(())
}

fn inventory_or_package_action(action: &Action) -> Result<(Outcome, String), &'static str> {
    match action {
        Action::OsRelease {} => {
            external_module::read_os_release().map(|detail| (Outcome::Applied, detail))
        }
        Action::Inventory {} => {
            if std::env::var("STRATUM_CORE_INVENTORY_GRANT").as_deref() != Ok("inventory.read") {
                return Err("inventory.read is not granted");
            }
            inventory::inventory().map(|detail| (Outcome::Applied, detail))
        }
        Action::PackageCheck { package } => {
            if std::env::var("STRATUM_CORE_PACKAGE_GRANT").as_deref() != Ok("package.read") {
                return Err("package.read is not granted");
            }
            package_detail(package, alt_packages::package_check)
                .map(|detail| (Outcome::Applied, detail))
        }
        Action::PackageAssess {
            package,
            desired_version,
        } => {
            // This typed action selects one fixed, locally trusted read-only
            // module; the server cannot pass an executable or arbitrary ID.
            let verdict =
                external_module::package_assess("package-assess", package, desired_version)?;
            let outcome = if verdict == stratum_module_sdk::package_assess::Verdict::QueryError {
                Outcome::Failed
            } else {
                Outcome::Applied
            };
            let detail = serde_json::json!({
                "package":package,
                "desired_version":desired_version,
                "verdict":verdict
            })
            .to_string();
            Ok((outcome, detail))
        }
        Action::PackageListCheck { packages } => {
            if std::env::var("STRATUM_CORE_PACKAGE_GRANT").as_deref() != Ok("package.read") {
                return Err("package.read is not granted");
            }
            package_report(packages, |package| {
                package_detail(package, alt_packages::package_check)
            })
        }
        Action::PackageListInstall { packages } => {
            if std::env::var("STRATUM_CORE_PACKAGE_INSTALL_GRANT").as_deref()
                != Ok("package.install")
            {
                return Err("package.install is not granted");
            }
            let allowlist = std::env::var("STRATUM_CORE_PACKAGE_INSTALL_ALLOWLIST")
                .map_err(|_| "package install allowlist is not configured")?;
            if !packages
                .iter()
                .all(|name| allowlist.split(',').any(|allowed| allowed == name))
            {
                return Err("package is outside the local install allowlist");
            }
            package_report(packages, |package| {
                package_detail(package, alt_packages::package_install)
            })
        }
        Action::PackageListInstallExact { packages } => {
            if std::env::var("STRATUM_CORE_PACKAGE_INSTALL_GRANT").as_deref()
                != Ok("package.install")
            {
                return Err("package.install is not granted");
            }
            let allowlist = std::env::var("STRATUM_CORE_PACKAGE_INSTALL_ALLOWLIST")
                .map_err(|_| "package install allowlist is not configured")?;
            if !packages
                .iter()
                .all(|pin| allowlist.split(',').any(|name| name == pin.name))
            {
                return Err("package is outside the local install allowlist");
            }
            let names: Vec<_> = packages.iter().map(|pin| pin.name.clone()).collect();
            package_report(&names, |name| {
                let pin = packages
                    .iter()
                    .find(|pin| pin.name == name)
                    .ok_or("missing package pin")?;
                crate::exact_helper::install(pin)?;
                // A successful helper reply alone is not proof of the actual RPM state.
                let report = alt_packages::package_check_alt(name)??;
                if report.version.as_deref() != Some(pin.version.as_str()) {
                    return Err("installed exact version not confirmed");
                }
                Ok(
                    serde_json::json!({"package":name,"installed":true,"version":pin.version})
                        .to_string(),
                )
            })
        }
        Action::PackageUpdateExact { update } => {
            if std::env::var("STRATUM_CORE_PACKAGE_UPDATE_GRANT").as_deref() != Ok("package.update")
            {
                return Err("package.update is not granted");
            }
            let allowlist = std::env::var("STRATUM_CORE_PACKAGE_UPDATE_ALLOWLIST")
                .map_err(|_| "package update allowlist is not configured")?;
            if !allowlist.split(',').any(|name| name == update.name) {
                return Err("package is outside the local update allowlist");
            }
            package_report(std::slice::from_ref(&update.name), |name| {
                crate::exact_helper::update(update)?;
                let report = alt_packages::package_check_alt(name)??;
                if report.version.as_deref() != Some(update.version.as_str()) {
                    return Err("updated exact version not confirmed");
                }
                Ok(
                    serde_json::json!({"package":name,"installed":true,"version":update.version})
                        .to_string(),
                )
            })
        }
        Action::PackageUpdateGroupExact { .. } => {
            Err("group update action must be projected to one device")
        }
        Action::ModuleInstall { .. } => Err("expected module artifact transport"),
        Action::ScriptRun { .. } => Err("expected script artifact transport"),
        Action::ModuleReplace { .. }
        | Action::ModuleRemove { .. }
        | Action::ModuleStatus { .. }
        | Action::ModuleInvoke { .. } => Err("expected module lifecycle transport"),
        Action::DeviceLabel { .. } => Err("expected a separate assignment"),
    }
}

fn package_detail(
    package: &str,
    operation: impl FnOnce(&str) -> Result<alt_packages::PackageReport, &'static str>,
) -> Result<String, &'static str> {
    let report = operation(package)?;
    let detail = serde_json::json!({
        "package": package,
        "installed": report.version.is_some(),
        "version": report.version,
    })
    .to_string();
    if detail.len() > 1024 {
        return Err("inventory report exceeds size limit");
    }
    Ok(detail)
}

fn package_report(
    packages: &[String],
    operation: impl Fn(&str) -> Result<String, &'static str>,
) -> Result<(Outcome, String), &'static str> {
    let mut results = Vec::with_capacity(packages.len());
    let mut failed = false;
    for package in packages {
        let result = operation(package).and_then(|detail| {
            if detail.len() > 384 {
                return Err("package result is too long");
            }
            serde_json::from_str(&detail).map_err(|_| "invalid package result")
        });
        results.push(match result {
            Ok(detail) => detail,
            Err(error) => {
                failed = true;
                serde_json::json!({"package": package, "error": error})
            }
        });
    }
    let detail = serde_json::to_string(&results).map_err(|_| "could not encode package results")?;
    Ok((
        if failed {
            Outcome::Failed
        } else {
            Outcome::Applied
        },
        detail,
    ))
}

pub(crate) fn server_client(
    base: &str,
    ca_cert: Option<&Path>,
) -> Result<(Url, Client), Box<dyn Error>> {
    let base = Url::parse(base)?;
    let loopback = base.host_str().is_some_and(|host| {
        host.trim_matches(['[', ']'])
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
    });
    if !base.username().is_empty()
        || base.password().is_some()
        || base.path() != "/"
        || base.query().is_some()
        || base.fragment().is_some()
    {
        return Err(
            "agent requires a server origin without credentials, path, query or fragment".into(),
        );
    }
    let mut client = Client::builder()
        .timeout(Duration::from_secs(5))
        .redirect(Policy::none())
        .no_proxy()
        .tls_built_in_root_certs(false);
    match (base.scheme(), ca_cert) {
        ("https", Some(path)) => {
            let roots = Certificate::from_pem_bundle(&fs::read(path)?)?;
            if roots.is_empty() {
                return Err("STRATUM_CORE_CA_CERT must contain a PEM certificate".into());
            }
            client = client.https_only(true).min_tls_version(Version::TLS_1_2);
            for root in roots {
                client = client.add_root_certificate(root);
            }
        }
        ("https", None) => return Err("HTTPS requires STRATUM_CORE_CA_CERT".into()),
        ("http", None) if loopback => {}
        _ => {
            return Err(
                "HTTP requires a numeric loopback address and no STRATUM_CORE_CA_CERT".into(),
            )
        }
    }
    Ok((base, client.build()?))
}

fn apply(path: &str, assignment: &Assignment) -> Result<String, Box<dyn Error>> {
    if !assignment.action.validate() || assignment.id <= 0 {
        return Err("invalid assignment".into());
    }
    match &assignment.action {
        Action::DeviceLabel { label } => {
            let mut db = Connection::open(path)?;
            db.busy_timeout(Duration::from_secs(5))?;
            db.execute_batch(
                "CREATE TABLE IF NOT EXISTS device_label (
                    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                    task_id INTEGER NOT NULL,
                    label TEXT NOT NULL
                )",
            )?;
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let previous = tx
                .query_row("SELECT task_id, label FROM device_label", [], |row| {
                    Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
                })
                .optional()?;
            if let Some((id, previous_label)) = previous {
                if id > assignment.id || (id == assignment.id && previous_label != *label) {
                    return Err("assignment conflicts with local state".into());
                }
            }
            tx.execute(
                "INSERT INTO device_label (singleton, task_id, label) VALUES (1, ?1, ?2)
                 ON CONFLICT(singleton) DO UPDATE SET task_id = excluded.task_id, label = excluded.label
                 WHERE device_label.task_id < excluded.task_id",
                params![assignment.id, label],
            )?;
            let current: String =
                tx.query_row("SELECT label FROM device_label", [], |row| row.get(0))?;
            tx.commit()?;
            Ok(current)
        }
        _ => Err("expected a device label assignment".into()),
    }
}

fn install_module(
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
    let publisher =
        std::env::var("STRATUM_MODULE_PUBLISHER").map_err(|_| "module publisher not configured")?;
    let key = std::env::var("STRATUM_MODULE_PUBLISHER_KEY")
        .ok()
        .and_then(|key| module_bundle::decode_hex::<32>(&key))
        .ok_or("module publisher key not configured")?;
    module_bundle::verify_release(signed, &publisher, &key)?;
    let runtime = module_bundle::RuntimeKind::from_platform(&signed.release.platform)
        .ok_or("unsupported module runtime")?;
    crate::module_runtime::resolve(runtime)?;
    let root = std::env::var_os("STRATUM_MANAGED_MODULE_DIR")
        .map(std::path::PathBuf::from)
        .ok_or("managed module root not configured")?;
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
            .is_some_and(|size| size != signed.release.size)
    {
        return Err("module download rejected or size mismatch");
    }
    let mut bytes = Vec::new();
    response
        .take((module_bundle::MAX_ARTIFACT + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| "module download failed")?;
    let result = module_bundle::install_bundle(&root, signed, &publisher, &key, &bytes)?;
    module_bundle::verify_installed(
        &root,
        &signed.release.id,
        &signed.release.schema,
        &publisher,
        &key,
    )?;
    serde_json::to_string(&module_bundle::InstallReceipt {
        module: signed.release.id.clone(),
        version: signed.release.version.clone(),
        sha256: signed.release.sha256.clone(),
        installed: true,
        result,
    })
    .map_err(|_| "cannot encode module install receipt")
}

fn lifecycle_config(
    base: &Url,
    id: &str,
    grant_var: &str,
    grant: &str,
    allow_var: &str,
) -> Result<(std::path::PathBuf, String, [u8; 32]), &'static str> {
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
    let publisher =
        std::env::var("STRATUM_MODULE_PUBLISHER").map_err(|_| "module publisher not configured")?;
    let key = std::env::var("STRATUM_MODULE_PUBLISHER_KEY")
        .ok()
        .and_then(|k| crate::module_bundle::decode_hex::<32>(&k))
        .ok_or("module publisher key not configured")?;
    Ok((root, publisher, key))
}
fn replace_module(
    client: &Client,
    base: &Url,
    token: &str,
    assignment: &Assignment,
    signed: &crate::module_bundle::SignedRelease,
    previous: &crate::module_bundle::ReleasePin,
    restore: bool,
) -> Result<String, &'static str> {
    use crate::module_bundle;
    let (root, publisher, key) = lifecycle_config(
        base,
        &signed.release.id,
        "STRATUM_CORE_MODULE_UPDATE_GRANT",
        "module.update",
        "STRATUM_CORE_MODULE_UPDATE_ALLOWLIST",
    )?;
    module_bundle::verify_release(signed, &publisher, &key)?;
    crate::module_runtime::resolve(
        module_bundle::RuntimeKind::from_platform(&signed.release.platform)
            .ok_or("unsupported module runtime")?,
    )?;
    if assignment.id <= 0 || assignment.attempt <= 0 {
        return Err("invalid module lease");
    }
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
            .is_some_and(|n| n != signed.release.size)
    {
        return Err("module download rejected or size mismatch");
    }
    let mut bytes = Vec::new();
    response
        .take((module_bundle::MAX_ARTIFACT + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| "module download failed")?;
    let result = if restore {
        module_bundle::restore_bundle(&root, previous, signed, &publisher, &key, &bytes)?
    } else {
        module_bundle::replace_bundle(&root, previous, signed, &publisher, &key, &bytes)?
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
fn remove_module(
    base: &Url,
    id: &str,
    previous: &crate::module_bundle::ReleasePin,
) -> Result<String, &'static str> {
    let (root, publisher, key) = lifecycle_config(
        base,
        id,
        "STRATUM_CORE_MODULE_REMOVE_GRANT",
        "module.remove",
        "STRATUM_CORE_MODULE_REMOVE_ALLOWLIST",
    )?;
    let result = crate::module_bundle::remove_bundle(&root, id, previous, &publisher, &key)?;
    serde_json::to_string(&crate::module_bundle::RemoveReceipt {
        module: id.into(),
        previous: previous.clone(),
        result,
    })
    .map_err(|_| "cannot encode module removal receipt")
}
fn status_module(base: &Url, id: &str) -> Result<String, &'static str> {
    let (root, publisher, key) = lifecycle_config(
        base,
        id,
        "STRATUM_CORE_MODULE_READ_GRANT",
        "module.read",
        "STRATUM_CORE_MODULE_READ_ALLOWLIST",
    )?;
    let receipt = crate::module_bundle::inspect_bundle(&root, id, &publisher, &key)?;
    serde_json::to_string(&receipt).map_err(|_| "cannot encode module status")
}
fn invoke_module(
    base: &Url,
    release: &crate::module_bundle::SignedRelease,
    input: &crate::module_bundle::InvokeInput,
) -> Result<String, &'static str> {
    let (root, publisher, key) = lifecycle_config(
        base,
        &release.release.id,
        "STRATUM_CORE_MODULE_RUN_GRANT",
        "module.run",
        "STRATUM_CORE_MODULE_RUN_ALLOWLIST",
    )?;
    let receipt = crate::external_module::invoke_managed(&root, release, &publisher, &key, input)?;
    serde_json::to_string(&receipt).map_err(|_| "cannot encode module invocation receipt")
}
fn run_script(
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_transport_is_bounded_and_requires_an_exact_nonclearing_receipt() {
        let challenge =
            serde_json::from_value::<crate::recovery_proof::Challenge>(serde_json::json!({
                "rollout_id":"r1","task_id":42,"attempt":1,"device":"pc-1","package":"fixture",
                "from_version":"1.0-alt1","target_version":"2.0-alt1","snapshot_id":"22".repeat(16),
                "nonce":"aa".repeat(32),"issued_at":1000,"expires_at":1300
            }))
            .unwrap();
        let proof = crate::recovery_proof::test_signed_proof(challenge.clone(), 7, false);
        let bytes = serde_json::to_vec(&proof).unwrap();
        assert!(parse_recovery_proof(&bytes[..]).is_ok());
        assert!(parse_recovery_proof(&vec![b' '; 16 * 1024 + 1][..]).is_err());
        assert!(parse_recovery_proof(&b"{}"[..]).is_err());
        let good = serde_json::json!({"nonce":challenge.nonce,"task_id":42,"attempt":1,"accepted_at":1200,"fence_cleared":false});
        assert!(
            parse_recovery_receipt(&serde_json::to_vec(&good).unwrap()[..], &challenge).is_ok()
        );
        for (field, bad) in [
            ("fence_cleared", serde_json::json!(true)),
            ("task_id", serde_json::json!(43)),
            ("attempt", serde_json::json!(2)),
            ("accepted_at", serde_json::json!(1301)),
            ("nonce", serde_json::json!("bb".repeat(32))),
        ] {
            let mut wrong = good.clone();
            wrong[field] = bad;
            assert!(
                parse_recovery_receipt(&serde_json::to_vec(&wrong).unwrap()[..], &challenge)
                    .is_err()
            );
        }
        assert!(parse_recovery_receipt(&vec![b' '; 4097][..], &challenge).is_err());
        assert!(
            submit_recovery_proof("http://127.0.0.1:1", &"a".repeat(64), None, &bytes[..]).is_err()
        );
    }

    #[test]
    fn replay_does_not_restore_stale_local_state() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("agent.sqlite");
        let db = db.to_str().unwrap();
        let assignment = |id, label: &str| Assignment {
            id,
            attempt: 1,
            lease_until: 0,
            action: Action::DeviceLabel {
                label: label.to_owned(),
            },
        };
        assert_eq!(apply(db, &assignment(1, "one")).unwrap(), "one");
        assert_eq!(apply(db, &assignment(1, "one")).unwrap(), "one");
        assert!(apply(db, &assignment(1, "changed")).is_err());
        assert_eq!(apply(db, &assignment(2, "two")).unwrap(), "two");
        assert!(apply(db, &assignment(1, "one")).is_err());
        assert_eq!(apply(db, &assignment(2, "two")).unwrap(), "two");
    }
}
