use std::{error::Error, fs, path::Path, time::Duration};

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

fn poll(client: &Client, base: &Url, token: &str, local_db: &str) -> Result<(), Box<dyn Error>> {
    let response = client
        .post(base.join("v1/agent/claim")?)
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

#[cfg(test)]
mod tests {
    use super::*;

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
