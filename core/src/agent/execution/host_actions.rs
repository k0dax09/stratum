//! Inventory and typed package operations; local grants and exact-state checks.
use crate::{
    alt_packages,
    contract::{Action, Outcome},
    external_module, inventory,
};

pub(super) fn execute(action: &Action) -> Result<(Outcome, String), &'static str> {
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
