//! Advisory maintenance checks over explicitly supplied read-only observations.
use std::io;
use stratum_module_sdk::read_report::{
    Metric, PackageState, Report, Request, ServiceState, Status,
};

const ID: &str = "maintenance-readiness";

fn main() -> io::Result<()> {
    let request = Request::read(io::stdin().lock(), ID)?;
    if request.packages.is_empty() || request.services.is_empty() || request.os_release.is_some() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "inventory, packages and services required; no OS observation",
        ));
    }
    let inventory = request
        .inventory
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "inventory required"))?;
    let total = u128::from(inventory.root_total_bytes);
    let scaled = u128::from(inventory.root_available_bytes) * 10_000;
    let packages_missing = request
        .packages
        .iter()
        .filter(|p| p.state == PackageState::Missing)
        .count() as i64;
    let packages_unknown = request
        .packages
        .iter()
        .filter(|p| p.state == PackageState::QueryError)
        .count() as i64;
    let services_bad = request
        .services
        .iter()
        .filter(|s| matches!(s.state, ServiceState::Failed | ServiceState::Missing))
        .count() as i64;
    let services_uncertain = request
        .services
        .iter()
        .filter(|s| {
            matches!(
                s.state,
                ServiceState::Inactive | ServiceState::Unknown | ServiceState::QueryError
            )
        })
        .count() as i64;
    // Exact ratio comparisons before rounding. A satisfactory observation
    // is not authorization to update or evidence of a recoverable snapshot.
    let (status, summary) = if scaled <= total * 500 || packages_missing > 0 || services_bad > 0 {
        (
            Status::Critical,
            "Critical issue in requested maintenance checks",
        )
    } else if scaled <= total * 1000 || packages_unknown > 0 || services_uncertain > 0 {
        (
            Status::Warning,
            "Warning or unconfirmed observation in requested checks",
        )
    } else {
        (Status::Ok, "No issue in requested maintenance checks")
    };
    let metrics = [
        ("root_available_bp", (scaled / total) as i64),
        ("packages_requested", request.packages.len() as i64),
        ("packages_missing", packages_missing),
        ("packages_unknown", packages_unknown),
        ("services_requested", request.services.len() as i64),
        ("services_bad", services_bad),
        ("services_uncertain", services_uncertain),
    ]
    .into_iter()
    .map(|(name, value)| Metric {
        name: name.into(),
        value,
    })
    .collect();
    Report::new(ID, status, summary, metrics, vec![])?.write(io::stdout().lock())
}
