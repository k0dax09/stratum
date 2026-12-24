use std::io;
use stratum_module_sdk::read_report::{
    Metric, PackageState, Report, Request, ServiceState, Status,
};
fn main() -> io::Result<()> {
    let req = Request::read(io::stdin().lock(), "health-report")?;
    let mut metrics = vec![
        Metric {
            name: "packages_observed".into(),
            value: req.packages.len() as i64,
        },
        Metric {
            name: "packages_installed".into(),
            value: req
                .packages
                .iter()
                .filter(|p| p.state == PackageState::Installed)
                .count() as i64,
        },
    ];
    if let Some(inventory) = req.inventory {
        metrics.push(Metric {
            name: "logical_cpus".into(),
            value: i64::from(inventory.logical_cpus),
        });
    }
    let mut status = if req
        .packages
        .iter()
        .any(|p| p.state == PackageState::QueryError)
    {
        Status::Warning
    } else {
        Status::Ok
    };
    if !req.services.is_empty() {
        let active = req
            .services
            .iter()
            .filter(|service| service.state == ServiceState::Active)
            .count();
        let failed = req
            .services
            .iter()
            .filter(|service| service.state == ServiceState::Failed)
            .count();
        metrics.push(Metric {
            name: "services_observed".into(),
            value: req.services.len() as i64,
        });
        metrics.push(Metric {
            name: "services_active".into(),
            value: active as i64,
        });
        metrics.push(Metric {
            name: "services_failed".into(),
            value: failed as i64,
        });
        if active != req.services.len() {
            status = Status::Warning;
        }
    }
    Report::new(
        "health-report",
        status,
        "Observed requested host data",
        metrics,
        vec![],
    )?
    .write(io::stdout().lock())
}
