use std::io;
use stratum_module_sdk::read_report::{Metric, PackageState, Report, Request, Status};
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
    let status = if req
        .packages
        .iter()
        .any(|p| p.state == PackageState::QueryError)
    {
        Status::Warning
    } else {
        Status::Ok
    };
    Report::new(
        "health-report",
        status,
        "Observed requested host data",
        metrics,
        vec![],
    )?
    .write(io::stdout().lock())
}
