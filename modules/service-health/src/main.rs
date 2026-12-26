//! Read-only assessment of explicitly requested systemd service observations.
use std::io;
use stratum_module_sdk::read_report::{Metric, Report, Request, ServiceState, Status};

const ID: &str = "service-health";

fn main() -> io::Result<()> {
    let request = Request::read(io::stdin().lock(), ID)?;
    // This module has only service.read. No empty report or unrelated host
    // observation can be presented as a successful service check.
    if request.services.is_empty()
        || request.inventory.is_some()
        || request.os_release.is_some()
        || !request.packages.is_empty()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "service-only observations required",
        ));
    }
    let mut counts = [0i64; 6];
    for service in &request.services {
        counts[match service.state {
            ServiceState::Active => 0,
            ServiceState::Inactive => 1,
            ServiceState::Failed => 2,
            ServiceState::Missing => 3,
            ServiceState::Unknown => 4,
            ServiceState::QueryError => 5,
        }] += 1;
    }
    let (status, summary) = if counts[2] != 0 || counts[3] != 0 {
        (Status::Critical, "A requested service failed or is missing")
    } else if counts[1] != 0 || counts[4] != 0 || counts[5] != 0 {
        (
            Status::Warning,
            "Not all requested services are confirmed active",
        )
    } else {
        (Status::Ok, "All requested services are active")
    };
    let mut metrics = vec![Metric {
        name: "services_observed".into(),
        value: request.services.len() as i64,
    }];
    metrics.extend(
        [
            "services_active",
            "services_inactive",
            "services_failed",
            "services_missing",
            "services_unknown",
            "services_query_error",
        ]
        .into_iter()
        .zip(counts)
        .map(|(name, value)| Metric {
            name: name.into(),
            value,
        }),
    );
    Report::new(ID, status, summary, metrics, vec![])?.write(io::stdout().lock())
}
