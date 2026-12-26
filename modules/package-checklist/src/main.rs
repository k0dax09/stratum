//! Read-only presence checklist for explicitly requested installed packages.
use std::io;
use stratum_module_sdk::read_report::{Label, Metric, PackageState, Report, Request, Status};

const ID: &str = "package-checklist";

fn main() -> io::Result<()> {
    let request = Request::read(io::stdin().lock(), ID)?;
    if request.packages.is_empty()
        || request.inventory.is_some()
        || request.os_release.is_some()
        || !request.services.is_empty()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "package-only observations required",
        ));
    }

    let mut installed = 0;
    let mut missing = 0;
    let mut query_error = 0;
    // A label per input position retains individual states even for maximum
    // length package names. The task already contains the exact package list.
    let labels = request
        .packages
        .iter()
        .enumerate()
        .map(|(index, package)| {
            let value = match package.state {
                PackageState::Installed => {
                    installed += 1;
                    "installed"
                }
                PackageState::Missing => {
                    missing += 1;
                    "missing"
                }
                PackageState::QueryError => {
                    query_error += 1;
                    "query_error"
                }
            };
            Label {
                name: format!("package_{}", index + 1),
                value: value.into(),
            }
        })
        .collect();

    let (status, summary) = if missing != 0 {
        (Status::Critical, "Required package missing")
    } else if query_error != 0 {
        (Status::Warning, "Package presence not confirmed")
    } else {
        (Status::Ok, "All requested packages installed")
    };
    let metrics = [
        ("requested", request.packages.len() as i64),
        ("installed", installed),
        ("missing", missing),
        ("query_error", query_error),
    ]
    .into_iter()
    .map(|(name, value)| Metric {
        name: name.into(),
        value,
    })
    .collect();
    Report::new(ID, status, summary, metrics, labels)?.write(io::stdout().lock())
}
