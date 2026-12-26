//! Read-only capacity assessment using only the agent's bounded inventory.
use std::io;
use stratum_module_sdk::read_report::{Label, Metric, Report, Request, Status};

const ID: &str = "capacity-report";
const MIB: u64 = 1024 * 1024;

fn main() -> io::Result<()> {
    let request = Request::read(io::stdin().lock(), ID)?;
    let inventory = request.inventory.ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidData, "inventory observation required")
    })?;
    // Use u128 before multiplying, and compare exact ratios before rounding.
    // Thresholds are advisory and never cause a remediation or new task.
    let total = u128::from(inventory.root_total_bytes);
    let scaled = u128::from(inventory.root_available_bytes) * 10_000;
    let (status, summary) = if scaled <= total * 500 {
        (
            Status::Critical,
            "Root filesystem available space is at most 5%",
        )
    } else if scaled <= total * 1000 {
        (
            Status::Warning,
            "Root filesystem available space is at most 10%",
        )
    } else {
        (Status::Ok, "Root filesystem available space exceeds 10%")
    };
    // All byte counters are divided before conversion to the signed wire
    // metric type; even u64::MAX bytes fit safely as MiB.
    let metrics = [
        ("logical_cpus", i64::from(inventory.logical_cpus)),
        ("ram_total_mib", (inventory.ram_bytes / MIB) as i64),
        ("root_total_mib", (inventory.root_total_bytes / MIB) as i64),
        (
            "root_available_mib",
            (inventory.root_available_bytes / MIB) as i64,
        ),
        ("root_available_bp", (scaled / total) as i64),
    ]
    .into_iter()
    .map(|(name, value)| Metric {
        name: name.into(),
        value,
    })
    .collect();
    Report::new(
        ID,
        status,
        summary,
        metrics,
        vec![Label {
            name: "architecture".into(),
            value: inventory.architecture,
        }],
    )?
    .write(io::stdout().lock())
}
// Selective CI benchmark: leaf module probe.
