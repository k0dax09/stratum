//! Advisory ALT 11 x86_64 baseline comparison over supplied observations.
//! The observed VERSION_ID does not establish the repository branch.
use std::io;
use stratum_module_sdk::read_report::{Label, Metric, Report, Request, Status};

const ID: &str = "alt-platform-report";

fn alt_11_version(version: &str) -> bool {
    let mut parts = version.split('.');
    if parts.next() != Some("11") {
        return false;
    }
    let rest: Vec<_> = parts.collect();
    rest.len() <= 2
        && rest.iter().all(|part| {
            !part.is_empty()
                && (part.len() == 1 || !part.starts_with('0'))
                && part.bytes().all(|byte| byte.is_ascii_digit())
                && part.parse::<u32>().is_ok()
        })
}

fn main() -> io::Result<()> {
    let request = Request::read(io::stdin().lock(), ID)?;
    if !request.packages.is_empty() || !request.services.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "only inventory and OS observations required",
        ));
    }
    let inventory = request.inventory.ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidData, "inventory observation required")
    })?;
    let os = request
        .os_release
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "OS observation required"))?;
    let distribution_matches = os.id == "altlinux";
    let architecture_matches = inventory.architecture == "x86_64";
    let version_matches = os.version_id.as_deref().is_some_and(alt_11_version);
    let baseline_match = distribution_matches && architecture_matches && version_matches;
    let (status, summary) = if !distribution_matches || !architecture_matches {
        (
            Status::Critical,
            "Observed OS or architecture differs from ALT x86_64 baseline",
        )
    } else if !version_matches {
        (Status::Warning, "ALT 11 VERSION_ID not confirmed")
    } else {
        (
            Status::Ok,
            "Observed ALT 11 x86_64; repository branch not checked",
        )
    };
    let metrics = [
        ("os_match", distribution_matches),
        ("arch_match", architecture_matches),
        ("version_match", version_matches),
        ("baseline_match", baseline_match),
    ]
    .into_iter()
    .map(|(name, yes)| Metric {
        name: name.into(),
        value: i64::from(yes),
    })
    .collect();
    let identity_len = os.id.len() + inventory.architecture.len();
    let mut labels = vec![
        Label {
            name: "distribution".into(),
            value: os.id,
        },
        Label {
            name: "architecture".into(),
            value: inventory.architecture,
        },
    ];
    if let Some(version) = os
        .version_id
        .filter(|v| v.len() <= 16 && identity_len + v.len() <= 64)
    {
        labels.push(Label {
            name: "version_id".into(),
            value: version,
        });
    }
    Report::new(ID, status, summary, metrics, labels)?.write(io::stdout().lock())
}
