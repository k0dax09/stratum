//! Typed release pins and bounded receipt/operation contracts, without filesystem access.
use super::metadata::{decode_hex, valid_signed_shape, valid_version, Release, SignedRelease};
use serde::{Deserialize, Deserializer, Serialize};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum InstallOutcome {
    Installed,
    AlreadyInstalled,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct InstallReceipt {
    pub(crate) module: String,
    pub(crate) version: String,
    pub(crate) sha256: String,
    pub(crate) installed: bool,
    pub(crate) result: InstallOutcome,
}
pub(crate) fn valid_install_receipt(release: &Release, detail: &str) -> bool {
    serde_json::from_str::<InstallReceipt>(detail).is_ok_and(|receipt| {
        receipt.installed
            && receipt.module == release.id
            && receipt.version == release.version
            && receipt.sha256 == release.sha256
    })
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ReleasePin {
    pub(crate) version: String,
    pub(crate) sha256: String,
}
impl ReleasePin {
    pub(crate) fn from_release(r: &Release) -> Self {
        Self {
            version: r.version.clone(),
            sha256: r.sha256.clone(),
        }
    }
    pub(crate) fn valid(&self) -> bool {
        valid_version(&self.version) && decode_hex::<32>(&self.sha256).is_some_and(|d| d != [0; 32])
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ReplaceOutcome {
    Updated,
    AlreadyUpdated,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum RemoveOutcome {
    Removed,
    AlreadyRemoved,
}
#[derive(Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ReplaceReceipt {
    pub(crate) module: String,
    pub(crate) previous: ReleasePin,
    pub(crate) current: ReleasePin,
    pub(crate) restore: bool,
    pub(crate) result: ReplaceOutcome,
}
#[derive(Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RemoveReceipt {
    pub(crate) module: String,
    pub(crate) previous: ReleasePin,
    pub(crate) result: RemoveOutcome,
}
pub(crate) fn valid_replace_receipt(
    release: &Release,
    previous: &ReleasePin,
    restore: bool,
    detail: &str,
) -> bool {
    serde_json::from_str::<ReplaceReceipt>(detail).is_ok_and(|r| {
        r.module == release.id
            && &r.previous == previous
            && r.current == ReleasePin::from_release(release)
            && r.restore == restore
    })
}
pub(crate) fn valid_remove_receipt(id: &str, previous: &ReleasePin, detail: &str) -> bool {
    serde_json::from_str::<RemoveReceipt>(detail)
        .is_ok_and(|r| r.module == id && &r.previous == previous)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ManagedState {
    Missing,
    Installed,
    Removed,
}
#[derive(Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct StatusReceipt {
    pub(crate) module: String,
    pub(crate) state: ManagedState,
    pub(crate) release: Option<SignedRelease>,
}
/// Decode and validate the receipt shape in one pass. Callers still need
/// the current trusted catalog to authenticate any installed release.
pub(crate) fn parse_status_receipt(id: &str, detail: &str) -> Option<StatusReceipt> {
    let receipt: StatusReceipt = serde_json::from_str(detail).ok()?;
    let valid = receipt.module == id
        && match (receipt.state, receipt.release.as_ref()) {
            (ManagedState::Missing, None) => true,
            (ManagedState::Installed | ManagedState::Removed, Some(s)) => {
                s.release.id == id && valid_signed_shape(s)
            }
            _ => false,
        };
    valid.then_some(receipt)
}

pub(crate) fn valid_status_receipt(id: &str, detail: &str) -> bool {
    parse_status_receipt(id, detail).is_some()
}
fn present_service_names<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    let names = Vec::<String>::deserialize(d)?;
    if names.is_empty() {
        return Err(serde::de::Error::custom(
            "present services must not be empty",
        ));
    }
    Ok(names)
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum InvokeInput {
    Ping {},
    ReadReport {
        inventory: bool,
        os_release: bool,
        packages: Vec<String>,
        #[serde(
            default,
            skip_serializing_if = "Vec::is_empty",
            deserialize_with = "present_service_names"
        )]
        services: Vec<String>,
    },
    PackageAssess {
        package: String,
        desired_version: String,
    },
}
impl InvokeInput {
    pub(crate) fn valid_for(&self, release: &Release) -> bool {
        match self {
            Self::ReadReport {
                inventory,
                os_release,
                packages,
                services,
            } => {
                use stratum_module_sdk::read_report as report;
                release.schema == report::SCHEMA
                    && (*inventory || *os_release || !packages.is_empty() || !services.is_empty())
                    && packages.len() <= report::MAX_PACKAGES
                    && packages.iter().all(|p| report::package_name(p))
                    && packages
                        .iter()
                        .collect::<std::collections::BTreeSet<_>>()
                        .len()
                        == packages.len()
                    && services.len() <= report::MAX_SERVICES
                    && services.iter().all(|name| report::service_name(name))
                    && services
                        .iter()
                        .collect::<std::collections::BTreeSet<_>>()
                        .len()
                        == services.len()
                    && self
                        .requested_capabilities()
                        .iter()
                        .all(|p| release.permissions.iter().any(|declared| declared == p))
            }
            Self::Ping {} => release.schema == stratum_module_sdk::SCHEMA,
            Self::PackageAssess {
                package,
                desired_version,
            } => {
                release.schema == stratum_module_sdk::package_assess::SCHEMA
                    && stratum_module_sdk::package_assess::Request::new(
                        package,
                        desired_version,
                        stratum_module_sdk::package_assess::Observation::Missing,
                    )
                    .is_ok()
            }
        }
    }
    pub(crate) fn requested_capabilities(&self) -> Vec<&'static str> {
        if let Self::ReadReport {
            inventory,
            os_release,
            packages,
            services,
        } = self
        {
            let mut capabilities = Vec::new();
            if *inventory {
                capabilities.push("inventory.read");
            }
            if *os_release {
                capabilities.push("os_release.read");
            }
            if !packages.is_empty() {
                capabilities.push("package.read");
            }
            if !services.is_empty() {
                capabilities.push("service.read");
            }
            capabilities
        } else {
            Vec::new()
        }
    }
}
#[derive(Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum InvokeResult {
    ReadReport {
        report: stratum_module_sdk::read_report::Report,
    },
    Ping {
        reply: stratum_module_sdk::Envelope,
    },
    PackageAssess {
        package: String,
        desired_version: String,
        verdict: stratum_module_sdk::package_assess::Verdict,
    },
}
#[derive(Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct InvokeReceipt {
    pub(crate) module: String,
    pub(crate) current: ReleasePin,
    pub(crate) result: InvokeResult,
}
pub(crate) fn valid_invoke_receipt(release: &Release, input: &InvokeInput, detail: &str) -> bool {
    use stratum_module_sdk::{package_assess::Verdict, Envelope};
    serde_json::from_str::<InvokeReceipt>(detail).is_ok_and(|r| {
        r.module == release.id
            && r.current == ReleasePin::from_release(release)
            && match (input, r.result) {
                (InvokeInput::ReadReport { .. }, InvokeResult::ReadReport { report }) => {
                    report.id == release.id && report.write(Vec::new()).is_ok()
                }
                (InvokeInput::Ping {}, InvokeResult::Ping { reply }) => {
                    reply == Envelope::ping(&release.id).pong()
                }
                (
                    InvokeInput::PackageAssess {
                        package,
                        desired_version,
                    },
                    InvokeResult::PackageAssess {
                        package: p,
                        desired_version: v,
                        verdict,
                    },
                ) => &p == package && &v == desired_version && verdict != Verdict::QueryError,
                _ => false,
            }
    })
}

#[cfg(test)]
mod service_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn service_invocation_requires_exact_declared_read_capability_and_bounded_units() {
        let mut release = Release {
            id: "report".into(),
            version: "1.0.0".into(),
            protocol: 1,
            schema: "read_report".into(),
            platform: "linux-x86_64-static".into(),
            publisher: "lab".into(),
            author: "Lab".into(),
            license: "Apache-2.0".into(),
            permissions: vec!["service.read".into()],
            size: 128,
            sha256: "ab".repeat(32),
        };
        let invocation = |services: serde_json::Value| json!({"kind":"read_report","inventory":false,"os_release":false,"packages":[],"services":services});
        let input: InvokeInput =
            serde_json::from_value(invocation(json!(["sshd.service"]))).unwrap();
        assert!(input.valid_for(&release));
        assert_eq!(input.requested_capabilities(), vec!["service.read"]);
        for bad in [
            json!(["sshd.service", "sshd.service"]),
            json!(["/tmp/evil.service"]),
            json!(["x.socket"]),
            json!(["--help.service"]),
            json!([
                "a.service",
                "b.service",
                "c.service",
                "d.service",
                "e.service"
            ]),
        ] {
            let input: InvokeInput = serde_json::from_value(invocation(bad)).unwrap();
            assert!(!input.valid_for(&release));
        }
        for bad in [json!([]), json!(null)] {
            assert!(serde_json::from_value::<InvokeInput>(invocation(bad)).is_err());
        }
        release.permissions = vec!["inventory.read".into()];
        assert!(!input.valid_for(&release));
        let legacy =
            json!({"kind":"read_report","inventory":true,"os_release":false,"packages":[]});
        let parsed: InvokeInput = serde_json::from_value(legacy.clone()).unwrap();
        assert!(parsed.valid_for(&release));
        assert_eq!(serde_json::to_value(parsed).unwrap(), legacy);
    }
}
