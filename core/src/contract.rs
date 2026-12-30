use serde::{Deserialize, Serialize};

/// An agent can defer a transient artifact fetch before starting execution.
pub(crate) const ARTIFACT_RETRY_HEADER: &str = "x-stratum-artifact-retry";

/// Actions describe a typed operation that is safe to repeat.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Action {
    ModuleInstall {
        release: crate::module_bundle::SignedRelease,
    },
    ModuleReplace {
        release: crate::module_bundle::SignedRelease,
        previous: crate::module_bundle::ReleasePin,
        restore: bool,
    },
    ModuleRemove {
        id: String,
        previous: crate::module_bundle::ReleasePin,
    },
    ModuleStatus {
        id: String,
    },
    ModuleInvoke {
        release: crate::module_bundle::SignedRelease,
        input: crate::module_bundle::InvokeInput,
    },
    ScriptRun {
        script: crate::script_contract::SignedScript,
        input: crate::script_contract::ScriptInput,
    },
    DeviceLabel {
        label: String,
    },
    OsRelease {},
    Inventory {},
    PackageCheck {
        package: String,
    },
    PackageAssess {
        package: String,
        desired_version: String,
    },
    PackageListCheck {
        packages: Vec<String>,
    },
    PackageListInstall {
        packages: Vec<String>,
    },
    PackageListInstallExact {
        packages: Vec<PackagePin>,
    },
    PackageUpdateExact {
        update: PackageUpdatePin,
    },
    /// Server-side batch only. Each device receives PackageUpdateExact.
    PackageUpdateGroupExact {
        update: PackageGroupUpdatePin,
    },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PackagePin {
    pub name: String,
    pub version: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PackageUpdatePin {
    pub name: String,
    pub from_version: String,
    pub version: String,
    pub snapshot_id: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PackageGroupUpdatePin {
    pub name: String,
    pub from_version: String,
    pub version: String,
    pub targets: Vec<SnapshotTarget>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotTarget {
    pub device_id: String,
    pub snapshot_id: String,
}

impl Action {
    /// Project a stored group action onto precisely one task. Never deliver
    /// the batch target map to an agent or display another agent's receipt.
    pub fn for_device(self, device: &str) -> Option<Self> {
        match self {
            Self::PackageUpdateGroupExact { update } => {
                if !valid_group_update_pin(&update) {
                    return None;
                }
                let target = update.targets.into_iter().find(|t| t.device_id == device)?;
                Some(Self::PackageUpdateExact {
                    update: PackageUpdatePin {
                        name: update.name,
                        from_version: update.from_version,
                        version: update.version,
                        snapshot_id: target.snapshot_id,
                    },
                })
            }
            other => Some(other),
        }
    }

    pub fn catalog_packages(&self) -> Option<Vec<String>> {
        match self {
            Self::PackageListCheck { packages } | Self::PackageListInstall { packages } => {
                Some(packages.clone())
            }
            Self::PackageListInstallExact { packages } => {
                Some(packages.iter().map(|pin| pin.name.clone()).collect())
            }
            Self::PackageUpdateExact { update } => Some(vec![update.name.clone()]),
            Self::PackageUpdateGroupExact { update } => Some(vec![update.name.clone()]),
            _ => None,
        }
    }

    pub fn requires_artifact_download(&self) -> bool {
        matches!(
            self,
            Self::ModuleInstall { .. } | Self::ModuleReplace { .. } | Self::ScriptRun { .. }
        )
    }

    pub fn requires_managed_https(&self) -> bool {
        matches!(
            self,
            Self::ModuleInstall { .. }
                | Self::ModuleReplace { .. }
                | Self::ModuleRemove { .. }
                | Self::ModuleStatus { .. }
                | Self::ModuleInvoke { .. }
                | Self::ScriptRun { .. }
        )
    }

    pub fn requires_read_report(&self) -> bool {
        match self {
            Self::ModuleInstall { release }
            | Self::ModuleReplace { release, .. }
            | Self::ModuleInvoke { release, .. } => {
                release.release.schema == stratum_module_sdk::read_report::SCHEMA
            }
            _ => false,
        }
    }
    pub fn requires_service_report(&self) -> bool {
        match self {
            Self::ModuleInstall { release }
            | Self::ModuleReplace { release, .. }
            | Self::ModuleInvoke { release, .. } => release.release.requires_service_report(),
            _ => false,
        }
    }
    pub fn validate(&self) -> bool {
        match self {
            Self::ModuleInstall { release } => crate::module_bundle::valid_signed_shape(release),
            Self::ModuleReplace {
                release,
                previous,
                restore,
            } => {
                crate::module_bundle::valid_signed_shape(release)
                    && previous.valid()
                    && (previous.version != release.release.version
                        || (*restore
                            && previous
                                == &crate::module_bundle::ReleasePin::from_release(
                                    &release.release,
                                )))
            }
            Self::ModuleRemove { id, previous } => {
                crate::module_bundle::valid_id(id)
                    && !matches!(id.as_str(), "os-release" | "os_release")
                    && previous.valid()
            }
            Self::ModuleStatus { id } => {
                crate::module_bundle::valid_id(id)
                    && !matches!(id.as_str(), "os-release" | "os_release")
            }
            Self::ModuleInvoke { release, input } => {
                crate::module_bundle::valid_signed_shape(release)
                    && input.valid_for(&release.release)
            }
            Self::ScriptRun { script, input } => {
                crate::script_contract::valid_shape(script) && input.valid_for(&script.script)
            }
            Self::DeviceLabel { label } => {
                !label.trim().is_empty()
                    && label.len() <= 80
                    && !label.chars().any(char::is_control)
            }
            Self::OsRelease {} | Self::Inventory {} => true,
            Self::PackageCheck { package } => valid_package(package),
            Self::PackageAssess {
                package,
                desired_version,
            } => {
                use stratum_module_sdk::package_assess::{Observation, Request};
                Request::new(package, desired_version, Observation::Missing).is_ok()
            }
            Self::PackageUpdateExact { update } => valid_update_pin(update),
            Self::PackageUpdateGroupExact { update } => valid_group_update_pin(update),
            Self::PackageListInstallExact { packages } => {
                !packages.is_empty()
                    && packages.len() <= MAX_PACKAGES
                    && packages.iter().all(valid_pin)
                    && packages
                        .iter()
                        .enumerate()
                        .all(|(i, pin)| !packages[..i].iter().any(|p| p.name == pin.name))
            }
            Self::PackageListCheck { packages } | Self::PackageListInstall { packages } => {
                !packages.is_empty()
                    && packages.len() <= MAX_PACKAGES
                    && packages.iter().all(|name| valid_package(name))
                    && packages
                        .iter()
                        .enumerate()
                        .all(|(index, name)| !packages[..index].contains(name))
            }
        }
    }
}

pub fn valid_pin(pin: &PackagePin) -> bool {
    valid_pin_fields(&pin.name, &pin.version)
}

fn valid_pin_fields(name: &str, version: &str) -> bool {
    let name = name.as_bytes();
    let version = version.as_bytes();
    name.len() <= 128
        && name.first().is_some_and(u8::is_ascii_alphanumeric)
        && name.last().is_some_and(u8::is_ascii_alphanumeric)
        && name
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(b))
        && version.len() <= 128
        && version.first().is_some_and(u8::is_ascii_alphanumeric)
        && version
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"._+-:~".contains(b))
}

fn valid_update_fields(name: &str, from_version: &str, version: &str) -> bool {
    from_version != version
        && valid_pin_fields(name, from_version)
        && valid_pin_fields(name, version)
}

fn valid_snapshot_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit())
}

pub fn valid_update_pin(pin: &PackageUpdatePin) -> bool {
    valid_update_fields(&pin.name, &pin.from_version, &pin.version)
        && valid_snapshot_id(&pin.snapshot_id)
}

pub(crate) fn valid_group_update_pin(pin: &PackageGroupUpdatePin) -> bool {
    use std::collections::HashSet;
    if pin.targets.is_empty()
        || pin.targets.len() > 200
        || !valid_update_fields(&pin.name, &pin.from_version, &pin.version)
    {
        return false;
    }
    let mut devices = HashSet::with_capacity(pin.targets.len());
    let mut receipts = HashSet::with_capacity(pin.targets.len());
    pin.targets.iter().all(|target| {
        !target.device_id.is_empty()
            && target.device_id.len() <= 64
            && target
                .device_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            && devices.insert(&target.device_id)
            && valid_snapshot_id(&target.snapshot_id)
            && receipts.insert(target.snapshot_id.to_ascii_lowercase())
    })
}

pub const MAX_PACKAGES: usize = 8;

pub fn valid_package(name: &str) -> bool {
    name.len() <= 128
        && name
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"@._+-".contains(&byte))
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Applied,
    Failed,
}

impl Outcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Applied => "applied",
            Self::Failed => "failed",
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Report {
    pub attempt: i64,
    pub outcome: Outcome,
    pub detail: String,
}

#[derive(Deserialize, Serialize)]
pub struct Assignment {
    pub id: i64,
    pub attempt: i64,
    pub lease_until: i64,
    pub action: Action,
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Viewer,
    Operator,
}

impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Viewer => "viewer",
            Self::Operator => "operator",
        }
    }
}

#[cfg(test)]
mod exact_install_contract_tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn exact_install_accepts_only_literal_unique_pins() {
        let action: Action = serde_json::from_value(json!({"type":"package_list_install_exact","packages":[{"name":"fixture","version":"1:1.0-alt1"}]})).unwrap();
        assert!(action.validate());
        for pins in [
            json!([{"name":"foo+","version":"1"}]),
            json!([{"name":"foo","version":"--force"}]),
            json!([{"name":"foo","version":"1 x"}]),
            json!([{"name":"foo","version":"1"},{"name":"foo","version":"2"}]),
            json!([]),
        ] {
            let action: Action = serde_json::from_value(
                json!({"type":"package_list_install_exact","packages":pins}),
            )
            .unwrap();
            assert!(!action.validate());
        }
        assert!(serde_json::from_value::<Action>(json!({"type":"package_list_install_exact","packages":[{"name":"foo","version":"1","path":"/tmp/foo"}]})).is_err());
    }
}

#[cfg(test)]
mod update_exact_tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn exact_update_contract_requires_source_target_and_snapshot() {
        let valid = json!({"type":"package_update_exact","update":{"name":"fixture","from_version":"1.0-alt1","version":"2.0-alt1","snapshot_id":"1234567890abcdef1234567890abcdef"}});
        let action: Action = serde_json::from_value(valid.clone()).unwrap();
        assert!(action.validate());
        assert_eq!(action.catalog_packages().unwrap(), vec!["fixture"]);
        for (field, value) in [
            ("from_version", json!("2.0-alt1")),
            ("version", json!("--force")),
            ("snapshot_id", json!("../disk")),
            ("name", json!("foo+")),
        ] {
            let mut v = valid.clone();
            v["update"][field] = value;
            assert!(!serde_json::from_value::<Action>(v).unwrap().validate());
        }
    }
}
