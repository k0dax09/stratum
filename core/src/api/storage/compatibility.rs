//! Shared, pure compatibility policy for both transactional storage adapters.

use crate::{contract::Action, module_bundle::Release};
use serde_json::Value;

pub(in crate::api) const ARTIFACT_RETRY_INCOMPATIBLE: &str =
    "bounded artifact transfer requires compatible agent retry inventory";

pub(in crate::api) fn artifact_retry_compatible(detail: Option<&str>) -> bool {
    detail
        .and_then(|s| serde_json::from_str::<Value>(s).ok())
        .is_some_and(|v| v.get("artifact_retry_protocol").and_then(Value::as_u64) == Some(1))
}

pub(in crate::api) enum Compatibility<'a> {
    None,
    Install(&'a Release),
    Lifecycle(Option<&'a Release>),
    Script { engine: &'a str },
}

impl<'a> Compatibility<'a> {
    pub(in crate::api) fn for_action(action: &'a Action) -> Self {
        match action {
            Action::ModuleInstall { release } => Self::Install(&release.release),
            Action::ModuleReplace { release, .. } | Action::ModuleInvoke { release, .. } => {
                Self::Lifecycle(Some(&release.release))
            }
            Action::ModuleRemove { .. } | Action::ModuleStatus { .. } => Self::Lifecycle(None),
            Action::ScriptRun { script, .. } => Self::Script {
                engine: &script.script.engine,
            },
            _ => Self::None,
        }
    }

    /// Managed actions use inventory for each selected device.
    pub(in crate::api) fn roster_requirement(&self) -> Option<&'static str> {
        match self {
            Self::None => None,
            Self::Install(_) => Some("module install requires roster"),
            Self::Lifecycle(_) => Some("module lifecycle requires roster"),
            Self::Script { .. } => Some("script run requires roster"),
        }
    }

    pub(in crate::api) fn check(&self, detail: Option<&str>) -> Result<(), &'static str> {
        let (compatible, reason) = match self {
            Self::None => return Ok(()),
            Self::Install(release) => (
                module_compatible(detail, release),
                "module installation requires compatible agent inventory",
            ),
            Self::Lifecycle(platform) => (
                lifecycle_compatible(detail, *platform),
                "module lifecycle requires compatible agent inventory",
            ),
            Self::Script { engine } => (
                script_compatible(detail, engine),
                "script execution requires compatible agent inventory",
            ),
        };
        compatible.then_some(()).ok_or(reason)
    }
}

fn module_compatible(detail: Option<&str>, release: &Release) -> bool {
    detail
        .and_then(|s| serde_json::from_str::<Value>(s).ok())
        .is_some_and(|v| {
            v.get("architecture").and_then(Value::as_str) == Some("x86_64")
                && v.get("module_install_protocol").and_then(Value::as_u64) == Some(1)
                && (release.schema != "read_report"
                    || v.get("module_read_report_protocol").and_then(Value::as_u64) == Some(1))
                && (!release.requires_service_report()
                    || v.get("module_service_report_protocol")
                        .and_then(Value::as_u64)
                        == Some(1))
                && (release.platform == "linux-x86_64-static"
                    || v.get("module_install_platforms")
                        .and_then(Value::as_array)
                        .is_some_and(|items| {
                            items
                                .iter()
                                .any(|item| item.as_str() == Some(release.platform.as_str()))
                        }))
        })
}

fn lifecycle_compatible(detail: Option<&str>, release: Option<&Release>) -> bool {
    detail
        .and_then(|s| serde_json::from_str::<Value>(s).ok())
        .is_some_and(|v| {
            v.get("module_lifecycle_protocol").and_then(Value::as_u64) == Some(1)
                && v.get("architecture").and_then(Value::as_str) == Some("x86_64")
        })
        && release.is_none_or(|r| module_compatible(detail, r))
}
fn script_compatible(detail: Option<&str>, engine: &str) -> bool {
    detail
        .and_then(|s| serde_json::from_str::<Value>(s).ok())
        .is_some_and(|v| {
            v.get("architecture").and_then(Value::as_str) == Some("x86_64")
                && v.get("script_run_protocol").and_then(Value::as_u64) == Some(1)
                && v.get("script_engines")
                    .and_then(Value::as_array)
                    .is_some_and(|items| items.iter().any(|x| x.as_str() == Some(engine)))
        })
}

#[cfg(test)]
mod compatibility_tests {
    use super::Compatibility;

    #[test]
    fn artifact_retry_inventory_requires_exact_numeric_protocol() {
        for missing in [
            None,
            Some("{}"),
            Some(r#"{"artifact_retry_protocol":0}"#),
            Some(r#"{"artifact_retry_protocol":"1"}"#),
            Some(r#"{"artifact_retry_protocol":2}"#),
        ] {
            assert!(!super::artifact_retry_compatible(missing));
        }
        assert!(super::artifact_retry_compatible(Some(
            r#"{"artifact_retry_protocol":1}"#
        )));
    }

    use crate::contract::Action;
    use crate::module_bundle::{Release, SignedRelease};
    use crate::script_contract::{ScriptInput, ScriptRelease, SignedScript};

    fn signed(schema: &str, platform: &str) -> SignedRelease {
        SignedRelease {
            release: Release {
                id: "fixture".into(),
                version: "1.0.0".into(),
                protocol: 1,
                schema: schema.into(),
                platform: platform.into(),
                publisher: "lab".into(),
                author: "Lab".into(),
                license: "AGPL-3.0-only".into(),
                permissions: if schema == "read_report" {
                    vec!["inventory.read".into()]
                } else {
                    vec![]
                },
                size: 128,
                sha256: "11".repeat(32),
            },
            signature: "22".repeat(64),
        }
    }

    #[test]
    fn compatibility_requires_explicit_report_and_optional_runtime_advertisement() {
        let action = Action::ModuleInstall {
            release: signed("read_report", "linux-x86_64-python3"),
        };
        let requirement = Compatibility::for_action(&action);
        assert!(requirement.roster_requirement().is_some());
        let old = r#"{"architecture":"x86_64","module_install_protocol":1,"module_install_platforms":["linux-x86_64-python3"]}"#;
        let new = r#"{"architecture":"x86_64","module_install_protocol":1,"module_install_platforms":["linux-x86_64-python3"],"module_read_report_protocol":1}"#;
        let missing_runtime = r#"{"architecture":"x86_64","module_install_protocol":1,"module_read_report_protocol":1}"#;
        assert_eq!(
            requirement.check(Some(old)),
            Err("module installation requires compatible agent inventory")
        );
        assert_eq!(
            requirement.check(Some(missing_runtime)),
            Err("module installation requires compatible agent inventory")
        );
        assert_eq!(requirement.check(Some(new)), Ok(()));
        assert!(requirement.check(Some("{}")).is_err());
    }

    #[test]
    fn service_report_manifest_requires_new_inventory_protocol_for_all_release_actions() {
        let mut release = signed("read_report", "linux-x86_64-static");
        release.release.permissions.push("service.read".into());
        let actions = [
            Action::ModuleInstall {
                release: release.clone(),
            },
            Action::ModuleReplace {
                release: release.clone(),
                previous: crate::module_bundle::ReleasePin {
                    version: "0.9.0".into(),
                    sha256: "aa".repeat(32),
                },
                restore: false,
            },
            Action::ModuleReplace {
                release: release.clone(),
                previous: crate::module_bundle::ReleasePin {
                    version: "0.9.0".into(),
                    sha256: "aa".repeat(32),
                },
                restore: true,
            },
            Action::ModuleInvoke {
                release,
                input: crate::module_bundle::InvokeInput::ReadReport {
                    inventory: true,
                    os_release: false,
                    packages: vec![],
                    services: vec![],
                },
            },
        ];
        let mut advertised = serde_json::json!({"architecture":"x86_64","module_install_protocol":1,
            "module_lifecycle_protocol":1,"module_read_report_protocol":1});
        for action in &actions {
            let requirement = Compatibility::for_action(action);
            assert!(requirement.check(Some(&advertised.to_string())).is_err());
        }
        advertised["module_service_report_protocol"] = serde_json::json!(1);
        for action in &actions {
            assert_eq!(
                Compatibility::for_action(action).check(Some(&advertised.to_string())),
                Ok(())
            );
        }
    }

    #[test]
    fn compatibility_status_requires_lifecycle_without_module_install_runtime() {
        let action = Action::ModuleStatus {
            id: "fixture".into(),
        };
        let requirement = Compatibility::for_action(&action);
        let lifecycle = r#"{"architecture":"x86_64","module_lifecycle_protocol":1}"#;
        assert!(requirement.roster_requirement().is_some());
        assert_eq!(requirement.check(Some(lifecycle)), Ok(()));
        assert_eq!(
            requirement.check(None),
            Err("module lifecycle requires compatible agent inventory")
        );
        assert_eq!(
            requirement.check(Some(
                r#"{"architecture":"aarch64","module_lifecycle_protocol":1}"#
            )),
            Err("module lifecycle requires compatible agent inventory")
        );
    }

    #[test]
    fn compatibility_script_and_host_actions_keep_separate_requirements() {
        let action = Action::ScriptRun {
            script: SignedScript {
                script: ScriptRelease {
                    id: "fixture".into(),
                    version: "1.0.0".into(),
                    engine: "lua54".into(),
                    schema: "ping".into(),
                    publisher: "lab".into(),
                    author: "Lab".into(),
                    license: "AGPL-3.0-only".into(),
                    permissions: vec![],
                    size: 128,
                    sha256: "11".repeat(32),
                },
                signature: "22".repeat(64),
            },
            input: ScriptInput::Ping {},
        };
        let requirement = Compatibility::for_action(&action);
        assert!(requirement.roster_requirement().is_some());
        assert_eq!(
            requirement.check(Some(
                r#"{"architecture":"x86_64","script_run_protocol":1,"script_engines":["bash"]}"#
            )),
            Err("script execution requires compatible agent inventory")
        );
        assert_eq!(
            requirement.check(Some(
                r#"{"architecture":"x86_64","script_run_protocol":1,"script_engines":["lua54"]}"#
            )),
            Ok(())
        );
        let host = Action::PackageCheck {
            package: "bash".into(),
        };
        let requirement = Compatibility::for_action(&host);
        assert!(!requirement.roster_requirement().is_some());
        assert_eq!(requirement.check(None), Ok(()));
    }
}
