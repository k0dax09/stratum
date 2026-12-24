//! Local per-module permission policy for brokered host observations.
use crate::{module_bundle, publisher_trust};
use serde::Deserialize;
use std::{collections::BTreeMap, env, path::Path};
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    modules: Vec<Module>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Module {
    id: String,
    permissions: Vec<String>,
}
struct CapabilityPolicy(BTreeMap<String, Vec<String>>);
impl CapabilityPolicy {
    fn parse(bytes: &[u8]) -> Result<Self, &'static str> {
        let p: Policy =
            serde_json::from_slice(bytes).map_err(|_| "invalid module capability policy")?;
        if p.modules.len() > 256 {
            return Err("too many module capability entries");
        }
        let mut entries = BTreeMap::new();
        for m in p.modules {
            if !module_bundle::valid_id(&m.id)
                || matches!(m.id.as_str(), "os-release" | "os_release")
                || (!m.permissions.is_empty()
                    && !module_bundle::valid_permissions("read_report", &m.permissions))
                || entries.insert(m.id, m.permissions).is_some()
            {
                return Err("invalid or duplicate module capability entry");
            }
        }
        Ok(Self(entries))
    }
    fn allows(&self, id: &str, requested: &[&str]) -> bool {
        !requested.is_empty()
            && self
                .0
                .get(id)
                .is_some_and(|allowed| requested.iter().all(|p| allowed.iter().any(|a| a == p)))
    }
}
pub(crate) fn authorize(id: &str, requested: &[&str]) -> Result<(), &'static str> {
    let path = env::var_os("STRATUM_MODULE_CAPABILITY_FILE")
        .ok_or("module capability policy not configured")?;
    let bytes = publisher_trust::read_root_policy(Path::new(&path), 65536)?;
    if !CapabilityPolicy::parse(&bytes)?.allows(id, requested) {
        return Err("module requested a capability outside the local policy");
    }
    for permission in requested {
        let grant = match *permission {
            "inventory.read" => "STRATUM_CORE_INVENTORY_GRANT",
            "os_release.read" => "STRATUM_CORE_OS_RELEASE_GRANT",
            "package.read" => "STRATUM_CORE_PACKAGE_GRANT",
            "service.read" => "STRATUM_CORE_SERVICE_GRANT",
            _ => return Err("unsupported module capability"),
        };
        if env::var(grant).as_deref() != Ok(*permission) {
            return Err("required host capability is not granted");
        }
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn service_read_is_explicit_per_module_and_never_a_control_grant() {
        let policy = CapabilityPolicy::parse(
            br#"{"modules":[{"id":"observe","permissions":["service.read"]}]}"#,
        )
        .unwrap();
        assert!(policy.allows("observe", &["service.read"]));
        assert!(!policy.allows("other", &["service.read"]));
        assert!(!policy.allows("observe", &["service.write"]));
        assert!(CapabilityPolicy::parse(
            br#"{"modules":[{"id":"observe","permissions":["service.write"]}]}"#
        )
        .is_err());
    }

    #[test]
    fn local_capability_bindings_deny_other_modules_and_unlisted_requests() {
        let p=CapabilityPolicy::parse(br#"{"modules":[{"id":"report","permissions":["inventory.read","package.read"]},{"id":"none","permissions":[]}]}"#).unwrap();
        assert!(p.allows("report", &["inventory.read"]));
        assert!(!p.allows("report", &["os_release.read"]));
        assert!(!p.allows("none", &["inventory.read"]));
        assert!(!p.allows("unknown", &["inventory.read"]));
        assert!(CapabilityPolicy::parse(
            br#"{"modules":[{"id":"report","permissions":["root.shell"]}]}"#
        )
        .is_err());
    }
}
