//! Pure assignment eligibility and lease duration shared by both backends.
//! The adapters retain authoritative clocks, claim transactions and audit.
use crate::contract::{Action, Assignment};

fn lease_seconds(action: &Action) -> i64 {
    match action {
        Action::PackageListInstall { .. }
        | Action::PackageListInstallExact { .. }
        | Action::PackageUpdateExact { .. }
        | Action::PackageUpdateGroupExact { .. } => 1800,
        Action::ModuleInstall { .. }
        | Action::ModuleReplace { .. }
        | Action::ModuleRemove { .. }
        | Action::ModuleStatus { .. }
        | Action::ModuleInvoke { .. }
        | Action::ScriptRun { .. } => 150,
        Action::PackageListCheck { .. } => 150,
        _ => 30,
    }
}

/// A claim-time recheck of the current verified catalog. An earlier
/// successful dispatch does not authorize a later delivery after trust changes.
pub(crate) struct ModuleClaimPolicy<'a> {
    catalog: Option<&'a crate::module_catalog::Catalog>,
}
impl<'a> ModuleClaimPolicy<'a> {
    pub(crate) fn new(catalog: Option<&'a crate::module_catalog::Catalog>) -> Self {
        Self { catalog }
    }

    pub(crate) fn permits(&self, action: &Action) -> bool {
        let release = match action {
            Action::ModuleInstall { release }
            | Action::ModuleReplace { release, .. }
            | Action::ModuleInvoke { release, .. } => release,
            _ => return true, // status/removal and ordinary tasks remain available
        };
        self.catalog
            .and_then(|catalog| catalog.get(&release.release.id, &release.release.version))
            == Some(release)
    }
}
pub(crate) const MODULE_TRUST_DENIED: &str =
    "module release is no longer trusted by the current server catalog";
pub(crate) const MODULE_TRUST_EVENT: &str = "task.module_not_trusted";
pub(crate) const MODULE_TRUST_ACTOR: &str = "server/catalog";
pub(crate) const ARTIFACT_RETRY_LEASE_EVENT: &str = "task.artifact_retry_claimed";

/// Fresh capabilities on this poll; independently checked in both storage
/// adapters. Unknown or absent headers never authorize a newer wire contract.
#[derive(Clone, Copy, Default)]
pub(crate) struct ClaimCapabilities {
    pub(crate) secure_transport: bool,
    pub(crate) module_install: bool,
    pub(crate) script: bool,
    pub(crate) lifecycle: bool,
    pub(crate) read_report: bool,
    pub(crate) service_report: bool,
    pub(crate) artifact_retry: bool,
    pub(crate) artifact_retry_required: bool,
}
impl ClaimCapabilities {
    pub(crate) fn permits(&self, action: &Action) -> bool {
        if (self.artifact_retry_required
            && action.requires_artifact_download()
            && !self.artifact_retry)
            || (action.requires_managed_https() && !self.secure_transport)
            || (action.requires_read_report() && !self.read_report)
            || (action.requires_service_report() && !self.service_report)
        {
            return false;
        }
        match action {
            Action::ModuleInstall { .. } => self.module_install,
            Action::ScriptRun { .. } => self.script,
            Action::ModuleReplace { .. }
            | Action::ModuleRemove { .. }
            | Action::ModuleStatus { .. }
            | Action::ModuleInvoke { .. } => self.lifecycle,
            _ => true,
        }
    }
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) enum ClaimBlock {
    Idle,
    TrustDenied,
    MissingSnapshotTarget,
    AttemptOverflow,
}

pub(crate) struct PreparedClaim {
    pub(crate) assignment: Assignment,
    pub(crate) artifact_retry_audit: bool,
}

/// Decide what can leave the transaction's selected queue head. Adapters
/// have already checked the credential, active lease and stopped rollout.
/// HTTPS must precede the trust denial so an insecure poll cannot mutate
/// a managed task; trust denial precedes protocol capability negotiation.
pub(crate) fn prepare_claim(
    id: i64,
    previous_attempt: i64,
    now: i64,
    device: &str,
    action: Action,
    capabilities: ClaimCapabilities,
    policy: &ModuleClaimPolicy<'_>,
) -> Result<PreparedClaim, ClaimBlock> {
    if action.requires_managed_https() && !capabilities.secure_transport {
        return Err(ClaimBlock::Idle);
    }
    if !policy.permits(&action) {
        return Err(ClaimBlock::TrustDenied);
    }
    if !capabilities.permits(&action) {
        return Err(ClaimBlock::Idle);
    }
    let action = action
        .for_device(device)
        .ok_or(ClaimBlock::MissingSnapshotTarget)?;
    let attempt = previous_attempt
        .checked_add(1)
        .ok_or(ClaimBlock::AttemptOverflow)?;
    let lease_until = now + lease_seconds(&action);
    let artifact_retry_audit =
        capabilities.artifact_retry_required && action.requires_artifact_download();
    Ok(PreparedClaim {
        assignment: Assignment {
            id,
            attempt,
            lease_until,
            action,
        },
        artifact_retry_audit,
    })
}

/// Idle polls may coalesce the persisted heartbeat; actual leases and
/// accepted reports still record the exact database time.
pub(crate) const IDLE_HEARTBEAT_SECONDS: i64 = 10;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn claim_capabilities_do_not_offer_service_manifest_to_an_old_agent() {
        use crate::module_bundle::{InvokeInput, Release, ReleasePin, SignedRelease};
        let release = SignedRelease {
            release: Release {
                id: "report".into(),
                version: "1.0.0".into(),
                protocol: 1,
                schema: "read_report".into(),
                platform: "linux-x86_64-static".into(),
                publisher: "lab".into(),
                author: "Lab".into(),
                license: "Apache-2.0".into(),
                permissions: vec!["inventory.read".into(), "service.read".into()],
                size: 128,
                sha256: "ab".repeat(32),
            },
            signature: "11".repeat(64),
        };
        let old = ClaimCapabilities {
            secure_transport: true,
            module_install: true,
            script: true,
            lifecycle: true,
            read_report: true,
            service_report: false,
            ..ClaimCapabilities::default()
        };
        let new = ClaimCapabilities {
            service_report: true,
            ..old
        };
        for action in [
            Action::ModuleInstall {
                release: release.clone(),
            },
            Action::ModuleReplace {
                release: release.clone(),
                previous: ReleasePin {
                    version: "0.9.0".into(),
                    sha256: "cd".repeat(32),
                },
                restore: false,
            },
            Action::ModuleReplace {
                release: release.clone(),
                previous: ReleasePin {
                    version: "0.9.0".into(),
                    sha256: "cd".repeat(32),
                },
                restore: true,
            },
            Action::ModuleInvoke {
                release: release.clone(),
                input: InvokeInput::ReadReport {
                    inventory: true,
                    os_release: false,
                    packages: vec![],
                    services: vec![],
                },
            },
        ] {
            assert!(!old.permits(&action));
            assert!(new.permits(&action));
        }
        let mut legacy = release;
        legacy.release.permissions.retain(|p| p != "service.read");
        let install = Action::ModuleInstall { release: legacy };
        assert!(old.permits(&install));
        let bounded_old = ClaimCapabilities {
            artifact_retry_required: true,
            ..old
        };
        assert!(!bounded_old.permits(&install));
        assert!(bounded_old.permits(&Action::Inventory {}));
        assert!(bounded_old.permits(&Action::ModuleStatus {
            id: "report".into()
        }));
        let bounded_new = ClaimCapabilities {
            artifact_retry: true,
            ..bounded_old
        };
        assert!(bounded_new.permits(&install));
        assert!(old.permits(&Action::ModuleStatus {
            id: "report".into()
        }));
        assert!(ClaimCapabilities::default().permits(&Action::Inventory {}));
    }

    #[test]
    fn claim_policy_matrix_and_lease_contract() {
        use crate::module_bundle::{InvokeInput, Release, ReleasePin, SignedRelease};
        use crate::script_contract::{ScriptInput, ScriptRelease, SignedScript};
        let release = SignedRelease {
            release: Release {
                id: "report".into(),
                version: "1.0.0".into(),
                protocol: 1,
                schema: "read_report".into(),
                platform: "linux-x86_64-static".into(),
                publisher: "lab".into(),
                author: "Lab".into(),
                license: "Apache-2.0".into(),
                permissions: vec!["inventory.read".into(), "service.read".into()],
                size: 128,
                sha256: "ab".repeat(32),
            },
            signature: "11".repeat(64),
        };
        let previous = ReleasePin {
            version: "0.9.0".into(),
            sha256: "cd".repeat(32),
        };
        let script = SignedScript {
            script: ScriptRelease {
                id: "probe".into(),
                version: "1.0.0".into(),
                engine: "bash".into(),
                schema: "ping".into(),
                publisher: "lab".into(),
                author: "Lab".into(),
                license: "Apache-2.0".into(),
                permissions: vec![],
                size: 16,
                sha256: "ef".repeat(32),
            },
            signature: "22".repeat(64),
        };
        // Bits: secure, install, script, lifecycle, read-report, service-report,
        // artifact retry, required retry. Explicit expected masks do not call
        // the production Action::requires_* predicates.
        let actions = [
            (Action::Inventory {}, 0u16, false, false, 30),
            (
                Action::PackageListCheck {
                    packages: vec!["bash".into()],
                },
                0,
                false,
                false,
                150,
            ),
            (
                Action::PackageListInstall {
                    packages: vec!["bash".into()],
                },
                0,
                false,
                false,
                1800,
            ),
            (
                Action::ModuleStatus {
                    id: "report".into(),
                },
                1 | 8,
                false,
                false,
                150,
            ),
            (
                Action::ModuleRemove {
                    id: "report".into(),
                    previous: previous.clone(),
                },
                1 | 8,
                false,
                false,
                150,
            ),
            (
                Action::ModuleInstall {
                    release: release.clone(),
                },
                1 | 2 | 16 | 32,
                true,
                true,
                150,
            ),
            (
                Action::ModuleReplace {
                    release: release.clone(),
                    previous,
                    restore: false,
                },
                1 | 8 | 16 | 32,
                true,
                true,
                150,
            ),
            (
                Action::ModuleInvoke {
                    release,
                    input: InvokeInput::ReadReport {
                        inventory: true,
                        os_release: false,
                        packages: vec![],
                        services: vec![],
                    },
                },
                1 | 8 | 16 | 32,
                false,
                true,
                150,
            ),
            (
                Action::ScriptRun {
                    script,
                    input: ScriptInput::Ping {},
                },
                1 | 4,
                true,
                false,
                150,
            ),
        ];
        let policy = ModuleClaimPolicy::new(None);
        for (action, mask, artifact, needs_catalog, seconds) in actions {
            assert_eq!(lease_seconds(&action), seconds);
            assert_eq!(policy.permits(&action), !needs_catalog);
            for bits in 0..256u16 {
                let caps = ClaimCapabilities {
                    secure_transport: bits & 1 != 0,
                    module_install: bits & 2 != 0,
                    script: bits & 4 != 0,
                    lifecycle: bits & 8 != 0,
                    read_report: bits & 16 != 0,
                    service_report: bits & 32 != 0,
                    artifact_retry: bits & 64 != 0,
                    artifact_retry_required: bits & 128 != 0,
                };
                let expected =
                    bits & mask == mask && !(artifact && bits & 128 != 0 && bits & 64 == 0);
                assert_eq!(caps.permits(&action), expected, "{action:?} bits={bits}");
                let decision = prepare_claim(7, 2, 100, "pc", action.clone(), caps, &policy);
                match decision {
                    Err(ClaimBlock::Idle) => {
                        assert!((mask & 1 != 0 && bits & 1 == 0) || (!needs_catalog && !expected));
                    }
                    Err(ClaimBlock::TrustDenied) => {
                        assert!(needs_catalog && bits & 1 != 0);
                    }
                    Ok(prepared) => {
                        assert!(!needs_catalog && expected);
                        assert_eq!(prepared.assignment.id, 7);
                        assert_eq!(prepared.assignment.attempt, 3);
                        assert_eq!(prepared.assignment.lease_until, 100 + seconds);
                        assert_eq!(prepared.assignment.action, action);
                        assert_eq!(prepared.artifact_retry_audit, artifact && bits & 128 != 0);
                    }
                    Err(_) => panic!("unexpected claim rejection: {action:?} bits={bits}"),
                }
            }
        }
        assert_eq!(IDLE_HEARTBEAT_SECONDS, 10);
    }

    #[test]
    fn claim_projects_only_own_snapshot_and_rejects_invalid_attempt() {
        use crate::contract::{PackageGroupUpdatePin, PackageUpdatePin, SnapshotTarget};
        let action = Action::PackageUpdateGroupExact {
            update: PackageGroupUpdatePin {
                name: "bash".into(),
                from_version: "1".into(),
                version: "2".into(),
                targets: vec![
                    SnapshotTarget {
                        device_id: "pc".into(),
                        snapshot_id: "ab".repeat(16),
                    },
                    SnapshotTarget {
                        device_id: "other".into(),
                        snapshot_id: "cd".repeat(16),
                    },
                ],
            },
        };
        let caps = ClaimCapabilities {
            secure_transport: true,
            ..ClaimCapabilities::default()
        };
        let policy = ModuleClaimPolicy::new(None);
        let prepared = prepare_claim(8, 1, 100, "pc", action.clone(), caps, &policy).unwrap();
        assert_eq!(
            prepared.assignment.action,
            Action::PackageUpdateExact {
                update: PackageUpdatePin {
                    name: "bash".into(),
                    from_version: "1".into(),
                    version: "2".into(),
                    snapshot_id: "ab".repeat(16)
                },
            }
        );
        assert_eq!(prepared.assignment.attempt, 2);
        assert_eq!(prepared.assignment.lease_until, 1900);
        assert!(matches!(
            prepare_claim(8, 1, 100, "missing", action, caps, &policy),
            Err(ClaimBlock::MissingSnapshotTarget)
        ));
        assert!(matches!(
            prepare_claim(8, i64::MAX, 100, "pc", Action::Inventory {}, caps, &policy),
            Err(ClaimBlock::AttemptOverflow)
        ));
    }
}
