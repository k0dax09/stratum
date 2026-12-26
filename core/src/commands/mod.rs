//! Stable command dispatch; each local role owns argument parsing and side effects.
use std::{env, error::Error};

mod agent_commands;
mod catalog;
mod local_checks;
mod maintenance;
mod server;

type CommandResult = Result<(), Box<dyn Error>>;

pub(super) fn run() -> CommandResult {
    let command = env::args().nth(1);
    if let Some(result) = agent_command(command.as_deref()) {
        return result;
    }
    match command.as_deref() {
        Some("server") => server::run(),
        Some("module-package-inspect") => catalog::package_inspect(),
        Some("module-package-envelope") => catalog::package_envelope(),
        Some("catalog-import") => catalog::import(),
        Some("module-registry-cache-init") => catalog::registry_cache_init(),
        Some("catalog-admission-audit-init") => catalog::admission_audit_init(),
        Some("catalog-trust-apply") => catalog::trust_apply(),
        Some("catalog-trust-history") => catalog::trust_history(),
        Some("catalog-trust-plan") => catalog::trust_plan(),
        Some("support-export") => maintenance::export_support(),
        Some("sqlite-snapshot-check") => maintenance::snapshot_check(),
        Some("migrate-sqlite") => maintenance::migrate_sqlite(),
        Some("service-lease-public-key") => maintenance::service_lease_public_key(),
        _ => Err("usage: stratum-core {server|module-package-inspect FILE.stratummod [--publisher ID --public-key HEX]|module-package-envelope FILE.stratummod|catalog-import [--apply] RELEASE|catalog-admission-audit-init PATH|module-registry-cache-init PATH|catalog-trust-plan CANDIDATE|catalog-trust-apply --apply --expect SHA256 --expect-candidate SHA256 --reason REASON CANDIDATE|catalog-trust-history|agent-trust-plan CANDIDATE|support-export GROUP OUTPUT.json|sqlite-snapshot-check SNAPSHOT|migrate-sqlite [--apply] SNAPSHOT|agent-enroll|agent-reissue|agent-once|agent-run|agent-recovery-proof-submit|agent-recovery-health-proof-submit|service-lease-public-key PATH|agent-service-operation-observe|agent-service-operation-run OP_ID EPOCH|os-release-check|snapshot-preflight|script-check ID VERSION|module-check ID|module-package-assess ID PACKAGE VERSION}".into()),
    }
}

fn agent_command(command: Option<&str>) -> Option<CommandResult> {
    Some(match command {
        Some("agent-trust-plan") => agent_commands::trust_plan(),
        Some(command @ ("agent-enroll" | "agent-reissue")) => agent_commands::enroll(command),
        Some("script-check") => local_checks::script_check(),
        Some("module-check") => local_checks::module_check(),
        Some("module-package-assess") => local_checks::package_assess(),
        Some("snapshot-preflight") => local_checks::snapshot_preflight(),
        Some("os-release-check") => local_checks::os_release_check(),
        Some("agent-service-operation-observe") => agent_commands::service_observe(),
        Some("agent-service-operation-run") => agent_commands::service_run(),
        Some(
            command @ ("agent-once"
            | "agent-run"
            | "agent-recovery-proof-submit"
            | "agent-recovery-health-proof-submit"),
        ) => agent_commands::poll(command),
        _ => return None,
    })
}

#[cfg(feature = "agent-binary")]
pub(super) fn run_agent() -> CommandResult {
    let command = env::args().nth(1);
    agent_command(command.as_deref()).unwrap_or_else(|| {
        Err("usage: stratum-agent {agent-trust-plan CANDIDATE|agent-enroll|agent-reissue|agent-once|agent-run|agent-recovery-proof-submit|agent-recovery-health-proof-submit|agent-service-operation-observe|agent-service-operation-run OP_ID EPOCH|os-release-check|snapshot-preflight|script-check ID VERSION|module-check ID|module-package-assess ID PACKAGE VERSION}".into())
    })
}
