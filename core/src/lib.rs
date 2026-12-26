mod agent;
mod api;
mod catalog_fs;
mod commands;
mod contract;
mod db;
mod host;
mod identity;
mod recovery;
#[path = "contract/service_operations.rs"]
mod service_operations_contract;
mod support_export;
mod tasks;
mod transport;

mod modules;
mod runtime;
mod scripts;

pub(crate) use agent::enrollment;
#[cfg(feature = "postgres-storage")]
pub(crate) use db::{migration, migration_command, postgres_local};
pub(crate) use host::{exact_helper, inventory, packages as alt_packages};
pub(crate) use recovery::{preflight as snapshot_preflight, proof as recovery_proof};

// Keep the existing domain names at the crate seam while responsibilities live together.
pub(crate) use modules::{
    bundle as module_bundle, capabilities as module_capabilities, catalog as module_catalog,
};
pub(crate) use runtime::{
    external as external_module, profiles as module_runtime, publisher_trust,
};
pub(crate) use scripts::{
    catalog as script_catalog, contract as script_contract, release as script_release,
};

/// Entry point for the existing combined server and agent executable.
pub fn run_core() -> Result<(), Box<dyn std::error::Error>> {
    commands::run()
}

/// Entry point for the optional agent-only executable.
#[cfg(feature = "agent-binary")]
pub fn run_agent() -> Result<(), Box<dyn std::error::Error>> {
    commands::run_agent()
}

// Selective CI benchmark: core-only probe.
// Selective CI benchmark: warm dependency cache.
// Selective CI benchmark: warm service API dependency cache.
// Selective CI benchmark: all warm caches.
