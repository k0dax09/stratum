mod agent;
mod api;
mod catalog_fs;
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

use std::{env, error::Error, net::SocketAddr, path::PathBuf};

fn main() -> Result<(), Box<dyn Error>> {
    let command = env::args().nth(1);
    match command.as_deref() {
        Some("server") => {
            let addr: SocketAddr = env::var("STRATUM_CORE_BIND")
                .unwrap_or_else(|_| "127.0.0.1:8092".into())
                .parse()?;
            let tls = transport::server_tls(addr)?;
            let admin = env::var("STRATUM_CORE_ADMIN_TOKEN")?;
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()?
                .block_on(async {
                    let app = api::App::configured(&admin, addr.ip(), tls.is_some()).await?;
                    transport::serve(addr, api::router(app), tls).await?;
                    Ok::<_, Box<dyn Error>>(())
                })?;
        }
        Some("module-package-inspect") => {
            let args: Vec<_> = env::args_os().skip(2).collect();
            let (path, signer) = match args.as_slice() {
                [path] => (path, None),
                [path, publisher_flag, publisher, key_flag, key] if publisher_flag == "--publisher" && key_flag == "--public-key" => {
                    let publisher = publisher.to_str().ok_or("invalid publisher identifier")?;
                    let key = key.to_str().and_then(module_bundle::decode_hex::<32>)
                        .filter(|key| key != &[0; 32]).ok_or("invalid Ed25519 public key (expected nonzero lowercase hex)")?;
                    (path, Some((publisher, key)))
                }
                _ => return Err("usage: stratum-core module-package-inspect FILE.stratummod [--publisher ID --public-key HEX]".into()),
            };
            let inspected = modules::package::inspect(std::path::Path::new(path), signer.as_ref().map(|(publisher,key)|(*publisher,key)))?;
            println!("{}", serde_json::to_string_pretty(&inspected)?);
        }
        Some("module-package-envelope") => {
            let args: Vec<_> = env::args_os().skip(2).collect();
            let [path] = args.as_slice() else {
                return Err("usage: stratum-core module-package-envelope FILE.stratummod".into());
            };
            use std::io::Write;
            let bytes = modules::package::read(std::path::Path::new(path))?;
            std::io::stdout().lock().write_all(&bytes)?;
        }
        Some("catalog-import") => {
            let args: Vec<_> = env::args_os().skip(2).collect();
            let (path, apply) = match args.as_slice() {
                [path] => (path,false),
                [flag,path] if flag == "--apply" => (path,true),
                _ => return Err("usage: stratum-core catalog-import [--apply] /absolute/staging/ID/VERSION".into()),
            };
            let result = modules::admission::configured(std::path::Path::new(path), apply)?;
            println!("{}", serde_json::to_string(&result)?);
        }
        Some("module-registry-cache-init") => {
            let args: Vec<_> = env::args_os().skip(2).collect();
            let [path] = args.as_slice() else { return Err("usage: stratum-core module-registry-cache-init /absolute/private/index.json".into()); };
            modules::registry_cache::Cache::initialize(std::path::Path::new(path))?;
            println!("registry cache initialized");
        }
        Some("catalog-admission-audit-init") => {
            let args: Vec<_> = env::args_os().skip(2).collect();
            let [path] = args.as_slice() else { return Err("usage: stratum-core catalog-admission-audit-init /absolute/private/import-errors.json".into()); };
            let history = modules::admission_journal::AdmissionJournal::initialize(std::path::Path::new(path))?;
            println!("{}",serde_json::to_string(&history)?);
        }
        Some("catalog-trust-apply") => {
            let args: Vec<_> = env::args_os().skip(2).collect();
            let [apply,expect,digest,candidate_flag,candidate_digest,reason_flag,reason,path]=args.as_slice() else {return Err("usage: stratum-core catalog-trust-apply --apply --expect SHA256 --expect-candidate SHA256 --reason REASON CANDIDATE".into());};
            if apply!="--apply" || expect!="--expect" || candidate_flag!="--expect-candidate" || reason_flag!="--reason" {return Err("explicit --apply, --expect, --expect-candidate and --reason required".into());}
            let digest=digest.to_str().ok_or("invalid revision digest")?;
            let candidate_digest=candidate_digest.to_str().ok_or("invalid candidate policy digest")?;
            let reason=reason.to_str().ok_or("invalid policy reason")?;
            let receipt=modules::trust_apply::configured(std::path::Path::new(path),digest,candidate_digest,reason)?;
            println!("{}",serde_json::to_string(&receipt)?);
        }
        Some("catalog-trust-history") => {
            if env::args_os().count()!=2 {return Err("catalog-trust-history takes no arguments".into());}
            println!("{}",serde_json::to_string(&modules::trust_apply::history()?)?);
        }
        Some("catalog-trust-plan") => {
            let args: Vec<_> = env::args_os().skip(2).collect();
            let [path] = args.as_slice() else { return Err("usage: stratum-core catalog-trust-plan /absolute/root-owned/candidate.json".into()); };
            let result = modules::trust_plan::configured(std::path::Path::new(path))?;
            println!("{}", serde_json::to_string(&result)?);
        }
        Some("agent-trust-plan") => {
            let args: Vec<_> = env::args_os().skip(2).collect();
            let [path] = args.as_slice() else { return Err("usage: stratum-core agent-trust-plan /absolute/root-owned/candidate.json".into()); };
            let result = modules::agent_trust_plan::configured(std::path::Path::new(path))?;
            println!("{}", serde_json::to_string(&result)?);
        }
        Some("support-export") => {
            let args: Vec<_> = env::args_os().skip(2).collect();
            let [group,path] = args.as_slice() else {return Err("usage: stratum-core support-export GROUP /absolute/private/new.json".into());};
            let group=group.to_str().ok_or("invalid support group")?;
            support_export::run(group,std::path::Path::new(path))?;
            println!("Support report written locally.");
        }
        Some("sqlite-snapshot-check") => {
            let args: Vec<_> = env::args_os().skip(2).collect();
            let [path] = args.as_slice() else {
                return Err("usage: stratum-core sqlite-snapshot-check /absolute/private/snapshot.sqlite".into());
            };
            let result = db::sqlite_snapshot::check(std::path::Path::new(path))?;
            println!("{}", serde_json::to_string(&result)?);
        }
        Some("migrate-sqlite") => {
            #[cfg(feature = "postgres-storage")]
            {
                let args: Vec<_> = env::args_os().skip(2).collect();
                let (path, apply) = match args.as_slice() {
                    [path] => (path,false),
                    [flag,path] if flag == "--apply" => (path,true),
                    _ => return Err("usage: stratum-core migrate-sqlite [--apply] /absolute/private/snapshot.sqlite".into()),
                };
                migration_command::run(std::path::Path::new(path), apply)?;
            }
            #[cfg(not(feature = "postgres-storage"))]
            return Err("migration requires the postgres-storage build feature".into());
        }
        Some("agent-enroll" | "agent-reissue") => {
            enrollment::enroll(
                &env::var("STRATUM_CORE_URL")?,
                &PathBuf::from(env::var("STRATUM_CORE_CA_CERT")?),
                &PathBuf::from(env::var("STRATUM_CORE_AGENT_DB")?),
                std::io::stdin().lock(),
                command.as_deref() == Some("agent-reissue"),
            )?;
        }
        Some("script-check") => {
            let args: Vec<_> = env::args().skip(2).collect();
            let [id, version] = args.as_slice() else {return Err("expected script ID and version".into())};
            println!("{}",serde_json::to_string(&script_release::check(id,version)?)?);
        }
        Some("module-check") => {
            let args: Vec<_> = env::args().skip(2).collect();
            let [id] = args.as_slice() else {return Err("expected one module ID".into())};
            println!("{}",serde_json::to_string(&external_module::check(id)?)?);
        }
        Some("module-package-assess") => {
            let args: Vec<_> = env::args().skip(2).collect();
            let [id, package, version] = args.as_slice() else { return Err("expected module ID, package and exact version".into()); };
            println!("{}", serde_json::to_string(&external_module::package_assess(id, package, version)?)?);
        }
        Some("snapshot-preflight") => {
            if env::args_os().count()!=2 {return Err("snapshot-preflight takes no arguments".into());}
            println!("{}",serde_json::to_string(&snapshot_preflight::inspect()?)?);
        }
        Some("os-release-check") => {
            println!("{}", external_module::read_os_release()?);
        }
        Some("service-lease-public-key") => {
            let args: Vec<_> = env::args_os().skip(2).collect();
            let [path] = args.as_slice() else {return Err("expected private lease seed file path".into());};
            println!("{}",api::service_lease_signer::public_key(std::path::Path::new(path))?);
        }
        Some("agent-service-operation-observe") => {
            if env::args_os().count()!=2 { return Err("agent-service-operation-observe takes no arguments".into()); }
            agent::service_operations::observe()?;
        }
        Some("agent-service-operation-run") => {
            let args: Vec<_> = env::args().skip(2).collect();
            let [id,epoch]=args.as_slice() else { return Err("expected operation ID and epoch".into()); };
            agent::service_operations::run(id,epoch)?;
        }
        Some("agent-once" | "agent-run" | "agent-recovery-proof-submit" | "agent-recovery-health-proof-submit") => {
            if command.as_deref() == Some("agent-recovery-proof-submit") {
                if env::args_os().count()!=2 {return Err("agent-recovery-proof-submit reads JSON from stdin only".into());}
                if env::var("STRATUM_CORE_RECOVERY_PROOF_GRANT").as_deref()!=Ok("recovery.proof.submit"){return Err("recovery.proof.submit is not granted".into());}
            } else if command.as_deref() == Some("agent-recovery-health-proof-submit") {
                if env::args_os().count()!=2 {return Err("agent-recovery-health-proof-submit reads JSON from stdin only".into());}
                if env::var("STRATUM_CORE_RECOVERY_HEALTH_PROOF_GRANT").as_deref()!=Ok("recovery.health.proof.submit"){return Err("recovery.health.proof.submit is not granted".into());}
            }
            let base = env::var("STRATUM_CORE_URL")?;
            let db = env::var("STRATUM_CORE_AGENT_DB")?;
            let token = match env::var("STRATUM_CORE_AGENT_TOKEN") {
                Ok(token) => token,
                Err(env::VarError::NotPresent) => {
                    enrollment::token(std::path::Path::new(&db), &base)?
                }
                Err(error) => return Err(error.into()),
            };
            let ca = env::var_os("STRATUM_CORE_CA_CERT").map(PathBuf::from);
            if command.as_deref() == Some("agent-recovery-proof-submit") {
                let receipt = agent::submit_recovery_proof(&base,&token,ca.as_deref(),std::io::stdin().lock())?;
                println!("{}",serde_json::to_string(&receipt)?);
            } else if command.as_deref() == Some("agent-recovery-health-proof-submit") {
                let receipt=agent::recovery_health::submit(&base,&token,ca.as_deref(),std::io::stdin().lock())?;
                println!("{}",serde_json::to_string(&receipt)?);
            } else if command.as_deref() == Some("agent-once") {
                agent::run_once(&base, &token, &db, ca.as_deref())?;
            } else {
                agent::run(&base, &token, &db, ca.as_deref())?;
            }
        }
        _ => {
            return Err(
                "usage: stratum-core {server|module-package-inspect FILE.stratummod [--publisher ID --public-key HEX]|module-package-envelope FILE.stratummod|catalog-import [--apply] RELEASE|catalog-admission-audit-init PATH|module-registry-cache-init PATH|catalog-trust-plan CANDIDATE|catalog-trust-apply --apply --expect SHA256 --expect-candidate SHA256 --reason REASON CANDIDATE|catalog-trust-history|agent-trust-plan CANDIDATE|support-export GROUP OUTPUT.json|sqlite-snapshot-check SNAPSHOT|migrate-sqlite [--apply] SNAPSHOT|agent-enroll|agent-reissue|agent-once|agent-run|agent-recovery-proof-submit|agent-recovery-health-proof-submit|service-lease-public-key PATH|agent-service-operation-observe|agent-service-operation-run OP_ID EPOCH|os-release-check|snapshot-preflight|script-check ID VERSION|module-check ID|module-package-assess ID PACKAGE VERSION}"
                    .into(),
            )
        }
    }
    Ok(())
}
