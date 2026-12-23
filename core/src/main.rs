mod agent;
mod api;
mod contract;
mod db;
mod host;
mod recovery;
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
        Some("agent-once" | "agent-run" | "agent-recovery-proof-submit") => {
            if command.as_deref() == Some("agent-recovery-proof-submit") {
                if env::args_os().count()!=2 {return Err("agent-recovery-proof-submit reads JSON from stdin only".into());}
                if env::var("STRATUM_CORE_RECOVERY_PROOF_GRANT").as_deref()!=Ok("recovery.proof.submit"){return Err("recovery.proof.submit is not granted".into());}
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
            } else if command.as_deref() == Some("agent-once") {
                agent::run_once(&base, &token, &db, ca.as_deref())?;
            } else {
                agent::run(&base, &token, &db, ca.as_deref())?;
            }
        }
        _ => {
            return Err(
                "usage: stratum-core {server|catalog-import [--apply] RELEASE|catalog-trust-plan CANDIDATE|catalog-trust-apply --apply --expect SHA256 --expect-candidate SHA256 --reason REASON CANDIDATE|catalog-trust-history|agent-trust-plan CANDIDATE|migrate-sqlite [--apply] SNAPSHOT|agent-enroll|agent-reissue|agent-once|agent-run|agent-recovery-proof-submit|os-release-check|snapshot-preflight|script-check ID VERSION|module-check ID|module-package-assess ID PACKAGE VERSION}"
                    .into(),
            )
        }
    }
    Ok(())
}
