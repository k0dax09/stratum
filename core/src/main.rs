mod agent;
#[path = "../modules/alt-packages/mod.rs"]
mod alt_packages;
mod api;
mod contract;
mod enrollment;
mod external_module;
mod host;
mod inventory;
mod transport;

use std::{env, error::Error, net::SocketAddr, path::PathBuf};

fn main() -> Result<(), Box<dyn Error>> {
    let command = env::args().nth(1);
    match command.as_deref() {
        Some("server") => {
            let addr: SocketAddr = env::var("STRATUM_CORE_BIND")
                .unwrap_or_else(|_| "127.0.0.1:8092".into())
                .parse()?;
            let tls = transport::server_tls(addr)?;
            let db = env::var("STRATUM_CORE_DB")?;
            let admin = env::var("STRATUM_CORE_ADMIN_TOKEN")?;
            let app = api::App::open(&db, &admin)?;

            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()?
                .block_on(transport::serve(addr, api::router(app), tls))?;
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
        Some("os-release-check") => {
            println!("{}", external_module::read_os_release()?);
        }
        Some("agent-once" | "agent-run") => {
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
            if command.as_deref() == Some("agent-once") {
                agent::run_once(&base, &token, &db, ca.as_deref())?;
            } else {
                agent::run(&base, &token, &db, ca.as_deref())?;
            }
        }
        _ => {
            return Err(
                "usage: stratum-core {server|agent-enroll|agent-reissue|agent-once|agent-run|os-release-check}"
                    .into(),
            )
        }
    }
    Ok(())
}
