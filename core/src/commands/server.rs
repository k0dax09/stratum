//! Server startup and transport entry point.
use super::CommandResult;
use crate::{api, transport};
use std::{env, error::Error, net::SocketAddr};

pub(super) fn run() -> CommandResult {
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
    Ok(())
}
