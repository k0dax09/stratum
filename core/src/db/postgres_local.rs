//! Explicit Unix-socket PostgreSQL connection; never uses ambient PGHOST/DSN.
use std::{env, error::Error, os::unix::fs::FileTypeExt, path::PathBuf, time::Duration};
use tokio::time::timeout;
use tokio_postgres::{Client, Config, NoTls};

const WAIT: Duration = Duration::from_secs(5);

pub(crate) async fn connect(application_name: &str) -> Result<Client, Box<dyn Error>> {
    let socket = PathBuf::from(
        env::var_os("STRATUM_CORE_PG_SOCKET_DIR")
            .ok_or("STRATUM_CORE_PG_SOCKET_DIR is required")?,
    );
    let db =
        env::var("STRATUM_CORE_PG_DATABASE").map_err(|_| "STRATUM_CORE_PG_DATABASE is required")?;
    let user = env::var("STRATUM_CORE_PG_USER").map_err(|_| "STRATUM_CORE_PG_USER is required")?;
    let password =
        env::var("STRATUM_CORE_PG_PASSWORD").map_err(|_| "STRATUM_CORE_PG_PASSWORD is required")?;
    let port = match env::var("STRATUM_CORE_PG_PORT") {
        Ok(raw) => raw.parse::<u16>().map_err(|_| "invalid PostgreSQL port")?,
        Err(env::VarError::NotPresent) => 5432,
        Err(_) => return Err("invalid PostgreSQL port".into()),
    };
    if port == 0
        || !crate::identity::valid_id(&db)
        || !crate::identity::valid_id(&user)
        || password.is_empty()
        || !socket.is_absolute()
        || !socket
            .join(format!(".s.PGSQL.{port}"))
            .metadata()
            .is_ok_and(|m| m.file_type().is_socket())
    {
        return Err("PostgreSQL opt-in requires valid database/user names and an existing absolute Unix socket directory".into());
    }
    let mut config = Config::new();
    config.host_path(socket).port(port).user(&user).dbname(&db).password(password)
            .application_name(application_name)
            .connect_timeout(WAIT)
            .options("-c search_path=pg_catalog,public -c statement_timeout=4000 -c lock_timeout=3000 -c idle_in_transaction_session_timeout=5000");
    let (client, io) = timeout(WAIT, config.connect(NoTls))
        .await
        .map_err(|_| "PostgreSQL connection timed out")?
        .map_err(|_| "PostgreSQL connection or authentication failed")?;
    tokio::spawn(async move {
        if io.await.is_err() {
            eprintln!("Stratum Core: PostgreSQL connection closed");
        }
    });
    Ok(client)
}
