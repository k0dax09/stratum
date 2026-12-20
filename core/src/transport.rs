use std::{
    env,
    error::Error,
    fs::File,
    io::{self, BufReader},
    net::SocketAddr,
    sync::Arc,
    time::Duration,
};

use axum::{serve::Listener, Extension, Router};
use hyper::server::conn::http1;
use hyper_util::{
    rt::{TokioIo, TokioTimer},
    service::TowerToHyperService,
};
use rustls_pemfile::Item;
use tokio::{net::TcpListener, sync::Semaphore, time::timeout};
use tokio_rustls::{
    rustls::{Certificate, PrivateKey, RootCertStore, ServerConfig},
    TlsAcceptor,
};

pub fn server_tls(addr: SocketAddr) -> Result<Option<TlsAcceptor>, Box<dyn Error>> {
    let (cert, key) = match (
        env::var_os("STRATUM_CORE_TLS_CERT"),
        env::var_os("STRATUM_CORE_TLS_KEY"),
    ) {
        (Some(cert), Some(key)) => (cert, key),
        (None, None) if addr.ip().is_loopback() => return Ok(None),
        _ => return Err("server requires both STRATUM_CORE_TLS_CERT and STRATUM_CORE_TLS_KEY to enable TLS or bind outside loopback".into()),
    };

    let certs = rustls_pemfile::certs(&mut BufReader::new(File::open(cert)?))?
        .into_iter()
        .map(Certificate)
        .collect::<Vec<_>>();
    if certs.is_empty() {
        return Err("STRATUM_CORE_TLS_CERT must contain a PEM certificate chain".into());
    }
    // Rustls 0.21 accepts a certificate chain without parsing it at configuration time.
    let mut parsed = RootCertStore::empty();
    for cert in &certs {
        parsed.add(cert)?;
    }

    let keys = rustls_pemfile::read_all(&mut BufReader::new(File::open(key)?))?
        .into_iter()
        .filter_map(|item| match item {
            Item::RSAKey(key) | Item::PKCS8Key(key) | Item::ECKey(key) => Some(PrivateKey(key)),
            _ => None,
        })
        .collect::<Vec<_>>();
    let [key] = keys
        .try_into()
        .map_err(|_| "STRATUM_CORE_TLS_KEY must contain exactly one unencrypted PEM private key")?;
    let tls = ServerConfig::builder()
        .with_safe_defaults()
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    Ok(Some(TlsAcceptor::from(Arc::new(tls))))
}

pub async fn serve(addr: SocketAddr, app: Router, tls: Option<TlsAcceptor>) -> io::Result<()> {
    let listener = TcpListener::bind(addr).await?;
    match tls {
        Some(acceptor) => {
            eprintln!(
                "Stratum Core listening on https://{}",
                listener.local_addr()?
            );
            serve_https(
                listener,
                app.layer(Extension(crate::api::SecureTransport)),
                acceptor,
            )
            .await
        }
        None => {
            eprintln!(
                "Stratum Core listening on http://{}",
                listener.local_addr()?
            );
            axum::serve(listener, app).await
        }
    }
}

async fn serve_https(
    mut listener: TcpListener,
    app: Router,
    acceptor: TlsAcceptor,
) -> io::Result<()> {
    let connections = Arc::new(Semaphore::new(256));
    loop {
        let permit = Arc::clone(&connections)
            .acquire_owned()
            .await
            .expect("connection semaphore is never closed");
        let (socket, _) = Listener::accept(&mut listener).await;
        let (acceptor, app) = (acceptor.clone(), app.clone());
        tokio::spawn(async move {
            let _permit = permit;
            let Ok(Ok(stream)) = timeout(Duration::from_secs(5), acceptor.accept(socket)).await
            else {
                return;
            };
            let mut http = http1::Builder::new();
            http.timer(TokioTimer::new())
                .header_read_timeout(Duration::from_secs(10));
            let connection =
                http.serve_connection(TokioIo::new(stream), TowerToHyperService::new(app));
            let _ = timeout(Duration::from_secs(60), connection).await;
        });
    }
}
