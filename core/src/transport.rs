pub(crate) mod body;
pub(crate) mod client;
mod pem;

use std::{env, error::Error, io, net::SocketAddr, sync::Arc, time::Duration};

use axum::{serve::Listener, Extension, Router};
use hyper::server::conn::http1;
use hyper_util::{
    rt::{TokioIo, TokioTimer},
    service::TowerToHyperService,
};
use rustls_pemfile::Item;
use tokio::{net::TcpListener, sync::Semaphore, time::timeout};
use tokio_rustls::{
    rustls::{sign, Certificate, PrivateKey, RootCertStore, ServerConfig, SignatureScheme},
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

    let certs =
        rustls_pemfile::certs(&mut pem::read_pem_file(std::path::Path::new(&cert))?.as_slice())?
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

    let keys =
        rustls_pemfile::read_all(&mut pem::read_pem_file(std::path::Path::new(&key))?.as_slice())?
            .into_iter()
            .filter_map(|item| match item {
                Item::RSAKey(key) | Item::PKCS8Key(key) | Item::ECKey(key) => Some(PrivateKey(key)),
                _ => None,
            })
            .collect::<Vec<_>>();
    let [key] = keys
        .try_into()
        .map_err(|_| "STRATUM_CORE_TLS_KEY must contain exactly one unencrypted PEM private key")?;
    verify_tls_identity(&certs[0], &key)?;
    let tls = ServerConfig::builder()
        .with_safe_defaults()
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    Ok(Some(TlsAcceptor::from(Arc::new(tls))))
}

/// Rustls 0.21 checks key syntax in with_single_cert, not that it matches
/// the leaf. Prove the match locally before creating/opening the server DB.
/// This is only a key-possession check; clients still validate the certificate
/// chain, time and requested name during each actual TLS handshake.
fn verify_tls_identity(leaf: &Certificate, private_key: &PrivateKey) -> Result<(), &'static str> {
    use SignatureScheme::*;
    const MESSAGE: &[u8] = b"stratum/server-tls-key-match/v1";
    let signing_key =
        sign::any_supported_type(private_key).map_err(|_| "unsupported TLS private key")?;
    let signer = signing_key
        .choose_scheme(&[
            RSA_PSS_SHA256,
            ECDSA_NISTP256_SHA256,
            ECDSA_NISTP384_SHA384,
            ED25519,
        ])
        .ok_or("unsupported TLS private key signature algorithm")?;
    let algorithm = match signer.scheme() {
        RSA_PSS_SHA256 => &webpki::RSA_PSS_2048_8192_SHA256_LEGACY_KEY,
        ECDSA_NISTP256_SHA256 => &webpki::ECDSA_P256_SHA256,
        ECDSA_NISTP384_SHA384 => &webpki::ECDSA_P384_SHA384,
        ED25519 => &webpki::ED25519,
        _ => return Err("unsupported TLS private key signature algorithm"),
    };
    let signature = signer
        .sign(MESSAGE)
        .map_err(|_| "TLS private key could not sign")?;
    let leaf = webpki::EndEntityCert::try_from(leaf.0.as_slice())
        .map_err(|_| "invalid TLS leaf certificate")?;
    leaf.verify_signature(algorithm, MESSAGE, &signature)
        .map_err(|_| "TLS private key does not match leaf certificate")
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
