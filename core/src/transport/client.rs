//! The configured Stratum server connection, shared by agent and operator.
//! The caller owns endpoint-specific HTTPS, identity and authorization checks.
use reqwest::{blocking::Client, redirect::Policy, tls::Version, Certificate, Url};
use std::{error::Error, path::Path, time::Duration};

pub(crate) fn server_client(
    base: &str,
    ca_cert: Option<&Path>,
) -> Result<(Url, Client), Box<dyn Error>> {
    let base = Url::parse(base)?;
    let loopback = base.host_str().is_some_and(|host| {
        host.trim_matches(['[', ']'])
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
    });
    if !base.username().is_empty()
        || base.password().is_some()
        || base.path() != "/"
        || base.query().is_some()
        || base.fragment().is_some()
    {
        return Err(
            "agent requires a server origin without credentials, path, query or fragment".into(),
        );
    }
    let mut client = Client::builder()
        .timeout(Duration::from_secs(5))
        .redirect(Policy::none())
        .no_proxy()
        .tls_built_in_root_certs(false);
    match (base.scheme(), ca_cert) {
        ("https", Some(path)) => {
            let roots = Certificate::from_pem_bundle(&super::pem::read_pem_file(path)?)?;
            if roots.is_empty() {
                return Err("STRATUM_CORE_CA_CERT must contain a PEM certificate".into());
            }
            client = client.https_only(true).min_tls_version(Version::TLS_1_2);
            for root in roots {
                client = client.add_root_certificate(root);
            }
        }
        ("https", None) => return Err("HTTPS requires STRATUM_CORE_CA_CERT".into()),
        ("http", None) if loopback => {}
        _ => {
            return Err(
                "HTTP requires a numeric loopback address and no STRATUM_CORE_CA_CERT".into(),
            )
        }
    }
    Ok((base, client.build()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origin_rejections_and_numeric_loopback_http_are_unchanged() {
        for origin in ["http://127.0.0.1:9", "http://[::1]:9"] {
            let (base, _) = server_client(origin, None).unwrap();
            assert_eq!(base.scheme(), "http");
            assert_eq!(base.path(), "/");
        }
        for origin in [
            "http://localhost:9",
            "http://192.0.2.1:9",
            "http://user:password@127.0.0.1:9",
            "http://127.0.0.1:9/forbidden",
            "http://127.0.0.1:9/?query",
            "http://127.0.0.1:9/#fragment",
            "file:///tmp/test",
            "invalid-origin",
        ] {
            assert!(server_client(origin, None).is_err(), "{origin}");
        }
        assert_eq!(
            server_client("https://127.0.0.1:9", None)
                .unwrap_err()
                .to_string(),
            "HTTPS requires STRATUM_CORE_CA_CERT"
        );
    }

    #[test]
    fn ca_is_explicit_and_cleartext_cannot_use_it() {
        let work = tempfile::tempdir().unwrap();
        let missing = work.path().join("missing.pem");
        assert!(server_client("https://127.0.0.1:9", Some(&missing)).is_err());
        let empty = work.path().join("empty.pem");
        std::fs::write(&empty, b"").unwrap();
        assert_eq!(
            server_client("https://127.0.0.1:9", Some(&empty))
                .unwrap_err()
                .to_string(),
            "STRATUM_CORE_CA_CERT must contain a PEM certificate"
        );
        assert_eq!(
            server_client("http://127.0.0.1:9", Some(&empty))
                .unwrap_err()
                .to_string(),
            "HTTP requires a numeric loopback address and no STRATUM_CORE_CA_CERT"
        );
    }
}
