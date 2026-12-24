//! Bounded HTTPS transport, independent of index/publisher verification.
use reqwest::{header, redirect::Policy, tls::Version, Certificate, Client, Url};
use std::{
    fmt,
    net::{IpAddr, SocketAddr},
    time::Duration,
};

const MAX_DNS_ADDRESSES: usize = 16;
const MAX_CA_BYTES: usize = 1024 * 1024;
const MAX_INDEX_RESPONSE: usize = 1024 * 1024;
const TOTAL_TIMEOUT: Duration = Duration::from_secs(15);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(4);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RegistryTransportError {
    InvalidOrigin,
    InvalidTrust,
    InvalidDigest,
    InvalidResponse,
    Network,
    Limit,
}

impl fmt::Display for RegistryTransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidOrigin => "registry requires an explicit HTTPS hostname and optional port",
            Self::InvalidTrust => "invalid registry CA bundle",
            Self::InvalidDigest => "invalid registry package digest",
            Self::InvalidResponse => "invalid registry HTTPS response",
            Self::Network => "registry HTTPS connection unavailable",
            Self::Limit => "registry response exceeds its maximum size",
        })
    }
}
impl std::error::Error for RegistryTransportError {}

#[derive(Clone)]
pub(crate) struct RegistryTransport {
    origin: Url,
    host: String,
    roots: Vec<Certificate>,
    #[cfg(test)]
    fixture_addr: Option<SocketAddr>,
}

fn parse_origin(value: &str) -> Result<(Url, String), RegistryTransportError> {
    use RegistryTransportError::InvalidOrigin;
    let raw = value.strip_prefix("https://").ok_or(InvalidOrigin)?;
    let authority = raw.strip_suffix('/').unwrap_or(raw);
    // Inspect before URL normalization so credentials or escaped/dot segments
    // cannot disappear prior to validation.
    if authority.is_empty()
        || authority.len() > 259
        || authority.ends_with(':')
        || !authority
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':'))
    {
        return Err(InvalidOrigin);
    }
    let origin = Url::parse(value).map_err(|_| InvalidOrigin)?;
    let host = origin.host_str().ok_or(InvalidOrigin)?;
    if !origin.username().is_empty()
        || origin.password().is_some()
        || origin.path() != "/"
        || origin.query().is_some()
        || origin.fragment().is_some()
        || origin.port() == Some(0)
        || host.parse::<IpAddr>().is_ok()
        || !host.contains('.')
        || host.len() > 253
        || host.split('.').any(|label| {
            label.is_empty() || label.len() > 63 || label.starts_with('-') || label.ends_with('-')
        })
    {
        return Err(InvalidOrigin);
    }
    let host = host.to_owned();
    Ok((origin, host))
}

fn public_address(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(ip) => {
            let [a, b, c, _] = ip.octets();
            // Conservatively deny entire IANA special-purpose ranges even
            // where a small subset is globally reachable.
            !matches!(
                (a, b, c),
                (0 | 10 | 127 | 224..=255, _, _)
                    | (100, 64..=127, _)
                    | (169, 254, _)
                    | (172, 16..=31, _)
                    | (192, 0, 0 | 2)
                    | (192, 88, 99)
                    | (192, 168, _)
                    | (198, 18 | 19, _)
                    | (198, 51, 100)
                    | (203, 0, 113)
            )
        }
        IpAddr::V6(ip) => {
            let [a, b, _, _, _, _, _, _] = ip.segments();
            // Strictly accept global unicast, excluding special-purpose
            // assignments. This also excludes mapped/translated IPv4.
            (0x2000..=0x3fff).contains(&a)
                && !(a == 0x2001 && (b < 0x0200 || b == 0x0db8))
                && a != 0x2002
                && !(a == 0x3fff && b < 0x1000)
        }
    }
}

impl RegistryTransport {
    pub(crate) fn new(origin: &str, ca_bundle: &[u8]) -> Result<Self, RegistryTransportError> {
        let (origin, host) = parse_origin(origin)?;
        if ca_bundle.is_empty() || ca_bundle.len() > MAX_CA_BYTES {
            return Err(RegistryTransportError::InvalidTrust);
        }
        let roots = Certificate::from_pem_bundle(ca_bundle)
            .map_err(|_| RegistryTransportError::InvalidTrust)?;
        if roots.is_empty() {
            return Err(RegistryTransportError::InvalidTrust);
        }
        Ok(Self {
            origin,
            host,
            roots,
            #[cfg(test)]
            fixture_addr: None,
        })
    }

    #[cfg(test)]
    pub(crate) fn new_fixture(
        origin: &str,
        ca_bundle: &[u8],
        address: SocketAddr,
    ) -> Result<Self, RegistryTransportError> {
        let mut client = Self::new(origin, ca_bundle)?;
        if !address.ip().is_loopback()
            || Some(address.port()) != client.origin.port_or_known_default()
        {
            return Err(RegistryTransportError::InvalidOrigin);
        }
        client.fixture_addr = Some(address);
        Ok(client)
    }

    pub(crate) async fn fetch_index(
        &self,
        max_bytes: usize,
    ) -> Result<Vec<u8>, RegistryTransportError> {
        if max_bytes == 0 || max_bytes > MAX_INDEX_RESPONSE {
            return Err(RegistryTransportError::Limit);
        }
        self.fetch("/index-v1.json", max_bytes, None).await
    }

    pub(crate) async fn fetch_package(
        &self,
        sha256_hex: &str,
        exact_bytes: usize,
    ) -> Result<Vec<u8>, RegistryTransportError> {
        if sha256_hex.len() != 64
            || !sha256_hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(RegistryTransportError::InvalidDigest);
        }
        if exact_bytes == 0 || exact_bytes > crate::modules::package::MAX_PACKAGE {
            return Err(RegistryTransportError::Limit);
        }
        self.fetch(
            &format!("/packages/{sha256_hex}.stratummod"),
            exact_bytes,
            Some(exact_bytes),
        )
        .await
    }

    async fn resolve(&self) -> Result<Vec<SocketAddr>, RegistryTransportError> {
        #[cfg(test)]
        if let Some(address) = self.fixture_addr {
            return Ok(vec![address]);
        }
        let port = self
            .origin
            .port_or_known_default()
            .ok_or(RegistryTransportError::InvalidOrigin)?;
        // Query the absolute DNS name rather than a resolver search suffix.
        let dns_name = format!("{}.", self.host);
        let addresses: Vec<_> = tokio::net::lookup_host((dns_name.as_str(), port))
            .await
            .map_err(|_| RegistryTransportError::Network)?
            .take(MAX_DNS_ADDRESSES + 1)
            .collect();
        if addresses.is_empty()
            || addresses.len() > MAX_DNS_ADDRESSES
            || addresses
                .iter()
                .any(|address| !public_address(address.ip()))
        {
            return Err(RegistryTransportError::InvalidOrigin);
        }
        Ok(addresses)
    }

    async fn fetch(
        &self,
        path: &str,
        max_bytes: usize,
        exact_bytes: Option<usize>,
    ) -> Result<Vec<u8>, RegistryTransportError> {
        tokio::time::timeout(
            TOTAL_TIMEOUT,
            self.fetch_inner(path, max_bytes, exact_bytes),
        )
        .await
        .map_err(|_| RegistryTransportError::Network)?
    }

    async fn fetch_inner(
        &self,
        path: &str,
        max_bytes: usize,
        exact_bytes: Option<usize>,
    ) -> Result<Vec<u8>, RegistryTransportError> {
        use RegistryTransportError::{InvalidResponse, Limit, Network};
        let addresses = self.resolve().await?;
        let mut builder = Client::builder()
            .https_only(true)
            .no_proxy()
            .redirect(Policy::none())
            .min_tls_version(Version::TLS_1_2)
            .tls_built_in_root_certs(false)
            .connect_timeout(CONNECT_TIMEOUT)
            .resolve_to_addrs(&self.host, &addresses);
        for root in &self.roots {
            builder = builder.add_root_certificate(root.clone());
        }
        let mut url = self.origin.clone();
        url.set_path(path);
        let mut response = builder
            .build()
            .map_err(|_| Network)?
            .get(url)
            .header(header::ACCEPT_ENCODING, "identity")
            .send()
            .await
            .map_err(|_| Network)?;
        if response.status() != reqwest::StatusCode::OK
            || response
                .remote_addr()
                .is_none_or(|peer| !addresses.contains(&peer))
            || response
                .headers()
                .get_all(header::CONTENT_ENCODING)
                .iter()
                .any(|encoding| !encoding.as_bytes().eq_ignore_ascii_case(b"identity"))
        {
            return Err(InvalidResponse);
        }
        if let Some(len) = response.content_length() {
            if len > max_bytes as u64 {
                return Err(Limit);
            }
            if exact_bytes.is_some_and(|exact| len != exact as u64) {
                return Err(InvalidResponse);
            }
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| Network)? {
            if chunk.len() > max_bytes.saturating_sub(bytes.len()) {
                return Err(Limit);
            }
            bytes.extend_from_slice(&chunk);
        }
        if bytes.is_empty() || exact_bytes.is_some_and(|exact| bytes.len() != exact) {
            return Err(InvalidResponse);
        }
        Ok(bytes)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::io::Cursor;
    use std::process::Command;
    use std::sync::Arc;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };
    use tokio_rustls::{
        rustls::{Certificate as ServerCertificate, PrivateKey, ServerConfig},
        TlsAcceptor,
    };

    #[test]
    fn origin_is_explicit_https_authority_only() {
        let (url, host) = parse_origin("https://registry.example.org:9443/").unwrap();
        assert_eq!(url.port(), Some(9443));
        assert_eq!(host, "registry.example.org");
        for input in [
            "http://registry.example.org",
            "https://@registry.example.org",
            "https://user@registry.example.org",
            "https://registry.example.org/index",
            "https://registry.example.org/ignored/..",
            "https://registry.example.org?x",
            "https://registry.example.org/#x",
            "https://127.0.0.1",
            "https://[2001:4860::8888]",
            "https://single",
            "https://registry.example.org.",
            "https://registry.example.org\\",
            "https:////registry.example.org",
            " https://registry.example.org",
            "https://registry.example.org:0",
        ] {
            assert_eq!(
                parse_origin(input).unwrap_err(),
                RegistryTransportError::InvalidOrigin,
                "{input}"
            );
        }
    }

    #[test]
    fn only_public_addresses_are_eligible_for_pinning() {
        for address in [
            "10.1.2.3",
            "127.0.0.1",
            "169.254.1.1",
            "100.64.1.2",
            "192.0.2.1",
            "192.0.0.9",
            "198.18.1.1",
            "224.1.1.1",
            "::",
            "::1",
            "::ffff:127.0.0.1",
            "::ffff:8.8.8.8",
            "fc00::1",
            "fe80::1",
            "ff02::1",
            "2001:db8::1",
            "2002::1",
            "64:ff9b::7f00:1",
            "3fff::1",
        ] {
            assert!(!public_address(address.parse().unwrap()), "{address}");
        }
        for address in [
            "8.8.8.8",
            "93.184.216.34",
            "2606:4700::1111",
            "2001:4860::8888",
        ] {
            assert!(public_address(address.parse().unwrap()), "{address}");
        }
    }

    fn openssl(dir: &std::path::Path, args: &[&str]) {
        let output = Command::new("openssl")
            .current_dir(dir)
            .args(args)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    pub(crate) async fn serve_fixture(
        cases: Vec<(String, String)>,
    ) -> (RegistryTransport, tokio::task::JoinHandle<()>) {
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path();
        openssl(
            dir,
            &[
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-noenc",
                "-days",
                "1",
                "-subj",
                "/CN=temporary registry CA",
                "-addext",
                "basicConstraints=critical,CA:TRUE",
                "-keyout",
                "ca.key",
                "-out",
                "ca.pem",
            ],
        );
        openssl(
            dir,
            &[
                "req",
                "-new",
                "-newkey",
                "rsa:2048",
                "-noenc",
                "-subj",
                "/CN=registry.example.test",
                "-addext",
                "subjectAltName=DNS:registry.example.test",
                "-keyout",
                "server.key",
                "-out",
                "server.csr",
            ],
        );
        openssl(
            dir,
            &[
                "x509",
                "-req",
                "-days",
                "1",
                "-copy_extensions",
                "copy",
                "-in",
                "server.csr",
                "-CA",
                "ca.pem",
                "-CAkey",
                "ca.key",
                "-CAcreateserial",
                "-out",
                "server.pem",
            ],
        );
        let read = |name: &str| std::fs::read(dir.join(name)).unwrap();
        let chain = rustls_pemfile::certs(&mut Cursor::new(read("server.pem")))
            .unwrap()
            .into_iter()
            .map(ServerCertificate)
            .collect();
        let key = rustls_pemfile::pkcs8_private_keys(&mut Cursor::new(read("server.key")))
            .unwrap()
            .pop()
            .unwrap();
        let config = ServerConfig::builder()
            .with_safe_defaults()
            .with_no_client_auth()
            .with_single_cert(chain, PrivateKey(key))
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let origin = format!("https://registry.example.test:{}", addr.port());
        let ca_pem = read("ca.pem");
        let fixture = RegistryTransport::new_fixture(&origin, &ca_pem, addr).unwrap();
        // A normal instance cannot pin this test address, even with its own trust root.
        assert!(
            RegistryTransport::new_fixture(&origin, &ca_pem, "8.8.8.8:443".parse().unwrap())
                .is_err()
        );
        let server = tokio::spawn(async move {
            for (expected, response) in cases {
                let (stream, _) = listener.accept().await.unwrap();
                let mut stream = acceptor.accept(stream).await.unwrap();
                let mut buf = Vec::new();
                while !buf.ends_with(b"\r\n\r\n") {
                    assert!(buf.len() < 8192);
                    buf.push(stream.read_u8().await.unwrap());
                }
                let request = std::str::from_utf8(&buf).unwrap();
                assert!(request.starts_with(&expected), "{request}");
                let lower = request.to_ascii_lowercase();
                assert!(lower.contains("accept-encoding: identity\r\n"));
                assert!(!lower.contains("authorization:"));
                assert!(!lower.contains("cookie:"));
                stream.write_all(response.as_bytes()).await.unwrap();
                let _ = stream.shutdown().await;
            }
        });
        (fixture, server)
    }

    #[tokio::test]
    async fn pinned_https_fixture_rejects_redirects_encodings_and_oversize_bodies() {
        let digest = "a1".repeat(32);
        let package_path = format!("GET /packages/{digest}.stratummod HTTP/1.1\r\n");
        let cases = [
                ("GET /index-v1.json HTTP/1.1\r\n", "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}"),
                (package_path.as_str(), "HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nabc"),
                ("GET /index-v1.json HTTP/1.1\r\n", "HTTP/1.1 302 Found\r\nLocation: https://never.example.test/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"),
                ("GET /index-v1.json HTTP/1.1\r\n", "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}"),
                ("GET /index-v1.json HTTP/1.1\r\n", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n3\r\nabc\r\n3\r\ndef\r\n0\r\n\r\n"),
                (package_path.as_str(), "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nab"),
            ];
        let (fixture, server) = serve_fixture(
            cases
                .into_iter()
                .map(|(path, response)| (path.to_owned(), response.to_owned()))
                .collect(),
        )
        .await;
        let digest = "a1".repeat(32);
        assert_eq!(fixture.fetch_index(2).await.unwrap(), b"{}");
        assert_eq!(fixture.fetch_package(&digest, 3).await.unwrap(), b"abc");
        assert_eq!(
            fixture.fetch_index(2).await.unwrap_err(),
            RegistryTransportError::InvalidResponse
        );
        assert_eq!(
            fixture.fetch_index(2).await.unwrap_err(),
            RegistryTransportError::InvalidResponse
        );
        assert_eq!(
            fixture.fetch_index(4).await.unwrap_err(),
            RegistryTransportError::Limit
        );
        assert_eq!(
            fixture.fetch_package(&digest, 3).await.unwrap_err(),
            RegistryTransportError::InvalidResponse
        );
        assert_eq!(
            fixture
                .fetch_package("../index-v1.json", 3)
                .await
                .unwrap_err(),
            RegistryTransportError::InvalidDigest
        );
        tokio::time::timeout(std::time::Duration::from_secs(3), server)
            .await
            .unwrap()
            .unwrap();
    }
}
