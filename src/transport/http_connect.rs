use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use tokio::{
    io::{AsyncWriteExt, BufReader},
    net::TcpStream,
    time::{Instant, timeout, timeout_at},
};
use tokio_rustls::{
    TlsConnector,
    rustls::{
        self, ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme,
        client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
        crypto::CryptoProvider,
        pki_types::{CertificateDer, ServerName, UnixTime, pem::PemObject},
    },
};
use url::{Host, Url};

use crate::{
    Target,
    auth::Token,
    bootstrap::BootstrapResolver,
    error::{TARGET_DIAL_STAGE, TransportError},
    http_head::{HeaderError, read_header},
    transport::{
        BoxedStream, CaMode, DatagramMode, OpenContext, StreamOpener, TransportCapabilities,
    },
};

/// Settings for an HTTP/1.1 `CONNECT` over TLS carrier.
#[derive(Clone, Debug)]
pub struct HttpConnectOptions {
    pub endpoint: String,
    pub token: Token,
    pub ca_path: Option<PathBuf>,
    /// Defaults to [`CaMode::SystemAndCustom`] with a CA file, else [`CaMode::System`].
    pub ca_mode: Option<CaMode>,
    /// TLS server name to present instead of the endpoint host.
    pub sni_override: Option<String>,
    pub insecure: bool,
    /// Upper bound for a single open through this relay.
    pub connect_timeout: Duration,
    pub resolver: Arc<BootstrapResolver>,
}

impl HttpConnectOptions {
    pub fn new(endpoint: impl Into<String>, token: Token) -> Self {
        Self {
            endpoint: endpoint.into(),
            token,
            ca_path: None,
            ca_mode: None,
            sni_override: None,
            insecure: false,
            connect_timeout: Duration::from_secs(10),
            resolver: Arc::new(BootstrapResolver::system()),
        }
    }
}

#[derive(Clone)]
pub struct HttpConnectTransport {
    relay_host: String,
    relay_port: u16,
    server_name: ServerName<'static>,
    token: Token,
    connector: TlsConnector,
    connect_timeout: Duration,
    resolver: Arc<BootstrapResolver>,
}

fn invalid(message: impl Into<String>) -> TransportError {
    TransportError::InvalidConfig(message.into())
}

impl HttpConnectTransport {
    /// Convenience constructor using the system resolver and the default CA mode.
    pub fn new(
        relay: &str,
        token: Token,
        ca_path: Option<&Path>,
        insecure: bool,
        connect_timeout: Duration,
    ) -> Result<Self, TransportError> {
        Self::from_options(HttpConnectOptions {
            ca_path: ca_path.map(Path::to_path_buf),
            insecure,
            connect_timeout,
            ..HttpConnectOptions::new(relay, token)
        })
    }

    pub fn from_options(options: HttpConnectOptions) -> Result<Self, TransportError> {
        let relay = Url::parse(&options.endpoint).map_err(|_| invalid("relay URL is invalid"))?;
        if relay.scheme() != "https" {
            return Err(invalid("relay URL must use https"));
        }
        if !relay.username().is_empty() || relay.password().is_some() {
            return Err(invalid("relay URL must not contain credentials"));
        }
        if relay.path() != "/" || relay.query().is_some() || relay.fragment().is_some() {
            return Err(invalid(
                "relay URL must not contain a path, query, or fragment",
            ));
        }

        let port = relay
            .port_or_known_default()
            .ok_or_else(|| invalid("relay URL must contain a port"))?;
        // `Url::host_str` brackets IPv6 literals; use the typed host so the TLS server
        // name and the socket address are both built from the bare address.
        let relay_host = match relay.host() {
            Some(Host::Domain(domain)) => domain.to_owned(),
            Some(Host::Ipv4(ip)) => ip.to_string(),
            Some(Host::Ipv6(ip)) => ip.to_string(),
            None => return Err(invalid("relay URL must contain a host")),
        };
        let server_name = options
            .sni_override
            .clone()
            .unwrap_or_else(|| relay_host.clone());
        let server_name = ServerName::try_from(server_name)
            .map_err(|_| invalid("relay TLS server name is invalid"))?;
        if options.connect_timeout.is_zero() {
            return Err(invalid("relay connect timeout must be greater than zero"));
        }

        if cfg!(feature = "router") && options.insecure {
            return Err(invalid(
                "disabling TLS certificate verification is not supported in router builds",
            ));
        }
        let ca_mode = effective_ca_mode(options.ca_mode, options.ca_path.as_deref())?;
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = client_tls_config(
            provider,
            options.ca_path.as_deref(),
            ca_mode,
            options.insecure,
        )?;

        Ok(Self {
            relay_host,
            relay_port: port,
            server_name,
            token: options.token,
            connector: TlsConnector::from(Arc::new(config)),
            connect_timeout: options.connect_timeout,
            resolver: options.resolver,
        })
    }

    /// The relay socket authority, with IPv6 literals bracketed exactly once.
    pub fn relay_authority(&self) -> String {
        if self.relay_host.contains(':') {
            format!("[{}]:{}", self.relay_host, self.relay_port)
        } else {
            format!("{}:{}", self.relay_host, self.relay_port)
        }
    }

    pub fn capabilities(&self) -> TransportCapabilities {
        TransportCapabilities {
            multiplex: false,
            datagram: DatagramMode::Unsupported,
        }
    }

    /// Opens a tunnelled TCP stream.
    ///
    /// Reaching the relay (bootstrap DNS, TCP connect, TLS handshake, and writing the
    /// CONNECT request) is bounded by the earlier of `ctx.deadline` and this relay's
    /// connect timeout. Waiting for the relay's CONNECT response uses `ctx.deadline` so
    /// the relay's own target-dial timeout (HTTP 504) can arrive first instead of
    /// misattributing a slow destination to relay failure.
    pub async fn open_tcp(
        &self,
        target: Target,
        ctx: &OpenContext,
    ) -> Result<BoxedStream, TransportError> {
        let relay_deadline = ctx.deadline.min(Instant::now() + self.connect_timeout);
        let addrs = self
            .resolver
            .resolve(&self.relay_host, self.relay_port, relay_deadline)
            .await?;
        let tcp = connect_any(&addrs, relay_deadline).await?;
        let _ = tcp.set_nodelay(true);

        let tls = match timeout_at(
            relay_deadline,
            self.connector.connect(self.server_name.clone(), tcp),
        )
        .await
        {
            Err(_) => return Err(TransportError::DeadlineExceeded { stage: "relay_tls" }),
            Ok(Err(error)) => return Err(classify_tls_error(&error)),
            Ok(Ok(tls)) => tls,
        };
        let mut stream = BufReader::new(tls);

        let authority = target.authority();
        let request = format!(
            "CONNECT {authority} HTTP/1.1\r\n\
             Host: {authority}\r\n\
             Authorization: Bearer {}\r\n\
             Connection: keep-alive\r\n\r\n",
            self.token.expose()
        );
        let written = timeout_at(relay_deadline, async {
            stream.write_all(request.as_bytes()).await?;
            stream.flush().await
        })
        .await;
        match written {
            Err(_) => {
                return Err(TransportError::DeadlineExceeded {
                    stage: "relay_request",
                });
            }
            Ok(Err(error)) => {
                return Err(TransportError::RelayConnectFailed(format!(
                    "could not send CONNECT request: {error}"
                )));
            }
            Ok(Ok(())) => {}
        }

        let header = match timeout_at(ctx.deadline, read_header(&mut stream)).await {
            Err(_) => {
                return Err(TransportError::DeadlineExceeded {
                    stage: TARGET_DIAL_STAGE,
                });
            }
            Ok(Err(HeaderError::UnexpectedEof)) => {
                return Err(TransportError::RelayConnectFailed(
                    "relay closed the connection before responding".into(),
                ));
            }
            Ok(Err(HeaderError::Io(error))) => {
                return Err(TransportError::RelayConnectFailed(error.to_string()));
            }
            Ok(Err(error)) => return Err(TransportError::ProtocolViolation(error.to_string())),
            Ok(Ok(header)) => header,
        };
        match parse_status(&header)? {
            200 => Ok(Box::new(stream)),
            401 => Err(TransportError::AuthenticationRejected),
            403 => Err(TransportError::PolicyDenied),
            502 => Err(TransportError::TargetConnectFailed),
            503 => Err(TransportError::RelayOverloaded),
            504 => Err(TransportError::DeadlineExceeded {
                stage: TARGET_DIAL_STAGE,
            }),
            status => Err(TransportError::UnexpectedResponse { status }),
        }
    }
}

impl StreamOpener for HttpConnectTransport {
    async fn open_tcp(
        &self,
        target: Target,
        ctx: &OpenContext,
    ) -> Result<BoxedStream, TransportError> {
        HttpConnectTransport::open_tcp(self, target, ctx).await
    }
}

fn parse_status(header: &[u8]) -> Result<u16, TransportError> {
    let malformed = || TransportError::ProtocolViolation("invalid HTTP response".into());
    if !header.is_ascii() {
        return Err(TransportError::ProtocolViolation(
            "non-ASCII HTTP header".into(),
        ));
    }
    let header = std::str::from_utf8(header).map_err(|_| malformed())?;
    let status_line = header.lines().next().ok_or_else(malformed)?;
    let mut parts = status_line.split_whitespace();
    let version = parts.next();
    let status = parts.next().and_then(|value| value.parse::<u16>().ok());
    match (version, status) {
        (Some("HTTP/1.0" | "HTTP/1.1"), Some(status)) => Ok(status),
        _ => Err(malformed()),
    }
}

/// Connects to the first reachable address, dividing the remaining budget evenly
/// across the addresses not yet tried.
async fn connect_any(addrs: &[SocketAddr], deadline: Instant) -> Result<TcpStream, TransportError> {
    let mut last = TransportError::RelayConnectFailed("relay has no addresses".into());
    for (index, address) in addrs.iter().enumerate() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(TransportError::DeadlineExceeded { stage: "relay_tcp" });
        }
        let budget = remaining / (addrs.len() - index) as u32;
        match timeout(budget, TcpStream::connect(address)).await {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(error)) => {
                last = TransportError::RelayConnectFailed(format!("{address}: {error}"));
            }
            Err(_) if Instant::now() >= deadline => {
                return Err(TransportError::DeadlineExceeded { stage: "relay_tcp" });
            }
            Err(_) => {
                last = TransportError::RelayConnectFailed(format!("{address}: timed out"));
            }
        }
    }
    Err(last)
}

fn classify_tls_error(error: &std::io::Error) -> TransportError {
    let rustls_error = error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>());
    match rustls_error {
        Some(
            inner @ (rustls::Error::InvalidCertificate(_)
            | rustls::Error::NoCertificatesPresented
            | rustls::Error::UnsupportedNameType),
        ) => TransportError::TlsIdentityFailed(inner.to_string()),
        Some(inner) => TransportError::RelayConnectFailed(format!("TLS handshake failed: {inner}")),
        None => TransportError::RelayConnectFailed(format!("TLS handshake failed: {error}")),
    }
}

fn effective_ca_mode(
    mode: Option<CaMode>,
    ca_path: Option<&Path>,
) -> Result<CaMode, TransportError> {
    match (mode, ca_path) {
        (None, None) => Ok(CaMode::System),
        (None, Some(_)) => Ok(CaMode::SystemAndCustom),
        (Some(CaMode::System), None) => Ok(CaMode::System),
        (Some(CaMode::System), Some(_)) => Err(invalid(
            "ca_mode = \"system\" cannot be combined with a custom CA file",
        )),
        (Some(mode @ (CaMode::CustomOnly | CaMode::SystemAndCustom)), None) => Err(invalid(
            format!("ca_mode = \"{}\" requires a CA file", ca_mode_name(mode)),
        )),
        (Some(mode), Some(_)) => Ok(mode),
    }
}

fn ca_mode_name(mode: CaMode) -> &'static str {
    match mode {
        CaMode::System => "system",
        CaMode::CustomOnly => "custom_only",
        CaMode::SystemAndCustom => "system_and_custom",
    }
}

fn client_tls_config(
    provider: Arc<CryptoProvider>,
    ca_path: Option<&Path>,
    ca_mode: CaMode,
    insecure: bool,
) -> Result<ClientConfig, TransportError> {
    let builder = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|_| invalid("could not configure TLS protocol versions"))?;

    let mut config = if insecure {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoCertificateVerification { provider }))
            .with_no_client_auth()
    } else {
        let mut roots = match ca_mode {
            CaMode::System | CaMode::SystemAndCustom => {
                RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned())
            }
            CaMode::CustomOnly => RootCertStore::empty(),
        };
        if ca_mode != CaMode::System
            && let Some(path) = ca_path
        {
            add_ca_file(&mut roots, path)?;
        }
        builder.with_root_certificates(roots).with_no_client_auth()
    };
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    // 0-RTT data is replayable and would carry the bearer token; never send it.
    config.enable_early_data = false;
    Ok(config)
}

fn add_ca_file(roots: &mut RootCertStore, path: &Path) -> Result<(), TransportError> {
    let mut count = 0;
    let certificates = CertificateDer::pem_file_iter(path)
        .map_err(|_| invalid(format!("could not open CA file {}", path.display())))?;
    for certificate in certificates {
        let certificate = certificate
            .map_err(|_| invalid(format!("could not parse CA file {}", path.display())))?;
        roots.add(certificate).map_err(|_| {
            invalid(format!(
                "could not add CA certificate from {}",
                path.display()
            ))
        })?;
        count += 1;
    }
    if count == 0 {
        return Err(invalid(format!(
            "CA file {} contains no certificates",
            path.display()
        )));
    }
    Ok(())
}

#[derive(Debug)]
struct NoCertificateVerification {
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for NoCertificateVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _certificate: &CertificateDer<'_>,
        _signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _certificate: &CertificateDer<'_>,
        _signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use super::*;

    fn transport(relay: &str) -> Result<HttpConnectTransport, TransportError> {
        HttpConnectTransport::new(
            relay,
            Token::parse("a-client-test-token-0123456789").unwrap(),
            None,
            false,
            Duration::from_secs(1),
        )
    }

    fn ip_server_name(ip: &str) -> ServerName<'static> {
        ServerName::IpAddress(ip.parse::<IpAddr>().unwrap().into())
    }

    #[test]
    fn parses_ipv4_relay_url() {
        let transport = transport("https://192.0.2.10:8443").unwrap();
        assert_eq!(transport.relay_host, "192.0.2.10");
        assert_eq!(transport.relay_port, 8443);
        assert_eq!(transport.relay_authority(), "192.0.2.10:8443");
        assert_eq!(transport.server_name, ip_server_name("192.0.2.10"));
    }

    #[test]
    fn parses_ipv6_literal_relay_url_without_double_brackets() {
        let transport = transport("https://[::1]:8443").unwrap();
        assert_eq!(transport.relay_host, "::1");
        assert_eq!(transport.relay_authority(), "[::1]:8443");
        assert_eq!(transport.server_name, ip_server_name("::1"));

        let transport = transport_default_port("https://[2001:db8::1]/");
        assert_eq!(transport.relay_authority(), "[2001:db8::1]:443");
    }

    fn transport_default_port(relay: &str) -> HttpConnectTransport {
        transport(relay).unwrap()
    }

    #[test]
    fn parses_domain_relay_url() {
        let transport = transport("https://Relay.Example.com").unwrap();
        assert_eq!(transport.relay_host, "relay.example.com");
        assert_eq!(transport.relay_port, 443);
        assert_eq!(transport.relay_authority(), "relay.example.com:443");
        assert_eq!(
            transport.server_name,
            ServerName::try_from("relay.example.com").unwrap()
        );
    }

    #[test]
    fn rejects_unsupported_relay_urls() {
        for relay in [
            "http://relay.example.com",
            "https://user:pass@relay.example.com",
            "https://relay.example.com/path",
            "https://relay.example.com/?query",
            "not a url",
        ] {
            assert!(transport(relay).is_err(), "{relay}");
        }
    }

    #[test]
    fn tls_early_data_is_disabled() {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = client_tls_config(provider, None, CaMode::System, false).unwrap();
        assert!(!config.enable_early_data);
        assert_eq!(config.alpn_protocols, vec![b"http/1.1".to_vec()]);
        let insecure = client_tls_config(
            Arc::new(rustls::crypto::ring::default_provider()),
            None,
            CaMode::System,
            true,
        )
        .unwrap();
        assert!(!insecure.enable_early_data);
    }

    #[test]
    fn ca_mode_requires_a_consistent_ca_file() {
        let path = Path::new("/ca.pem");
        assert_eq!(effective_ca_mode(None, None).unwrap(), CaMode::System);
        assert_eq!(
            effective_ca_mode(None, Some(path)).unwrap(),
            CaMode::SystemAndCustom
        );
        assert_eq!(
            effective_ca_mode(Some(CaMode::CustomOnly), Some(path)).unwrap(),
            CaMode::CustomOnly
        );
        assert!(effective_ca_mode(Some(CaMode::CustomOnly), None).is_err());
        assert!(effective_ca_mode(Some(CaMode::SystemAndCustom), None).is_err());
        assert!(effective_ca_mode(Some(CaMode::System), Some(path)).is_err());
    }

    #[test]
    fn sni_override_replaces_the_server_name() {
        let transport = HttpConnectTransport::from_options(HttpConnectOptions {
            sni_override: Some("front.example.net".to_owned()),
            ..HttpConnectOptions::new(
                "https://192.0.2.10:8443",
                Token::parse("a-client-test-token-0123456789").unwrap(),
            )
        })
        .unwrap();
        assert_eq!(
            transport.server_name,
            ServerName::try_from("front.example.net").unwrap()
        );
        assert_eq!(transport.relay_authority(), "192.0.2.10:8443");
    }

    #[test]
    fn parses_status_lines_strictly() {
        assert_eq!(parse_status(b"HTTP/1.1 200 OK\r\n\r\n").unwrap(), 200);
        assert_eq!(
            parse_status(b"HTTP/1.0 403 Forbidden\r\n\r\n").unwrap(),
            403
        );
        for header in [
            &b"SPDY/3 200 OK\r\n\r\n"[..],
            b"HTTP/1.1 abc\r\n\r\n",
            b"\xff",
        ] {
            assert!(matches!(
                parse_status(header),
                Err(TransportError::ProtocolViolation(_))
            ));
        }
    }

    /// Serves one TLS connection per status code and checks how each is classified.
    #[tokio::test]
    async fn maps_relay_status_codes_to_structured_errors() {
        use tokio::{io::AsyncReadExt, net::TcpListener};
        use tokio_rustls::{
            TlsAcceptor,
            rustls::{ServerConfig, pki_types::PrivateKeyDer},
        };

        let rcgen::CertifiedKey { cert, signing_key } =
            rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_owned()]).unwrap();
        let directory = tempfile::tempdir().unwrap();
        let ca_path = directory.path().join("cert.pem");
        std::fs::write(&ca_path, cert.pem()).unwrap();
        let server_config =
            ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(
                    vec![cert.der().clone()],
                    PrivateKeyDer::try_from(signing_key.serialize_der()).unwrap(),
                )
                .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(server_config));

        let cases = [
            (401, TransportError::AuthenticationRejected),
            (403, TransportError::PolicyDenied),
            (502, TransportError::TargetConnectFailed),
            (503, TransportError::RelayOverloaded),
            (
                504,
                TransportError::DeadlineExceeded {
                    stage: TARGET_DIAL_STAGE,
                },
            ),
            (418, TransportError::UnexpectedResponse { status: 418 }),
        ];
        for (status, expected) in cases {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let acceptor = acceptor.clone();
            let server = tokio::spawn(async move {
                let (stream, _) = listener.accept().await.unwrap();
                let mut tls = acceptor.accept(stream).await.unwrap();
                let mut buffer = [0_u8; 1024];
                let _ = tls.read(&mut buffer).await;
                let response = format!("HTTP/1.1 {status} Status\r\nContent-Length: 0\r\n\r\n");
                let _ = tls.write_all(response.as_bytes()).await;
                let _ = tls.shutdown().await;
            });
            let transport = HttpConnectTransport::new(
                &format!("https://127.0.0.1:{port}"),
                Token::parse("a-client-test-token-0123456789").unwrap(),
                Some(&ca_path),
                false,
                Duration::from_secs(2),
            )
            .unwrap();
            let error = match transport
                .open_tcp(
                    Target::new("127.0.0.1", 80).unwrap(),
                    &OpenContext::with_timeout(Duration::from_secs(2)),
                )
                .await
            {
                Ok(_) => panic!("HTTP {status} must not open a stream"),
                Err(error) => error,
            };
            assert_eq!(error, expected, "HTTP {status}");
            server.await.unwrap();
        }
    }
}
