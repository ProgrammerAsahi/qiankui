use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use tokio::{
    io::{AsyncWriteExt, BufReader},
    net::TcpStream,
    time::{Instant, timeout_at},
};
use tokio_rustls::{TlsConnector, client::TlsStream, rustls::pki_types::ServerName};

use super::tls::{RelayEndpoint, build_connector, classify_tls_error, connect_any, invalid};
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
    /// Linux `SO_MARK` for connections to the relay.
    pub outbound_mark: Option<u32>,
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
            outbound_mark: None,
        }
    }
}

/// A `CONNECT` authority that is well-formed HTTP but that no relay can dial: port 0 does
/// not exist, and neither does the reserved name.
const UNDIALABLE_AUTHORITY: &str = "qiankui.invalid:0";

#[derive(Clone)]
pub struct HttpConnectTransport {
    relay_host: String,
    relay_port: u16,
    server_name: ServerName<'static>,
    token: Token,
    connector: TlsConnector,
    connect_timeout: Duration,
    resolver: Arc<BootstrapResolver>,
    outbound_mark: Option<u32>,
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
        let endpoint = RelayEndpoint::parse(&options.endpoint, options.sni_override.as_deref())?;
        if options.connect_timeout.is_zero() {
            return Err(invalid("relay connect timeout must be greater than zero"));
        }
        let connector = build_connector(
            options.ca_path.as_deref(),
            options.ca_mode,
            options.insecure,
            &[b"http/1.1"],
        )?;

        Ok(Self {
            relay_host: endpoint.host,
            relay_port: endpoint.port,
            server_name: endpoint.server_name,
            token: options.token,
            connector,
            connect_timeout: options.connect_timeout,
            resolver: options.resolver,
            outbound_mark: options.outbound_mark,
        })
    }

    /// The relay socket authority, with IPv6 literals bracketed exactly once.
    pub fn relay_authority(&self) -> String {
        super::tls::authority(&self.relay_host, self.relay_port)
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
        let mut stream = BufReader::new(self.connect_tls(relay_deadline).await?);
        let status = self
            .request(
                &mut stream,
                &target.authority(),
                relay_deadline,
                ctx.deadline,
                TARGET_DIAL_STAGE,
            )
            .await?;
        match status {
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

impl HttpConnectTransport {
    /// Sends an authenticated `CONNECT` request and returns the HTTP status of the answer.
    async fn request(
        &self,
        stream: &mut BufReader<TlsStream<TcpStream>>,
        authority: &str,
        write_deadline: Instant,
        response_deadline: Instant,
        response_stage: &'static str,
    ) -> Result<u16, TransportError> {
        let request = format!(
            "CONNECT {authority} HTTP/1.1\r\n\
             Host: {authority}\r\n\
             Authorization: Bearer {}\r\n\
             Connection: keep-alive\r\n\r\n",
            self.token.expose()
        );
        let written = timeout_at(write_deadline, async {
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

        let header = match timeout_at(response_deadline, read_header(stream)).await {
            Err(_) => {
                return Err(TransportError::DeadlineExceeded {
                    stage: response_stage,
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
        parse_status(&header)
    }

    /// Resolves and connects to the relay, and verifies its TLS identity.
    async fn connect_tls(&self, deadline: Instant) -> Result<TlsStream<TcpStream>, TransportError> {
        let addrs = self
            .resolver
            .resolve(&self.relay_host, self.relay_port, deadline)
            .await?;
        let tcp = connect_any(&addrs, deadline, self.outbound_mark).await?;
        match timeout_at(
            deadline,
            self.connector.connect(self.server_name.clone(), tcp),
        )
        .await
        {
            Err(_) => Err(TransportError::DeadlineExceeded { stage: "relay_tls" }),
            Ok(Err(error)) => Err(classify_tls_error(&error)),
            Ok(Ok(tls)) => Ok(tls),
        }
    }

    /// Checks that the relay completes a TLS handshake, and returns how long it took.
    ///
    /// The credential is not verified, because HTTP `CONNECT` has no probe request; see
    /// [`Self::verify_credential`].
    pub async fn probe(&self, ctx: &OpenContext) -> Result<Duration, TransportError> {
        let started = Instant::now();
        let deadline = ctx.deadline.min(started + self.connect_timeout);
        self.connect_tls(deadline).await?;
        Ok(started.elapsed())
    }

    /// Checks that the relay accepts the credential, without opening a tunnel, and returns
    /// the round-trip time of the request on the established connection.
    ///
    /// Relays verify the credential before they look at the destination. A request for a
    /// destination that is never valid is therefore answered with 401 for a wrong
    /// credential and with 400 for a good one, and the relay connects to nothing.
    pub async fn verify_credential(&self, ctx: &OpenContext) -> Result<Duration, TransportError> {
        let deadline = ctx.deadline.min(Instant::now() + self.connect_timeout);
        let mut stream = BufReader::new(self.connect_tls(deadline).await?);
        let started = Instant::now();
        let status = self
            .request(
                &mut stream,
                UNDIALABLE_AUTHORITY,
                deadline,
                deadline,
                "relay_response",
            )
            .await?;
        match status {
            400 => Ok(started.elapsed()),
            401 => Err(TransportError::AuthenticationRejected),
            503 => Err(TransportError::RelayOverloaded),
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

#[cfg(test)]
mod tests {
    use std::{net::IpAddr, path::PathBuf};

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
    fn advertises_only_http1_alpn() {
        let provider = Arc::new(tokio_rustls::rustls::crypto::ring::default_provider());
        let config = super::super::tls::client_tls_config(
            provider,
            None,
            CaMode::System,
            false,
            &[b"http/1.1"],
        )
        .unwrap();
        assert!(!config.enable_early_data);
        assert_eq!(config.alpn_protocols, vec![b"http/1.1".to_vec()]);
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

    /// A TLS acceptor for `127.0.0.1` and the CA file that verifies it.
    fn relay_tls() -> (tokio_rustls::TlsAcceptor, tempfile::TempDir, PathBuf) {
        use tokio_rustls::{
            TlsAcceptor,
            rustls::{self, ServerConfig, pki_types::PrivateKeyDer},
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
        (acceptor, directory, ca_path)
    }

    /// Serves one TLS connection per status code and checks how each is classified.
    #[tokio::test]
    async fn maps_relay_status_codes_to_structured_errors() {
        use tokio::{io::AsyncReadExt, net::TcpListener};

        let (acceptor, _directory, ca_path) = relay_tls();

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

    // U20
    #[tokio::test]
    async fn payload_sent_with_a_fragmented_response_header_is_preserved() {
        use tokio::{io::AsyncReadExt, net::TcpListener};

        let (acceptor, _directory, ca_path) = relay_tls();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let bulk: Vec<u8> = (0..64 * 1024).map(|index| (index % 251) as u8).collect();
        let tail = bulk.clone();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(stream).await.unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                request.push(tls.read_u8().await.unwrap());
            }
            // The header ends in the middle of a fragment that already carries payload.
            for fragment in [
                &b"HTTP/1.1 2"[..],
                b"00 Connection Established\r",
                b"\n\r",
                b"\nfirst ",
                b"payload|",
                &tail,
            ] {
                tls.write_all(fragment).await.unwrap();
                tls.flush().await.unwrap();
                tokio::task::yield_now().await;
            }
            tls.shutdown().await.unwrap();
        });

        let transport = HttpConnectTransport::new(
            &format!("https://127.0.0.1:{port}"),
            Token::parse("a-client-test-token-0123456789").unwrap(),
            Some(&ca_path),
            false,
            Duration::from_secs(5),
        )
        .unwrap();
        let mut stream = transport
            .open_tcp(
                Target::new("192.0.2.1", 80).unwrap(),
                &OpenContext::with_timeout(Duration::from_secs(5)),
            )
            .await
            .unwrap();
        let mut received = Vec::new();
        stream.read_to_end(&mut received).await.unwrap();
        assert!(received == [b"first payload|".as_slice(), &bulk].concat());
        server.await.unwrap();
    }

    fn client(port: u16, ca_path: &Path, connect_timeout: Duration) -> HttpConnectTransport {
        HttpConnectTransport::new(
            &format!("https://127.0.0.1:{port}"),
            Token::parse("a-client-test-token-0123456789").unwrap(),
            Some(ca_path),
            false,
            connect_timeout,
        )
        .unwrap()
    }

    async fn read_request(tls: &mut tokio_rustls::server::TlsStream<TcpStream>) {
        use tokio::io::AsyncReadExt;

        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") {
            request.push(tls.read_u8().await.unwrap());
        }
    }

    // U2
    #[tokio::test]
    async fn a_relay_that_closes_inside_the_response_header_fails_the_open_at_once() {
        use tokio::{net::TcpListener, time::timeout};

        let (acceptor, _directory, ca_path) = relay_tls();
        // With and without a TLS `close_notify` ahead of the TCP close.
        for orderly in [false, true] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let acceptor = acceptor.clone();
            let server = tokio::spawn(async move {
                let (stream, _) = listener.accept().await.unwrap();
                let mut tls = acceptor.accept(stream).await.unwrap();
                read_request(&mut tls).await;
                tls.write_all(b"HTTP/1.1 200 OK\r\nContent-").await.unwrap();
                tls.flush().await.unwrap();
                if orderly {
                    tls.shutdown().await.unwrap();
                }
            });
            let transport = client(port, &ca_path, Duration::from_secs(60));
            let ctx = OpenContext::with_timeout(Duration::from_secs(60));
            // Far inside both deadlines, so it is the close that ends the open.
            let result = timeout(
                Duration::from_secs(10),
                transport.open_tcp(Target::new("192.0.2.1", 80).unwrap(), &ctx),
            )
            .await
            .expect("the open must not wait for a deadline");
            assert!(
                matches!(result, Err(TransportError::RelayConnectFailed(_))),
                "orderly={orderly}: {:?}",
                result.err()
            );
            server.await.unwrap();
        }
    }

    // U3
    #[tokio::test]
    async fn the_relay_response_may_arrive_after_the_connect_timeout() {
        use std::{future::poll_fn, task::Poll};

        use tokio::{net::TcpListener, sync::oneshot};

        const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);

        let (acceptor, _directory, ca_path) = relay_tls();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (requested, request_seen) = oneshot::channel();
        let (answer, answer_now) = oneshot::channel::<()>();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(stream).await.unwrap();
            read_request(&mut tls).await;
            requested.send(()).unwrap();
            answer_now.await.unwrap();
            tls.write_all(b"HTTP/1.1 504 Gateway Timeout\r\n\r\n")
                .await
                .unwrap();
            tls.shutdown().await.unwrap();
        });

        let transport = client(port, &ca_path, CONNECT_TIMEOUT);
        let ctx = OpenContext::with_timeout(CONNECT_TIMEOUT * 4);
        let open = transport.open_tcp(Target::new("192.0.2.1", 80).unwrap(), &ctx);
        tokio::pin!(open);
        tokio::select! {
            _ = &mut open => panic!("the relay has not answered yet"),
            seen = request_seen => seen.unwrap(),
        }

        tokio::time::pause();
        tokio::time::advance(CONNECT_TIMEOUT + Duration::from_secs(1)).await;
        let pending = poll_fn(|cx| Poll::Ready(open.as_mut().poll(cx).is_pending())).await;
        assert!(pending, "the connect timeout must not bound the response");
        tokio::time::resume();

        answer.send(()).unwrap();
        assert_eq!(
            open.await.err(),
            Some(TransportError::DeadlineExceeded {
                stage: TARGET_DIAL_STAGE
            })
        );
        server.await.unwrap();
    }

    // U3, the other half: reaching the relay is bounded by the connect timeout.
    #[tokio::test]
    async fn a_silent_relay_is_given_up_after_the_connect_timeout() {
        use tokio::{net::TcpListener, time::timeout};

        let (_acceptor, _directory, ca_path) = relay_tls();
        // The kernel accepts the TCP connection; nothing ever answers the handshake.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let transport = client(port, &ca_path, Duration::from_millis(500));
        let ctx = OpenContext::with_timeout(Duration::from_secs(60));
        let result = timeout(
            Duration::from_secs(10),
            transport.open_tcp(Target::new("192.0.2.1", 80).unwrap(), &ctx),
        )
        .await
        .expect("the connect timeout must apply");
        assert_eq!(
            result.err(),
            Some(TransportError::DeadlineExceeded { stage: "relay_tls" })
        );
    }
}
