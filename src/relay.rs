use std::{collections::HashMap, path::Path, sync::Arc, time::Duration};

use anyhow::{Context, bail};
use tokio::{
    io::{AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    time::{Instant, timeout},
};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{
        self, ServerConfig,
        pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    },
};

use crate::{
    Target,
    auth::CredentialStore,
    bridge::bridge_with_idle_timeout,
    http_head::read_header,
    limits::{AcceptBackoff, RelayAdmission, RelayLimits, accept_resilient},
    policy::{Policy, PolicyError},
};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const HEADER_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone)]
pub struct RelayConfig {
    acceptor: TlsAcceptor,
    credentials: CredentialStore,
    policy: Policy,
    limits: RelayLimits,
    admission: RelayAdmission,
}

impl RelayConfig {
    /// Builds a relay with [`RelayLimits::default`].
    ///
    /// `credentials` accepts a [`CredentialStore`] or a single [`crate::auth::Token`].
    pub fn new(
        certificate_path: &Path,
        key_path: &Path,
        credentials: impl Into<CredentialStore>,
        policy: Policy,
    ) -> anyhow::Result<Self> {
        let config = server_tls_config(certificate_path, key_path)?;
        let limits = RelayLimits::default();
        let admission = RelayAdmission::new(&limits);
        Ok(Self {
            acceptor: TlsAcceptor::from(Arc::new(config)),
            credentials: credentials.into(),
            policy: policy.with_admission(admission.dial.clone()),
            limits,
            admission,
        })
    }

    /// Replaces the admission limits. Must be called before serving.
    pub fn with_limits(mut self, limits: RelayLimits) -> anyhow::Result<Self> {
        limits.validate()?;
        let admission = RelayAdmission::new(&limits);
        self.policy = self.policy.with_admission(admission.dial.clone());
        self.admission = admission;
        self.limits = limits;
        Ok(self)
    }

    pub fn limits(&self) -> &RelayLimits {
        &self.limits
    }
}

fn server_tls_config(certificate_path: &Path, key_path: &Path) -> anyhow::Result<ServerConfig> {
    let certificates = CertificateDer::pem_file_iter(certificate_path)
        .context("could not open TLS certificate")?
        .collect::<Result<Vec<_>, _>>()
        .context("could not parse TLS certificate")?;
    if certificates.is_empty() {
        bail!("TLS certificate file contains no certificates");
    }

    let key = PrivateKeyDer::from_pem_file(key_path)
        .context("could not open or parse TLS private key")?;

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .context("could not configure TLS 1.3")?
        .with_no_client_auth()
        .with_single_cert(certificates, key)
        .context("TLS certificate and private key do not match")?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    // 0-RTT data is replayable; CONNECT requests must never be accepted from it.
    config.max_early_data_size = 0;
    config.send_half_rtt_data = false;
    Ok(config)
}

/// Accepts connections until a non-transient listener error occurs.
///
/// Connections beyond `max_accepted_connections` are closed immediately; transient
/// accept failures such as descriptor exhaustion are retried with bounded backoff.
pub async fn serve(listener: TcpListener, config: Arc<RelayConfig>) -> std::io::Result<()> {
    let mut backoff = AcceptBackoff::new();
    loop {
        let (stream, _) = accept_resilient(&listener, &mut backoff).await?;
        let Ok(accepted) = config.admission.accepted.try_acquire() else {
            drop(stream);
            continue;
        };
        let config = config.clone();
        tokio::spawn(async move {
            let _accepted = accepted;
            handle_connection(stream, config).await;
        });
    }
}

async fn handle_connection(stream: TcpStream, config: Arc<RelayConfig>) {
    let tls = {
        let Ok(_handshake) = config.admission.tls_handshakes.try_acquire() else {
            return;
        };
        match timeout(HANDSHAKE_TIMEOUT, config.acceptor.accept(stream)).await {
            Ok(Ok(tls)) => tls,
            _ => return,
        }
    };
    let mut stream = BufReader::new(tls);

    let header = match timeout(HEADER_TIMEOUT, read_header(&mut stream)).await {
        Ok(Ok(header)) => header,
        _ => {
            respond_and_close(&mut stream, 400, "Bad Request").await;
            return;
        }
    };
    let request = match parse_request(&header) {
        Ok(request) => request,
        Err(_) => {
            respond_and_close(&mut stream, 400, "Bad Request").await;
            return;
        }
    };

    if config
        .credentials
        .verify_bearer(request.authorization.as_deref())
        .is_none()
    {
        respond_and_close(&mut stream, 401, "Unauthorized").await;
        return;
    }
    let Ok(_authenticated) = config.admission.authenticated.try_acquire() else {
        respond_and_close(&mut stream, 503, "Service Unavailable").await;
        return;
    };

    let target = match Target::parse_authority(&request.authority) {
        Ok(target) => target,
        Err(_) => {
            respond_and_close(&mut stream, 400, "Bad Request").await;
            return;
        }
    };

    let deadline = Instant::now() + config.policy.connect_timeout();
    let mut outbound = match config.policy.dial_with_deadline(&target, deadline).await {
        Ok(outbound) => outbound,
        Err(PolicyError::PortDenied | PolicyError::AddressDenied) => {
            respond_and_close(&mut stream, 403, "Forbidden").await;
            return;
        }
        Err(PolicyError::Overloaded(_)) => {
            respond_and_close(&mut stream, 503, "Service Unavailable").await;
            return;
        }
        Err(PolicyError::TimedOut) => {
            respond_and_close(&mut stream, 504, "Gateway Timeout").await;
            return;
        }
        Err(PolicyError::ResolveFailed | PolicyError::ConnectFailed) => {
            respond_and_close(&mut stream, 502, "Bad Gateway").await;
            return;
        }
    };

    let Ok(_active) = config.admission.active_streams.try_acquire() else {
        respond_and_close(&mut stream, 503, "Service Unavailable").await;
        return;
    };
    if stream
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await
        .is_err()
        || stream.flush().await.is_err()
    {
        return;
    }
    let _ = bridge_with_idle_timeout(
        &mut stream,
        &mut outbound,
        config.limits.bridge_idle_timeout,
    )
    .await;
}

struct ConnectRequest {
    authority: String,
    authorization: Option<String>,
}

fn parse_request(header: &[u8]) -> anyhow::Result<ConnectRequest> {
    if !header.is_ascii() {
        bail!("HTTP header is not ASCII");
    }
    let header = std::str::from_utf8(header).expect("ASCII is valid UTF-8");
    let mut lines = header.split("\r\n");
    let request_line = lines.next().context("HTTP request line is missing")?;
    let mut parts = request_line.split(' ');
    let method = parts.next();
    let authority = parts.next();
    let version = parts.next();
    if method != Some("CONNECT")
        || authority.is_none()
        || version != Some("HTTP/1.1")
        || parts.next().is_some()
    {
        bail!("only HTTP/1.1 CONNECT is accepted");
    }

    let mut headers = HashMap::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        let (name, value) = line.split_once(':').context("HTTP header is malformed")?;
        let name = name.trim().to_ascii_lowercase();
        if name.is_empty() || headers.contains_key(&name) {
            bail!("HTTP header is duplicated or unnamed");
        }
        headers.insert(name, value.trim().to_owned());
    }

    if headers.contains_key("transfer-encoding")
        || headers
            .get("content-length")
            .is_some_and(|value| value != "0")
    {
        bail!("CONNECT request body is not accepted");
    }

    Ok(ConnectRequest {
        authority: authority.unwrap().to_owned(),
        authorization: headers.remove("authorization"),
    })
}

async fn respond_and_close<S>(stream: &mut S, status: u16, reason: &str)
where
    S: tokio::io::AsyncWrite + Unpin,
{
    let response = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Connection: close\r\n\
         Content-Length: 0\r\n\r\n"
    );
    let _ = stream.write_all(response.as_bytes()).await;
    let _ = stream.shutdown().await;
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use rcgen::{CertifiedKey, generate_simple_self_signed};
    use tokio::io::AsyncReadExt;

    use super::*;
    use crate::auth::Token;

    fn write_certificate(directory: &Path) -> (PathBuf, PathBuf) {
        let CertifiedKey { cert, signing_key } =
            generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let certificate = directory.join("cert.pem");
        let key = directory.join("key.pem");
        std::fs::write(&certificate, cert.pem()).unwrap();
        std::fs::write(&key, signing_key.serialize_pem()).unwrap();
        (certificate, key)
    }

    fn relay_config(directory: &Path) -> RelayConfig {
        let (certificate, key) = write_certificate(directory);
        let policy =
            Policy::new([443].into_iter().collect(), false, Duration::from_secs(1)).unwrap();
        RelayConfig::new(
            &certificate,
            &key,
            Token::parse("a-relay-test-token-0123456789").unwrap(),
            policy,
        )
        .unwrap()
    }

    #[test]
    fn server_disables_early_data() {
        let temporary = tempfile::tempdir().unwrap();
        let (certificate, key) = write_certificate(temporary.path());
        let config = server_tls_config(&certificate, &key).unwrap();
        assert_eq!(config.max_early_data_size, 0);
        assert!(!config.send_half_rtt_data);
        assert_eq!(config.alpn_protocols, vec![b"http/1.1".to_vec()]);
        assert_eq!(
            relay_config(temporary.path()).limits(),
            &RelayLimits::default()
        );
    }

    #[test]
    fn rejects_invalid_limits() {
        let temporary = tempfile::tempdir().unwrap();
        let config = relay_config(temporary.path());
        assert!(
            config
                .with_limits(RelayLimits {
                    max_active_streams: 0,
                    ..RelayLimits::default()
                })
                .is_err()
        );
    }

    #[tokio::test]
    async fn closes_connections_beyond_the_accept_limit() {
        let temporary = tempfile::tempdir().unwrap();
        let config = relay_config(temporary.path())
            .with_limits(RelayLimits {
                max_accepted_connections: 1,
                ..RelayLimits::default()
            })
            .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(serve(listener, Arc::new(config)));

        // The first connection occupies the only slot while its TLS handshake is pending.
        let _first = TcpStream::connect(address).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;

        let mut second = TcpStream::connect(address).await.unwrap();
        let mut buffer = [0_u8; 1];
        let read = timeout(Duration::from_secs(2), second.read(&mut buffer))
            .await
            .expect("overloaded connection must be closed promptly");
        assert!(matches!(read, Ok(0) | Err(_)));
        assert!(!server.is_finished());
        server.abort();
    }

    #[tokio::test]
    async fn closes_connections_beyond_the_handshake_limit() {
        let temporary = tempfile::tempdir().unwrap();
        let config = relay_config(temporary.path())
            .with_limits(RelayLimits {
                max_tls_handshakes: 1,
                ..RelayLimits::default()
            })
            .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(serve(listener, Arc::new(config)));

        let _first = TcpStream::connect(address).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        let mut second = TcpStream::connect(address).await.unwrap();
        let mut buffer = [0_u8; 1];
        let read = timeout(Duration::from_secs(2), second.read(&mut buffer))
            .await
            .expect("connection beyond the handshake limit must be closed promptly");
        assert!(matches!(read, Ok(0) | Err(_)));
        server.abort();
    }

    #[test]
    fn parses_connect_requests_strictly() {
        let request = parse_request(
            b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\
              Authorization: Bearer abc\r\n\r\n",
        )
        .unwrap();
        assert_eq!(request.authority, "example.com:443");
        assert_eq!(request.authorization.as_deref(), Some("Bearer abc"));
        for invalid in [
            b"GET / HTTP/1.1\r\n\r\n".as_slice(),
            b"CONNECT example.com:443 HTTP/1.0\r\n\r\n",
            b"CONNECT example.com:443 HTTP/1.1\r\nA: 1\r\na: 2\r\n\r\n",
            b"CONNECT example.com:443 HTTP/1.1\r\nContent-Length: 5\r\n\r\n",
            b"CONNECT example.com:443 HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n",
        ] {
            assert!(parse_request(invalid).is_err());
        }
    }
}
