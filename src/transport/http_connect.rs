use std::{path::Path, sync::Arc, time::Duration};

use anyhow::{Context, anyhow, bail};
use tokio::{
    io::{AsyncWriteExt, BufReader},
    net::TcpStream,
    time::timeout,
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
    http_head::read_header,
    transport::{BoxedStream, Transport},
};

#[derive(Clone)]
pub struct HttpConnectTransport {
    relay_host: String,
    relay_port: u16,
    server_name: ServerName<'static>,
    token: Token,
    connector: TlsConnector,
    connect_timeout: Duration,
}

impl HttpConnectTransport {
    pub fn new(
        relay: &str,
        token: Token,
        ca_path: Option<&Path>,
        insecure: bool,
        connect_timeout: Duration,
    ) -> anyhow::Result<Self> {
        let relay = Url::parse(relay).context("relay URL is invalid")?;
        if relay.scheme() != "https" {
            bail!("relay URL must use https");
        }
        if !relay.username().is_empty() || relay.password().is_some() {
            bail!("relay URL must not contain credentials");
        }
        if relay.path() != "/" || relay.query().is_some() || relay.fragment().is_some() {
            bail!("relay URL must not contain a path, query, or fragment");
        }

        let port = relay
            .port_or_known_default()
            .ok_or_else(|| anyhow!("relay URL must contain a port"))?;
        // `Url::host_str` brackets IPv6 literals; use the typed host so the TLS server
        // name and the socket address are both built from the bare address.
        let relay_host = match relay.host() {
            Some(Host::Domain(domain)) => domain.to_owned(),
            Some(Host::Ipv4(ip)) => ip.to_string(),
            Some(Host::Ipv6(ip)) => ip.to_string(),
            None => bail!("relay URL must contain a host"),
        };
        let server_name = ServerName::try_from(relay_host.clone())
            .map_err(|_| anyhow!("relay TLS server name is invalid"))?;

        if cfg!(feature = "router") && insecure {
            bail!("disabling TLS certificate verification is not supported in router builds");
        }
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = client_tls_config(provider, ca_path, insecure)?;

        Ok(Self {
            relay_host,
            relay_port: port,
            server_name,
            token,
            connector: TlsConnector::from(Arc::new(config)),
            connect_timeout,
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
}

impl Transport for HttpConnectTransport {
    async fn open(&self, target: Target) -> anyhow::Result<BoxedStream> {
        let tcp = timeout(
            self.connect_timeout,
            TcpStream::connect((self.relay_host.as_str(), self.relay_port)),
        )
        .await
        .context("relay TCP connection timed out")?
        .context("relay TCP connection failed")?;
        let _ = tcp.set_nodelay(true);

        let tls = timeout(
            self.connect_timeout,
            self.connector.connect(self.server_name.clone(), tcp),
        )
        .await
        .context("relay TLS handshake timed out")?
        .context("relay TLS handshake failed")?;
        let mut stream = BufReader::new(tls);

        let authority = target.authority();
        let request = format!(
            "CONNECT {authority} HTTP/1.1\r\n\
             Host: {authority}\r\n\
             Authorization: Bearer {}\r\n\
             Connection: keep-alive\r\n\r\n",
            self.token.expose()
        );
        stream.write_all(request.as_bytes()).await?;
        stream.flush().await?;

        let header = timeout(self.connect_timeout, read_header(&mut stream))
            .await
            .context("relay HTTP response timed out")??;
        if !header.is_ascii() {
            bail!("relay returned a non-ASCII HTTP header");
        }
        let header = std::str::from_utf8(&header).expect("ASCII is valid UTF-8");
        let status_line = header
            .lines()
            .next()
            .ok_or_else(|| anyhow!("relay returned an invalid HTTP response"))?;
        let mut parts = status_line.split_whitespace();
        let version = parts.next();
        let status = parts.next().and_then(|value| value.parse::<u16>().ok());
        if !matches!(version, Some("HTTP/1.0" | "HTTP/1.1")) || status.is_none() {
            bail!("relay returned an invalid HTTP response");
        }
        let status = status.unwrap();
        if status != 200 {
            bail!("relay refused the stream with HTTP {status}");
        }

        Ok(Box::new(stream))
    }
}

fn client_tls_config(
    provider: Arc<CryptoProvider>,
    ca_path: Option<&Path>,
    insecure: bool,
) -> anyhow::Result<ClientConfig> {
    let builder = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .context("could not configure TLS protocol versions")?;

    let mut config = if insecure {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoCertificateVerification { provider }))
            .with_no_client_auth()
    } else {
        let mut roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        if let Some(path) = ca_path {
            let mut count = 0;
            let certificates =
                CertificateDer::pem_file_iter(path).context("could not open CA file")?;
            for certificate in certificates {
                roots
                    .add(certificate.context("could not parse CA certificate")?)
                    .context("could not add CA certificate")?;
                count += 1;
            }
            if count == 0 {
                bail!("CA file contains no certificates");
            }
        }
        builder.with_root_certificates(roots).with_no_client_auth()
    };
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    // 0-RTT data is replayable and would carry the bearer token; never send it.
    config.enable_early_data = false;
    Ok(config)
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

    fn transport(relay: &str) -> anyhow::Result<HttpConnectTransport> {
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
        let config = client_tls_config(provider, None, false).unwrap();
        assert!(!config.enable_early_data);
        assert_eq!(config.alpn_protocols, vec![b"http/1.1".to_vec()]);
        let insecure = client_tls_config(
            Arc::new(rustls::crypto::ring::default_provider()),
            None,
            true,
        )
        .unwrap();
        assert!(!insecure.enable_early_data);
    }
}
