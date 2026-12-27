//! Client-side TLS and relay-endpoint helpers shared by every TLS carrier.

use std::{net::SocketAddr, path::Path, sync::Arc};

use tokio::{
    net::TcpStream,
    time::{Instant, timeout},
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

use crate::{error::TransportError, socket, transport::CaMode};

pub(crate) fn invalid(message: impl Into<String>) -> TransportError {
    TransportError::InvalidConfig(message.into())
}

/// A parsed `https://host[:port]` relay endpoint.
#[derive(Clone, Debug)]
pub(crate) struct RelayEndpoint {
    /// The bare host: a lowercase DNS name or an unbracketed IP literal.
    pub host: String,
    pub port: u16,
    /// The TLS server name (the SNI override when one is configured).
    pub server_name: ServerName<'static>,
}

impl RelayEndpoint {
    pub fn parse(endpoint: &str, sni_override: Option<&str>) -> Result<Self, TransportError> {
        let relay = Url::parse(endpoint).map_err(|_| invalid("relay URL is invalid"))?;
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
        let host = match relay.host() {
            Some(Host::Domain(domain)) => domain.to_owned(),
            Some(Host::Ipv4(ip)) => ip.to_string(),
            Some(Host::Ipv6(ip)) => ip.to_string(),
            None => return Err(invalid("relay URL must contain a host")),
        };
        let server_name = sni_override.map_or_else(|| host.clone(), str::to_owned);
        let server_name = ServerName::try_from(server_name)
            .map_err(|_| invalid("relay TLS server name is invalid"))?;
        Ok(Self {
            host,
            port,
            server_name,
        })
    }

    /// The relay socket authority, with IPv6 literals bracketed exactly once.
    pub fn authority(&self) -> String {
        authority(&self.host, self.port)
    }
}

pub(crate) fn authority(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// Builds a TLS connector that advertises `alpn` and never sends early data.
pub(crate) fn build_connector(
    ca_path: Option<&Path>,
    ca_mode: Option<CaMode>,
    insecure: bool,
    alpn: &[&[u8]],
) -> Result<TlsConnector, TransportError> {
    if cfg!(feature = "router") && insecure {
        return Err(invalid(
            "disabling TLS certificate verification is not supported in router builds",
        ));
    }
    let ca_mode = effective_ca_mode(ca_mode, ca_path)?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = client_tls_config(provider, ca_path, ca_mode, insecure, alpn)?;
    Ok(TlsConnector::from(Arc::new(config)))
}

/// Connects to the first reachable address, dividing the remaining budget evenly
/// across the addresses not yet tried. `mark` is an optional Linux `SO_MARK`.
pub(crate) async fn connect_any(
    addrs: &[SocketAddr],
    deadline: Instant,
    mark: Option<u32>,
) -> Result<TcpStream, TransportError> {
    let mut last = TransportError::RelayConnectFailed("relay has no addresses".into());
    for (index, address) in addrs.iter().enumerate() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(TransportError::DeadlineExceeded { stage: "relay_tcp" });
        }
        let budget = remaining / (addrs.len() - index) as u32;
        match timeout(budget, socket::connect(*address, mark)).await {
            Ok(Ok(stream)) => {
                let _ = stream.set_nodelay(true);
                return Ok(stream);
            }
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

pub(crate) fn classify_tls_error(error: &std::io::Error) -> TransportError {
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

pub(crate) fn effective_ca_mode(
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

/// Builds a client config offering TLS 1.2 and 1.3 with the given ALPN protocols.
pub(crate) fn client_tls_config(
    provider: Arc<CryptoProvider>,
    ca_path: Option<&Path>,
    ca_mode: CaMode,
    insecure: bool,
    alpn: &[&[u8]],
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
    config.alpn_protocols = alpn.iter().map(|protocol| protocol.to_vec()).collect();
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
    use super::*;

    #[tokio::test]
    async fn u21_real_handshakes_distinguish_identity_failure_from_eof() {
        use rcgen::{CertificateParams, IsCa, Issuer, KeyPair, date_time_ymd};
        use tokio::io::{AsyncReadExt, duplex};
        use tokio_rustls::{TlsAcceptor, rustls::pki_types::PrivatePkcs8KeyDer};

        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca_key = KeyPair::generate().unwrap();
        let ca = ca_params.self_signed(&ca_key).unwrap();
        let issuer = Issuer::new(ca_params, ca_key);
        let ca_file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(ca_file.path(), ca.pem()).unwrap();
        let trusted =
            build_connector(Some(ca_file.path()), Some(CaMode::CustomOnly), false, &[]).unwrap();
        let untrusted = build_connector(None, None, false, &[]).unwrap();

        for (connector, name, expired, expected) in [
            (&untrusted, "relay.test", false, "UnknownIssuer"),
            (&trusted, "other.test", false, "NotValidForName"),
            (&trusted, "relay.test", true, "Expired"),
        ] {
            let mut params = CertificateParams::new(vec!["relay.test".into()]).unwrap();
            if expired {
                params.not_before = date_time_ymd(2000, 1, 1);
                params.not_after = date_time_ymd(2001, 1, 1);
            }
            let key = KeyPair::generate().unwrap();
            let cert = params.signed_by(&key, &issuer).unwrap();
            let config = rustls::ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
            )
            .unwrap();
            let acceptor = TlsAcceptor::from(Arc::new(config));
            let (client, server) = duplex(16 * 1024);
            let name = ServerName::try_from(name).unwrap();
            let (client, _) =
                tokio::join!(connector.connect(name, client), acceptor.accept(server));
            let error = client.unwrap_err();
            assert!(format!("{error:?}").contains(expected), "{error:?}");
            assert!(matches!(
                classify_tls_error(&error),
                TransportError::TlsIdentityFailed(_)
            ));
        }

        let (client, mut server) = duplex(16 * 1024);
        let (client, ()) = tokio::join!(
            trusted.connect(ServerName::try_from("relay.test").unwrap(), client),
            async move {
                // Consume the beginning of ClientHello, then disconnect mid-handshake.
                assert_eq!(server.read_u8().await.unwrap(), 22);
            }
        );
        assert!(matches!(
            classify_tls_error(&client.unwrap_err()),
            TransportError::RelayConnectFailed(_)
        ));
    }

    #[tokio::test]
    async fn u22_connect_any_falls_through_to_a_live_listener() {
        let refused = tokio::net::TcpSocket::new_v4().unwrap();
        refused.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let listening = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listening.local_addr().unwrap();
        let candidates = [refused.local_addr().unwrap(), address];
        let connected = connect_any(
            &candidates,
            Instant::now() + std::time::Duration::from_secs(2),
            None,
        )
        .await
        .unwrap();
        assert_eq!(connected.peer_addr().unwrap(), address);
        let (_, client) = listening.accept().await.unwrap();
        assert_eq!(client, connected.local_addr().unwrap());
    }

    #[tokio::test]
    async fn u22_connect_any_rejects_empty_and_expired_inputs() {
        assert!(matches!(
            connect_any(&[], Instant::now(), None).await,
            Err(TransportError::RelayConnectFailed(_))
        ));
        assert_eq!(
            connect_any(&["127.0.0.1:1".parse().unwrap()], Instant::now(), None)
                .await
                .unwrap_err(),
            TransportError::DeadlineExceeded { stage: "relay_tcp" }
        );
    }

    #[test]
    fn u23_bad_ca_files_do_not_fall_back_to_system_roots() {
        let directory = tempfile::tempdir().unwrap();
        let missing = directory.path().join("missing.pem");
        let empty = directory.path().join("empty.pem");
        let malformed = directory.path().join("malformed.pem");
        std::fs::write(&empty, "").unwrap();
        std::fs::write(
            &malformed,
            "-----BEGIN CERTIFICATE-----\n!bad-base64!\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        for path in [missing, empty, malformed] {
            let mut roots = RootCertStore::empty();
            assert!(
                matches!(
                    add_ca_file(&mut roots, &path),
                    Err(TransportError::InvalidConfig(_))
                ),
                "{path:?}"
            );
            assert!(roots.is_empty());
            for mode in [CaMode::CustomOnly, CaMode::SystemAndCustom] {
                assert!(
                    matches!(
                        build_connector(Some(&path), Some(mode), false, &[]),
                        Err(TransportError::InvalidConfig(_))
                    ),
                    "{path:?} {mode:?}"
                );
            }
        }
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
    fn early_data_is_disabled_and_alpn_is_configurable() {
        for insecure in [false, true] {
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            let config =
                client_tls_config(provider, None, CaMode::System, insecure, &[b"h2", b"x"])
                    .unwrap();
            assert!(!config.enable_early_data);
            assert_eq!(config.alpn_protocols, vec![b"h2".to_vec(), b"x".to_vec()]);
        }
    }
}
