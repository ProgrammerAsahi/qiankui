use std::{
    collections::{HashMap, HashSet},
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

use anyhow::Context;
use bytes::Bytes;
use http::{Method, Request, Response, StatusCode};
use qiankui::{
    Target, TransportError,
    auth::Token,
    config::{InboundKind, Overrides, ResolvedConfig},
    dns::{DnsListeners, DnsOptions, DnsServer},
    health::{HealthMonitor, HealthOptions, HealthPhase, Heartbeat},
    inbound::{DirectConnector, RoutedOpener, SelfListeners, TransparentHandler},
    limits::{ClientLimits, RelayLimits},
    policy::Policy,
    protocol::{
        Command, StreamStatus, encode_preamble, read_dns_frame, read_preamble, write_dns_frame,
    },
    relay::{self, RelayConfig},
    routing::{DomainRuleSet, RouteAction, Router, RoutingTable},
    selector::{GroupFailurePolicy, HealthState, RelayGroup, SelectorPolicy},
    socks5,
    transport::{
        CaMode, Carrier, H2StreamOptions, H2StreamTransport, H2TunnelStream, HttpConnectOptions,
        HttpConnectTransport, OpenContext, StreamOpener,
    },
};
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, CertifiedKey, IsCa, KeyPair,
    generate_simple_self_signed,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::{Barrier, watch},
    task::JoinHandle,
    time::{Instant, timeout},
};

const TOKEN: &str = "a-test-token-longer-than-16-bytes";
const STEP: Duration = Duration::from_secs(10);

struct Pki {
    _directory: tempfile::TempDir,
    certificate: PathBuf,
    key: PathBuf,
}

fn self_signed_pki() -> anyhow::Result<Pki> {
    pki_for(&["localhost", "127.0.0.1"])
}

fn pki_for(names: &[&str]) -> anyhow::Result<Pki> {
    let directory = tempfile::tempdir()?;
    let CertifiedKey { cert, signing_key } = generate_simple_self_signed(
        names
            .iter()
            .map(|name| (*name).to_owned())
            .collect::<Vec<_>>(),
    )?;
    let certificate = directory.path().join("cert.pem");
    let key = directory.path().join("key.pem");
    std::fs::write(&certificate, cert.pem())?;
    std::fs::write(&key, signing_key.serialize_pem())?;
    Ok(Pki {
        _directory: directory,
        certificate,
        key,
    })
}

async fn start_relay(
    pki: &Pki,
    allowed_ports: &[u16],
) -> anyhow::Result<(u16, JoinHandle<std::io::Result<()>>)> {
    let policy = Policy::new(
        allowed_ports.iter().copied().collect::<HashSet<_>>(),
        true,
        Duration::from_secs(2),
    )?;
    let config = Arc::new(RelayConfig::new(
        &pki.certificate,
        &pki.key,
        Token::parse(TOKEN)?,
        policy,
    )?);
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    Ok((port, tokio::spawn(relay::serve(listener, config))))
}

/// Stops a relay and waits until its listener is closed.
async fn stop<T>(task: JoinHandle<T>) {
    task.abort();
    let _ = task.await;
}

async fn start_echo() -> anyhow::Result<(u16, JoinHandle<()>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let (mut reader, mut writer) = stream.into_split();
                let _ = tokio::io::copy(&mut reader, &mut writer).await;
            });
        }
    });
    Ok((port, task))
}

/// A TCP forwarder that counts the connections it accepts.
async fn counting_proxy(backend: u16) -> anyhow::Result<(u16, Arc<AtomicUsize>, JoinHandle<()>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let count = Arc::new(AtomicUsize::new(0));
    let counter = count.clone();
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut inbound, _)) = listener.accept().await else {
                break;
            };
            counter.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                if let Ok(mut outbound) = TcpStream::connect(("127.0.0.1", backend)).await {
                    let _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
                }
            });
        }
    });
    Ok((port, count, task))
}

fn carrier(relay_port: u16, ca: &Path) -> anyhow::Result<Carrier> {
    Ok(HttpConnectTransport::new(
        &format!("https://127.0.0.1:{relay_port}"),
        Token::parse(TOKEN)?,
        Some(ca),
        false,
        Duration::from_secs(2),
    )?
    .into())
}

async fn start_socks<T: StreamOpener>(opener: Arc<T>) -> anyhow::Result<(u16, JoinHandle<()>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let task = tokio::spawn(async move {
        let _ = socks5::serve(listener, opener).await;
    });
    Ok((port, task))
}

/// Sends a SOCKS5 CONNECT for `127.0.0.1:target_port` and returns the reply code.
async fn socks_connect(socks_port: u16, target_port: u16) -> anyhow::Result<(TcpStream, u8)> {
    let mut client = TcpStream::connect(("127.0.0.1", socks_port)).await?;
    client.write_all(&[0x05, 0x01, 0x00]).await?;
    let mut greeting = [0_u8; 2];
    timeout(STEP, client.read_exact(&mut greeting)).await??;
    assert_eq!(greeting, [0x05, 0x00]);
    let [high, low] = target_port.to_be_bytes();
    client
        .write_all(&[0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, high, low])
        .await?;
    let mut response = [0_u8; 10];
    timeout(STEP, client.read_exact(&mut response)).await??;
    assert_eq!(response[0], 0x05);
    Ok((client, response[1]))
}

async fn assert_echo(client: &mut TcpStream, message: &[u8]) -> anyhow::Result<()> {
    client.write_all(message).await?;
    let mut echoed = vec![0_u8; message.len()];
    timeout(STEP, client.read_exact(&mut echoed)).await??;
    assert_eq!(echoed, message);
    Ok(())
}

fn group(members: Vec<(&str, Carrier)>) -> anyhow::Result<Arc<RelayGroup>> {
    Ok(Arc::new(RelayGroup::new(
        "default",
        members
            .into_iter()
            .map(|(name, carrier)| (name.to_owned(), carrier))
            .collect(),
        SelectorPolicy::default(),
        GroupFailurePolicy::Reject,
    )?))
}

#[tokio::test]
async fn socks5_round_trips_over_tls_connect() -> anyhow::Result<()> {
    let pki = self_signed_pki()?;
    let (echo_port, echo_task) = start_echo().await?;
    let (relay_port, relay_task) = start_relay(&pki, &[echo_port]).await?;

    let relay_url = format!("https://127.0.0.1:{relay_port}");
    let transport = Arc::new(HttpConnectTransport::new(
        &relay_url,
        Token::parse(TOKEN)?,
        Some(&pki.certificate),
        false,
        Duration::from_secs(2),
    )?);
    let (socks_port, socks_task) = start_socks(transport).await?;

    let bad_transport = HttpConnectTransport::new(
        &relay_url,
        Token::parse("a-different-token-with-enough-bytes")?,
        Some(&pki.certificate),
        false,
        Duration::from_secs(2),
    )?;
    let error = match bad_transport
        .open_tcp(
            Target::new("127.0.0.1", echo_port)?,
            &OpenContext::with_timeout(Duration::from_secs(2)),
        )
        .await
    {
        Ok(_) => panic!("relay accepted an invalid token"),
        Err(error) => error,
    };
    assert_eq!(error, TransportError::AuthenticationRejected);
    assert!(error.to_string().contains("HTTP 401"));

    let (mut client, reply) = socks_connect(socks_port, echo_port).await?;
    assert_eq!(reply, 0x00);
    assert_echo(&mut client, b"hello through qiankui").await?;

    let final_message = b"half-close round trip";
    client.write_all(final_message).await?;
    client.shutdown().await?;
    let mut echoed = vec![0_u8; final_message.len()];
    client.read_exact(&mut echoed).await?;
    assert_eq!(echoed, final_message);

    let mut domain_client = TcpStream::connect(("127.0.0.1", socks_port)).await?;
    let mut greeting = [0_u8; 2];
    domain_client.write_all(&[0x05, 0x01, 0x00]).await?;
    domain_client.read_exact(&mut greeting).await?;
    assert_eq!(greeting, [0x05, 0x00]);

    let domain = b"localhost";
    let mut domain_request = vec![0x05, 0x01, 0x00, 0x03, domain.len() as u8];
    domain_request.extend_from_slice(domain);
    domain_request.extend_from_slice(&echo_port.to_be_bytes());
    domain_client.write_all(&domain_request).await?;
    let mut response = [0_u8; 10];
    domain_client.read_exact(&mut response).await?;
    assert_eq!(response[1], 0x00);
    assert_echo(
        &mut domain_client,
        "relay-side DNS payload: 潜逵".as_bytes(),
    )
    .await?;

    socks_task.abort();
    relay_task.abort();
    echo_task.abort();
    Ok(())
}

#[tokio::test]
async fn group_fails_over_from_primary_to_backup() -> anyhow::Result<()> {
    let pki = self_signed_pki()?;
    let (echo_port, echo_task) = start_echo().await?;
    let (primary_port, primary_task) = start_relay(&pki, &[echo_port]).await?;
    let (backup_relay_port, backup_task) = start_relay(&pki, &[echo_port]).await?;
    let (backup_port, backup_count, backup_proxy) = counting_proxy(backup_relay_port).await?;

    let group = group(vec![
        ("primary", carrier(primary_port, &pki.certificate)?),
        ("backup", carrier(backup_port, &pki.certificate)?),
    ])?;
    let (socks_port, socks_task) = start_socks(group.clone()).await?;

    let (mut client, reply) = socks_connect(socks_port, echo_port).await?;
    assert_eq!(reply, 0x00);
    assert_echo(&mut client, b"via primary").await?;
    assert_eq!(backup_count.load(Ordering::SeqCst), 0);

    stop(primary_task).await;
    for round in 0..4 {
        let (mut client, reply) = socks_connect(socks_port, echo_port).await?;
        assert_eq!(reply, 0x00, "round {round}");
        assert_echo(&mut client, format!("via backup {round}").as_bytes()).await?;
    }
    assert_eq!(backup_count.load(Ordering::SeqCst), 4);
    assert_eq!(group.health("primary"), Some(HealthState::Open));
    assert_eq!(group.health("backup"), Some(HealthState::Healthy));

    socks_task.abort();
    backup_proxy.abort();
    backup_task.abort();
    echo_task.abort();
    Ok(())
}

#[tokio::test]
async fn fixed_country_groups_never_cross_over() -> anyhow::Result<()> {
    let pki = self_signed_pki()?;
    let (echo_port, echo_task) = start_echo().await?;
    let (jp_relay_port, jp_task) = start_relay(&pki, &[echo_port]).await?;
    let (jp_port, jp_count, jp_proxy) = counting_proxy(jp_relay_port).await?;
    let (us_port, us_task) = start_relay(&pki, &[echo_port]).await?;

    let ca = pki.certificate.display();
    let config = ResolvedConfig::from_toml_str(
        &format!(
            r#"
schema_version = 1

[[relays]]
name = "tokyo"
region = "jp"
endpoint = "https://127.0.0.1:{jp_port}"
ca = "{ca}"
ca_mode = "custom_only"
token = "{TOKEN}"

[[relays]]
name = "virginia"
region = "us"
endpoint = "https://127.0.0.1:{us_port}"
ca = "{ca}"
token = "{TOKEN}"

[[groups]]
name = "jp"
members = ["tokyo"]

[[groups]]
name = "us"
members = ["virginia"]

[[inbounds]]
name = "jp"
listen = "127.0.0.1:0"
group = "jp"

[[inbounds]]
name = "us"
listen = "127.0.0.1:0"
group = "us"
"#
        ),
        None,
        &Overrides::default(),
    )?;
    let groups = config.build_groups(&SelectorPolicy::default())?;
    let (jp_socks, jp_socks_task) = start_socks(groups["jp"].clone()).await?;
    let (us_socks, us_socks_task) = start_socks(groups["us"].clone()).await?;

    for socks in [jp_socks, us_socks] {
        let (mut client, reply) = socks_connect(socks, echo_port).await?;
        assert_eq!(reply, 0x00);
        assert_echo(&mut client, b"both groups healthy").await?;
    }
    assert_eq!(jp_count.load(Ordering::SeqCst), 1);

    stop(us_task).await;
    for _ in 0..5 {
        let (_, reply) = socks_connect(us_socks, echo_port).await?;
        assert_eq!(reply, 0x01, "us traffic must fail rather than leave via jp");
    }
    assert_eq!(jp_count.load(Ordering::SeqCst), 1);
    assert_eq!(groups["us"].health("virginia"), Some(HealthState::Open));
    assert_eq!(groups["jp"].health("tokyo"), Some(HealthState::Healthy));

    let (mut client, reply) = socks_connect(jp_socks, echo_port).await?;
    assert_eq!(reply, 0x00);
    assert_echo(&mut client, b"jp still works").await?;
    assert_eq!(jp_count.load(Ordering::SeqCst), 2);

    jp_socks_task.abort();
    us_socks_task.abort();
    jp_proxy.abort();
    jp_task.abort();
    echo_task.abort();
    Ok(())
}

#[tokio::test]
async fn policy_denial_maps_to_socks_0x02_without_tripping_health() -> anyhow::Result<()> {
    let pki = self_signed_pki()?;
    let (echo_port, echo_task) = start_echo().await?;
    let (denied_port, denied_task) = start_echo().await?;
    let (primary_relay_port, primary_task) = start_relay(&pki, &[echo_port]).await?;
    let (primary_port, primary_count, primary_proxy) = counting_proxy(primary_relay_port).await?;
    let (backup_relay_port, backup_task) = start_relay(&pki, &[echo_port]).await?;
    let (backup_port, backup_count, backup_proxy) = counting_proxy(backup_relay_port).await?;

    let group = group(vec![
        ("primary", carrier(primary_port, &pki.certificate)?),
        ("backup", carrier(backup_port, &pki.certificate)?),
    ])?;
    let (socks_port, socks_task) = start_socks(group.clone()).await?;

    for _ in 0..5 {
        let (_, reply) = socks_connect(socks_port, denied_port).await?;
        assert_eq!(reply, 0x02);
    }
    assert_eq!(primary_count.load(Ordering::SeqCst), 5);
    assert_eq!(backup_count.load(Ordering::SeqCst), 0);
    assert_eq!(group.health("primary"), Some(HealthState::Healthy));

    let (mut client, reply) = socks_connect(socks_port, echo_port).await?;
    assert_eq!(reply, 0x00);
    assert_echo(&mut client, b"primary is still healthy").await?;
    assert_eq!(primary_count.load(Ordering::SeqCst), 6);
    assert_eq!(backup_count.load(Ordering::SeqCst), 0);

    socks_task.abort();
    for task in [primary_proxy, backup_proxy, echo_task, denied_task] {
        task.abort();
    }
    primary_task.abort();
    backup_task.abort();
    Ok(())
}

struct PrivateCa {
    _directory: tempfile::TempDir,
    ca: PathBuf,
    other_ca: PathBuf,
    certificate: PathBuf,
    key: PathBuf,
}

fn ca_params() -> anyhow::Result<CertificateParams> {
    let mut params = CertificateParams::new(Vec::<String>::new())?;
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    Ok(params)
}

fn private_ca() -> anyhow::Result<PrivateCa> {
    let directory = tempfile::tempdir()?;
    let issuer = CertifiedIssuer::self_signed(ca_params()?, KeyPair::generate()?)?;
    let other = CertifiedIssuer::self_signed(ca_params()?, KeyPair::generate()?)?;

    let leaf_key = KeyPair::generate()?;
    let leaf = CertificateParams::new(vec!["localhost".to_owned(), "127.0.0.1".to_owned()])?
        .signed_by(&leaf_key, &issuer)?;

    let path = |name: &str| directory.path().join(name);
    std::fs::write(path("ca.pem"), issuer.pem())?;
    std::fs::write(path("other-ca.pem"), other.pem())?;
    std::fs::write(path("relay.pem"), leaf.pem())?;
    std::fs::write(path("relay-key.pem"), leaf_key.serialize_pem())?;
    Ok(PrivateCa {
        ca: path("ca.pem"),
        other_ca: path("other-ca.pem"),
        certificate: path("relay.pem"),
        key: path("relay-key.pem"),
        _directory: directory,
    })
}

#[tokio::test]
async fn custom_only_ca_mode_pins_the_private_ca() -> anyhow::Result<()> {
    let pki = private_ca()?;
    let (echo_port, echo_task) = start_echo().await?;
    let relay_pki = Pki {
        _directory: tempfile::tempdir()?,
        certificate: pki.certificate.clone(),
        key: pki.key.clone(),
    };
    let (relay_port, relay_task) = start_relay(&relay_pki, &[echo_port]).await?;

    let open = |ca_path: Option<PathBuf>, ca_mode: CaMode| async move {
        let transport = HttpConnectTransport::from_options(HttpConnectOptions {
            ca_path,
            ca_mode: Some(ca_mode),
            connect_timeout: Duration::from_secs(2),
            ..HttpConnectOptions::new(
                format!("https://127.0.0.1:{relay_port}"),
                Token::parse(TOKEN)?,
            )
        })?;
        Ok::<_, anyhow::Error>(
            transport
                .open_tcp(
                    Target::new("127.0.0.1", echo_port)?,
                    &OpenContext::with_timeout(Duration::from_secs(2)),
                )
                .await,
        )
    };

    let mut stream = match open(Some(pki.ca.clone()), CaMode::CustomOnly).await? {
        Ok(stream) => stream,
        Err(error) => panic!("pinned CA must be accepted: {error}"),
    };
    stream.write_all(b"pinned").await?;
    let mut echoed = [0_u8; 6];
    timeout(STEP, stream.read_exact(&mut echoed)).await??;
    assert_eq!(&echoed, b"pinned");

    for (ca_path, mode) in [
        (Some(pki.other_ca.clone()), CaMode::CustomOnly),
        (Some(pki.other_ca.clone()), CaMode::SystemAndCustom),
        (None, CaMode::System),
    ] {
        match open(ca_path, mode).await? {
            Ok(_) => panic!("{mode:?} must reject a certificate from an untrusted CA"),
            Err(error) => assert!(
                matches!(error, TransportError::TlsIdentityFailed(_)),
                "{mode:?}: {error:?}"
            ),
        }
    }

    relay_task.abort();
    echo_task.abort();
    Ok(())
}

#[tokio::test]
async fn slow_or_blackholed_target_does_not_trip_healthy_relay() -> anyhow::Result<()> {
    let pki = private_ca()?;
    let (echo_port, echo_task) = start_echo().await?;
    let token = Token::parse(TOKEN)?;

    // Start a real relay whose outbound policy uses a 200ms dial timeout while the
    // client's relay connect_timeout is only 100ms — previously the client's 100ms
    // deadline fired before the relay's 504 and misclassified a slow destination as a
    // relay failure.
    let mut allowed = HashSet::new();
    allowed.insert(echo_port);
    allowed.insert(65_001);
    let policy = Policy::new(allowed, true, Duration::from_millis(200))?;
    let relay_config = Arc::new(RelayConfig::new(
        &pki.certificate,
        &pki.key,
        token.clone(),
        policy,
    )?);
    let relay_listener = TcpListener::bind("127.0.0.1:0").await?;
    let relay_port = relay_listener.local_addr()?.port();
    let relay_task = tokio::spawn(relay::serve(relay_listener, relay_config));

    let primary = Carrier::H1Connect(HttpConnectTransport::from_options(HttpConnectOptions {
        ca_path: Some(pki.ca.clone()),
        ca_mode: Some(CaMode::CustomOnly),
        connect_timeout: Duration::from_millis(100),
        ..HttpConnectOptions::new(format!("https://127.0.0.1:{relay_port}"), token.clone())
    })?);
    let backup = Carrier::H1Connect(HttpConnectTransport::from_options(HttpConnectOptions {
        ca_path: Some(pki.ca.clone()),
        ca_mode: Some(CaMode::CustomOnly),
        connect_timeout: Duration::from_millis(100),
        ..HttpConnectOptions::new("https://127.0.0.1:1".to_owned(), token)
    })?);
    let group = RelayGroup::new(
        "default",
        vec![("primary".into(), primary), ("backup".into(), backup)],
        SelectorPolicy::default(),
        GroupFailurePolicy::Reject,
    )?;

    // Trigger target-side response timeout (client ctx.deadline = 150ms < relay 200ms)
    // across 4 attempts; primary must remain Healthy.
    for _ in 0..4 {
        let err = group
            .open_tcp(
                Target::new("192.0.2.1", 65_001)?,
                &OpenContext::with_timeout(Duration::from_millis(150)),
            )
            .await
            .err()
            .expect("blackholed target must fail");
        assert!(
            !err.counts_against_relay(),
            "unexpected relay fault: {err:?}"
        );
        assert_eq!(group.health("primary"), Some(HealthState::Healthy));
    }

    // Primary must still serve a normal destination without tripping to backup.
    let mut stream = group
        .open_tcp(
            Target::new("127.0.0.1", echo_port)?,
            &OpenContext::with_timeout(Duration::from_secs(2)),
        )
        .await?;
    stream.write_all(b"still-healthy").await?;
    let mut echoed = [0_u8; 13];
    timeout(STEP, stream.read_exact(&mut echoed)).await??;
    assert_eq!(&echoed, b"still-healthy");
    assert_eq!(group.health("primary"), Some(HealthState::Healthy));

    relay_task.abort();
    echo_task.abort();
    Ok(())
}

// ===== h2-stream (v2) =====

fn test_policy(allowed_ports: &[u16]) -> anyhow::Result<Policy> {
    Ok(Policy::new(
        allowed_ports.iter().copied().collect::<HashSet<_>>(),
        true,
        Duration::from_secs(2),
    )?)
}

fn tls_relay_config(pki: &Pki, allowed_ports: &[u16]) -> anyhow::Result<RelayConfig> {
    RelayConfig::new(
        &pki.certificate,
        &pki.key,
        Token::parse(TOKEN)?,
        test_policy(allowed_ports)?,
    )
}

async fn serve_config(
    config: RelayConfig,
) -> anyhow::Result<(u16, JoinHandle<std::io::Result<()>>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    Ok((port, tokio::spawn(relay::serve(listener, Arc::new(config)))))
}

fn h2_options(relay_port: u16, ca: &Path) -> anyhow::Result<H2StreamOptions> {
    Ok(H2StreamOptions {
        ca_path: Some(ca.to_path_buf()),
        connect_timeout: Duration::from_secs(2),
        ..H2StreamOptions::new(
            format!("https://127.0.0.1:{relay_port}"),
            Token::parse(TOKEN)?,
        )
    })
}

fn h2_transport(
    relay_port: u16,
    ca: &Path,
    max_connections: usize,
) -> anyhow::Result<H2StreamTransport> {
    Ok(H2StreamTransport::from_options(H2StreamOptions {
        max_connections,
        ..h2_options(relay_port, ca)?
    })?)
}

fn ctx() -> OpenContext {
    OpenContext::with_timeout(STEP)
}

/// Writes `payload`, half-closes, and checks that exactly `payload` comes back.
async fn echo_round_trip<S>(stream: S, payload: &[u8]) -> anyhow::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (mut reader, mut writer) = tokio::io::split(stream);
    let write = async {
        writer.write_all(payload).await?;
        writer.shutdown().await
    };
    let read = async {
        let mut echoed = Vec::new();
        reader.read_to_end(&mut echoed).await.map(|_| echoed)
    };
    let (written, echoed) = timeout(STEP, async { tokio::join!(write, read) }).await?;
    written?;
    let echoed = echoed?;
    assert_eq!(echoed.len(), payload.len());
    assert!(echoed == payload, "echoed payload differs");
    Ok(())
}

fn pattern(seed: usize, len: usize) -> Vec<u8> {
    (0..len)
        .map(|index| (index.wrapping_mul(31) ^ seed.wrapping_mul(131)) as u8)
        .collect()
}

/// A TCP server that writes data as fast as the peer accepts it.
async fn start_flood() -> anyhow::Result<(u16, JoinHandle<()>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let chunk = vec![0x5a_u8; 64 * 1024];
                while stream.write_all(&chunk).await.is_ok() {}
            });
        }
    });
    Ok((port, task))
}

fn client_tls(ca: &Path, alpn: &[&[u8]]) -> anyhow::Result<tokio_rustls::TlsConnector> {
    use tokio_rustls::rustls::{
        self, ClientConfig, RootCertStore,
        pki_types::{CertificateDer, pem::PemObject},
    };
    let mut roots = RootCertStore::empty();
    for certificate in CertificateDer::pem_file_iter(ca)? {
        roots.add(certificate?)?;
    }
    let mut config =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|protocol| protocol.to_vec()).collect();
    Ok(tokio_rustls::TlsConnector::from(Arc::new(config)))
}

/// A bare HTTP/2 client over TLS (ALPN `h2`), as a browser or scanner would use.
async fn raw_h2_tls(port: u16, ca: &Path) -> anyhow::Result<h2::client::SendRequest<Bytes>> {
    let tcp = TcpStream::connect(("127.0.0.1", port)).await?;
    let tls = client_tls(ca, &[b"h2"])?
        .connect("127.0.0.1".try_into()?, tcp)
        .await?;
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
    let (sender, connection) = h2::client::handshake(tls).await?;
    tokio::spawn(async move {
        let _ = connection.await;
    });
    Ok(sender)
}

/// A bare HTTP/2 prior-knowledge client over plaintext TCP, as Caddy's `h2c` upstream.
async fn raw_h2c(port: u16) -> anyhow::Result<h2::client::SendRequest<Bytes>> {
    let tcp = TcpStream::connect(("127.0.0.1", port)).await?;
    let (sender, connection) = h2::client::handshake(tcp).await?;
    tokio::spawn(async move {
        let _ = connection.await;
    });
    Ok(sender)
}

/// Sends one request whose body is `body`, and starts reading the response.
async fn raw_request(
    sender: &h2::client::SendRequest<Bytes>,
    method: Method,
    uri: &str,
    authorization: Option<&str>,
    body: Bytes,
    end_of_request: bool,
) -> anyhow::Result<(Response<h2::RecvStream>, h2::SendStream<Bytes>)> {
    let mut sender = sender.clone().ready().await?;
    let mut request = Request::builder().method(method).uri(uri);
    if let Some(value) = authorization {
        request = request.header("authorization", value);
    }
    let (response, mut stream) = sender.send_request(request.body(())?, false)?;
    stream.send_data(body, end_of_request)?;
    let response = timeout(STEP, response).await??;
    Ok((response, stream))
}

async fn read_body(body: &mut h2::RecvStream) -> anyhow::Result<Vec<u8>> {
    let mut data = Vec::new();
    while let Some(chunk) = timeout(STEP, body.data()).await? {
        let chunk = chunk?;
        let _ = body.flow_control().release_capacity(chunk.len());
        data.extend_from_slice(&chunk);
    }
    Ok(data)
}

fn bearer() -> String {
    format!("Bearer {TOKEN}")
}

#[tokio::test]
async fn h2_multiplexes_32_concurrent_socks_streams_over_one_session() -> anyhow::Result<()> {
    const STREAMS: usize = 32;
    let pki = self_signed_pki()?;
    let (echo_port, echo_task) = start_echo().await?;
    let (relay_port, relay_task) = serve_config(tls_relay_config(&pki, &[echo_port])?).await?;
    let (proxy_port, connections, proxy_task) = counting_proxy(relay_port).await?;
    let transport = Arc::new(h2_transport(proxy_port, &pki.certificate, 1)?);
    let (socks_port, socks_task) = start_socks(transport.clone()).await?;

    let opened = Arc::new(Barrier::new(STREAMS + 1));
    let go = Arc::new(Barrier::new(STREAMS + 1));
    let mut clients = Vec::new();
    for index in 0..STREAMS {
        let (opened, go) = (opened.clone(), go.clone());
        clients.push(tokio::spawn(async move {
            let (client, reply) = socks_connect(socks_port, echo_port).await?;
            assert_eq!(reply, 0x00, "stream {index}");
            opened.wait().await;
            go.wait().await;
            echo_round_trip(client, &pattern(index, 96 * 1024 + index)).await
        }));
    }
    timeout(STEP, opened.wait()).await?;
    let sessions = transport.sessions().await;
    assert_eq!(sessions.len(), 1, "{sessions:?}");
    assert_eq!(sessions[0].active_streams, STREAMS);
    assert_eq!(sessions[0].epoch, 1);
    go.wait().await;
    for client in clients {
        client.await??;
    }

    assert_eq!(connections.load(Ordering::SeqCst), 1);
    let sessions = transport.sessions().await;
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0].epoch, 1);
    let deadline = Instant::now() + STEP;
    while transport.sessions().await[0].active_streams != 0 {
        assert!(Instant::now() < deadline, "stream slots were not released");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    for task in [socks_task, proxy_task, echo_task] {
        task.abort();
    }
    stop(relay_task).await;
    Ok(())
}

#[tokio::test]
async fn h2_spills_to_a_second_session_when_the_first_is_full() -> anyhow::Result<()> {
    let pki = self_signed_pki()?;
    let (echo_port, echo_task) = start_echo().await?;
    let (relay_port, relay_task) = serve_config(tls_relay_config(&pki, &[echo_port])?).await?;
    let transport = H2StreamTransport::from_options(H2StreamOptions {
        max_connections: 2,
        max_concurrent_streams: 2,
        ..h2_options(relay_port, &pki.certificate)?
    })?;
    let target = Target::new("127.0.0.1", echo_port)?;
    let mut streams = Vec::new();
    for _ in 0..4 {
        streams.push(transport.open_tcp(target.clone(), &ctx()).await?);
    }
    let sessions = transport.sessions().await;
    assert_eq!(
        sessions
            .iter()
            .map(|s| s.active_streams)
            .collect::<Vec<_>>(),
        [2, 2]
    );
    assert_eq!(sessions.iter().map(|s| s.epoch).collect::<Vec<_>>(), [1, 2]);

    // The pool is full: a fifth open waits for a slot and fails at the deadline.
    let error = match transport
        .open_tcp(
            target.clone(),
            &OpenContext::with_timeout(Duration::from_millis(200)),
        )
        .await
    {
        Ok(_) => panic!("pool must be full"),
        Err(error) => error,
    };
    assert_eq!(error, TransportError::LocalOverloaded("h2 stream"));

    // Releasing one stream lets a waiting open proceed on the existing sessions.
    let waiter = {
        let transport = transport.clone();
        let target = target.clone();
        tokio::spawn(async move { transport.open_tcp(target, &ctx()).await })
    };
    tokio::time::sleep(Duration::from_millis(100)).await;
    drop(streams.pop());
    let stream = timeout(STEP, waiter).await???;
    echo_round_trip(stream, b"after waiting for a slot").await?;
    for stream in streams {
        echo_round_trip(stream, b"spilled").await?;
    }
    assert_eq!(transport.sessions().await.len(), 2);

    echo_task.abort();
    stop(relay_task).await;
    Ok(())
}

/// A full pool is a local condition: streams overflow to the backup while the primary
/// stays healthy and preferred.
#[tokio::test]
async fn full_h2_pools_overflow_to_the_backup_relay() -> anyhow::Result<()> {
    let pki = self_signed_pki()?;
    let (echo_port, echo_task) = start_echo().await?;
    let (dns_upstream, _, dns_task) = start_mock_dns().await?;
    let small_pool = |port| -> anyhow::Result<H2StreamTransport> {
        Ok(H2StreamTransport::from_options(H2StreamOptions {
            max_connections: 1,
            max_concurrent_streams: 2,
            ..h2_options(port, &pki.certificate)?
        })?)
    };
    let relay_config =
        || anyhow::Ok(tls_relay_config(&pki, &[echo_port])?.with_dns_upstream(dns_upstream));
    let (primary_port, primary_task) = serve_config(relay_config()?).await?;
    let (backup_port, backup_task) = serve_config(relay_config()?).await?;
    let (primary, backup) = (small_pool(primary_port)?, small_pool(backup_port)?);
    let relays = group(vec![
        ("primary", Carrier::H2Stream(primary.clone())),
        ("backup", Carrier::H2Stream(backup.clone())),
    ])?;
    let active = async || {
        let mut counts = Vec::new();
        for transport in [&primary, &backup] {
            let sessions = transport.sessions().await;
            counts.push(sessions.iter().map(|s| s.active_streams).sum::<usize>());
        }
        counts
    };

    let target = Target::new("127.0.0.1", echo_port)?;
    let mut streams = Vec::new();
    for _ in 0..2 {
        streams.push(relays.open_tcp(target.clone(), &ctx()).await?);
    }
    assert_eq!(active().await, [2, 0]);

    // The next streams move on long before the open deadline.
    let started = Instant::now();
    streams.push(relays.open_tcp(target.clone(), &ctx()).await?);
    let dns = relays.open_dns(&ctx()).await?;
    assert!(started.elapsed() < Duration::from_secs(2));
    assert_eq!(active().await, [2, 2]);
    drop(dns);
    timeout(STEP, async {
        while active().await != [2, 1] {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await?;
    streams.push(relays.open_tcp(target.clone(), &ctx()).await?);

    // With both pools full, the caller learns that the limit is local.
    let hurried = OpenContext::with_timeout(Duration::from_millis(500));
    let error = relays.open_tcp(target.clone(), &hurried).await.err();
    assert_eq!(error, Some(TransportError::LocalOverloaded("h2 stream")));
    let hurried = OpenContext::with_timeout(Duration::from_millis(500));
    let error = relays.open_dns(&hurried).await.err();
    assert_eq!(error, Some(TransportError::LocalOverloaded("h2 stream")));
    for member in ["primary", "backup"] {
        assert_eq!(relays.health(member), Some(HealthState::Healthy));
    }

    // An open that waits gets the next free slot of the primary.
    let waiter = {
        let (relays, target) = (relays.clone(), target.clone());
        tokio::spawn(async move { relays.open_tcp(target, &ctx()).await })
    };
    tokio::time::sleep(Duration::from_millis(400)).await;
    drop(streams.remove(0));
    streams.push(timeout(STEP, waiter).await???);
    assert_eq!(active().await, [2, 2]);
    for stream in streams {
        echo_round_trip(stream, b"overflow").await?;
    }

    echo_task.abort();
    dns_task.abort();
    stop(primary_task).await;
    stop(backup_task).await;
    Ok(())
}

#[tokio::test]
async fn h2_only_relays_answer_nothing_but_h2() -> anyhow::Result<()> {
    let pki = self_signed_pki()?;
    let (echo_port, echo_task) = start_echo().await?;
    let (relay_port, relay_task) =
        serve_config(tls_relay_config(&pki, &[echo_port])?.with_h2_only(true)?).await?;
    let target = Target::new("127.0.0.1", echo_port)?;

    let stream = h2_transport(relay_port, &pki.certificate, 1)?
        .open_tcp(target.clone(), &ctx())
        .await?;
    echo_round_trip(stream, b"over h2").await?;
    let legacy = carrier(relay_port, &pki.certificate)?;
    assert!(legacy.open_tcp(target, &ctx()).await.is_err());

    // Offering only HTTP/1.1 fails the handshake, and offering nothing gets no answer.
    for alpn in [&[&b"http/1.1"[..]][..], &[]] {
        let tcp = TcpStream::connect(("127.0.0.1", relay_port)).await?;
        let name = "localhost".try_into()?;
        let mut answer = Vec::new();
        if let Ok(mut tls) = client_tls(&pki.certificate, alpn)?.connect(name, tcp).await {
            let request = b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com\r\n\r\n";
            let _ = tls.write_all(request).await;
            let _ = timeout(STEP, tls.read_to_end(&mut answer)).await?;
        }
        assert!(answer.is_empty(), "{:?}", String::from_utf8_lossy(&answer));
    }

    echo_task.abort();
    stop(relay_task).await;
    Ok(())
}

fn dns_query(id: u16) -> Vec<u8> {
    let mut query = Vec::new();
    query.extend_from_slice(&id.to_be_bytes());
    query.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    query.extend_from_slice(b"\x07example\x03com\x00\x00\x01\x00\x01");
    query
}

fn mock_answer(query: &[u8]) -> Vec<u8> {
    let mut response = query.to_vec();
    response[2] |= 0x80;
    response[3] = 0x80;
    response[7] = 1;
    response.extend_from_slice(b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\xc0\x00\x02\x07");
    response
}

/// ID that makes the mock resolver answer over UDP with only a truncated header.
const TRUNCATED_ID: u16 = 0xeeee;

/// A resolver on UDP and TCP at the same address, counting TCP fallbacks.
async fn start_mock_dns() -> anyhow::Result<(SocketAddr, Arc<AtomicUsize>, JoinHandle<()>)> {
    // The TCP port must equal the UDP one; retry if a concurrent test holds it.
    let mut attempt = 0;
    let (udp, address, tcp) = loop {
        let udp = UdpSocket::bind("127.0.0.1:0").await?;
        let address = udp.local_addr()?;
        match TcpListener::bind(address).await {
            Ok(tcp) => break (udp, address, tcp),
            Err(error) if error.kind() == std::io::ErrorKind::AddrInUse && attempt < 20 => {
                attempt += 1;
            }
            Err(error) => return Err(error.into()),
        }
    };
    let tcp_queries = Arc::new(AtomicUsize::new(0));
    let counter = tcp_queries.clone();
    let task = tokio::spawn(async move {
        let mut buffer = vec![0_u8; 4096];
        loop {
            tokio::select! {
                received = udp.recv_from(&mut buffer) => {
                    let Ok((length, peer)) = received else { break };
                    let query = &buffer[..length];
                    let response = if query[..2] == TRUNCATED_ID.to_be_bytes() {
                        let mut header = query[..12].to_vec();
                        header[2] |= 0x82;
                        header
                    } else {
                        mock_answer(query)
                    };
                    let _ = udp.send_to(&response, peer).await;
                }
                accepted = tcp.accept() => {
                    let Ok((mut stream, _)) = accepted else { break };
                    counter.fetch_add(1, Ordering::SeqCst);
                    tokio::spawn(async move {
                        let Ok(length) = stream.read_u16().await else { return };
                        let mut query = vec![0_u8; usize::from(length)];
                        if stream.read_exact(&mut query).await.is_err() {
                            return;
                        }
                        let response = mock_answer(&query);
                        let mut framed = (response.len() as u16).to_be_bytes().to_vec();
                        framed.extend_from_slice(&response);
                        let _ = stream.write_all(&framed).await;
                    });
                }
            }
        }
    });
    Ok((address, tcp_queries, task))
}

#[tokio::test]
async fn h2_dns_stream_forwards_queries_to_the_trusted_upstream() -> anyhow::Result<()> {
    let pki = self_signed_pki()?;
    let (upstream, tcp_queries, dns_task) = start_mock_dns().await?;
    let (relay_port, relay_task) =
        serve_config(tls_relay_config(&pki, &[443])?.with_dns_upstream(upstream)).await?;
    let transport = h2_transport(relay_port, &pki.certificate, 1)?;

    let mut stream = transport.open_dns(&ctx()).await?;
    // Pipeline several queries, including one that needs the TCP fallback.
    let ids = [0x1234_u16, 0x0001, TRUNCATED_ID, 0xbeef];
    for id in ids {
        write_dns_frame(&mut stream, &dns_query(id)).await?;
    }
    let mut responses = HashMap::new();
    for _ in ids {
        let response = timeout(STEP, read_dns_frame(&mut stream))
            .await??
            .expect("a response per query");
        responses.insert(u16::from_be_bytes([response[0], response[1]]), response);
    }
    for id in ids {
        assert_eq!(responses[&id], mock_answer(&dns_query(id)), "id {id:#06x}");
    }
    assert_eq!(tcp_queries.load(Ordering::SeqCst), 1);

    // Half-closing ends the stream once every response is written.
    stream.shutdown().await?;
    assert!(timeout(STEP, read_dns_frame(&mut stream)).await??.is_none());
    drop(stream);

    // An unreachable upstream yields SERVFAIL with the query's ID.
    let closed = UdpSocket::bind("127.0.0.1:0").await?.local_addr()?;
    let (failing_port, failing_task) =
        serve_config(tls_relay_config(&pki, &[443])?.with_dns_upstream(closed)).await?;
    let failing = h2_transport(failing_port, &pki.certificate, 1)?;
    let mut stream = failing.open_dns(&ctx()).await?;
    write_dns_frame(&mut stream, &dns_query(0x4242)).await?;
    let response = timeout(STEP, read_dns_frame(&mut stream)).await??.unwrap();
    assert_eq!(&response[..2], &[0x42, 0x42]);
    assert_eq!(response[2] & 0x80, 0x80);
    assert_eq!(response[3] & 0x0f, 2, "SERVFAIL");

    dns_task.abort();
    stop(failing_task).await;
    stop(relay_task).await;
    Ok(())
}

#[tokio::test]
async fn h2_ping_echoes_the_nonce_and_measures_rtt() -> anyhow::Result<()> {
    let pki = self_signed_pki()?;
    let (relay_port, relay_task) = serve_config(tls_relay_config(&pki, &[443])?).await?;
    let transport = h2_transport(relay_port, &pki.certificate, 2)?;
    for _ in 0..3 {
        let rtt = transport.ping(&ctx()).await?;
        assert!(rtt < STEP, "{rtt:?}");
    }
    let sessions = transport.sessions().await;
    assert_eq!(sessions.len(), 1, "pings reuse one session: {sessions:?}");
    assert_eq!(sessions[0].active_streams, 0);

    // A relay that is not running fails the probe with a relay-scoped error.
    stop(relay_task).await;
    let unreachable = h2_transport(relay_port, &pki.certificate, 1)?;
    let error = unreachable.ping(&ctx()).await.unwrap_err();
    assert!(error.counts_against_relay(), "{error:?}");
    Ok(())
}

#[tokio::test]
async fn h2_non_tunnel_requests_get_a_generic_404() -> anyhow::Result<()> {
    let pki = self_signed_pki()?;
    let (echo_port, echo_task) = start_echo().await?;
    let (relay_port, relay_task) = serve_config(tls_relay_config(&pki, &[echo_port])?).await?;
    let sender = raw_h2_tls(relay_port, &pki.certificate).await?;

    let ping = encode_preamble(&Command::Ping(*b"probe-01"), 0);
    let wrong = "Bearer a-wrong-token-with-enough-bytes";
    let base = "https://127.0.0.1";
    let cases = [
        (Method::GET, "/", None),
        (Method::GET, "/qiankui/v2", Some(bearer())),
        (Method::POST, "/wrong-path", Some(bearer())),
        (Method::POST, "/qiankui/v2?x=1", Some(bearer())),
        (Method::POST, "/qiankui/v2", None),
        (Method::POST, "/qiankui/v2", Some(wrong.to_owned())),
        (Method::HEAD, "/", None),
    ];
    let mut bodies = HashSet::new();
    for (method, path, authorization) in cases {
        let label = format!("{method} {path} auth={}", authorization.is_some());
        let head = method == Method::HEAD;
        let (mut response, _request) = raw_request(
            &sender,
            method,
            &format!("{base}{path}"),
            authorization.as_deref(),
            ping.clone(),
            true,
        )
        .await?;
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{label}");
        assert_ne!(response.status(), StatusCode::UNAUTHORIZED);
        let mut names: Vec<_> = response
            .headers()
            .keys()
            .map(|name| name.as_str())
            .collect();
        names.sort_unstable();
        assert_eq!(names, ["content-length", "content-type"], "{label}");
        assert_eq!(
            response.headers()["content-type"],
            "text/html; charset=utf-8"
        );
        let body = read_body(response.body_mut()).await?;
        if head {
            assert!(body.is_empty());
        } else {
            assert!(String::from_utf8(body.clone())?.contains("404 Not Found"));
            bodies.insert(body);
        }
    }
    assert_eq!(bodies.len(), 1, "every fallback response must be identical");

    // Real clients see the fallback as an unexpected response, never as 401.
    for options in [
        H2StreamOptions {
            token: Token::parse(wrong.trim_start_matches("Bearer "))?,
            ..h2_options(relay_port, &pki.certificate)?
        },
        H2StreamOptions {
            path: "/not-the-tunnel".to_owned(),
            ..h2_options(relay_port, &pki.certificate)?
        },
        H2StreamOptions {
            auth_header: "x-relay-auth".to_owned(),
            ..h2_options(relay_port, &pki.certificate)?
        },
    ] {
        let transport = H2StreamTransport::from_options(options)?;
        let error = match transport
            .open_tcp(Target::new("127.0.0.1", echo_port)?, &ctx())
            .await
        {
            Ok(_) => panic!("a non-tunnel request must not open a stream"),
            Err(error) => error,
        };
        assert_eq!(error, TransportError::UnexpectedResponse { status: 404 });
        assert_eq!(transport.sessions().await[0].active_streams, 0);
    }

    echo_task.abort();
    stop(relay_task).await;
    Ok(())
}

#[tokio::test]
async fn h2_reports_in_band_status_for_denied_and_unreachable_targets() -> anyhow::Result<()> {
    let pki = self_signed_pki()?;
    let (echo_port, echo_task) = start_echo().await?;
    // Bound but never listening: connections are refused, and no concurrent test can
    // take the port over while this socket is alive.
    let reserved = tokio::net::TcpSocket::new_v4()?;
    reserved.bind("127.0.0.1:0".parse()?)?;
    let closed_port = reserved.local_addr()?.port();
    let (relay_port, relay_task) =
        serve_config(tls_relay_config(&pki, &[echo_port, closed_port])?).await?;
    let transport = h2_transport(relay_port, &pki.certificate, 1)?;

    let cases = [
        (Target::new("127.0.0.1", 9)?, TransportError::PolicyDenied),
        (
            Target::new("127.0.0.1", closed_port)?,
            TransportError::TargetConnectFailed,
        ),
        (
            Target::new("does-not-exist.invalid", echo_port)?,
            TransportError::TargetDnsFailed,
        ),
    ];
    for (target, expected) in cases {
        let error = match transport.open_tcp(target.clone(), &ctx()).await {
            Ok(_) => panic!("{target} must fail"),
            Err(error) => error,
        };
        assert_eq!(error, expected, "{target}");
        assert!(!error.counts_against_relay());
    }

    // Status 0x04: an authenticated stream with an unknown command.
    let sender = raw_h2_tls(relay_port, &pki.certificate).await?;
    let (mut response, _request) = raw_request(
        &sender,
        Method::POST,
        "https://127.0.0.1/qiankui/v2",
        Some(&bearer()),
        Bytes::from_static(&[0x02, 0x7f, 0x00, 0x00]),
        true,
    )
    .await?;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        read_body(response.body_mut()).await?,
        [StreamStatus::UnsupportedCommand.as_u8()]
    );

    // The session survived every failure.
    let stream = transport
        .open_tcp(Target::new("127.0.0.1", echo_port)?, &ctx())
        .await?;
    echo_round_trip(stream, b"still usable").await?;
    assert_eq!(transport.sessions().await[0].epoch, 1);

    echo_task.abort();
    stop(relay_task).await;
    Ok(())
}

#[tokio::test]
async fn h2c_relay_serves_prior_knowledge_clients() -> anyhow::Result<()> {
    let (echo_port, echo_task) = start_echo().await?;
    let config = RelayConfig::h2c(Token::parse(TOKEN)?, test_policy(&[echo_port])?);
    assert!(config.is_h2c());
    let (relay_port, relay_task) = serve_config(config).await?;
    let sender = raw_h2c(relay_port).await?;
    let uri = "http://127.0.0.1/qiankui/v2";

    // PING: status 0x00 followed by the nonce, then END_STREAM.
    let (mut response, _request) = raw_request(
        &sender,
        Method::POST,
        uri,
        Some(&bearer()),
        encode_preamble(&Command::Ping(*b"h2c-ping"), 7),
        true,
    )
    .await?;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers()["content-type"],
        "application/octet-stream"
    );
    assert_eq!(read_body(response.body_mut()).await?, b"\x00h2c-ping");

    // TCP: the preamble and the first payload bytes share the request body.
    let mut first =
        encode_preamble(&Command::Tcp(Target::new("127.0.0.1", echo_port)?), 0).to_vec();
    first.extend_from_slice(b"early data|");
    let (response, request) = raw_request(
        &sender,
        Method::POST,
        uri,
        Some(&bearer()),
        Bytes::from(first),
        false,
    )
    .await?;
    assert_eq!(response.status(), StatusCode::OK);
    let mut tunnel = H2TunnelStream::new(request, response.into_body());
    let mut status = [0_u8; 1];
    timeout(STEP, tunnel.read_exact(&mut status)).await??;
    assert_eq!(status, [StreamStatus::Ok.as_u8()]);
    tunnel.write_all(b"late data").await?;
    tunnel.shutdown().await?;
    let mut echoed = Vec::new();
    timeout(STEP, tunnel.read_to_end(&mut echoed)).await??;
    assert_eq!(echoed, b"early data|late data");

    // Non-tunnel requests on the h2c listener get the same generic 404.
    let (response, _request) = raw_request(
        &sender,
        Method::GET,
        "http://127.0.0.1/",
        None,
        Bytes::new(),
        true,
    )
    .await?;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);

    echo_task.abort();
    stop(relay_task).await;
    Ok(())
}

#[tokio::test]
async fn h2_reset_streams_release_windows_and_permits() -> anyhow::Result<()> {
    let pki = self_signed_pki()?;
    let (echo_port, echo_task) = start_echo().await?;
    let (flood_port, flood_task) = start_flood().await?;
    let limits = RelayLimits {
        max_active_streams: 4,
        max_authenticated_connections: 4,
        ..RelayLimits::default()
    };
    let (relay_port, relay_task) =
        serve_config(tls_relay_config(&pki, &[echo_port, flood_port])?.with_limits(limits)?)
            .await?;
    let transport = h2_transport(relay_port, &pki.certificate, 1)?;

    // Each abandoned download leaves up to a full stream window (512 KiB) unread; eight
    // of them exceed the 2 MiB connection window, so any leaked capacity would stall
    // the shared session.
    for round in 0..8 {
        let mut stream = open_retrying(&transport, Target::new("127.0.0.1", flood_port)?).await?;
        let mut received = vec![0_u8; 64 * 1024];
        timeout(STEP, stream.read_exact(&mut received))
            .await
            .map_err(|_| anyhow::anyhow!("download {round} stalled"))??;
        tokio::time::sleep(Duration::from_millis(20)).await;
        drop(stream);
    }
    // Abandoned uploads: write without reading, then drop.
    for _ in 0..4 {
        let mut stream = open_retrying(&transport, Target::new("127.0.0.1", echo_port)?).await?;
        let _ = timeout(
            Duration::from_millis(200),
            stream.write_all(&pattern(1, 1024 * 1024)),
        )
        .await;
        drop(stream);
    }
    assert_eq!(transport.sessions().await[0].active_streams, 0);

    // Relay permits come back too: four new streams fit within max_active_streams = 4.
    let mut streams = Vec::new();
    for _ in 0..4 {
        streams.push(open_retrying(&transport, Target::new("127.0.0.1", echo_port)?).await?);
    }
    for (index, stream) in streams.into_iter().enumerate() {
        echo_round_trip(stream, &pattern(index, 256 * 1024)).await?;
    }
    let sessions = transport.sessions().await;
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0].epoch, 1, "the shared session must never stall");

    echo_task.abort();
    flood_task.abort();
    stop(relay_task).await;
    Ok(())
}

/// Opens a stream, retrying while the relay is still reclaiming permits from resets.
async fn open_retrying(
    transport: &H2StreamTransport,
    target: Target,
) -> anyhow::Result<qiankui::transport::BoxedStream> {
    let deadline = Instant::now() + STEP;
    loop {
        match transport.open_tcp(target.clone(), &ctx()).await {
            Ok(stream) => return Ok(stream),
            Err(TransportError::RelayOverloaded) if Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            Err(error) => return Err(error.into()),
        }
    }
}

#[tokio::test]
async fn h1_and_h2_clients_share_one_tls_relay() -> anyhow::Result<()> {
    let pki = self_signed_pki()?;
    let (echo_port, echo_task) = start_echo().await?;
    let (relay_port, relay_task) = serve_config(tls_relay_config(&pki, &[echo_port])?).await?;
    let h1 = carrier(relay_port, &pki.certificate)?;
    let h2 = Carrier::from(h2_transport(relay_port, &pki.certificate, 1)?);
    assert!(!h1.capabilities().multiplex);
    assert!(h2.capabilities().multiplex);
    let target = Target::new("127.0.0.1", echo_port)?;

    // Hold one stream of each kind open while both carriers keep working.
    let held_h1 = h1.open_tcp(target.clone(), &ctx()).await?;
    let held_h2 = h2.open_tcp(target.clone(), &ctx()).await?;
    let mut tasks = Vec::new();
    for index in 0..8 {
        let carrier = if index % 2 == 0 {
            h1.clone()
        } else {
            h2.clone()
        };
        let target = target.clone();
        tasks.push(tokio::spawn(async move {
            let stream = carrier.open_tcp(target, &ctx()).await?;
            echo_round_trip(stream, &pattern(index, 64 * 1024)).await
        }));
    }
    for task in tasks {
        task.await??;
    }
    echo_round_trip(held_h1, b"legacy v1 CONNECT").await?;
    echo_round_trip(held_h2, b"v2 h2-stream").await?;

    // A v0.1 client offering only http/1.1 still negotiates the CONNECT handler.
    let tcp = TcpStream::connect(("127.0.0.1", relay_port)).await?;
    let tls = client_tls(&pki.certificate, &[b"http/1.1"])?
        .connect("127.0.0.1".try_into()?, tcp)
        .await?;
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"http/1.1"[..]));

    echo_task.abort();
    stop(relay_task).await;
    Ok(())
}

#[tokio::test]
async fn relay_drains_h2_streams_on_shutdown() -> anyhow::Result<()> {
    let pki = self_signed_pki()?;
    let (echo_port, echo_task) = start_echo().await?;
    let config = tls_relay_config(&pki, &[echo_port])?.with_drain_timeout(Duration::from_secs(5));
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let relay_port = listener.local_addr()?.port();
    let (stop_relay, stopped) = watch::channel(false);
    let mut relay_task = tokio::spawn(relay::serve_with_shutdown(
        listener,
        Arc::new(config),
        stopped,
    ));
    let transport = h2_transport(relay_port, &pki.certificate, 1)?;
    let target = Target::new("127.0.0.1", echo_port)?;
    let mut in_flight = transport.open_tcp(target.clone(), &ctx()).await?;

    stop_relay.send(true)?;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!relay_task.is_finished(), "in-flight streams must drain");

    // The in-flight stream keeps working; new streams are refused.
    in_flight.write_all(b"draining").await?;
    let mut echoed = [0_u8; 8];
    timeout(STEP, in_flight.read_exact(&mut echoed)).await??;
    assert_eq!(&echoed, b"draining");
    assert!(transport.open_tcp(target, &ctx()).await.is_err());

    let closed_at = Instant::now();
    echo_round_trip(in_flight, b"").await?;
    timeout(Duration::from_secs(4), &mut relay_task).await???;
    assert!(closed_at.elapsed() < Duration::from_secs(4));

    echo_task.abort();
    Ok(())
}

/// A TCP forwarder that silently discards traffic while `blackhole` is set, like a NAT
/// or load balancer that has evicted the flow without sending a reset.
async fn blackholing_proxy(backend: u16) -> anyhow::Result<(u16, Arc<AtomicBool>, JoinHandle<()>)> {
    async fn pump(
        mut from: tokio::net::tcp::OwnedReadHalf,
        mut to: tokio::net::tcp::OwnedWriteHalf,
        blackhole: Arc<AtomicBool>,
    ) {
        let mut buffer = vec![0_u8; 16 * 1024];
        loop {
            match from.read(&mut buffer).await {
                Ok(0) | Err(_) => return,
                Ok(read) if !blackhole.load(Ordering::SeqCst) => {
                    if to.write_all(&buffer[..read]).await.is_err() {
                        return;
                    }
                }
                Ok(_) => {}
            }
        }
    }

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let blackhole = Arc::new(AtomicBool::new(false));
    let flag = blackhole.clone();
    let task = tokio::spawn(async move {
        while let Ok((inbound, _)) = listener.accept().await {
            let Ok(outbound) = TcpStream::connect(("127.0.0.1", backend)).await else {
                continue;
            };
            let (inbound_read, inbound_write) = inbound.into_split();
            let (outbound_read, outbound_write) = outbound.into_split();
            tokio::spawn(pump(inbound_read, outbound_write, flag.clone()));
            tokio::spawn(pump(outbound_read, inbound_write, flag.clone()));
        }
    });
    Ok((port, blackhole, task))
}

#[tokio::test]
async fn h2_keepalive_detects_silently_dropped_sessions() -> anyhow::Result<()> {
    let pki = self_signed_pki()?;
    let (echo_port, echo_task) = start_echo().await?;
    let (relay_port, relay_task) = serve_config(tls_relay_config(&pki, &[echo_port])?).await?;
    let (proxy_port, blackhole, proxy_task) = blackholing_proxy(relay_port).await?;
    let transport = H2StreamTransport::from_options(H2StreamOptions {
        max_connections: 1,
        ping_interval: Duration::from_millis(150),
        ping_timeout: Duration::from_millis(150),
        ..h2_options(proxy_port, &pki.certificate)?
    })?;
    let target = Target::new("127.0.0.1", echo_port)?;
    echo_round_trip(transport.open_tcp(target.clone(), &ctx()).await?, b"before").await?;

    // Idle keepalives succeed while the path is healthy.
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert!(!transport.sessions().await[0].closed);

    blackhole.store(true, Ordering::SeqCst);
    let deadline = Instant::now() + STEP;
    while !transport.sessions().await[0].closed {
        assert!(Instant::now() < deadline, "dead session was not detected");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // The next stream establishes a fresh session.
    blackhole.store(false, Ordering::SeqCst);
    echo_round_trip(transport.open_tcp(target, &ctx()).await?, b"after").await?;
    let sessions = transport.sessions().await;
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0].epoch, 2);
    assert!(!sessions[0].closed);

    proxy_task.abort();
    echo_task.abort();
    stop(relay_task).await;
    Ok(())
}

// ===== TLS certificate hot reload =====

/// Writes a fresh self-signed certificate and key to `pki`'s paths, returning the
/// certificate PEM and DER.
fn rotate_certificate(pki: &Pki) -> anyhow::Result<(String, Vec<u8>)> {
    let CertifiedKey { cert, signing_key } =
        generate_simple_self_signed(vec!["localhost".to_owned(), "127.0.0.1".to_owned()])?;
    std::fs::write(&pki.certificate, cert.pem())?;
    std::fs::write(&pki.key, signing_key.serialize_pem())?;
    Ok((cert.pem(), cert.der().to_vec()))
}

/// Completes a fresh TLS handshake and returns the leaf certificate the relay presented.
async fn presented_certificate(port: u16, ca: &Path) -> anyhow::Result<Vec<u8>> {
    let tcp = TcpStream::connect(("127.0.0.1", port)).await?;
    let tls = timeout(
        STEP,
        client_tls(ca, &[b"h2"])?.connect("127.0.0.1".try_into()?, tcp),
    )
    .await??;
    let leaf = tls
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|chain| chain.first())
        .context("relay presented no certificate")?;
    Ok(leaf.to_vec())
}

async fn echo_chunk<S>(stream: &mut S, payload: &[u8]) -> anyhow::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    stream.write_all(payload).await?;
    stream.flush().await?;
    let mut echoed = vec![0_u8; payload.len()];
    timeout(STEP, stream.read_exact(&mut echoed)).await??;
    assert_eq!(echoed, payload);
    Ok(())
}

#[tokio::test]
async fn tls_reload_swaps_certificates_without_dropping_open_tunnels() -> anyhow::Result<()> {
    let pki = self_signed_pki()?;
    let trust = tempfile::tempdir()?;
    let trusted = trust.path().join("trusted.pem");
    let original_pem = std::fs::read_to_string(&pki.certificate)?;
    std::fs::write(&trusted, &original_pem)?;
    let original_der = {
        use tokio_rustls::rustls::pki_types::{CertificateDer, pem::PemObject};
        CertificateDer::from_pem_slice(original_pem.as_bytes())?.to_vec()
    };

    let (echo_port, echo_task) = start_echo().await?;
    let config = Arc::new(tls_relay_config(&pki, &[echo_port])?);
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let relay_port = listener.local_addr()?.port();
    let relay_task = tokio::spawn(relay::serve(listener, config.clone()));
    let tls = config
        .tls()
        .context("TLS relay has a reloadable acceptor")?;

    assert_eq!(
        presented_certificate(relay_port, &trusted).await?,
        original_der
    );
    let transport = h2_transport(relay_port, &trusted, 1)?;
    let mut tunnel = transport
        .open_tcp(Target::new("127.0.0.1", echo_port)?, &ctx())
        .await?;
    echo_chunk(&mut tunnel, b"before reload").await?;

    // Rotate: the new certificate is served to new handshakes only.
    let (rotated_pem, rotated_der) = rotate_certificate(&pki)?;
    std::fs::write(&trusted, format!("{original_pem}{rotated_pem}"))?;
    tls.reload()?;
    echo_chunk(&mut tunnel, b"after reload, same tunnel").await?;
    assert_eq!(
        presented_certificate(relay_port, &trusted).await?,
        rotated_der
    );

    // A half-written renewal (new certificate, old key) is rejected; the rotated
    // certificate stays active and the open tunnel keeps working.
    let key = std::fs::read(&pki.key)?;
    rotate_certificate(&pki)?;
    std::fs::write(&pki.key, &key)?;
    assert!(tls.reload().is_err());
    std::fs::write(&pki.certificate, b"-----BEGIN CERTIFICATE-----\ntruncated")?;
    assert!(tls.reload().is_err());
    assert_eq!(
        presented_certificate(relay_port, &trusted).await?,
        rotated_der
    );
    echo_chunk(&mut tunnel, b"after failed reloads").await?;
    echo_round_trip(tunnel, &pattern(7, 64 * 1024)).await?;

    echo_task.abort();
    stop(relay_task).await;
    Ok(())
}

// ===== M2 review fixes: flow-control isolation, idle close, dead-session faults =====

#[tokio::test]
async fn h2_paused_streams_do_not_freeze_other_streams_on_the_session() -> anyhow::Result<()> {
    const PAUSED: usize = 5;
    let pki = self_signed_pki()?;
    let (echo_port, echo_task) = start_echo().await?;
    let (flood_port, flood_task) = start_flood().await?;
    let (relay_port, relay_task) =
        serve_config(tls_relay_config(&pki, &[echo_port, flood_port])?).await?;
    let transport = h2_transport(relay_port, &pki.certificate, 1)?;

    // Each paused stream receives a flood but is never read, so its receive window
    // fills up and stays full.
    let flood = Target::new("127.0.0.1", flood_port)?;
    let mut paused = Vec::new();
    for _ in 0..PAUSED {
        paused.push(transport.open_tcp(flood.clone(), &ctx()).await?);
    }
    tokio::time::sleep(Duration::from_millis(500)).await;

    // A sixth stream on the same session still opens and echoes in both directions.
    let stream = timeout(
        STEP,
        transport.open_tcp(Target::new("127.0.0.1", echo_port)?, &ctx()),
    )
    .await
    .context("sixth stream stalled behind paused streams")??;
    let sessions = transport.sessions().await;
    assert_eq!(sessions.len(), 1, "{sessions:?}");
    assert_eq!(sessions[0].epoch, 1);
    assert_eq!(sessions[0].active_streams, PAUSED + 1);
    echo_round_trip(stream, &pattern(6, 512 * 1024)).await?;

    // The paused streams were really full and keep flowing once read again.
    for mut stream in paused {
        let mut buffer = vec![0_u8; 256 * 1024];
        timeout(STEP, stream.read_exact(&mut buffer)).await??;
        assert!(buffer.iter().all(|&byte| byte == 0x5a));
    }

    for task in [flood_task, echo_task] {
        task.abort();
    }
    stop(relay_task).await;
    Ok(())
}

/// Opens a prior-knowledge HTTP/2 connection whose driver task is returned, so tests
/// can observe when the relay closes it.
async fn raw_h2c_with_driver(
    port: u16,
) -> anyhow::Result<(
    h2::client::SendRequest<Bytes>,
    JoinHandle<Result<(), h2::Error>>,
)> {
    let tcp = TcpStream::connect(("127.0.0.1", port)).await?;
    let (sender, connection) = h2::client::handshake(tcp).await?;
    Ok((sender, tokio::spawn(connection)))
}

#[tokio::test]
async fn relay_closes_idle_unauthenticated_h2_connections() -> anyhow::Result<()> {
    let config =
        RelayConfig::h2c(Token::parse(TOKEN)?, test_policy(&[443])?).with_limits(RelayLimits {
            max_accepted_connections: 1,
            h2_unauthenticated_idle_timeout: Duration::from_millis(150),
            ..RelayLimits::default()
        })?;
    let (relay_port, relay_task) = serve_config(config).await?;

    let (idle_sender, idle_driver) = raw_h2c_with_driver(relay_port).await?;
    // While the idle connection holds the only accepted permit, others are refused.
    let mut refused = TcpStream::connect(("127.0.0.1", relay_port)).await?;
    let mut byte = [0_u8; 1];
    let read = timeout(Duration::from_secs(2), refused.read(&mut byte))
        .await
        .context("second connection must be closed while the first holds the permit")?;
    assert!(matches!(read, Ok(0) | Err(_)), "{read:?}");

    // The relay closes the idle connection cleanly (GOAWAY, not a reset).
    let closed = timeout(Duration::from_secs(3), idle_driver)
        .await
        .context("idle unauthenticated connection was not closed")??;
    assert!(closed.is_ok(), "{closed:?}");
    drop(idle_sender);

    // Its accepted permit was released: a new connection is served.
    let (sender, _driver) = raw_h2c_with_driver(relay_port).await?;
    let (response, _) = raw_request(
        &sender,
        Method::GET,
        "http://relay.example/",
        None,
        Bytes::new(),
        true,
    )
    .await?;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);

    stop(relay_task).await;
    Ok(())
}

#[tokio::test]
async fn relay_closes_h2_connections_idle_after_authenticated_streams() -> anyhow::Result<()> {
    let pki = self_signed_pki()?;
    let (echo_port, echo_task) = start_echo().await?;
    let config = tls_relay_config(&pki, &[echo_port])?.with_limits(RelayLimits {
        h2_unauthenticated_idle_timeout: STEP,
        h2_idle_timeout: Duration::from_millis(150),
        ..RelayLimits::default()
    })?;
    let (relay_port, relay_task) = serve_config(config).await?;
    let transport = h2_transport(relay_port, &pki.certificate, 1)?;
    let target = Target::new("127.0.0.1", echo_port)?;

    // A stream that stays open longer than the idle timeout is never cut off.
    let mut stream = transport.open_tcp(target.clone(), &ctx()).await?;
    tokio::time::sleep(Duration::from_millis(500)).await;
    echo_chunk(&mut stream, b"still in flight").await?;
    assert!(!transport.sessions().await[0].closed);
    drop(stream);

    // Once nothing is in flight, the relay closes the session after the idle timeout.
    let deadline = Instant::now() + STEP;
    while !transport.sessions().await[0].closed {
        assert!(Instant::now() < deadline, "idle session was not closed");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    echo_round_trip(transport.open_tcp(target, &ctx()).await?, b"reconnected").await?;
    assert_eq!(transport.sessions().await[0].epoch, 2);

    echo_task.abort();
    stop(relay_task).await;
    Ok(())
}

/// A TCP forwarder that can silently blackhole every connection accepted so far,
/// while later connections pass through untouched.
async fn selective_blackhole_proxy(
    backend: u16,
) -> anyhow::Result<(u16, Arc<dyn Fn() + Send + Sync>, JoinHandle<()>)> {
    async fn pump(
        id: usize,
        mut from: tokio::net::tcp::OwnedReadHalf,
        mut to: tokio::net::tcp::OwnedWriteHalf,
        cutoff: Arc<AtomicUsize>,
    ) {
        let mut buffer = vec![0_u8; 16 * 1024];
        loop {
            match from.read(&mut buffer).await {
                Ok(0) | Err(_) => return,
                Ok(read) if id >= cutoff.load(Ordering::SeqCst) => {
                    if to.write_all(&buffer[..read]).await.is_err() {
                        return;
                    }
                }
                Ok(_) => {}
            }
        }
    }

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let accepted = Arc::new(AtomicUsize::new(0));
    let cutoff = Arc::new(AtomicUsize::new(0));
    let blackhole_existing: Arc<dyn Fn() + Send + Sync> = {
        let (accepted, cutoff) = (accepted.clone(), cutoff.clone());
        Arc::new(move || cutoff.store(accepted.load(Ordering::SeqCst), Ordering::SeqCst))
    };
    let task = tokio::spawn(async move {
        while let Ok((inbound, _)) = listener.accept().await {
            let id = accepted.fetch_add(1, Ordering::SeqCst);
            let Ok(outbound) = TcpStream::connect(("127.0.0.1", backend)).await else {
                continue;
            };
            let (inbound_read, inbound_write) = inbound.into_split();
            let (outbound_read, outbound_write) = outbound.into_split();
            tokio::spawn(pump(id, inbound_read, outbound_write, cutoff.clone()));
            tokio::spawn(pump(id, outbound_read, inbound_write, cutoff.clone()));
        }
    });
    Ok((port, blackhole_existing, task))
}

#[tokio::test]
async fn h2_dead_reused_session_is_closed_and_retried_on_a_fresh_one() -> anyhow::Result<()> {
    let pki = self_signed_pki()?;
    let (echo_port, echo_task) = start_echo().await?;
    let (relay_port, relay_task) = serve_config(tls_relay_config(&pki, &[echo_port])?).await?;
    let (proxy_port, blackhole_existing, proxy_task) =
        selective_blackhole_proxy(relay_port).await?;
    let transport = H2StreamTransport::from_options(H2StreamOptions {
        max_connections: 1,
        connect_timeout: Duration::from_millis(500),
        ..h2_options(proxy_port, &pki.certificate)?
    })?;
    let target = Target::new("127.0.0.1", echo_port)?;
    echo_round_trip(transport.open_tcp(target.clone(), &ctx()).await?, b"first").await?;

    // The session dies silently (keepalive has not noticed yet). The open times out on
    // it, closes it, and retries once on a fresh session within the same deadline.
    blackhole_existing();
    let started = Instant::now();
    let stream = transport.open_tcp(target.clone(), &ctx()).await?;
    assert!(started.elapsed() < Duration::from_secs(3));
    echo_round_trip(stream, b"after retry").await?;
    let sessions = transport.sessions().await;
    assert_eq!(sessions.len(), 1, "{sessions:?}");
    assert_eq!(sessions[0].epoch, 2);
    assert!(!sessions[0].closed);

    // Without budget for a retry, concurrent opens that all fail on the same dead
    // session count as a single relay fault.
    let group = group(vec![("only", Carrier::from(transport.clone()))])?;
    blackhole_existing();
    let short = OpenContext::with_timeout(Duration::from_millis(300));
    let (a, b, c) = tokio::join!(
        group.open_tcp(target.clone(), &short),
        group.open_tcp(target.clone(), &short),
        group.open_tcp(target.clone(), &short),
    );
    for result in [a, b, c] {
        let error = result.err().context("open on a dead session must fail")?;
        assert!(
            matches!(error, TransportError::DeadlineExceeded { stage } if stage.starts_with("relay_")),
            "{error:?}"
        );
    }
    assert_eq!(group.health("only"), Some(HealthState::Suspect));
    assert!(
        transport
            .sessions()
            .await
            .iter()
            .all(|session| session.closed)
    );

    proxy_task.abort();
    echo_task.abort();
    stop(relay_task).await;
    Ok(())
}

// ===== transparent inbounds and split routing =====

type Recorded = Arc<Mutex<Vec<String>>>;

fn taken(recorded: &Recorded) -> Vec<String> {
    std::mem::take(&mut recorded.lock().unwrap())
}

fn server_tls(pki: &Pki, alpn: &[&[u8]]) -> anyhow::Result<tokio_rustls::TlsAcceptor> {
    use tokio_rustls::rustls::{
        self, ServerConfig,
        pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    };
    let certificates =
        CertificateDer::pem_file_iter(&pki.certificate)?.collect::<Result<Vec<_>, _>>()?;
    let mut config =
        ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(certificates, PrivateKeyDer::from_pem_file(&pki.key)?)?;
    config.alpn_protocols = alpn.iter().map(|protocol| protocol.to_vec()).collect();
    Ok(tokio_rustls::TlsAcceptor::from(Arc::new(config)))
}

/// A TLS server that echoes application data.
async fn start_tls_echo(pki: &Pki) -> anyhow::Result<(u16, JoinHandle<()>)> {
    let acceptor = server_tls(pki, &[])?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let task = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                if let Ok(tls) = acceptor.accept(stream).await {
                    let (mut reader, mut writer) = tokio::io::split(tls);
                    let _ = tokio::io::copy(&mut reader, &mut writer).await;
                }
            });
        }
    });
    Ok((port, task))
}

/// An `h2-stream` relay stand-in that records every requested target and connects it
/// to `backend`, so targets do not have to resolve.
async fn start_recording_relay(
    pki: &Pki,
    backend: u16,
) -> anyhow::Result<(u16, Recorded, JoinHandle<()>)> {
    let acceptor = server_tls(pki, &[b"h2"])?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let targets = Recorded::default();
    let recorded = targets.clone();
    let task = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let (acceptor, recorded) = (acceptor.clone(), recorded.clone());
            tokio::spawn(async move {
                let tls = acceptor.accept(stream).await?;
                let mut connection = h2::server::handshake(tls).await?;
                while let Some(request) = connection.accept().await {
                    let (request, mut respond) = request?;
                    let send = respond.send_response(Response::new(()), false)?;
                    let mut stream = H2TunnelStream::new(send, request.into_body());
                    let recorded = recorded.clone();
                    tokio::spawn(async move {
                        if let Command::Tcp(target) = read_preamble(&mut stream).await? {
                            recorded.lock().unwrap().push(target.to_string());
                            stream.write_all(&[StreamStatus::Ok.as_u8()]).await?;
                            let mut upstream = TcpStream::connect(("127.0.0.1", backend)).await?;
                            tokio::io::copy_bidirectional(&mut stream, &mut upstream).await?;
                        }
                        anyhow::Ok(())
                    });
                }
                anyhow::Ok(())
            });
        }
    });
    Ok((port, targets, task))
}

/// Records direct destinations and connects them to `backend`.
struct RecordingDirect {
    backend: u16,
    addresses: Recorded,
}

impl DirectConnector for RecordingDirect {
    async fn connect(&self, address: SocketAddr) -> std::io::Result<TcpStream> {
        self.addresses.lock().unwrap().push(address.to_string());
        TcpStream::connect(("127.0.0.1", self.backend)).await
    }
}

/// The transparent inbound `inbound` of `config`, plus its recorded direct connections.
fn transparent_handler(
    config: &ResolvedConfig,
    inbound: &str,
    direct_backend: u16,
) -> anyhow::Result<(
    Arc<TransparentHandler<RelayGroup, RecordingDirect>>,
    Recorded,
)> {
    let spec = config
        .inbounds
        .iter()
        .find(|candidate| candidate.name == inbound)
        .context("inbound exists")?;
    let addresses = Recorded::default();
    let opener = RoutedOpener::new(
        inbound,
        config.build_router()?,
        Arc::new(config.build_groups(&SelectorPolicy::default())?),
        Arc::new(RecordingDirect {
            backend: direct_backend,
            addresses: addresses.clone(),
        }),
    );
    let handler = TransparentHandler::new(
        opener,
        SelfListeners::default(),
        spec.sniff_timeout,
        ClientLimits::default(),
    );
    Ok((Arc::new(handler), addresses))
}

/// Connects a client whose connection to `destination` was intercepted.
async fn intercepted(
    handler: &Arc<TransparentHandler<RelayGroup, RecordingDirect>>,
    source: &str,
    destination: &str,
) -> anyhow::Result<TcpStream> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let client = TcpStream::connect(listener.local_addr()?).await?;
    let (accepted, _) = listener.accept().await?;
    let handler = handler.clone();
    let (source, destination) = (source.parse()?, destination.parse()?);
    tokio::spawn(async move { handler.handle(accepted, source, destination).await });
    Ok(client)
}

fn h2_relay_entry(name: &str, port: u16, ca: &Path) -> String {
    format!(
        r#"
{}
[[groups]]
name = "{name}"
members = ["{name}"]
"#,
        h2_relay_with_token(name, port, ca, TOKEN)
    )
}

/// An `h2-stream` relay that is not in any group yet.
fn h2_relay_with_token(name: &str, port: u16, ca: &Path, token: &str) -> String {
    format!(
        r#"
[[relays]]
name = "{name}"
transport = "h2-stream"
endpoint = "https://127.0.0.1:{port}"
ca = "{}"
ca_mode = "custom_only"
token = "{token}"
"#,
        ca.display()
    )
}

#[tokio::test]
async fn transparent_tls_is_routed_by_its_server_name() -> anyhow::Result<()> {
    const PUBLIC: &str = "93.184.216.34:443";
    const DOMESTIC: &str = "114.114.114.114:443";
    const LAN: &str = "192.168.1.10";

    let relay_pki = self_signed_pki()?;
    let site_pki = pki_for(&["blocked.example", "www.home.example", "ads.example"])?;
    let (site_port, site_task) = start_tls_echo(&site_pki).await?;
    let (relay_port, relayed, relay_task) = start_recording_relay(&relay_pki, site_port).await?;

    let directory = tempfile::tempdir()?;
    std::fs::write(
        directory.path().join("cn.txt"),
        "# domestic\n114.114.0.0/16\n",
    )?;
    let config = ResolvedConfig::from_toml_str(
        &format!(
            r#"
{}
[[inbounds]]
name = "lan"
kind = "redirect"
listen = "0.0.0.0:7892"
group = "main"
sniff_timeout_ms = 5000

[routing]
direct_cidr_file = "cn.txt"
direct_domains = ["home.example"]
reject_domains = ["ads.example"]
"#,
            h2_relay_entry("main", relay_port, &relay_pki.certificate)
        ),
        Some(directory.path()),
        &Overrides::default(),
    )?;
    let (handler, direct) = transparent_handler(&config, "lan", site_port)?;
    let connector = client_tls(&site_pki.certificate, &[])?;
    let tls = async |destination: &str, name: &'static str| {
        let client = intercepted(&handler, LAN, destination).await?;
        let stream = timeout(STEP, connector.connect(name.try_into()?, client)).await??;
        anyhow::Ok(stream)
    };

    // The relay receives the name, and the handshake completes end to end.
    let mut stream = tls(PUBLIC, "blocked.example").await?;
    echo_chunk(&mut stream, b"through the relay").await?;
    assert_eq!(taken(&relayed), ["blocked.example:443"]);
    assert_eq!(taken(&direct), Vec::<String>::new());

    // Direct by domain, and direct by address: the relay never hears of either.
    for (destination, name) in [(PUBLIC, "www.home.example"), (DOMESTIC, "blocked.example")] {
        let mut stream = tls(destination, name).await?;
        echo_chunk(&mut stream, b"straight out").await?;
        assert_eq!(taken(&direct), [destination]);
    }

    // Rejected before anything is dialed.
    assert!(tls(PUBLIC, "ads.example").await.is_err());
    assert_eq!(taken(&relayed), Vec::<String>::new());
    assert_eq!(taken(&direct), Vec::<String>::new());

    for task in [relay_task, site_task] {
        task.abort();
    }
    Ok(())
}

#[tokio::test]
async fn source_rules_pin_devices_to_a_group() -> anyhow::Result<()> {
    let pki = self_signed_pki()?;
    let (echo_port, echo_task) = start_echo().await?;
    let (default_port, default_targets, default_task) =
        start_recording_relay(&pki, echo_port).await?;
    let (us_port, us_targets, us_task) = start_recording_relay(&pki, echo_port).await?;
    let config = ResolvedConfig::from_toml_str(
        &format!(
            r#"
{}{}
[[inbounds]]
name = "lan"
kind = "tproxy"
listen = "0.0.0.0:7893"
group = "default"
sniff = false

[[inbounds]]
name = "socks"
listen = "127.0.0.1:0"
group = "default"

[routing]
[[routing.rules]]
source_cidr = "192.168.1.50/32"
action = "group:us"

[[routing.rules]]
source_cidr = "127.0.0.0/8"
action = "group:us"

[[routing.rules]]
domain = "ads.example"
action = "reject"
"#,
            h2_relay_entry("default", default_port, &pki.certificate),
            h2_relay_entry("us", us_port, &pki.certificate),
        ),
        None,
        &Overrides::default(),
    )?;
    let (handler, _) = transparent_handler(&config, "lan", echo_port)?;

    for (source, chosen, other) in [
        ("192.168.1.50", &us_targets, &default_targets),
        ("192.168.1.51", &default_targets, &us_targets),
        ("::ffff:192.168.1.50", &us_targets, &default_targets),
    ] {
        let mut client = intercepted(&handler, source, "93.184.216.34:80").await?;
        assert_echo(&mut client, b"which country?").await?;
        assert_eq!(taken(chosen), ["93.184.216.34:80"], "{source}");
        assert_eq!(taken(other), Vec::<String>::new(), "{source}");
    }

    // The same rules apply to a routed SOCKS5 inbound, here for a loopback client.
    let opener = RoutedOpener::new(
        "socks",
        config.build_router()?,
        Arc::new(config.build_groups(&SelectorPolicy::default())?),
        Arc::new(RecordingDirect {
            backend: echo_port,
            addresses: Recorded::default(),
        }),
    );
    let (socks_port, socks_task) = start_socks(Arc::new(opener)).await?;
    for (name, reply) in [("site.example", 0x00), ("www.ads.example", 0x02)] {
        let mut client = TcpStream::connect(("127.0.0.1", socks_port)).await?;
        let mut request = vec![0x05, 0x01, 0x00, 0x05, 0x01, 0x00, 0x03, name.len() as u8];
        request.extend_from_slice(name.as_bytes());
        request.extend_from_slice(&443_u16.to_be_bytes());
        client.write_all(&request).await?;
        let mut response = [0_u8; 12];
        timeout(STEP, client.read_exact(&mut response)).await??;
        assert_eq!(response[3], reply, "{name}");
    }
    assert_eq!(taken(&us_targets), ["site.example:443"]);
    assert_eq!(taken(&default_targets), Vec::<String>::new());

    socks_task.abort();
    for task in [default_task, us_task, echo_task] {
        task.abort();
    }
    Ok(())
}

#[test]
fn routing_configs_are_validated() -> anyhow::Result<()> {
    let parse = |inbound: &str, routing: &str| {
        ResolvedConfig::from_toml_str(
            &format!(
                r#"
[[relays]]
name = "main"
endpoint = "https://relay.example"
token = "{TOKEN}"

[[inbounds]]
name = "lan"
listen = "0.0.0.0:7892"
group = "default"
{inbound}
{routing}
"#
            ),
            None,
            &Overrides::default(),
        )
    };

    let config = parse("kind = \"redirect\"", "")?;
    assert_eq!(config.inbounds[0].kind, InboundKind::Redirect);
    assert_eq!(
        config.inbounds[0].sniff_timeout,
        Some(Duration::from_millis(200))
    );
    assert!(config.routing.is_none() && config.uses_routing());

    let config = parse("kind = \"tproxy\"\nsniff = false", "[routing]")?;
    assert_eq!(config.inbounds[0].kind, InboundKind::Tproxy);
    assert_eq!(config.inbounds[0].sniff_timeout, None);

    let config = parse("", "")?;
    assert!(!config.uses_routing());

    for (inbound, routing, expected) in [
        ("kind = \"nat\"", "", "could not parse config"),
        ("sniff = true", "", "sniffing only applies"),
        ("sniff_timeout_ms = 100", "", "only applies to redirect"),
        (
            "kind = \"redirect\"\nsniff_timeout_ms = 0",
            "",
            "between 1 and",
        ),
        (
            "",
            "[routing]\ndirect_domains = [\"*.cn\"]",
            "invalid domain rule",
        ),
        (
            "",
            "[routing]\ndirect_cidr_file = \"/does/not/exist\"",
            "does not exist",
        ),
        ("", "[routing]\noutbound_mark = 0", "must not be 0"),
        (
            "",
            "[[routing.rules]]\naction = \"direct\"",
            "exactly one of",
        ),
        (
            "",
            "[[routing.rules]]\nsource_cidr = \"192.168.1.5/24\"\naction = \"direct\"",
            "invalid CIDR",
        ),
        (
            "",
            "[[routing.rules]]\ndomain = \"a.example\"\naction = \"proxy\"",
            "invalid action",
        ),
        (
            "",
            "[[routing.rules]]\ndomain = \"a.example\"\naction = \"group:nowhere\"",
            "unknown group nowhere",
        ),
    ] {
        let error = parse(inbound, routing).expect_err(expected);
        let rendered = format!("{error:#}");
        assert!(rendered.contains(expected), "{expected}: {rendered}");
        assert!(!rendered.contains(TOKEN));
    }

    // Split routing does not relax what router builds forbid.
    let insecure = format!(
        "[[relays]]\nname = \"a\"\nendpoint = \"https://a.example\"\ntoken = \"{TOKEN}\"\n\
         insecure = true\n[routing]\ndirect_domains = [\"a.example\"]\n"
    );
    let result = ResolvedConfig::from_toml_str(&insecure, None, &Overrides::default());
    assert_eq!(result.is_err(), cfg!(feature = "router"));
    Ok(())
}

// ===== split DNS and health monitoring =====

const TYPE_A: u16 = 1;
const TYPE_AAAA: u16 = 28;
const TYPE_SVCB: u16 = 64;
const TYPE_HTTPS: u16 = 65;
const TYPE_ANY: u16 = 255;

fn dns_question(id: u16, name: &str, qtype: u16) -> Vec<u8> {
    let mut query = id.to_be_bytes().to_vec();
    query.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.split('.') {
        query.push(label.len() as u8);
        query.extend_from_slice(label.as_bytes());
    }
    query.push(0);
    query.extend_from_slice(&qtype.to_be_bytes());
    query.extend_from_slice(&[0, 1]);
    query
}

/// A UDP resolver that answers every question with `address` and counts the questions.
async fn start_counting_dns(
    address: [u8; 4],
) -> anyhow::Result<(SocketAddr, Arc<AtomicUsize>, JoinHandle<()>)> {
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = hits.clone();
    let (listen, task) = start_observed_dns(address, move |_| {
        counter.fetch_add(1, Ordering::SeqCst);
    })
    .await?;
    Ok((listen, hits, task))
}

/// A UDP resolver that answers every question with `address` and records each question
/// as `<name> <type number>`.
async fn start_recording_dns(
    address: [u8; 4],
) -> anyhow::Result<(SocketAddr, Recorded, JoinHandle<()>)> {
    let questions = Recorded::default();
    let recorded = questions.clone();
    let (listen, task) = start_observed_dns(address, move |query| {
        recorded.lock().unwrap().push(describe_question(query));
    })
    .await?;
    Ok((listen, questions, task))
}

fn describe_question(query: &[u8]) -> String {
    let mut labels = Vec::new();
    let mut at = 12;
    while query[at] != 0 {
        let end = at + 1 + usize::from(query[at]);
        labels.push(String::from_utf8_lossy(&query[at + 1..end]).into_owned());
        at = end;
    }
    let qtype = u16::from_be_bytes([query[at + 1], query[at + 2]]);
    format!("{} {qtype}", labels.join("."))
}

/// A UDP resolver that answers every question with `address` after showing the whole
/// message to `observe`.
async fn start_observed_dns(
    address: [u8; 4],
    observe: impl Fn(&[u8]) + Send + 'static,
) -> anyhow::Result<(SocketAddr, JoinHandle<()>)> {
    let socket = UdpSocket::bind("127.0.0.1:0").await?;
    let listen = socket.local_addr()?;
    let task = tokio::spawn(async move {
        let mut buffer = vec![0_u8; 4096];
        while let Ok((length, peer)) = socket.recv_from(&mut buffer).await {
            observe(&buffer[..length]);
            // Drop the EDNS record behind the question (name, type, and class).
            let name = buffer[12..length].iter().position(|byte| *byte == 0);
            let Some(question_end) = name.map(|end| 12 + end + 5) else {
                continue;
            };
            buffer[10..12].fill(0);
            let mut response = mock_answer(&buffer[..question_end]);
            let end = response.len();
            response[end - 4..].copy_from_slice(&address);
            let _ = socket.send_to(&response, peer).await;
        }
    });
    Ok((listen, task))
}

/// Asks `server` over UDP and returns the response code and the answer's address, if any.
async fn resolve_name(
    server: SocketAddr,
    name: &str,
    qtype: u16,
) -> anyhow::Result<(u8, Option<[u8; 4]>)> {
    let query = dns_question(0x5151, name, qtype);
    let socket = UdpSocket::bind("127.0.0.1:0").await?;
    socket.connect(server).await?;
    socket.send(&query).await?;
    let mut buffer = vec![0_u8; 4096];
    let length = timeout(STEP, socket.recv(&mut buffer)).await??;
    let response = &buffer[..length];
    anyhow::ensure!(length >= query.len(), "short response");
    assert_eq!(response[..2], query[..2], "ID");
    assert_eq!(response[12..query.len()], query[12..], "question");
    let answers = u16::from_be_bytes([response[6], response[7]]);
    let address = (answers > 0).then(|| response[length - 4..].try_into().unwrap());
    Ok((response[3] & 0x0f, address))
}

/// Serves a relay on a port that an earlier relay may have used.
async fn serve_config_on(
    port: u16,
    config: RelayConfig,
) -> anyhow::Result<JoinHandle<std::io::Result<()>>> {
    let listener = TcpListener::bind(("127.0.0.1", port)).await?;
    Ok(tokio::spawn(relay::serve(listener, Arc::new(config))))
}

#[tokio::test]
async fn split_dns_never_leaks_proxied_names_to_domestic_resolvers() -> anyhow::Result<()> {
    const LOCAL: [u8; 4] = [192, 168, 1, 9];
    const DOMESTIC: [u8; 4] = [114, 114, 1, 1];
    const REMOTE: [u8; 4] = [93, 184, 216, 34];
    let pki = self_signed_pki()?;
    let (local, local_hits, local_task) = start_counting_dns(LOCAL).await?;
    let (domestic, domestic_hits, domestic_task) = start_counting_dns(DOMESTIC).await?;
    let (remote, remote_hits, remote_task) = start_counting_dns(REMOTE).await?;
    let relay_config = || anyhow::Ok(tls_relay_config(&pki, &[443])?.with_dns_upstream(remote));
    let (relay_port, relay_task) = serve_config(relay_config()?).await?;

    let config = ResolvedConfig::from_toml_str(
        &format!(
            r#"
{}
[[inbounds]]
name = "lan"
kind = "redirect"
listen = "127.0.0.1:7892"
group = "hk"

[routing]
direct_domains = ["cn.example"]
reject_domains = ["ads.example"]

[dns]
listen = "0.0.0.0:0"
local_upstream = "{local}"
domestic_upstreams = ["{domestic}"]
"#,
            h2_relay_entry("hk", relay_port, &pki.certificate)
        ),
        None,
        &Overrides::default(),
    )?;
    let spec = config.dns.as_ref().context("[dns] is configured")?;
    let groups = config.build_groups(&SelectorPolicy::default())?;
    let server = Arc::new(DnsServer::new(
        spec.options.clone(),
        config.build_router()?,
        groups[&spec.relay_group].clone(),
        None,
    ));
    let map = server.ip_map();
    let listeners = DnsListeners::bind(&spec.listen).await?;
    let address = SocketAddr::from(([127, 0, 0, 1], listeners.local_addr()?.port()));
    let server_task = tokio::spawn(server.serve(listeners));
    let hits = || {
        [&local_hits, &domestic_hits, &remote_hits].map(|counter| counter.load(Ordering::SeqCst))
    };

    let answer = resolve_name(address, "printer.lan", TYPE_A).await?;
    assert_eq!(answer, (0, Some(LOCAL)));
    assert_eq!(hits(), [1, 0, 0]);

    let answer = resolve_name(address, "cn.example", TYPE_A).await?;
    assert_eq!(answer, (0, Some(DOMESTIC)));
    assert_eq!(hits(), [1, 1, 0]);

    const OVERSEAS: &str = "unknown-overseas.example";
    let answer = resolve_name(address, OVERSEAS, TYPE_A).await?;
    assert_eq!(answer, (0, Some(REMOTE)));
    assert_eq!(hits(), [1, 1, 1]);

    // Filtered types and rejected names are answered without asking anyone.
    for qtype in [TYPE_AAAA, TYPE_HTTPS] {
        assert_eq!(resolve_name(address, OVERSEAS, qtype).await?, (0, None));
    }
    assert_eq!(
        resolve_name(address, "ads.example", TYPE_A).await?,
        (3, None)
    );
    // Repeated questions are answered from the cache.
    assert_eq!(
        resolve_name(address, OVERSEAS, TYPE_A).await?,
        (0, Some(REMOTE))
    );
    assert_eq!(hits(), [1, 1, 1]);

    let named = |ip: [u8; 4]| map.lookup(ip.into()).map(|name| name.as_str().to_owned());
    assert_eq!(named(REMOTE).as_deref(), Some(OVERSEAS));
    assert_eq!(named(DOMESTIC).as_deref(), Some("cn.example"));

    // While the relay is down, proxied names fail instead of leaking.
    stop(relay_task).await;
    let answer = resolve_name(address, "second.example", TYPE_A).await?;
    assert_eq!(answer, (2, None), "SERVFAIL");
    assert_eq!(hits(), [1, 1, 1]);

    // The encrypted channel comes back by itself.
    let relay_task = serve_config_on(relay_port, relay_config()?).await?;
    let recovered = timeout(3 * STEP, async {
        while resolve_name(address, "second.example", TYPE_A).await? != (0, Some(REMOTE)) {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        anyhow::Ok(())
    });
    recovered.await.context("no recovery")??;
    assert_eq!(hits()[1], 1, "domestic questions");

    for task in [local_task, domestic_task, remote_task] {
        task.abort();
    }
    stop(server_task).await;
    stop(relay_task).await;
    Ok(())
}

async fn wait_for_phase(monitor: &HealthMonitor, phase: HealthPhase) -> anyhow::Result<()> {
    timeout(3 * STEP, async {
        while monitor.phase() != phase {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .with_context(|| format!("still {} instead of {phase}", monitor.phase()))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn heartbeat_follows_the_relay() -> anyhow::Result<()> {
    const INTERVAL: Duration = Duration::from_millis(50);
    const RECOVER_THRESHOLD: u32 = 4;
    let pki = self_signed_pki()?;
    let (relay_port, relay_task) = serve_config(tls_relay_config(&pki, &[443])?).await?;
    let group = group(vec![(
        "hk",
        Carrier::H2Stream(h2_transport(relay_port, &pki.certificate, 1)?),
    )])?;
    let inbound = TcpListener::bind("127.0.0.1:0").await?;
    let beats = Arc::new(AtomicUsize::new(0));
    let counter = beats.clone();
    let monitor = HealthMonitor::start(
        HealthOptions {
            interval: INTERVAL,
            probe_timeout: Duration::from_secs(2),
            local_listeners: vec![inbound.local_addr()?],
            fail_threshold: 3,
            recover_threshold: RECOVER_THRESHOLD,
            ..HealthOptions::default()
        },
        group,
        tokio::runtime::Handle::current(),
        Heartbeat::Callback(Box::new(move || {
            counter.fetch_add(1, Ordering::SeqCst);
        })),
        None,
    )?;
    let wait_for_beats = |target: usize| {
        let beats = beats.clone();
        timeout(STEP, async move {
            while beats.load(Ordering::SeqCst) < target {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
    };

    wait_for_phase(&monitor, HealthPhase::Healthy).await?;
    wait_for_beats(3).await?;

    stop(relay_task).await;
    wait_for_phase(&monitor, HealthPhase::RelayDown).await?;
    let stopped_at = beats.load(Ordering::SeqCst);
    tokio::time::sleep(10 * INTERVAL).await;
    assert_eq!(beats.load(Ordering::SeqCst), stopped_at);

    // One success is not enough: the heartbeat waits for a stable relay.
    let restarted = Instant::now();
    let relay_task = serve_config_on(relay_port, tls_relay_config(&pki, &[443])?).await?;
    wait_for_beats(stopped_at + 1).await?;
    assert!(restarted.elapsed() >= INTERVAL * (RECOVER_THRESHOLD - 1));
    wait_for_phase(&monitor, HealthPhase::Healthy).await?;
    wait_for_beats(stopped_at + 3).await?;

    tokio::task::spawn_blocking(|| monitor.stop()).await?;
    stop(relay_task).await;
    Ok(())
}

/// A running `qiankui` process, killed when dropped.
#[cfg(unix)]
struct Client(std::process::Child);

#[cfg(unix)]
impl Client {
    fn signal(&self, name: &str) -> anyhow::Result<()> {
        let status = std::process::Command::new("kill")
            .args([name, &self.0.id().to_string()])
            .status()?;
        anyhow::ensure!(status.success(), "kill {name} failed");
        Ok(())
    }
}

#[cfg(unix)]
impl Drop for Client {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Runs the real binary: DNS, health, heartbeat command, `SIGHUP`, and `SIGTERM`.
#[cfg(unix)]
#[tokio::test]
async fn client_binary_reloads_rules_and_stops_cleanly() -> anyhow::Result<()> {
    use qiankui::status::{StatusSnapshot, read_snapshot};
    use std::io::BufRead as _;

    const REMOTE: [u8; 4] = [93, 184, 216, 34];
    const DOMESTIC: [u8; 4] = [114, 114, 1, 1];

    let pki = self_signed_pki()?;
    let (domestic, _, domestic_task) = start_counting_dns(DOMESTIC).await?;
    let (remote, _, remote_task) = start_counting_dns(REMOTE).await?;
    let (relay_port, relay_task) =
        serve_config(tls_relay_config(&pki, &[443])?.with_dns_upstream(remote)).await?;
    let directory = tempfile::tempdir()?;
    let path = |name: &str| directory.path().join(name);
    std::fs::write(path("domains.txt"), "cn.example\nretained.example\n")?;
    std::fs::write(
        path("config.toml"),
        format!(
            r#"
{}
[[inbounds]]
name = "socks"
listen = "127.0.0.1:0"
group = "hk"

[routing]
direct_domain_file = "domains.txt"

[dns]
listen = "127.0.0.1:0"
domestic_upstreams = ["{domestic}"]

[health]
interval_ms = 100
probe_timeout_ms = 2000
heartbeat_command = ["touch", "{}"]
"#,
            h2_relay_entry("hk", relay_port, &pki.certificate),
            path("heartbeat").display()
        ),
    )?;
    let mut client = Client(
        std::process::Command::new(env!("CARGO_BIN_EXE_qiankui"))
            .arg("--config")
            .arg(path("config.toml"))
            .arg("--status-file")
            .arg(path("status.toml"))
            .env_remove("QIANKUI_TOKEN")
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn()?,
    );
    // The client announces the port it got; the pipe stays open until it has stopped.
    let output = client.0.stdout.take().context("stdout is piped")?;
    let announced = tokio::task::spawn_blocking(move || {
        let mut lines = std::io::BufReader::new(output).lines();
        let address = lines.by_ref().map_while(Result::ok).find_map(|line| {
            let rest = line.strip_prefix("Qiankui dns listening on ")?;
            rest.split(' ').next()?.parse::<SocketAddr>().ok()
        });
        (address, lines)
    });
    let (dns_address, _output) = timeout(STEP, announced).await??;
    let dns_address = dns_address.context("the client did not start its DNS server")?;
    let status_matches = async |expected: &dyn Fn(&StatusSnapshot) -> bool| {
        timeout(Duration::from_secs(3), async {
            loop {
                if let Ok(snapshot) = read_snapshot(&path("status.toml"))
                    && expected(&snapshot)
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
    };
    status_matches(&|snapshot| snapshot.rules_generation == 1)
        .await
        .context("the initial status snapshot was not written")?;
    let initial = read_snapshot(&path("status.toml"))?;
    assert_eq!(initial.rules_generation, 1);
    assert_eq!(initial.rules_reload_attempts, 0);
    assert!(initial.rules_reload_ok);
    assert_eq!(initial.rules_reload_error, None);

    timeout(STEP, async {
        while !path("heartbeat").exists() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .context("no heartbeat")?;
    assert_eq!(
        resolve_name(dns_address, "cn.example", TYPE_A).await?,
        (0, Some(DOMESTIC))
    );
    assert_eq!(
        resolve_name(dns_address, "new.example", TYPE_A).await?,
        (0, Some(REMOTE))
    );

    // A broken file keeps the current rules; a good one replaces them.
    const INVALID_RULE: &str = "private rule content!";
    std::fs::write(path("domains.txt"), INVALID_RULE)?;
    client.signal("-HUP")?;
    status_matches(&|snapshot| snapshot.rules_reload_attempts == 1)
        .await
        .context("the failed reload is not reported")?;
    let status_text = std::fs::read_to_string(path("status.toml"))?;
    let rejected: StatusSnapshot = toml::from_str(&status_text)?;
    assert_eq!(rejected.rules_generation, 1);
    assert!(!rejected.rules_reload_ok);
    assert!(rejected.rules_reload_error.is_some());
    assert!(!status_text.contains(INVALID_RULE));
    assert_eq!(
        resolve_name(dns_address, "retained.example", TYPE_A).await?,
        (0, Some(DOMESTIC))
    );
    std::fs::write(
        path("domains.txt"),
        "cn.example\nretained.example\nnew.example\n",
    )?;
    client.signal("-HUP")?;
    status_matches(&|snapshot| snapshot.rules_reload_attempts == 2)
        .await
        .context("the reload is not reported")?;
    let reloaded = read_snapshot(&path("status.toml"))?;
    assert_eq!(reloaded.rules_generation, 2);
    assert!(reloaded.rules_reload_ok);
    assert_eq!(reloaded.rules_reload_error, None);
    assert_eq!(
        resolve_name(dns_address, "new.example", TYPE_A).await?,
        (0, Some(DOMESTIC))
    );
    status_matches(&|snapshot| snapshot.health_phase == Some(HealthPhase::Healthy))
        .await
        .context("the status does not show the health phase")?;

    client.signal("-TERM")?;
    let exit = timeout(STEP, async {
        loop {
            if let Some(status) = client.0.try_wait()? {
                break anyhow::Ok(status);
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .context("the client did not stop")??;
    assert!(exit.success(), "{exit}");
    assert!(!read_snapshot(&path("status.toml"))?.running);

    domestic_task.abort();
    remote_task.abort();
    stop(relay_task).await;
    Ok(())
}

// ===== failover, isolation, and redaction =====

/// Controls a [`switched_proxy`].
struct Switch {
    up: watch::Sender<bool>,
    accepted: Arc<AtomicUsize>,
    open: Arc<AtomicUsize>,
}

impl Switch {
    fn accepted(&self) -> usize {
        self.accepted.load(Ordering::SeqCst)
    }

    fn turn_on(&self) {
        self.up.send_replace(true);
    }

    /// Cuts every connection and returns once all of them are closed.
    async fn turn_off(&self) -> anyhow::Result<()> {
        self.up.send_replace(false);
        timeout(STEP, async {
            while self.open.load(Ordering::SeqCst) > 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .context("connections stay open")
    }
}

/// A TCP forwarder that keeps its port for the whole test. While it is off, it closes
/// every connection at once, like a front door whose relay is down.
async fn switched_proxy(backend: u16, up: bool) -> anyhow::Result<(u16, Switch, JoinHandle<()>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let (sender, receiver) = watch::channel(up);
    let switch = Switch {
        up: sender,
        accepted: Arc::default(),
        open: Arc::default(),
    };
    let (accepted, open) = (switch.accepted.clone(), switch.open.clone());
    let task = tokio::spawn(async move {
        while let Ok((mut inbound, _)) = listener.accept().await {
            accepted.fetch_add(1, Ordering::SeqCst);
            let mut up = receiver.clone();
            if !*up.borrow_and_update() {
                continue;
            }
            open.fetch_add(1, Ordering::SeqCst);
            let open = open.clone();
            tokio::spawn(async move {
                let forward = async {
                    let mut outbound = TcpStream::connect(("127.0.0.1", backend)).await?;
                    tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await
                };
                let cut = async {
                    let _ = up.wait_for(|up| !up).await;
                };
                tokio::select! {
                    _ = forward => {}
                    () = cut => {}
                }
                drop(inbound);
                open.fetch_sub(1, Ordering::SeqCst);
            });
        }
    });
    Ok((port, switch, task))
}

/// Sends a SOCKS5 CONNECT for `name:443` and returns the whole reply.
async fn socks_connect_name(socks_port: u16, name: &str) -> anyhow::Result<(TcpStream, [u8; 10])> {
    let mut client = TcpStream::connect(("127.0.0.1", socks_port)).await?;
    let mut request = vec![0x05, 0x01, 0x00, 0x05, 0x01, 0x00, 0x03, name.len() as u8];
    request.extend_from_slice(name.as_bytes());
    request.extend_from_slice(&443_u16.to_be_bytes());
    client.write_all(&request).await?;
    let mut response = [0_u8; 12];
    timeout(STEP, client.read_exact(&mut response)).await??;
    assert_eq!(response[..2], [0x05, 0x00], "method selection");
    Ok((client, response[2..].try_into()?))
}

const SOCKS_SUCCEEDED: [u8; 10] = [0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
const SOCKS_GENERAL_FAILURE: [u8; 10] = [0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0];

/// Serves split DNS on loopback with the rules of `router`.
async fn start_split_dns(
    domestic: SocketAddr,
    router: Router,
    group: Arc<RelayGroup>,
    additional_groups: &[Arc<RelayGroup>],
) -> anyhow::Result<(SocketAddr, JoinHandle<std::io::Result<()>>)> {
    let options = DnsOptions::new(vec![domestic]);
    let server =
        Arc::new(DnsServer::new(options, router, group, None).with_groups(additional_groups));
    let listeners = DnsListeners::bind("127.0.0.1:0").await?;
    let address = listeners.local_addr()?;
    Ok((address, tokio::spawn(server.serve(listeners))))
}

#[tokio::test]
async fn auto_group_fails_over_for_tcp_and_encrypted_dns() -> anyhow::Result<()> {
    const PRIMARY: [u8; 4] = [93, 184, 216, 1];
    const BACKUP: [u8; 4] = [93, 184, 216, 2];
    const DOMESTIC: [u8; 4] = [114, 114, 1, 1];
    let pki = self_signed_pki()?;
    let (echo_port, echo_task) = start_echo().await?;
    // Each relay has its own resolver, so an answer tells which relay carried the query.
    let (primary_dns, _, primary_dns_task) = start_counting_dns(PRIMARY).await?;
    let (backup_dns, _, backup_dns_task) = start_counting_dns(BACKUP).await?;
    let (domestic, domestic_questions, domestic_task) = start_recording_dns(DOMESTIC).await?;
    let relay = |dns| {
        let config = tls_relay_config(&pki, &[echo_port])?.with_dns_upstream(dns);
        anyhow::Ok(serve_config(config))
    };
    let (primary_relay, primary_task) = relay(primary_dns)?.await?;
    let (backup_relay, backup_task) = relay(backup_dns)?.await?;
    let (primary_port, primary, primary_proxy) = switched_proxy(primary_relay, false).await?;
    let (backup_port, backup, backup_proxy) = switched_proxy(backup_relay, true).await?;

    let ca = &pki.certificate;
    let config = ResolvedConfig::from_toml_str(
        &format!(
            r#"
schema_version = 1
{}{}
[[groups]]
name = "auto"
members = ["primary", "backup"]
on_failure = "reject"

[[inbounds]]
name = "socks"
listen = "127.0.0.1:0"
group = "auto"
"#,
            h2_relay_with_token("primary", primary_port, ca, TOKEN),
            h2_relay_with_token("backup", backup_port, ca, TOKEN),
        ),
        None,
        &Overrides::default(),
    )?;
    // Open breakers are retried almost at once, so that recovery needs no long waits.
    let cooldown = Duration::from_millis(20);
    let group = config.build_groups(&SelectorPolicy {
        open_threshold: 1,
        base_cooldown: cooldown,
        max_cooldown: cooldown,
        min_state_hold: Duration::ZERO,
        recovery_successes: 1,
        ..SelectorPolicy::default()
    })?["auto"]
        .clone();
    let (socks_port, socks_task) = start_socks(group.clone()).await?;
    let (dns, dns_task) = start_split_dns(
        domestic,
        Router::new(RoutingTable::new("auto")),
        group.clone(),
        &[],
    )
    .await?;
    let echo_works = async |message: &str| {
        let (mut client, reply) = socks_connect(socks_port, echo_port).await?;
        assert_eq!(reply, 0x00, "{message}");
        assert_echo(&mut client, message.as_bytes()).await?;
        anyhow::Ok(client)
    };

    // The primary is down from the start.
    echo_works("primary down").await?;
    let answer = resolve_name(dns, "first.example", TYPE_A).await?;
    assert_eq!(answer, (0, Some(BACKUP)));
    assert!(primary.accepted() > 0, "the primary is tried first");
    assert_eq!(group.health("primary"), Some(HealthState::Open));
    assert_eq!(group.health("backup"), Some(HealthState::Healthy));

    // It recovers, and no connection fails while it takes over again.
    primary.turn_on();
    timeout(STEP, async {
        while group.health("primary") != Some(HealthState::Healthy) {
            echo_works("primary recovering").await?;
            tokio::time::sleep(cooldown / 4).await;
        }
        anyhow::Ok(())
    })
    .await
    .context("the primary does not recover")??;

    // Only the primary is left. Encrypted DNS moves to it from the lost stream.
    let mut pooled = echo_works("on the primary").await?;
    backup.turn_off().await?;
    assert_echo(&mut pooled, b"unaffected by the backup").await?;
    let answer = resolve_name(dns, "second.example", TYPE_A).await?;
    assert_eq!(answer, (0, Some(PRIMARY)));

    // The primary drops while its session is pooled and in use. The open connection ends
    // instead of hanging, and everything new goes through the backup.
    backup.turn_on();
    primary.turn_off().await?;
    let ended = timeout(STEP, pooled.read(&mut [0_u8; 1]))
        .await
        .context("a connection hangs on the lost relay")?;
    assert!(matches!(ended, Ok(0) | Err(_)), "{ended:?}");
    let messages: Vec<_> = (0..8).map(|index| format!("burst {index}")).collect();
    let (first, second, third, answer) = tokio::join!(
        echo_works(&messages[0]),
        echo_works(&messages[1]),
        echo_works(&messages[2]),
        resolve_name(dns, "third.example", TYPE_A),
    );
    let _open = [first?, second?, third?];
    assert_eq!(answer?, (0, Some(BACKUP)));
    for message in &messages[3..] {
        echo_works(message).await?;
    }
    assert_eq!(group.health("backup"), Some(HealthState::Healthy));
    assert_eq!(taken(&domestic_questions), Vec::<String>::new());

    socks_task.abort();
    stop(dns_task).await;
    for task in [
        primary_proxy,
        backup_proxy,
        primary_dns_task,
        backup_dns_task,
        domestic_task,
        echo_task,
    ] {
        task.abort();
    }
    stop(primary_task).await;
    stop(backup_task).await;
    Ok(())
}

#[tokio::test]
async fn fixed_region_traffic_never_reaches_another_region() -> anyhow::Result<()> {
    let pki = self_signed_pki()?;
    let (echo_port, echo_task) = start_echo().await?;
    let (auto_relay, auto_targets, auto_task) = start_recording_relay(&pki, echo_port).await?;
    let (auto_port, auto, auto_proxy) = switched_proxy(auto_relay, true).await?;
    let (us_port, us, us_proxy) = switched_proxy(auto_relay, false).await?;
    let config = ResolvedConfig::from_toml_str(
        &format!(
            r#"
schema_version = 1
{}{}
[[groups]]
name = "auto"
members = ["hongkong"]

[[groups]]
name = "us"
members = ["virginia"]
on_failure = "reject"

[[inbounds]]
name = "socks-auto"
listen = "127.0.0.1:0"
group = "auto"

[[inbounds]]
name = "socks-us"
listen = "127.0.0.1:0"
group = "us"
"#,
            h2_relay_with_token("hongkong", auto_port, &pki.certificate, TOKEN),
            h2_relay_with_token("virginia", us_port, &pki.certificate, TOKEN),
        ),
        None,
        &Overrides::default(),
    )?;
    let router = config.build_router()?;
    let groups = Arc::new(config.build_groups(&SelectorPolicy::default())?);
    let direct = Recorded::default();
    let start_inbound = |name: &str| {
        let connector = RecordingDirect {
            backend: echo_port,
            addresses: direct.clone(),
        };
        start_socks(Arc::new(RoutedOpener::new(
            name,
            router.clone(),
            groups.clone(),
            Arc::new(connector),
        )))
    };
    let (auto_socks, auto_socks_task) = start_inbound("socks-auto").await?;
    let (us_socks, us_socks_task) = start_inbound("socks-us").await?;
    let us_is_refused = async |name: &str| {
        let (mut client, reply) = socks_connect_name(us_socks, name).await?;
        assert_eq!(reply, SOCKS_GENERAL_FAILURE, "{name}");
        let mut rest = Vec::new();
        timeout(STEP, client.read_to_end(&mut rest)).await??;
        assert!(rest.is_empty(), "data after the refusal");
        anyhow::Ok(())
    };

    // Enough attempts to open the breaker, so both a failing relay and an empty choice
    // of relays are covered.
    for index in 0..5 {
        us_is_refused(&format!("us-{index}.example")).await?;
    }
    assert!(groups["us"].open_dns(&ctx()).await.is_err());
    assert!(us.accepted() > 0, "the us relay is tried");
    assert_eq!(groups["us"].health("virginia"), Some(HealthState::Open));
    assert_eq!(auto.accepted(), 0, "connections to the auto relay");
    assert_eq!(taken(&auto_targets), Vec::<String>::new());

    let (mut client, reply) = socks_connect_name(auto_socks, "auto.example").await?;
    assert_eq!(reply, SOCKS_SUCCEEDED);
    assert_echo(&mut client, b"auto works").await?;
    assert_eq!(taken(&auto_targets), ["auto.example:443"]);

    // An established session to the healthy relay is no temptation either.
    us_is_refused("us-again.example").await?;
    assert_echo(&mut client, b"auto still works").await?;
    assert_eq!(auto.accepted(), 1, "connections to the auto relay");
    assert_eq!(taken(&auto_targets), Vec::<String>::new());
    assert_eq!(
        groups["auto"].health("hongkong"),
        Some(HealthState::Healthy)
    );
    assert_eq!(taken(&direct), Vec::<String>::new());

    for task in [
        auto_socks_task,
        us_socks_task,
        auto_proxy,
        us_proxy,
        auto_task,
        echo_task,
    ] {
        task.abort();
    }
    Ok(())
}

#[tokio::test]
async fn split_dns_shows_domestic_resolvers_only_direct_names() -> anyhow::Result<()> {
    const DOMESTIC: [u8; 4] = [114, 114, 1, 1];
    const REMOTE: [u8; 4] = [93, 184, 216, 34];
    const UNKNOWN: &str = "unknown-site.org";
    let pki = self_signed_pki()?;
    let (domestic, domestic_questions, domestic_task) = start_recording_dns(DOMESTIC).await?;
    let (remote, remote_questions, remote_task) = start_recording_dns(REMOTE).await?;
    let (relay_port, relay_task) =
        serve_config(tls_relay_config(&pki, &[443])?.with_dns_upstream(remote)).await?;
    let group = group(vec![(
        "hk",
        Carrier::H2Stream(h2_transport(relay_port, &pki.certificate, 1)?),
    )])?;
    let legacy = Arc::new(RelayGroup::new(
        "legacy",
        vec![("h1".to_owned(), carrier(relay_port, &pki.certificate)?)],
        SelectorPolicy::default(),
        GroupFailurePolicy::Reject,
    )?);
    let mut domains = DomainRuleSet::builder();
    domains.add("example.cn", &RouteAction::Direct)?;
    domains.add("legacy.example", &RouteAction::Group("legacy".into()))?;
    domains.add("missing.example", &RouteAction::Group("missing".into()))?;
    let table = RoutingTable::new("auto").with_domains(domains.build());
    let (dns, dns_task) = start_split_dns(domestic, Router::new(table), group, &[legacy]).await?;

    let answer = resolve_name(dns, "www.example.cn", TYPE_A).await?;
    assert_eq!(answer, (0, Some(DOMESTIC)));
    assert_eq!(taken(&domestic_questions), ["www.example.cn 1"]);
    assert_eq!(taken(&remote_questions), Vec::<String>::new());

    // Names that merely resemble a direct one are proxied like any other.
    for name in [UNKNOWN, "notexample.cn", "example.cn.unknown-site.org"] {
        let answer = resolve_name(dns, name, TYPE_A).await?;
        assert_eq!(answer, (0, Some(REMOTE)), "{name}");
        assert_eq!(taken(&remote_questions), [format!("{name} 1")]);
    }

    // `NODATA`, made up locally: neither resolver is asked.
    for qtype in [TYPE_AAAA, TYPE_HTTPS, TYPE_SVCB, TYPE_ANY] {
        let answer = resolve_name(dns, UNKNOWN, qtype).await?;
        assert_eq!(answer, (0, None), "type {qtype}");
    }
    // Neither the h1-only group nor the missing group has a DNS resolver slot.
    for name in ["legacy.example", "missing.example"] {
        assert_eq!(resolve_name(dns, name, TYPE_A).await?, (2, None), "{name}");
    }
    assert_eq!(taken(&remote_questions), Vec::<String>::new());
    assert_eq!(taken(&domestic_questions), Vec::<String>::new());

    stop(dns_task).await;
    stop(relay_task).await;
    for task in [domestic_task, remote_task] {
        task.abort();
    }
    Ok(())
}

#[tokio::test]
async fn domain_rules_resolve_through_their_own_group() -> anyhow::Result<()> {
    const DOMESTIC: [u8; 4] = [114, 114, 1, 1];
    const AUTO: [u8; 4] = [93, 184, 216, 1];
    const US: [u8; 4] = [93, 184, 216, 2];
    const SERVFAIL: (u8, Option<[u8; 4]>) = (2, None);
    let pki = self_signed_pki()?;
    // Each relay has its own resolver, so an answer tells which relay carried the query.
    let (domestic, domestic_questions, domestic_task) = start_recording_dns(DOMESTIC).await?;
    let (auto_dns, auto_questions, auto_dns_task) = start_recording_dns(AUTO).await?;
    let (us_dns, us_questions, us_dns_task) = start_recording_dns(US).await?;
    let relay = |dns| anyhow::Ok(tls_relay_config(&pki, &[443])?.with_dns_upstream(dns));
    let (auto_relay, auto_task) = serve_config(relay(auto_dns)?).await?;
    let (us_relay, us_task) = serve_config(relay(us_dns)?).await?;
    // The default group is down from the start.
    let (auto_port, auto, auto_proxy) = switched_proxy(auto_relay, false).await?;
    let (us_port, us, us_proxy) = switched_proxy(us_relay, true).await?;

    let config = ResolvedConfig::from_toml_str(
        &format!(
            r#"
schema_version = 1
{}{}
[[groups]]
name = "auto"
members = ["tokyo"]

[[groups]]
name = "us"
members = ["virginia"]

[[inbounds]]
name = "socks"
listen = "127.0.0.1:0"
group = "auto"

[[routing.rules]]
domain = "us.example"
action = "group:us"

[dns]
listen = "127.0.0.1:0"
domestic_upstreams = ["{domestic}"]
relay_group = "auto"
"#,
            h2_relay_with_token("tokyo", auto_port, &pki.certificate, TOKEN),
            h2_relay_with_token("virginia", us_port, &pki.certificate, TOKEN),
        ),
        None,
        &Overrides::default(),
    )?;
    let spec = config.dns.as_ref().context("[dns] is configured")?;
    // Open breakers are retried almost at once, so that recovery needs no long waits.
    let cooldown = Duration::from_millis(20);
    let groups = config.build_groups(&SelectorPolicy {
        base_cooldown: cooldown,
        max_cooldown: cooldown,
        min_state_hold: Duration::ZERO,
        ..SelectorPolicy::default()
    })?;
    let server = DnsServer::new(
        spec.options.clone(),
        config.build_router()?,
        groups[&spec.relay_group].clone(),
        None,
    )
    .with_groups(groups.values());
    let listeners = DnsListeners::bind(&spec.listen).await?;
    let dns = listeners.local_addr()?;
    let dns_task = tokio::spawn(Arc::new(server).serve(listeners));

    // Names without a rule fail with the default group, but the names of `us` do not.
    let answer = resolve_name(dns, "unknown.example", TYPE_A).await?;
    assert_eq!(answer, SERVFAIL);
    let attempts = auto.accepted();
    assert!(attempts > 0, "the default group is tried");
    for name in ["us.example", "www.us.example"] {
        let answer = resolve_name(dns, name, TYPE_A).await?;
        assert_eq!(answer, (0, Some(US)), "{name}");
    }
    assert_eq!(auto.accepted(), attempts, "connections to the auto relay");
    assert_eq!(taken(&us_questions), ["us.example 1", "www.us.example 1"]);
    assert_eq!(taken(&auto_questions), Vec::<String>::new());

    // The other way round: the names of `us` never move to another region.
    auto.turn_on();
    us.turn_off().await?;
    let recovered = timeout(STEP, async {
        // Every name is new, because failures are remembered for a moment.
        for index in 0.. {
            let name = format!("auto-{index}.example");
            if resolve_name(dns, &name, TYPE_A).await? == (0, Some(AUTO)) {
                break;
            }
            tokio::time::sleep(cooldown).await;
        }
        anyhow::Ok(())
    });
    recovered.await.context("no recovery")??;
    taken(&auto_questions);
    let answer = resolve_name(dns, "new.us.example", TYPE_A).await?;
    assert_eq!(answer, SERVFAIL);
    assert_eq!(taken(&auto_questions), Vec::<String>::new());
    assert_eq!(taken(&us_questions), Vec::<String>::new());
    assert_eq!(taken(&domestic_questions), Vec::<String>::new());

    stop(dns_task).await;
    for task in [
        auto_proxy,
        us_proxy,
        auto_dns_task,
        us_dns_task,
        domestic_task,
    ] {
        task.abort();
    }
    stop(auto_task).await;
    stop(us_task).await;
    Ok(())
}

/// Runs the real binary with a relay that is down and one that rejects the token, and
/// checks what `qiankui status` and the status file reveal.
#[cfg(unix)]
#[tokio::test]
async fn status_shows_failing_relays_without_secrets() -> anyhow::Result<()> {
    use qiankui::status::read_snapshot;
    use std::{
        io::BufRead as _,
        process::{Command as Process, Stdio},
    };

    const WRONG_TOKEN: &str = "hunter2-is-not-the-right-password";
    const VISITED: &str = "private-destination.example";

    let pki = self_signed_pki()?;
    let (relay_port, relay_task) = serve_config(tls_relay_config(&pki, &[443])?).await?;
    let (down_port, _, down_proxy) = switched_proxy(relay_port, false).await?;
    let directory = tempfile::tempdir()?;
    let config_path = directory.path().join("config.toml");
    let status_path = directory.path().join("status.toml");
    std::fs::write(
        &config_path,
        format!(
            r#"
schema_version = 1
{}{}
[[groups]]
name = "down"
members = ["unreachable"]

[[groups]]
name = "denied"
members = ["strict"]

[[inbounds]]
name = "first"
listen = "127.0.0.1:0"
group = "down"

[[inbounds]]
name = "second"
listen = "127.0.0.1:0"
group = "denied"

[dns]
listen = "127.0.0.1:0"
relay_group = "down"
domestic_upstreams = ["127.0.0.1:9"]
"#,
            h2_relay_with_token("unreachable", down_port, &pki.certificate, TOKEN),
            h2_relay_with_token("strict", relay_port, &pki.certificate, WRONG_TOKEN),
        ),
    )?;
    let mut client = Client(
        Process::new(env!("CARGO_BIN_EXE_qiankui"))
            .arg("--config")
            .arg(&config_path)
            .arg("--status-file")
            .arg(&status_path)
            .env_remove("QIANKUI_TOKEN")
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?,
    );
    // The client announces both inbounds and then DNS; the pipe stays open until the end.
    let output = client.0.stdout.take().context("stdout is piped")?;
    let announced = tokio::task::spawn_blocking(move || {
        let mut lines = std::io::BufReader::new(output).lines();
        let addresses: Vec<SocketAddr> = lines
            .by_ref()
            .map_while(Result::ok)
            .filter_map(|line| {
                let (_, rest) = line.split_once(" listening on ")?;
                rest.split(' ').next()?.parse().ok()
            })
            .take(3)
            .collect();
        (addresses, lines)
    });
    let (addresses, _output) = timeout(STEP, announced).await??;
    let [down, denied, dns] = addresses[..] else {
        anyhow::bail!("the client announced {addresses:?}");
    };

    for _ in 0..3 {
        let (_, reply) = socks_connect_name(down.port(), VISITED).await?;
        assert_eq!(reply, SOCKS_GENERAL_FAILURE);
    }
    let (_, reply) = socks_connect_name(denied.port(), VISITED).await?;
    assert_eq!(reply, SOCKS_GENERAL_FAILURE);
    let answer = resolve_name(dns, VISITED, TYPE_A).await?;
    assert_eq!(answer, (2, None), "SERVFAIL");

    // SIGHUP makes the client write its status at once.
    client.signal("-HUP")?;
    let snapshot = timeout(STEP, async {
        loop {
            if let Ok(snapshot) = read_snapshot(&status_path)
                && snapshot.groups.iter().any(|group| group.name == "down")
                && snapshot
                    .recent_events
                    .iter()
                    .any(|event| event.message.contains("SIGHUP"))
            {
                break snapshot;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .context("no status after SIGHUP")?;
    let health = |name: &str| {
        let group = snapshot.groups.iter().find(|group| group.name == name)?;
        let member = group.members.first()?;
        Some((member.health_state.as_str(), member.openings))
    };
    assert_eq!(health("down"), Some(("open", 1)));
    // Over HTTP/2, a relay answers a wrong token like any stray request, with a 404.
    assert_eq!(health("denied"), Some(("suspect", 0)));

    let status_command = || {
        Process::new(env!("CARGO_BIN_EXE_qiankui"))
            .arg("--status-file")
            .arg(&status_path)
            .arg("status")
            .env_remove("QIANKUI_TOKEN")
            .output()
    };
    let shown = status_command()?;
    assert!(shown.status.success(), "{shown:?}");
    let shown = String::from_utf8(shown.stdout)?;
    for expected in [
        "): running",
        "Group down (on_failure = reject):",
        "Group denied (on_failure = reject):",
        "group down member unreachable: healthy -> open",
        "encrypted DNS failed",
    ] {
        assert!(shown.contains(expected), "no {expected:?} in:\n{shown}");
    }
    let member = shown
        .lines()
        .find(|line| line.trim_start().starts_with("unreachable "))
        .context("the open member is listed")?;
    assert_eq!(
        member.split_whitespace().collect::<Vec<_>>(),
        ["unreachable", "open", "openings", "1"]
    );

    let stored = std::fs::read_to_string(&status_path)?;
    for secret in [TOKEN, WRONG_TOKEN, VISITED, "Bearer"] {
        assert!(!shown.contains(secret), "{secret:?} in:\n{shown}");
        assert!(!stored.contains(secret), "{secret:?} in:\n{stored}");
    }

    drop(client);
    down_proxy.abort();
    stop(relay_task).await;
    Ok(())
}
