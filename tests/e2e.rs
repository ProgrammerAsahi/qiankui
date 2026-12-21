use std::{
    collections::HashSet,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use qiankui::{
    Target, TransportError,
    auth::Token,
    config::{Overrides, ResolvedConfig},
    policy::Policy,
    relay::{self, RelayConfig},
    selector::{GroupFailurePolicy, HealthState, RelayGroup, SelectorPolicy},
    socks5,
    transport::{
        CaMode, Carrier, HttpConnectOptions, HttpConnectTransport, OpenContext, StreamOpener,
    },
};
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, CertifiedKey, IsCa, KeyPair,
    generate_simple_self_signed,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinHandle,
    time::timeout,
};

const TOKEN: &str = "a-test-token-longer-than-16-bytes";
const STEP: Duration = Duration::from_secs(10);

struct Pki {
    _directory: tempfile::TempDir,
    certificate: PathBuf,
    key: PathBuf,
}

fn self_signed_pki() -> anyhow::Result<Pki> {
    let directory = tempfile::tempdir()?;
    let CertifiedKey { cert, signing_key } =
        generate_simple_self_signed(vec!["localhost".to_owned(), "127.0.0.1".to_owned()])?;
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
schema_version = 2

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
