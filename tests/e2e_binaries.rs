//! End-to-end tests that run the real `qiankui` and `qiankui-relay` binaries together.
//!
//! Everything listens on OS-assigned loopback ports. Children are killed and reaped when
//! their guard drops, and on Linux the kernel also kills them if the test thread dies, so
//! that no failure leaves a process behind.

#![cfg(unix)]

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    fs,
    io::{self, Read},
    net::{Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use bytes::Bytes;
use qiankui::status::{StatusSnapshot, read_snapshot};
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    task::JoinHandle,
    time::{sleep, timeout},
};
use tokio_rustls::{
    TlsAcceptor, TlsConnector,
    client::TlsStream,
    rustls::{
        self, ClientConfig, RootCertStore, ServerConfig,
        pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName},
    },
};

const TOKEN: &str = "e2e-canary-token-7Qm2x9LpZs4VbN8d";
const WRONG_TOKEN: &str = "e2e-wrong-token-Kd83hJs02LqPz71m";
const SECRET_PATH: &str = "/e2e-canary-path-9f3ac1d07b52";
const COMPAT_PATH: &str = "/e2e-compat_canary.4b~7d19/ws-c02f";
const PHONE_UUID: &str = "7d9f2c1a-44be-4f06-9a31-5ce8b0d6a2f4";
const LAPTOP_UUID: &str = "e1b4a907-6c23-48d5-b7fa-09d2c5813e6b";
/// Upper bound for any single step, generous enough for a loaded machine.
const STEP: Duration = Duration::from_secs(20);
/// The drain window of `qiankui-relay`, which has no command line flag for it.
const RELAY_DRAIN: Duration = Duration::from_secs(5);

const TYPE_A: u16 = 1;
const TYPE_AAAA: u16 = 28;
const TYPE_HTTPS: u16 = 65;
const RCODE_SERVFAIL: u8 = 2;

// ---------------------------------------------------------------------------------------
// Processes
// ---------------------------------------------------------------------------------------

type Buffer = Arc<Mutex<Vec<u8>>>;

/// A running binary. Dropping it kills and reaps the process.
struct Proc {
    name: String,
    child: Child,
    stdout: Buffer,
    stderr: Buffer,
    readers: Vec<thread::JoinHandle<()>>,
}

fn drain(mut pipe: impl Read + Send + 'static, into: Buffer) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let mut chunk = [0_u8; 4096];
        while let Ok(read) = pipe.read(&mut chunk) {
            if read == 0 {
                break;
            }
            into.lock().unwrap().extend_from_slice(&chunk[..read]);
        }
    })
}

fn text(buffer: &Buffer) -> String {
    String::from_utf8_lossy(&buffer.lock().unwrap()).into_owned()
}

impl Proc {
    /// Must be called on the test thread: the parent-death signal follows the thread that
    /// spawned the child.
    fn spawn(name: &str, mut command: Command) -> Self {
        command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::process::CommandExt;
            // SAFETY: `prctl` is async-signal-safe and touches no memory of the parent.
            unsafe {
                command.pre_exec(|| {
                    if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 {
                        return Err(io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
        }
        let mut child = command.spawn().expect("spawn");
        let (stdout, stderr) = (Buffer::default(), Buffer::default());
        let readers = vec![
            drain(child.stdout.take().unwrap(), stdout.clone()),
            drain(child.stderr.take().unwrap(), stderr.clone()),
        ];
        Self {
            name: name.to_owned(),
            child,
            stdout,
            stderr,
            readers,
        }
    }

    /// Everything printed so far.
    fn output(&self) -> String {
        text(&self.stdout) + &text(&self.stderr)
    }

    /// Waits until `needle` has been printed at least `times` times.
    async fn wait_for(&mut self, needle: &str, times: usize) {
        let started = Instant::now();
        loop {
            if self.output().matches(needle).count() >= times {
                return;
            }
            let exited = self.child.try_wait().unwrap();
            assert!(
                exited.is_none() && started.elapsed() < STEP,
                "{} never printed {needle:?} {times} time(s) (exit: {exited:?}):\n{}",
                self.name,
                self.output()
            );
            sleep(Duration::from_millis(10)).await;
        }
    }

    /// The address at the start of what follows `prefix` on a complete stdout line.
    async fn address_after(&mut self, prefix: &str) -> SocketAddr {
        self.wait_for(prefix, 1).await;
        let started = Instant::now();
        loop {
            let stdout = text(&self.stdout);
            if let Some((_, rest)) = stdout.split_once(prefix)
                && let Some((line, _)) = rest.split_once('\n')
            {
                return line.split(' ').next().unwrap().parse().expect("address");
            }
            assert!(started.elapsed() < STEP, "no full line in:\n{stdout}");
            sleep(Duration::from_millis(10)).await;
        }
    }

    fn signal(&self, signal: &str) {
        let status = Command::new("kill")
            .args([signal, &self.child.id().to_string()])
            .status()
            .expect("kill");
        assert!(status.success(), "could not signal {}", self.name);
    }

    fn is_running(&mut self) -> bool {
        self.child.try_wait().unwrap().is_none()
    }

    /// Waits for the process to end by itself and collects all of its output.
    async fn wait_exit(&mut self) -> ExitStatus {
        let started = Instant::now();
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                self.join_readers();
                return status;
            }
            assert!(
                started.elapsed() < STEP,
                "{} did not exit:\n{}",
                self.name,
                self.output()
            );
            sleep(Duration::from_millis(10)).await;
        }
    }

    fn join_readers(&mut self) {
        for reader in self.readers.drain(..) {
            let _ = reader.join();
        }
    }

    /// Kills the process, reaps it, and returns everything it printed.
    fn stop(&mut self) -> String {
        let _ = self.child.kill();
        let _ = self.child.wait();
        self.join_readers();
        self.output()
    }
}

impl Drop for Proc {
    fn drop(&mut self) {
        let output = self.stop();
        if thread::panicking() {
            eprintln!("--- output of {} ---\n{output}", self.name);
        }
    }
}

fn binary(path: &str, directory: &Path) -> Command {
    let mut command = Command::new(path);
    command.current_dir(directory);
    for variable in [
        "QIANKUI_TOKEN",
        "QIANKUI_CONFIG",
        "QIANKUI_STATUS_FILE",
        "QIANKUI_RELAY_PATH",
        "QIANKUI_COMPAT_WS_PATH",
        "QIANKUI_COMPAT_WS_UUID",
    ] {
        command.env_remove(variable);
    }
    command
}

fn assert_no_secrets(shown: &str) {
    assert!(!shown.is_empty(), "nothing was captured to inspect");
    for secret in [
        TOKEN,
        WRONG_TOKEN,
        &SECRET_PATH[1..],
        &COMPAT_PATH[1..],
        // The part that survives percent-encoding.
        "4b~7d19",
        PHONE_UUID,
        LAPTOP_UUID,
    ] {
        assert!(!shown.contains(secret), "{secret:?} was printed:\n{shown}");
    }
}

// ---------------------------------------------------------------------------------------
// Certificates and files
// ---------------------------------------------------------------------------------------

struct Ca {
    issuer: Issuer<'static, KeyPair>,
    pem: String,
    der: CertificateDer<'static>,
}

struct Leaf {
    cert_pem: String,
    key_pem: String,
    cert_der: CertificateDer<'static>,
    key_der: Vec<u8>,
}

impl Ca {
    fn new() -> Self {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(Vec::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let certificate = params.self_signed(&key).unwrap();
        Self {
            pem: certificate.pem(),
            der: certificate.der().clone(),
            issuer: Issuer::new(params, key),
        }
    }

    fn leaf(&self) -> Leaf {
        self.leaf_for("127.0.0.1")
    }

    fn leaf_for(&self, name: &str) -> Leaf {
        let key = KeyPair::generate().unwrap();
        let certificate = CertificateParams::new(vec![name.to_owned()])
            .unwrap()
            .signed_by(&key, &self.issuer)
            .unwrap();
        Leaf {
            cert_pem: certificate.pem(),
            key_pem: key.serialize_pem(),
            cert_der: certificate.der().clone(),
            key_der: key.serialize_der(),
        }
    }
}

/// A directory with a CA, a server certificate, the token, and the secret path.
struct Sandbox {
    directory: tempfile::TempDir,
    ca: Ca,
    leaf: Leaf,
}

impl Sandbox {
    fn new() -> Self {
        let directory = tempfile::tempdir().unwrap();
        let ca = Ca::new();
        let leaf = ca.leaf();
        let sandbox = Self {
            directory,
            ca,
            leaf,
        };
        sandbox.write("ca.pem", &sandbox.ca.pem);
        sandbox.write("cert.pem", &sandbox.leaf.cert_pem);
        sandbox.write("key.pem", &sandbox.leaf.key_pem);
        sandbox.write("token", &format!("{TOKEN}\n"));
        sandbox.write("relay.path", &format!("{SECRET_PATH}\n"));
        sandbox
    }

    fn path(&self, file: &str) -> PathBuf {
        self.directory.path().join(file)
    }

    fn write(&self, file: &str, contents: &str) {
        fs::write(self.path(file), contents).unwrap();
    }
}

// ---------------------------------------------------------------------------------------
// The relay and the client
// ---------------------------------------------------------------------------------------

#[derive(Clone, Copy)]
enum Mode {
    H2c,
    Tls,
    H2Only,
}

struct Relay {
    process: Proc,
    address: SocketAddr,
}

async fn start_relay(sandbox: &Sandbox, mode: Mode, ports: &[u16], extra: &[&str]) -> Relay {
    let mut command = binary(
        env!("CARGO_BIN_EXE_qiankui-relay"),
        sandbox.directory.path(),
    );
    command
        .args(["--listen", "127.0.0.1:0", "--allow-private"])
        .args(["--path-file", "relay.path"])
        .env("QIANKUI_TOKEN", TOKEN);
    if !ports.is_empty() {
        let ports: Vec<_> = ports.iter().map(u16::to_string).collect();
        command.args(["--ports", &ports.join(",")]);
    }
    match mode {
        Mode::H2c => command.arg("--h2c"),
        Mode::Tls => command.args(["--cert", "cert.pem", "--key", "key.pem"]),
        Mode::H2Only => command.args(["--cert", "cert.pem", "--key", "key.pem", "--h2-only"]),
    };
    command.args(extra);
    let mut process = Proc::spawn("qiankui-relay", command);
    let address = process.address_after("listening on ").await;
    process.wait_for("Allowed destination ports", 1).await;
    Relay { process, address }
}

/// An `h2-stream` relay entry; `extra` holds further fields, one per line.
fn relay_entry(name: &str, address: SocketAddr, token: &str, path: &str, extra: &str) -> String {
    format!(
        "[[relays]]\nname = \"{name}\"\ntransport = \"h2-stream\"\n\
         endpoint = \"https://{address}\"\nca = \"ca.pem\"\nca_mode = \"custom_only\"\n\
         token = \"{token}\"\npath = \"{path}\"\n{extra}\n"
    )
}

fn good_relay(name: &str, address: SocketAddr) -> String {
    relay_entry(name, address, TOKEN, SECRET_PATH, "")
}

/// A group that rejects when no member works, and a SOCKS5 inbound of the same name.
fn group(name: &str, members: &[&str]) -> String {
    let members: Vec<_> = members
        .iter()
        .map(|member| format!("\"{member}\""))
        .collect();
    format!(
        "[[groups]]\nname = \"{name}\"\nmembers = [{}]\non_failure = \"reject\"\n\
         [[inbounds]]\nname = \"{name}\"\nlisten = \"127.0.0.1:0\"\ngroup = \"{name}\"\n",
        members.join(", ")
    )
}

struct Client {
    process: Proc,
    /// SOCKS5 listeners by group name.
    socks: HashMap<String, SocketAddr>,
    dns: Option<SocketAddr>,
}

impl Client {
    fn socks(&self, group: &str) -> SocketAddr {
        self.socks[group]
    }
}

/// Starts `qiankui` with `config`, waiting for a SOCKS5 listener for each of `groups`.
async fn start_client(
    sandbox: &Sandbox,
    config: &str,
    groups: &[&str],
    status_file: Option<&str>,
) -> Client {
    sandbox.write("client.toml", config);
    let mut command = binary(env!("CARGO_BIN_EXE_qiankui"), sandbox.directory.path());
    command.args(["--config", "client.toml"]);
    if let Some(file) = status_file {
        command.args(["--status-file", file]);
    }
    let mut process = Proc::spawn("qiankui", command);
    let mut socks = HashMap::new();
    for name in groups {
        let marker = format!(" -> group {name} [");
        process.wait_for(&marker, 1).await;
        let stdout = text(&process.stdout);
        let line = stdout.lines().find(|line| line.contains(&marker)).unwrap();
        let address = line
            .strip_prefix("Qiankui socks5 listening on ")
            .and_then(|rest| rest.split(' ').next())
            .expect("a SOCKS5 line");
        socks.insert((*name).to_owned(), address.parse().unwrap());
    }
    let dns = if config.contains("[dns]") {
        Some(process.address_after("Qiankui dns listening on ").await)
    } else {
        None
    };
    Client {
        process,
        socks,
        dns,
    }
}

// ---------------------------------------------------------------------------------------
// Targets, forwarders, and SOCKS5
// ---------------------------------------------------------------------------------------

/// A TCP echo target that counts the connections it receives.
struct Echo {
    port: u16,
    accepted: Arc<AtomicUsize>,
}

impl Echo {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let accepted = Arc::new(AtomicUsize::new(0));
        let counter = accepted.clone();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                counter.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let (mut reader, mut writer) = stream.split();
                    if tokio::io::copy(&mut reader, &mut writer).await.is_ok() {
                        let _ = writer.shutdown().await;
                    }
                });
            }
        });
        Self { port, accepted }
    }

    fn accepted(&self) -> usize {
        self.accepted.load(Ordering::SeqCst)
    }
}

/// A forwarder in front of a relay that counts connections and bytes sent to the relay.
/// With a TLS acceptor it stands for a TLS-terminating front door.
struct Tap {
    address: SocketAddr,
    backend: Arc<Mutex<SocketAddr>>,
    connections: Arc<AtomicUsize>,
    bytes: Arc<AtomicUsize>,
}

async fn forward(
    mut from: impl AsyncRead + Unpin,
    mut to: impl AsyncWrite + Unpin,
    counter: Option<Arc<AtomicUsize>>,
) {
    let mut chunk = vec![0_u8; 16 * 1024];
    while let Ok(read) = from.read(&mut chunk).await {
        if read == 0 {
            break;
        }
        if let Some(counter) = &counter {
            counter.fetch_add(read, Ordering::SeqCst);
        }
        if to.write_all(&chunk[..read]).await.is_err() || to.flush().await.is_err() {
            break;
        }
    }
    let _ = to.shutdown().await;
}

async fn bridge<S>(client: S, backend: SocketAddr, bytes: Arc<AtomicUsize>)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // A backend that is gone closes the client connection.
    let Ok(mut server) = TcpStream::connect(backend).await else {
        return;
    };
    let (client_read, client_write) = tokio::io::split(client);
    let (server_read, server_write) = server.split();
    tokio::join!(
        forward(client_read, server_write, Some(bytes)),
        forward(server_read, client_write, None),
    );
}

impl Tap {
    async fn start(backend: SocketAddr) -> Self {
        Self::listen(backend, None).await
    }

    async fn listen(backend: SocketAddr, tls: Option<TlsAcceptor>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tap = Self {
            address: listener.local_addr().unwrap(),
            backend: Arc::new(Mutex::new(backend)),
            connections: Arc::default(),
            bytes: Arc::default(),
        };
        let (backend, connections, bytes) = (
            tap.backend.clone(),
            tap.connections.clone(),
            tap.bytes.clone(),
        );
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                connections.fetch_add(1, Ordering::SeqCst);
                let backend = *backend.lock().unwrap();
                let (bytes, tls) = (bytes.clone(), tls.clone());
                tokio::spawn(async move {
                    match tls {
                        Some(acceptor) => {
                            if let Ok(stream) = acceptor.accept(stream).await {
                                bridge(stream, backend, bytes).await;
                            }
                        }
                        None => bridge(stream, backend, bytes).await,
                    }
                });
            }
        });
        tap
    }

    fn retarget(&self, backend: SocketAddr) {
        *self.backend.lock().unwrap() = backend;
    }

    fn connections(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }

    fn counts(&self) -> (usize, usize) {
        (self.connections(), self.bytes.load(Ordering::SeqCst))
    }

    /// The counts once nothing has moved for a while.
    async fn settled(&self) -> (usize, usize) {
        let started = Instant::now();
        loop {
            let before = self.counts();
            sleep(Duration::from_millis(300)).await;
            if self.counts() == before {
                return before;
            }
            assert!(started.elapsed() < STEP, "the forwarder never settled");
        }
    }
}

/// Asks the SOCKS5 proxy for `host:port`; the error is the reply code of a refusal.
async fn socks(proxy: SocketAddr, host: &str, port: u16) -> Result<TcpStream, u8> {
    timeout(STEP, async {
        let mut stream = TcpStream::connect(proxy).await.unwrap();
        stream.write_all(&[5, 1, 0]).await.unwrap();
        let mut greeting = [0_u8; 2];
        stream.read_exact(&mut greeting).await.unwrap();
        assert_eq!(greeting, [5, 0]);
        let mut request = vec![5, 1, 0];
        match host.parse::<Ipv4Addr>() {
            Ok(ip) => {
                request.push(1);
                request.extend_from_slice(&ip.octets());
            }
            Err(_) => {
                request.extend_from_slice(&[3, host.len() as u8]);
                request.extend_from_slice(host.as_bytes());
            }
        }
        request.extend_from_slice(&port.to_be_bytes());
        stream.write_all(&request).await.unwrap();
        let mut reply = [0_u8; 10];
        stream.read_exact(&mut reply).await.unwrap();
        match reply[1] {
            0 => Ok(stream),
            code => Err(code),
        }
    })
    .await
    .expect("SOCKS5 reply in time")
}

/// Bytes that differ between seeds and positions, so reordering or loss is visible.
fn payload(seed: u64, length: usize) -> Vec<u8> {
    let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    (0..length)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state as u8
        })
        .collect()
}

/// Sends `data` while reading it back, and compares byte for byte.
async fn exchange(stream: &mut TcpStream, data: &[u8]) -> io::Result<()> {
    let (mut reader, mut writer) = stream.split();
    let mut echoed = vec![0_u8; data.len()];
    timeout(STEP, async {
        tokio::try_join!(writer.write_all(data), reader.read_exact(&mut echoed))
    })
    .await
    .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
    assert!(echoed == data, "the echoed bytes differ");
    Ok(())
}

/// Half-closes the stream and expects a clean end with nothing left over.
async fn finish(mut stream: TcpStream) {
    stream.shutdown().await.unwrap();
    let mut rest = Vec::new();
    timeout(STEP, stream.read_to_end(&mut rest))
        .await
        .expect("end of stream in time")
        .expect("a clean end of stream");
    assert!(rest.is_empty(), "{} unexpected bytes", rest.len());
}

/// A complete request: open, transfer `length` bytes both ways, close.
async fn round_trip(proxy: SocketAddr, port: u16, seed: u64, length: usize) {
    let mut stream = socks(proxy, "127.0.0.1", port)
        .await
        .unwrap_or_else(|code| panic!("request {seed} refused with SOCKS5 reply {code}"));
    exchange(&mut stream, &payload(seed, length)).await.unwrap();
    finish(stream).await;
}

/// A stream that keeps transferring in the background.
struct Pump {
    rounds: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    task: JoinHandle<io::Result<()>>,
}

impl Pump {
    fn start(mut stream: TcpStream, seed: u64) -> Self {
        let rounds = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let (counter, stopped) = (rounds.clone(), stop.clone());
        let task = tokio::spawn(async move {
            let mut round = 0;
            while !stopped.load(Ordering::SeqCst) {
                exchange(&mut stream, &payload(seed << 32 | round, 4096)).await?;
                round += 1;
                counter.fetch_add(1, Ordering::SeqCst);
                sleep(Duration::from_millis(5)).await;
            }
            finish(stream).await;
            Ok(())
        });
        Self { rounds, stop, task }
    }

    /// Waits for further complete rounds, which proves that the stream is still alive.
    async fn advance(&self) {
        let target = self.rounds.load(Ordering::SeqCst) + 3;
        let started = Instant::now();
        while self.rounds.load(Ordering::SeqCst) < target {
            assert!(!self.task.is_finished(), "a held stream ended early");
            assert!(started.elapsed() < STEP, "a held stream stopped moving");
            sleep(Duration::from_millis(5)).await;
        }
    }

    /// Ends the stream in good order.
    async fn close(self) {
        self.stop.store(true, Ordering::SeqCst);
        timeout(STEP, self.task)
            .await
            .expect("pump ends")
            .expect("pump does not panic")
            .expect("no transfer error");
    }
}

// ---------------------------------------------------------------------------------------
// TLS probes
// ---------------------------------------------------------------------------------------

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn acceptor(leaf: &Leaf) -> TlsAcceptor {
    let mut config = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![leaf.cert_der.clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf.key_der.clone())),
        )
        .unwrap();
    config.alpn_protocols = vec![b"h2".to_vec()];
    TlsAcceptor::from(Arc::new(config))
}

async fn tls_connect(
    ca: &Ca,
    address: SocketAddr,
    alpn: &[&str],
) -> io::Result<TlsStream<TcpStream>> {
    let mut roots = RootCertStore::empty();
    roots.add(ca.der.clone()).unwrap();
    let mut config = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|name| name.as_bytes().to_vec()).collect();
    let tcp = TcpStream::connect(address).await?;
    timeout(
        STEP,
        TlsConnector::from(Arc::new(config))
            .connect(ServerName::try_from("127.0.0.1").unwrap(), tcp),
    )
    .await
    .expect("TLS handshake in time")
}

/// Writes `request` and returns everything the peer sends until it closes, or, with
/// `first_reply_only`, its first bytes.
async fn raw_exchange(
    mut stream: impl AsyncRead + AsyncWrite + Unpin,
    request: &[u8],
    first_reply_only: bool,
) -> Vec<u8> {
    // The peer may have closed already.
    let _ = stream.write_all(request).await;
    let _ = stream.flush().await;
    let mut received = Vec::new();
    timeout(STEP, async {
        let mut chunk = [0_u8; 1024];
        while let Ok(read) = stream.read(&mut chunk).await {
            received.extend_from_slice(&chunk[..read]);
            if read == 0 || first_reply_only {
                break;
            }
        }
    })
    .await
    .expect("the peer answers or closes");
    received
}

#[derive(Debug, Eq, PartialEq)]
struct H2Answer {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

/// One HTTP/2 request over TLS; the body of a `200` answer is not read.
async fn h2_request(
    ca: &Ca,
    address: SocketAddr,
    method: &str,
    path: &str,
    token: Option<&str>,
) -> H2Answer {
    timeout(STEP, async {
        let stream = tls_connect(ca, address, &["h2"]).await.unwrap();
        let (sender, connection) = h2::client::handshake(stream).await.unwrap();
        let driver = tokio::spawn(connection);
        let mut request = http::Request::builder()
            .method(method)
            .uri(format!("https://{address}{path}"));
        if let Some(token) = token {
            request = request.header("authorization", format!("Bearer {token}"));
        }
        let mut sender = sender.ready().await.unwrap();
        // A real tunnel stays open for its preamble: ending it would reset the stream,
        // possibly before the response is seen. Everything else is a finished request.
        let tunnel = method == "POST" && path == SECRET_PATH && token == Some(TOKEN);
        let (response, _request_body) = sender
            .send_request(request.body(()).unwrap(), !tunnel)
            .unwrap();
        let response = response.await.unwrap();
        let status = response.status().as_u16();
        let mut headers: Vec<_> = response
            .headers()
            .iter()
            .map(|(name, value)| {
                (
                    name.as_str().to_owned(),
                    String::from_utf8_lossy(value.as_bytes()).into_owned(),
                )
            })
            .collect();
        headers.sort();
        let mut body = Vec::new();
        if status != 200 {
            let mut incoming = response.into_body();
            while let Some(data) = incoming.data().await {
                let data: Bytes = data.unwrap();
                body.extend_from_slice(&data);
            }
        }
        driver.abort();
        H2Answer {
            status,
            headers,
            body,
        }
    })
    .await
    .expect("HTTP/2 answer in time")
}

// ---------------------------------------------------------------------------------------
// E1: TLS front door -> `--h2c` relay with a secret path
// ---------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e1_front_door_h2c_relay_with_secret_path() {
    let sandbox = Sandbox::new();
    let echo = Echo::start().await;
    let mut relay = start_relay(&sandbox, Mode::H2c, &[echo.port], &[]).await;
    let front = Tap::listen(relay.address, Some(acceptor(&sandbox.leaf))).await;

    let config = [
        relay_entry("good", front.address, TOKEN, SECRET_PATH, ""),
        relay_entry("badtoken", front.address, WRONG_TOKEN, SECRET_PATH, ""),
        relay_entry("badpath", front.address, TOKEN, "/qiankui/v2", ""),
        group("good", &["good"]),
        group("badtoken", &["badtoken"]),
        group("badpath", &["badpath"]),
    ]
    .concat();
    let mut client = start_client(&sandbox, &config, &["good", "badtoken", "badpath"], None).await;

    round_trip(client.socks("good"), echo.port, 1, 1 << 20).await;
    assert_eq!(echo.accepted(), 1);
    for name in ["badtoken", "badpath"] {
        let before = front.connections();
        let refused = socks(client.socks(name), "127.0.0.1", echo.port).await;
        assert!(refused.is_err(), "{name} was served");
        assert!(front.connections() > before, "{name} never left the client");
    }
    assert_eq!(echo.accepted(), 1, "a refused request reached the target");

    // What a prober sees. The control shows that the probe can tell a tunnel apart.
    let ca = &sandbox.ca;
    let control = h2_request(ca, front.address, "POST", SECRET_PATH, Some(TOKEN)).await;
    assert_eq!(control.status, 200, "{control:?}");
    let ordinary = h2_request(ca, front.address, "GET", "/", None).await;
    assert_eq!(ordinary.status, 404);
    assert!(!ordinary.body.is_empty());
    let longer = format!("{SECRET_PATH}x");
    let query = format!("{SECRET_PATH}?a=1");
    for (method, path, token) in [
        ("POST", "/qiankui/v2", Some(TOKEN)),
        ("POST", longer.as_str(), Some(TOKEN)),
        ("POST", query.as_str(), Some(TOKEN)),
        ("POST", SECRET_PATH, Some(WRONG_TOKEN)),
        ("POST", SECRET_PATH, None),
        ("GET", SECRET_PATH, Some(TOKEN)),
        ("PUT", SECRET_PATH, Some(TOKEN)),
    ] {
        let answer = h2_request(ca, front.address, method, path, token).await;
        assert_eq!(answer, ordinary, "{method} {path} with token {token:?}");
    }

    let client_output = client.process.stop();
    let relay_output = relay.process.stop();
    assert!(client_output.contains("listening on"));
    assert!(relay_output.contains("v2 stream path: from --path-file"));
    assert_no_secrets(&client_output);
    assert_no_secrets(&relay_output);
}

// ---------------------------------------------------------------------------------------
// E2: `--h2-only` direct TLS relay
// ---------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2_h2_only_relay_shows_no_http1_proxy() {
    let sandbox = Sandbox::new();
    let echo = Echo::start().await;
    let mut strict = start_relay(&sandbox, Mode::H2Only, &[echo.port], &[]).await;
    assert!(strict.process.output().contains("TLS: HTTP/2 only"));

    let config = [
        good_relay("relay", strict.address),
        group("relay", &["relay"]),
    ]
    .concat();
    let mut client = start_client(&sandbox, &config, &["relay"], None).await;
    round_trip(client.socks("relay"), echo.port, 2, 1 << 20).await;
    assert_eq!(echo.accepted(), 1);

    let connect = |token: &str| {
        format!(
            "CONNECT 127.0.0.1:{port} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\
             Authorization: Bearer {token}\r\n\r\n",
            port = echo.port
        )
        .into_bytes()
    };
    let garbage = b"GET / HTTP/1.1\r\n\r\n".to_vec();

    // Control: the same probes do find the proxy on a relay that serves HTTP/1.1.
    let open = start_relay(&sandbox, Mode::Tls, &[echo.port], &[]).await;
    for (request, expected) in [
        (connect(TOKEN), "HTTP/1.1 200"),
        (connect(WRONG_TOKEN), "HTTP/1.1 401"),
        (garbage.clone(), "HTTP/1.1 400"),
    ] {
        for alpn in [&["http/1.1"][..], &[][..]] {
            let stream = tls_connect(&sandbox.ca, open.address, alpn).await.unwrap();
            let reply = raw_exchange(stream, &request, true).await;
            let reply = String::from_utf8_lossy(&reply);
            assert!(reply.starts_with(expected), "{alpn:?}: {reply:?}");
        }
    }
    // The control's accepted CONNECTs dial the target; let those dials land.
    let started = Instant::now();
    while echo.accepted() < 3 {
        assert!(started.elapsed() < STEP);
        sleep(Duration::from_millis(10)).await;
    }
    let dialed = echo.accepted();

    let refused = tls_connect(&sandbox.ca, strict.address, &["http/1.1"])
        .await
        .expect_err("HTTP/1.1 ALPN must not complete a handshake");
    assert!(
        refused.to_string().contains("NoApplicationProtocol"),
        "{refused}"
    );
    for request in [
        connect(TOKEN),
        connect(WRONG_TOKEN),
        garbage.clone(),
        Vec::new(),
    ] {
        let stream = tls_connect(&sandbox.ca, strict.address, &[]).await.unwrap();
        let reply = raw_exchange(stream, &request, false).await;
        assert!(reply.is_empty(), "{:?}", String::from_utf8_lossy(&reply));
    }
    // Without TLS at all there is no HTTP answer either.
    let plain = TcpStream::connect(strict.address).await.unwrap();
    let reply = raw_exchange(plain, &connect(TOKEN), false).await;
    assert!(
        !reply.windows(5).any(|window| window == b"HTTP/"),
        "{:?}",
        String::from_utf8_lossy(&reply)
    );
    assert_eq!(echo.accepted(), dialed, "a probe reached the target");

    // Still healthy after the probes.
    round_trip(client.socks("relay"), echo.port, 3, 64 * 1024).await;
    assert_no_secrets(&client.process.stop());
    assert_no_secrets(&strict.process.stop());
}

// ---------------------------------------------------------------------------------------
// E3: failover versus a strict group
// ---------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e3_auto_fails_over_but_a_strict_group_never_crosses() {
    let sandbox = Sandbox::new();
    let echo = Echo::start().await;
    let mut hk = start_relay(&sandbox, Mode::Tls, &[echo.port], &[]).await;
    let mut us = start_relay(&sandbox, Mode::Tls, &[echo.port], &[]).await;
    let hk_tap = Tap::start(hk.address).await;
    let us_tap = Tap::start(us.address).await;
    let config = [
        good_relay("hk", hk_tap.address),
        good_relay("us", us_tap.address),
        group("auto", &["hk", "us"]),
        group("us", &["us"]),
    ]
    .concat();
    let client = start_client(&sandbox, &config, &["auto", "us"], None).await;

    round_trip(client.socks("auto"), echo.port, 1, 128 * 1024).await;
    assert_eq!((hk_tap.connections(), us_tap.connections()), (1, 0));
    round_trip(client.socks("us"), echo.port, 2, 128 * 1024).await;
    assert_eq!((hk_tap.connections(), us_tap.connections()), (1, 1));

    // Two requests only: a third failure would open the breaker of `hk` for ten seconds.
    hk.process.stop();
    let (_, us_before) = us_tap.settled().await;
    for seed in [3, 4] {
        round_trip(client.socks("auto"), echo.port, seed, 128 * 1024).await;
    }
    let (_, us_after) = us_tap.settled().await;
    assert!(us_after - us_before >= 2 * 128 * 1024, "not carried by us");

    let hk = start_relay(&sandbox, Mode::Tls, &[echo.port], &[]).await;
    hk_tap.retarget(hk.address);
    us.process.stop();

    let hk_before = hk_tap.settled().await;
    let dialed = echo.accepted();
    for attempt in 0..3 {
        let started = Instant::now();
        let refused = socks(client.socks("us"), "127.0.0.1", echo.port).await;
        assert!(refused.is_err(), "attempt {attempt} was served");
        assert!(started.elapsed() < Duration::from_secs(8), "slow failure");
    }
    assert_eq!(hk_tap.settled().await, hk_before, "strict us touched hk");
    assert_eq!(echo.accepted(), dialed, "strict us reached the target");

    // Control: hk is up and reachable, so the refusals above were a choice.
    round_trip(client.socks("auto"), echo.port, 5, 128 * 1024).await;
    let hk_after = hk_tap.settled().await;
    assert!(hk_after.0 > hk_before.0 && hk_after.1 - hk_before.1 >= 128 * 1024);
}

// ---------------------------------------------------------------------------------------
// E4: a full pool spills over, but never out of a strict group
// ---------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e4_local_overload_spills_in_auto_and_rejects_in_a_fixed_group() {
    let sandbox = Sandbox::new();
    let echo = Echo::start().await;
    let hk = start_relay(&sandbox, Mode::Tls, &[echo.port], &[]).await;
    let us = start_relay(&sandbox, Mode::Tls, &[echo.port], &[]).await;
    let hk_tap = Tap::start(hk.address).await;
    let us_tap = Tap::start(us.address).await;
    // One stream in total towards `hk`. A lone full member is waited for as long as the
    // connect timeout, so that is kept short.
    let limit = "max_connections = 1\nmax_concurrent_streams = 1\nconnect_timeout_ms = 1500";
    let config = [
        relay_entry("hk", hk_tap.address, TOKEN, SECRET_PATH, limit),
        good_relay("us", us_tap.address),
        group("auto", &["hk", "us"]),
        group("hk", &["hk"]),
    ]
    .concat();
    let client = start_client(&sandbox, &config, &["auto", "hk"], None).await;

    let mut held = socks(client.socks("auto"), "127.0.0.1", echo.port)
        .await
        .unwrap();
    exchange(&mut held, &payload(1, 64 * 1024)).await.unwrap();
    assert_eq!((hk_tap.connections(), us_tap.connections()), (1, 0));

    let hk_before = hk_tap.settled().await;
    for seed in 2..5 {
        round_trip(client.socks("auto"), echo.port, seed, 64 * 1024).await;
    }
    let us_spilled = us_tap.settled().await;
    assert!(us_spilled.1 >= 3 * 64 * 1024, "not carried by us");
    assert_eq!(hk_tap.settled().await, hk_before, "hk was full");

    let dialed = echo.accepted();
    let proxy = client.socks("hk");
    let (first, second, third) = tokio::join!(
        socks(proxy, "127.0.0.1", echo.port),
        socks(proxy, "127.0.0.1", echo.port),
        socks(proxy, "127.0.0.1", echo.port),
    );
    assert!(first.is_err() && second.is_err() && third.is_err());
    assert_eq!(us_tap.settled().await, us_spilled, "fixed hk spilled to us");
    assert_eq!(echo.accepted(), dialed);

    // The held stream was not disturbed, and its slot comes back once it closes.
    exchange(&mut held, &payload(5, 64 * 1024)).await.unwrap();
    finish(held).await;
    round_trip(client.socks("hk"), echo.port, 6, 64 * 1024).await;
    let hk_bytes = hk_tap.settled().await.1;
    round_trip(client.socks("auto"), echo.port, 7, 64 * 1024).await;
    assert!(
        hk_tap.settled().await.1 - hk_bytes >= 64 * 1024,
        "overload must not count against hk"
    );
    assert_eq!(us_tap.settled().await, us_spilled);
}

// ---------------------------------------------------------------------------------------
// E5: split DNS
// ---------------------------------------------------------------------------------------

type Questions = BTreeSet<(String, u16)>;

/// A plain DNS server that records every question and answers `A` with its own address.
struct MockDns {
    address: SocketAddr,
    seen: Arc<Mutex<Questions>>,
}

/// The name and type of the question, and where the question ends.
fn question(message: &[u8]) -> (String, u16, usize) {
    let mut at = 12;
    let mut labels = Vec::new();
    while message[at] != 0 {
        let length = usize::from(message[at]);
        labels.push(String::from_utf8_lossy(&message[at + 1..at + 1 + length]).to_lowercase());
        at += 1 + length;
    }
    let qtype = u16::from_be_bytes([message[at + 1], message[at + 2]]);
    (labels.join("."), qtype, at + 5)
}

impl MockDns {
    async fn start(last_octet: u8) -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(Questions::new()));
        let record = seen.clone();
        tokio::spawn(async move {
            let mut buffer = [0_u8; 1500];
            while let Ok((length, peer)) = socket.recv_from(&mut buffer).await {
                let query = &buffer[..length];
                let (name, qtype, end) = question(query);
                record.lock().unwrap().insert((name, qtype));
                let answers = u8::from(qtype == TYPE_A);
                let mut response = query[..2].to_vec();
                response.extend_from_slice(&[0x81, 0x80, 0, 1, 0, answers, 0, 0, 0, 0]);
                response.extend_from_slice(&query[12..end]);
                if qtype == TYPE_A {
                    response.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
                    response.extend_from_slice(&[192, 0, 2, last_octet]);
                }
                let _ = socket.send_to(&response, peer).await;
            }
        });
        Self { address, seen }
    }

    fn take(&self) -> Questions {
        std::mem::take(&mut self.seen.lock().unwrap())
    }
}

/// The response code and the `A` addresses of the answer to one question.
async fn resolve(server: SocketAddr, name: String, qtype: u16) -> (u8, Vec<[u8; 4]>) {
    let mut query = vec![0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.split('.') {
        query.push(label.len() as u8);
        query.extend_from_slice(label.as_bytes());
    }
    query.push(0);
    query.extend_from_slice(&qtype.to_be_bytes());
    query.extend_from_slice(&[0, 1]);
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket.connect(server).await.unwrap();
    socket.send(&query).await.unwrap();
    let mut buffer = [0_u8; 1500];
    let length = timeout(STEP, socket.recv(&mut buffer))
        .await
        .unwrap_or_else(|_| panic!("no answer for {name} type {qtype}"))
        .unwrap();
    let response = &buffer[..length];
    assert_eq!(response[..2], query[..2]);
    let (asked, asked_type, mut at) = question(response);
    assert_eq!((asked.as_str(), asked_type), (name.as_str(), qtype));
    let mut addresses = Vec::new();
    for _ in 0..u16::from_be_bytes([response[6], response[7]]) {
        // A record name is a pointer or a run of labels.
        while response[at] != 0 && response[at] < 0xc0 {
            at += 1 + usize::from(response[at]);
        }
        at += if response[at] == 0 { 1 } else { 2 };
        let record_type = u16::from_be_bytes([response[at], response[at + 1]]);
        let data_length = usize::from(u16::from_be_bytes([response[at + 8], response[at + 9]]));
        if record_type == TYPE_A {
            addresses.push(response[at + 10..at + 14].try_into().unwrap());
        }
        at += 10 + data_length;
    }
    (response[3] & 0x0f, addresses)
}

/// Asks all questions at once.
async fn resolve_all(
    server: SocketAddr,
    names: &[&str],
) -> BTreeMap<(String, u16), (u8, Vec<[u8; 4]>)> {
    let tasks: Vec<_> = names
        .iter()
        .flat_map(|name| [TYPE_A, TYPE_AAAA, TYPE_HTTPS].map(|qtype| ((*name).to_owned(), qtype)))
        .map(|(name, qtype)| {
            let task = tokio::spawn(resolve(server, name.clone(), qtype));
            ((name, qtype), task)
        })
        .collect();
    let mut answers = BTreeMap::new();
    for (key, task) in tasks {
        answers.insert(key, task.await.unwrap());
    }
    answers
}

fn questions(names: &[&str], types: &[u16]) -> Questions {
    names
        .iter()
        .flat_map(|name| types.iter().map(|qtype| ((*name).to_owned(), *qtype)))
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e5_split_dns_never_crosses_views() {
    let sandbox = Sandbox::new();
    let domestic = MockDns::start(1).await;
    let hk_dns = MockDns::start(2).await;
    let us_dns = MockDns::start(3).await;
    let local = MockDns::start(4).await;
    let hk_upstream = hk_dns.address.to_string();
    let us_upstream = us_dns.address.to_string();
    let hk = start_relay(&sandbox, Mode::Tls, &[], &["--dns-upstream", &hk_upstream]).await;

    // With the default filters, and with them off so that every type travels.
    for filtered in [true, false] {
        let mut us = start_relay(&sandbox, Mode::Tls, &[], &["--dns-upstream", &us_upstream]).await;
        let config = [
            good_relay("hk", hk.address),
            good_relay("us", us.address),
            group("hk", &["hk"]),
            group("us", &["us"]),
            format!(
                "[routing]\ndirect_domains = [\"cn.example\"]\n\
                 [[routing.rules]]\ndomain = \"hk.example\"\naction = \"group:hk\"\n\
                 [[routing.rules]]\ndomain = \"us.example\"\naction = \"group:us\"\n\
                 [dns]\nlisten = \"127.0.0.1:0\"\nrelay_group = \"hk\"\n\
                 local_upstream = \"{}\"\ndomestic_upstreams = [\"{}\"]\n\
                 filter_aaaa_for_proxy = {filtered}\nfilter_https_rr_for_proxy = {filtered}\n",
                local.address, domestic.address
            ),
        ]
        .concat();
        let client = start_client(&sandbox, &config, &["hk", "us"], None).await;
        let dns = client.dns.unwrap();

        let cn = ["a.cn.example", "b.cn.example"];
        let to_hk = ["a.hk.example", "b.hk.example", "unlisted.test"];
        let to_us = ["a.us.example", "b.us.example"];
        let all: Vec<_> = cn.iter().chain(&to_hk).chain(&to_us).copied().collect();
        for ((name, qtype), (rcode, addresses)) in resolve_all(dns, &all).await {
            assert_eq!(rcode, 0, "{name} type {qtype}");
            let octet = if cn.contains(&name.as_str()) {
                1
            } else if to_hk.contains(&name.as_str()) {
                2
            } else {
                3
            };
            let expected: &[[u8; 4]] = if qtype == TYPE_A {
                &[[192, 0, 2, octet]]
            } else {
                &[]
            };
            assert_eq!(addresses, expected, "{name} type {qtype}");
        }
        let every = [TYPE_A, TYPE_AAAA, TYPE_HTTPS];
        let proxied: &[u16] = if filtered { &[TYPE_A] } else { &every };
        assert_eq!(domestic.take(), questions(&cn, &every));
        assert_eq!(hk_dns.take(), questions(&to_hk, proxied));
        assert_eq!(us_dns.take(), questions(&to_us, proxied));
        assert_eq!(local.take(), Questions::new());

        us.process.stop();
        let names = ["c.us.example", "d.us.example"];
        for ((name, qtype), (rcode, addresses)) in resolve_all(dns, &names).await {
            // A filtered type is answered locally as having no data.
            let expected = if filtered && qtype != TYPE_A {
                0
            } else {
                RCODE_SERVFAIL
            };
            assert_eq!(rcode, expected, "{name} type {qtype}");
            assert!(addresses.is_empty());
        }
        assert_eq!(domestic.take(), Questions::new(), "us names leaked");
        assert_eq!(hk_dns.take(), Questions::new(), "us names leaked");
        assert_eq!(local.take(), Questions::new(), "us names leaked");

        let healthy = ["c.cn.example", "c.hk.example", "other.test"];
        for ((name, qtype), (rcode, addresses)) in resolve_all(dns, &healthy).await {
            assert_eq!(rcode, 0, "{name} type {qtype}");
            assert_eq!(addresses.len(), usize::from(qtype == TYPE_A), "{name}");
        }
        assert_eq!(domestic.take(), questions(&healthy[..1], &every));
        assert_eq!(hk_dns.take(), questions(&healthy[1..], proxied));
        assert_eq!(us_dns.take(), Questions::new());
        assert_eq!(local.take(), Questions::new());
    }
}

// ---------------------------------------------------------------------------------------
// E6: live reloads under traffic
// ---------------------------------------------------------------------------------------

async fn wait_status(path: &Path, attempts: u64) -> StatusSnapshot {
    let started = Instant::now();
    loop {
        if let Ok(snapshot) = read_snapshot(path)
            && snapshot.rules_reload_attempts >= attempts
        {
            return snapshot;
        }
        assert!(
            started.elapsed() < STEP,
            "no status with {attempts} reloads"
        );
        sleep(Duration::from_millis(10)).await;
    }
}

async fn served_certificate(ca: &Ca, address: SocketAddr) -> CertificateDer<'static> {
    let stream = tls_connect(ca, address, &["h2"]).await.unwrap();
    stream.get_ref().1.peer_certificates().unwrap()[0]
        .clone()
        .into_owned()
}

/// Holds more streams until the client has had to open another relay connection.
async fn force_new_session(proxy: SocketAddr, port: u16, tap: &Tap, pumps: &mut Vec<Pump>) {
    let before = tap.connections();
    for _ in 0..4 {
        let stream = socks(proxy, "localhost", port).await.expect("new stream");
        let pump = Pump::start(stream, pumps.len() as u64 + 100);
        pump.advance().await;
        pumps.push(pump);
        if tap.connections() > before {
            return;
        }
    }
    panic!("the client never opened another relay connection");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e6_sighup_reloads_rules_and_certificates_without_dropping_streams() {
    let sandbox = Sandbox::new();
    let echo = Echo::start().await;
    let mut relay = start_relay(&sandbox, Mode::Tls, &[echo.port], &[]).await;
    let tap = Tap::start(relay.address).await;
    sandbox.write("direct.txt", "placeholder.example\n");
    let config = [
        relay_entry(
            "relay",
            tap.address,
            TOKEN,
            SECRET_PATH,
            "max_connections = 8\nmax_concurrent_streams = 2",
        ),
        group("relay", &["relay"]),
        "[routing]\ndirect_domain_file = \"direct.txt\"\n".to_owned(),
    ]
    .concat();
    let mut client = start_client(&sandbox, &config, &["relay"], Some("status.toml")).await;
    let status = sandbox.path("status.toml");
    // The status file appears after the SIGHUP handler is installed.
    let first = wait_status(&status, 0).await;
    assert_eq!((first.rules_generation, first.rules_reload_ok), (1, true));
    let proxy = client.socks("relay");

    let mut pumps = Vec::new();
    for seed in 0..3 {
        let stream = socks(proxy, "localhost", echo.port).await.unwrap();
        pumps.push(Pump::start(stream, seed));
        pumps.last().unwrap().advance().await;
    }
    async fn all_advance(pumps: &[Pump]) {
        for pump in pumps {
            pump.advance().await;
        }
    }

    // The new rule sends `localhost` directly, which the client refuses for loopback.
    sandbox.write("direct.txt", "localhost\n");
    client.process.signal("-HUP");
    let reloaded = wait_status(&status, 1).await;
    assert_eq!(
        (reloaded.rules_generation, reloaded.rules_reload_ok),
        (2, true)
    );
    all_advance(&pumps).await;
    let dialed = echo.accepted();
    assert_eq!(socks(proxy, "localhost", echo.port).await.err(), Some(2));
    assert_eq!(echo.accepted(), dialed);

    // A broken file changes nothing.
    sandbox.write("direct.txt", "not a domain !!\n");
    client.process.signal("-HUP");
    let broken = wait_status(&status, 2).await;
    assert_eq!(
        (broken.rules_generation, broken.rules_reload_ok),
        (2, false)
    );
    assert!(broken.rules_reload_error.is_some());
    assert_eq!(socks(proxy, "localhost", echo.port).await.err(), Some(2));
    all_advance(&pumps).await;

    sandbox.write("direct.txt", "placeholder.example\n");
    client.process.signal("-HUP");
    let restored = wait_status(&status, 3).await;
    assert_eq!(
        (restored.rules_generation, restored.rules_reload_ok),
        (3, true)
    );
    let mut stream = socks(proxy, "localhost", echo.port).await.unwrap();
    exchange(&mut stream, &payload(9, 64 * 1024)).await.unwrap();
    finish(stream).await;
    all_advance(&pumps).await;

    // Certificate rotation happens on the signal, not when the files change.
    let ca = &sandbox.ca;
    let old = &sandbox.leaf;
    let new = ca.leaf();
    assert_ne!(old.cert_der, new.cert_der);
    sandbox.write("cert.pem", &new.cert_pem);
    sandbox.write("key.pem", &new.key_pem);
    assert_eq!(served_certificate(ca, relay.address).await, old.cert_der);
    relay.process.signal("-HUP");
    relay.process.wait_for("Reloaded TLS certificate", 1).await;
    assert_eq!(served_certificate(ca, relay.address).await, new.cert_der);
    all_advance(&pumps).await;
    force_new_session(proxy, echo.port, &tap, &mut pumps).await;

    // A corrupt certificate, then a key that does not match: the working pair stays.
    for (failures, cert_pem, key_pem) in [
        (1, "-----BEGIN CERTIFICATE-----\ngarbage\n", &new.key_pem),
        (2, old.cert_pem.as_str(), &new.key_pem),
    ] {
        sandbox.write("cert.pem", cert_pem);
        sandbox.write("key.pem", key_pem);
        relay.process.signal("-HUP");
        relay.process.wait_for("TLS reload failed", failures).await;
        assert_eq!(served_certificate(ca, relay.address).await, new.cert_der);
        all_advance(&pumps).await;
    }
    force_new_session(proxy, echo.port, &tap, &mut pumps).await;
    all_advance(&pumps).await;

    for pump in pumps {
        pump.close().await;
    }
    assert!(client.process.is_running() && relay.process.is_running());
    assert_no_secrets(&client.process.stop());
    assert_no_secrets(&relay.process.stop());
    assert_no_secrets(&fs::read_to_string(status).unwrap());
}

// ---------------------------------------------------------------------------------------
// E7: `check --probe-relays --json`
// ---------------------------------------------------------------------------------------

/// Just enough JSON for the report: router builds have no JSON parser.
#[derive(Debug, PartialEq)]
enum Json {
    Null,
    Bool(bool),
    Number(f64),
    String(String),
    Array(Vec<Json>),
    Object(BTreeMap<String, Json>),
}

impl Json {
    fn parse(text: &str) -> Self {
        let mut characters = text.trim().chars().peekable();
        let value = Self::value(&mut characters);
        assert_eq!(characters.next(), None, "trailing text in {text}");
        value
    }

    fn value(input: &mut std::iter::Peekable<std::str::Chars<'_>>) -> Self {
        match *input.peek().expect("a value") {
            '"' => Self::String(Self::string(input)),
            open @ ('[' | '{') => {
                input.next();
                let close = if open == '[' { ']' } else { '}' };
                let (mut items, mut fields) = (Vec::new(), BTreeMap::new());
                while input.peek() != Some(&close) {
                    if open == '[' {
                        items.push(Self::value(input));
                    } else {
                        let name = Self::string(input);
                        assert_eq!(input.next(), Some(':'));
                        assert!(fields.insert(name, Self::value(input)).is_none());
                    }
                    if input.peek() == Some(&',') {
                        input.next();
                    } else {
                        assert_eq!(input.peek(), Some(&close));
                    }
                }
                input.next();
                if open == '[' {
                    Self::Array(items)
                } else {
                    Self::Object(fields)
                }
            }
            _ => {
                let mut word = String::new();
                while let Some(&next) = input.peek() {
                    if matches!(next, ',' | ']' | '}') {
                        break;
                    }
                    word.push(next);
                    input.next();
                }
                match word.as_str() {
                    "null" => Self::Null,
                    "true" => Self::Bool(true),
                    "false" => Self::Bool(false),
                    number => Self::Number(number.parse().expect("a number")),
                }
            }
        }
    }

    fn string(input: &mut std::iter::Peekable<std::str::Chars<'_>>) -> String {
        assert_eq!(input.next(), Some('"'));
        let mut out = String::new();
        loop {
            match input.next().expect("an open string") {
                '"' => return out,
                '\\' => match input.next().expect("an escape") {
                    'u' => {
                        let hex: String = input.by_ref().take(4).collect();
                        let code = u32::from_str_radix(&hex, 16).unwrap();
                        out.push(char::from_u32(code).unwrap());
                    }
                    other => out.push(other),
                },
                other => out.push(other),
            }
        }
    }

    fn get(&self, key: &str) -> &Self {
        match self {
            Self::Object(fields) => &fields[key],
            other => panic!("{other:?} is not an object"),
        }
    }

    fn items(&self) -> &[Self] {
        match self {
            Self::Array(items) => items,
            other => panic!("{other:?} is not an array"),
        }
    }

    fn str(&self) -> &str {
        match self {
            Self::String(value) => value,
            other => panic!("{other:?} is not a string"),
        }
    }
}

/// Runs the check and returns its exit status, report, and duration.
async fn check(sandbox: &Sandbox, config: &str, timeout_secs: u64) -> (ExitStatus, Json, Duration) {
    sandbox.write("check.toml", config);
    let mut command = binary(env!("CARGO_BIN_EXE_qiankui"), sandbox.directory.path());
    command
        .args([
            "check",
            "--config",
            "check.toml",
            "--probe-relays",
            "--json",
        ])
        .args(["--timeout-secs", &timeout_secs.to_string()]);
    let started = Instant::now();
    let mut process = Proc::spawn("qiankui check", command);
    let status = process.wait_exit().await;
    let elapsed = started.elapsed();
    assert_no_secrets(&process.output());
    (status, Json::parse(&text(&process.stdout)), elapsed)
}

/// A listener that completes TCP handshakes and then says nothing.
async fn blackhole() -> (SocketAddr, Arc<Mutex<Vec<Instant>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let arrivals = Arc::new(Mutex::new(Vec::new()));
    let record = arrivals.clone();
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((stream, _)) = listener.accept().await {
            record.lock().unwrap().push(Instant::now());
            held.push(stream);
        }
    });
    (address, arrivals)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e7_check_probes_a_mixed_matrix_in_parallel() {
    const TIMEOUT_SECS: u64 = 4;
    let sandbox = Sandbox::new();
    let healthy = start_relay(&sandbox, Mode::Tls, &[], &[]).await;
    let other = start_relay(&sandbox, Mode::Tls, &[], &[]).await;
    // On Linux, a bound-but-unlistening TCP socket refuses connections immediately while
    // reserving the port against concurrent reuse. On macOS/BSD XNU, connecting to an
    // unlistening bound TCP socket stalls SYN instead of sending RST, so drop a listener.
    #[cfg(target_os = "linux")]
    let (_reserved, closed) = {
        let reserved = tokio::net::TcpSocket::new_v4().unwrap();
        reserved.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let address = reserved.local_addr().unwrap();
        (reserved, address)
    };
    #[cfg(not(target_os = "linux"))]
    let closed = {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        drop(listener);
        address
    };
    let (silent, arrivals) = blackhole().await;
    let config = [
        good_relay("healthy", healthy.address),
        relay_entry("badtoken", other.address, WRONG_TOKEN, SECRET_PATH, ""),
        good_relay("closed", closed),
        good_relay("blackhole", silent),
        group("all", &["healthy", "badtoken", "closed", "blackhole"]),
    ]
    .concat();

    let (status, report, elapsed) = check(&sandbox, &config, TIMEOUT_SECS).await;
    assert_eq!(status.code(), Some(1), "{report:?}");
    assert_eq!(report.get("ok"), &Json::Bool(false));
    assert!(report.get("errors").items().is_empty(), "{report:?}");
    let relays = report.get("relays").items();
    let names: Vec<_> = relays.iter().map(|relay| relay.get("name").str()).collect();
    assert_eq!(names, ["healthy", "badtoken", "closed", "blackhole"]);
    for relay in relays {
        assert_eq!(relay.get("probe").get("method").str(), "h2-ping");
    }
    let probe = relays[0].get("probe");
    assert_eq!(probe.get("ok"), &Json::Bool(true), "{probe:?}");
    assert_eq!(probe.get("error"), &Json::Null);
    assert!(matches!(probe.get("latency_ms"), Json::Number(_)));
    for (relay, expected) in relays[1..].iter().zip([
        &["HTTP 404", "token, path, or auth_header"][..],
        &["could not connect to the relay", "refused"][..],
        &["deadline exceeded during relay_tls"][..],
    ]) {
        let probe = relay.get("probe");
        assert_eq!(probe.get("ok"), &Json::Bool(false), "{probe:?}");
        assert_eq!(probe.get("latency_ms"), &Json::Null);
        for part in expected {
            assert!(probe.get("error").str().contains(part), "{probe:?}");
        }
    }
    let limit = Duration::from_secs(TIMEOUT_SECS);
    assert!(elapsed >= limit - Duration::from_millis(100), "{elapsed:?}");
    assert!(elapsed < limit * 2, "{elapsed:?}");
    assert_eq!(arrivals.lock().unwrap().len(), 1);

    // One slow relay cannot tell parallel from serial probing; four can.
    let mut config = String::new();
    let mut silent = Vec::new();
    for name in ["one", "two", "three", "four"] {
        let (address, arrivals) = blackhole().await;
        config += &good_relay(name, address);
        silent.push(arrivals);
    }
    config += &group("all", &["one", "two", "three", "four"]);
    let (status, report, elapsed) = check(&sandbox, &config, TIMEOUT_SECS).await;
    assert_eq!(status.code(), Some(1), "{report:?}");
    assert!(elapsed < limit * 2, "probes ran serially: {elapsed:?}");
    let arrived: Vec<_> = silent
        .iter()
        .map(|arrivals| arrivals.lock().unwrap()[0])
        .collect();
    let spread = *arrived.iter().max().unwrap() - *arrived.iter().min().unwrap();
    assert!(spread < limit / 2, "probes started {spread:?} apart");
}

// ---------------------------------------------------------------------------------------
// E8: SIGTERM drain
// ---------------------------------------------------------------------------------------

async fn wait_refused(address: SocketAddr) {
    let started = Instant::now();
    loop {
        match TcpStream::connect(address).await {
            Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => return,
            _ => {
                assert!(started.elapsed() < STEP, "still accepting");
                sleep(Duration::from_millis(10)).await;
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e8_sigterm_finishes_an_in_flight_transfer() {
    let sandbox = Sandbox::new();
    let echo = Echo::start().await;
    let mut relay = start_relay(&sandbox, Mode::Tls, &[echo.port], &[]).await;
    let config = [
        good_relay("relay", relay.address),
        group("relay", &["relay"]),
    ]
    .concat();
    let client = start_client(&sandbox, &config, &["relay"], None).await;
    let proxy = client.socks("relay");

    let data = payload(8, 3 << 20);
    let (before, after) = data.split_at(1 << 20);
    let mut held = socks(proxy, "127.0.0.1", echo.port).await.unwrap();
    exchange(&mut held, before).await.unwrap();

    let signalled = Instant::now();
    relay.process.signal("-TERM");
    relay.process.wait_for("draining connections", 1).await;
    wait_refused(relay.address).await;
    assert!(socks(proxy, "127.0.0.1", echo.port).await.is_err());
    assert_eq!(echo.accepted(), 1, "a new stream was served while draining");

    assert!(relay.process.is_running(), "exited with a stream in flight");
    exchange(&mut held, after).await.unwrap();
    assert!(relay.process.is_running());
    finish(held).await;

    let status = relay.process.wait_exit().await;
    let elapsed = signalled.elapsed();
    assert_eq!(status.code(), Some(0), "{}", relay.process.output());
    assert!(
        elapsed < RELAY_DRAIN - Duration::from_millis(500),
        "waited out the drain window instead of finishing: {elapsed:?}"
    );
    assert!(relay.process.output().contains("Qiankui relay stopped."));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e8_sigterm_force_closes_after_the_drain_window() {
    let sandbox = Sandbox::new();
    let echo = Echo::start().await;
    let mut relay = start_relay(&sandbox, Mode::Tls, &[echo.port], &[]).await;
    let config = [
        good_relay("relay", relay.address),
        group("relay", &["relay"]),
    ]
    .concat();
    let client = start_client(&sandbox, &config, &["relay"], None).await;
    let proxy = client.socks("relay");

    let mut stalled = socks(proxy, "127.0.0.1", echo.port).await.unwrap();
    exchange(&mut stalled, &payload(1, 4096)).await.unwrap();
    let endless = Pump::start(socks(proxy, "127.0.0.1", echo.port).await.unwrap(), 2);
    endless.advance().await;

    let signalled = Instant::now();
    relay.process.signal("-TERM");
    wait_refused(relay.address).await;
    // Both streams are still being served during the window.
    endless.advance().await;
    exchange(&mut stalled, &payload(3, 4096)).await.unwrap();

    let status = relay.process.wait_exit().await;
    let elapsed = signalled.elapsed();
    assert_eq!(status.code(), Some(0), "{}", relay.process.output());
    assert!(
        elapsed >= RELAY_DRAIN - Duration::from_millis(200),
        "closed early: {elapsed:?}"
    );
    assert!(elapsed < RELAY_DRAIN * 2, "hung: {elapsed:?}");
    assert!(relay.process.output().contains("Qiankui relay stopped."));

    let mut rest = Vec::new();
    // A reset is as good as an end; what matters is that the stream does not hang.
    let _ = timeout(STEP, stalled.read_to_end(&mut rest))
        .await
        .expect("the stalled stream ends");
    assert!(rest.is_empty());
    let ended = timeout(STEP, endless.task)
        .await
        .expect("the endless stream ends")
        .expect("no panic");
    assert!(ended.is_err(), "the endless stream was never cut");
}

// ---------------------------------------------------------------------------------------
// The compatibility listener: a client of raw bytes
// ---------------------------------------------------------------------------------------

// Nothing here uses `qiankui::compat`: an encoding mistake there must not be mirrored.

const WS_KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";
const WS_ACCEPT: &str = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";

/// Writes both compatibility files, readable by the owner only.
fn write_compat_files(sandbox: &Sandbox) {
    use std::os::unix::fs::PermissionsExt;

    sandbox.write("compat.path", &format!("{COMPAT_PATH}\n"));
    sandbox.write(
        "compat.toml",
        &format!(
            "[[clients]]\nid = \"iphone\"\nuuid = \"{PHONE_UUID}\"\n\
             [[clients]]\nid = \"laptop\"\nuuid = \"{LAPTOP_UUID}\"\n"
        ),
    );
    for file in ["compat.path", "compat.toml"] {
        fs::set_permissions(sandbox.path(file), fs::Permissions::from_mode(0o600)).unwrap();
    }
}

const COMPAT_ARGS: [&str; 6] = [
    "--compat-ws-listen",
    "127.0.0.1:0",
    "--compat-ws-path-file",
    "compat.path",
    "--compat-ws-uuid-file",
    "compat.toml",
];

fn uuid_bytes(text: &str) -> Vec<u8> {
    let digits: String = text.chars().filter(|character| *character != '-').collect();
    assert_eq!(digits.len(), 32, "not a UUID");
    (0..16)
        .map(|index| u8::from_str_radix(&digits[2 * index..2 * index + 2], 16).unwrap())
        .collect()
}

fn upgrade_request(host: &str, path: &str) -> String {
    format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
         Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {WS_KEY}\r\n\r\n"
    )
}

/// One masked client frame.
fn ws_frame(first: u8, payload: &[u8]) -> Vec<u8> {
    let mask = [0x1f, 0x2e, 0x3d, 0x4c];
    let mut frame = vec![first];
    if payload.len() < 126 {
        frame.push(0x80 | payload.len() as u8);
    } else {
        frame.push(0x80 | 126);
        frame.extend_from_slice(&u16::try_from(payload.len()).unwrap().to_be_bytes());
    }
    frame.extend_from_slice(&mask);
    frame.extend(payload.iter().zip(mask.iter().cycle()).map(|(a, b)| a ^ b));
    frame
}

/// One unmasked server frame: its first byte and payload.
async fn server_frame(reader: &mut (impl AsyncRead + Unpin)) -> io::Result<(u8, Vec<u8>)> {
    let first = reader.read_u8().await?;
    let length = match reader.read_u8().await? {
        126 => usize::from(reader.read_u16().await?),
        127 => usize::try_from(reader.read_u64().await?).unwrap(),
        short => {
            assert_eq!(short & 0x80, 0, "a server frame is masked");
            usize::from(short)
        }
    };
    let mut payload = vec![0_u8; length];
    reader.read_exact(&mut payload).await?;
    Ok((first, payload))
}

/// A VLESS stream over an upgraded connection.
struct Vless<S> {
    stream: S,
    /// The two response bytes are still to come.
    header_pending: bool,
}

/// Upgrades `stream` and asks for a TCP connection to `127.0.0.1:port`.
async fn vless_open<S>(mut stream: S, host: &str, path: &str, uuid: &str, port: u16) -> Vless<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    timeout(STEP, async {
        stream
            .write_all(upgrade_request(host, path).as_bytes())
            .await
            .unwrap();
        stream.flush().await.unwrap();
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(stream.read_u8().await.unwrap());
        }
        let head = String::from_utf8(head).unwrap();
        assert!(head.starts_with("HTTP/1.1 101 "), "{head}");
        assert!(head.contains(WS_ACCEPT), "{head}");

        let mut request = vec![0];
        request.extend(uuid_bytes(uuid));
        request.extend_from_slice(&[0, 1]);
        request.extend_from_slice(&port.to_be_bytes());
        request.extend_from_slice(&[1, 127, 0, 0, 1]);
        stream.write_all(&ws_frame(0x82, &request)).await.unwrap();
        stream.flush().await.unwrap();
    })
    .await
    .expect("upgrade in time");
    Vless {
        stream,
        header_pending: true,
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> Vless<S> {
    /// Sends `data` while reading it back from an echo target, and compares.
    async fn exchange(&mut self, data: &[u8]) {
        let header = if self.header_pending { 2 } else { 0 };
        let (mut reader, mut writer) = tokio::io::split(&mut self.stream);
        let send = async {
            for chunk in data.chunks(16 * 1024) {
                writer.write_all(&ws_frame(0x82, chunk)).await.unwrap();
            }
            writer.flush().await.unwrap();
        };
        let receive = async {
            let mut received = Vec::new();
            while received.len() < header + data.len() {
                let (first, payload) = server_frame(&mut reader).await.unwrap();
                assert_eq!(first, 0x82, "after {} bytes", received.len());
                received.extend(payload);
            }
            received
        };
        let ((), received) = timeout(STEP, async { tokio::join!(send, receive) })
            .await
            .expect("an echo in time");
        assert_eq!(&received[..header], &[0, 0][..header]);
        assert!(received[header..] == *data, "the echoed bytes differ");
        self.header_pending = false;
    }

    /// Closes with Close 1000 and expects the same back, with no data before it.
    async fn finish(mut self) {
        timeout(STEP, async {
            self.stream
                .write_all(&ws_frame(0x88, &1000_u16.to_be_bytes()))
                .await
                .unwrap();
            self.stream.flush().await.unwrap();
            let answer = server_frame(&mut self.stream).await.unwrap();
            assert_eq!(answer, (0x88, 1000_u16.to_be_bytes().to_vec()));
        })
        .await
        .expect("a Close in time");
    }
}

/// A TLS front door for both listeners, as Caddy would be: HTTP/2 goes to the native
/// relay, anything else to the compatibility listener.
async fn compat_front_door(leaf: &Leaf, native: SocketAddr, compat: SocketAddr) -> SocketAddr {
    let mut config = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![leaf.cert_der.clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf.key_der.clone())),
        )
        .unwrap();
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                if let Ok(stream) = acceptor.accept(stream).await {
                    let h2 = stream.get_ref().1.alpn_protocol() == Some(b"h2");
                    bridge(stream, if h2 { native } else { compat }, Arc::default()).await;
                }
            });
        }
    });
    address
}

// ---------------------------------------------------------------------------------------
// E9: native and compatibility clients behind one TLS front door
// ---------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e9_front_door_serves_native_and_compat_clients_at_once() {
    let sandbox = Sandbox::new();
    write_compat_files(&sandbox);
    let echo = Echo::start().await;
    let mut relay = start_relay(&sandbox, Mode::H2c, &[echo.port], &COMPAT_ARGS).await;
    let compat = relay.process.address_after("Compat listener on ").await;
    let front = compat_front_door(&sandbox.leaf, relay.address, compat).await;
    let config = [good_relay("relay", front), group("relay", &["relay"])].concat();
    let mut client = start_client(&sandbox, &config, &["relay"], None).await;
    let ca = &sandbox.ca;

    let native = round_trip(client.socks("relay"), echo.port, 91, 1 << 20);
    let third_party = async {
        let tls = tls_connect(ca, front, &["http/1.1"]).await.unwrap();
        let mut tunnel = vless_open(tls, "127.0.0.1", COMPAT_PATH, PHONE_UUID, echo.port).await;
        tunnel.exchange(&payload(92, 1 << 20)).await;
        tunnel.finish().await;
    };
    tokio::join!(native, third_party);
    assert_eq!(echo.accepted(), 2);

    let probe = |request: String| async move {
        let tls = tls_connect(ca, front, &["http/1.1"]).await.unwrap();
        String::from_utf8(raw_exchange(tls, request.as_bytes(), false).await).unwrap()
    };
    let good = upgrade_request("127.0.0.1", COMPAT_PATH);
    let ordinary = probe("GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".to_owned()).await;
    assert!(
        ordinary.starts_with("HTTP/1.1 404 Not Found\r\n"),
        "{ordinary}"
    );
    assert!(ordinary.ends_with("</html>\n"), "{ordinary}");
    for (name, request) in [
        ("bad path", upgrade_request("127.0.0.1", "/e2e-other-path")),
        ("native path", upgrade_request("127.0.0.1", SECRET_PATH)),
        (
            "missing upgrade",
            good.replace("Upgrade: websocket\r\n", ""),
        ),
        ("wrong method", good.replace("GET ", "POST ")),
        ("bad key", good.replace(WS_KEY, "dG9vIHNob3J0")),
    ] {
        assert_eq!(probe(request).await, ordinary, "{name}");
    }
    // The control: the request those were derived from is upgraded.
    let tls = tls_connect(ca, front, &["http/1.1"]).await.unwrap();
    let reply = raw_exchange(tls, good.as_bytes(), true).await;
    assert!(reply.starts_with(b"HTTP/1.1 101 "), "{reply:?}");
    assert_eq!(echo.accepted(), 2, "a probe reached the target");

    let relay_output = relay.process.stop();
    assert!(relay_output.contains("Compat path: from --compat-ws-path-file"));
    assert!(relay_output.contains("Compat client(s): iphone,laptop"));
    assert_no_secrets(&relay_output);
    assert_no_secrets(&client.process.stop());
}

// ---------------------------------------------------------------------------------------
// E10: SIGTERM drains both listeners
// ---------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e10_sigterm_finishes_native_and_compat_transfers() {
    let sandbox = Sandbox::new();
    write_compat_files(&sandbox);
    let echo = Echo::start().await;
    let mut relay = start_relay(&sandbox, Mode::Tls, &[echo.port], &COMPAT_ARGS).await;
    let compat = relay.process.address_after("Compat listener on ").await;
    let config = [
        good_relay("relay", relay.address),
        group("relay", &["relay"]),
    ]
    .concat();
    let client = start_client(&sandbox, &config, &["relay"], None).await;

    let data = payload(10, 3 << 20);
    let (before, after) = data.split_at(1 << 20);
    let mut native = socks(client.socks("relay"), "127.0.0.1", echo.port)
        .await
        .unwrap();
    let tcp = TcpStream::connect(compat).await.unwrap();
    let mut third_party = vless_open(tcp, "127.0.0.1", COMPAT_PATH, PHONE_UUID, echo.port).await;
    tokio::join!(
        async { exchange(&mut native, before).await.unwrap() },
        third_party.exchange(before),
    );
    let mut unauthenticated = TcpStream::connect(compat).await.unwrap();
    unauthenticated
        .write_all(b"GET /half a request")
        .await
        .unwrap();

    // The signal lands while both transfers are under way.
    let signalled = Instant::now();
    tokio::join!(
        async { exchange(&mut native, after).await.unwrap() },
        third_party.exchange(after),
        async {
            relay.process.signal("-TERM");
            relay.process.wait_for("draining connections", 1).await;
        },
    );
    wait_refused(relay.address).await;
    wait_refused(compat).await;
    // Dropped at once: it has nothing to drain.
    let mut rest = Vec::new();
    let _ = timeout(
        Duration::from_secs(3),
        unauthenticated.read_to_end(&mut rest),
    )
    .await
    .expect("an unauthenticated connection was drained");
    assert!(rest.is_empty());

    assert!(relay.process.is_running(), "exited with streams in flight");
    tokio::join!(
        async { exchange(&mut native, before).await.unwrap() },
        third_party.exchange(before),
    );
    finish(native).await;
    assert!(
        relay.process.is_running(),
        "exited with a compat stream open"
    );
    third_party.finish().await;

    let status = relay.process.wait_exit().await;
    let elapsed = signalled.elapsed();
    assert_eq!(status.code(), Some(0), "{}", relay.process.output());
    assert!(
        elapsed < RELAY_DRAIN - Duration::from_millis(500),
        "waited out the drain window instead of finishing: {elapsed:?}"
    );
    assert!(relay.process.output().contains("Qiankui relay stopped."));
    assert_no_secrets(&relay.process.output());
}

// ---------------------------------------------------------------------------------------
// E11: what `export-vless` prints is what connects
// ---------------------------------------------------------------------------------------

/// The parts of a `vless://` URI that a client needs.
struct ShareUri {
    uuid: String,
    host: String,
    port: u16,
    query: BTreeMap<String, String>,
    label: String,
}

fn percent_decode(text: &str) -> String {
    let mut bytes = Vec::new();
    let mut rest = text.as_bytes();
    while let Some((&byte, after)) = rest.split_first() {
        if byte == b'%' {
            let digits = std::str::from_utf8(&after[..2]).unwrap();
            bytes.push(u8::from_str_radix(digits, 16).unwrap());
            rest = &after[2..];
        } else {
            bytes.push(byte);
            rest = after;
        }
    }
    String::from_utf8(bytes).unwrap()
}

impl ShareUri {
    fn parse(line: &str) -> Self {
        let rest = line.strip_prefix("vless://").expect("a VLESS URI");
        let (uuid, rest) = rest.split_once('@').unwrap();
        let (authority, rest) = rest.split_once('?').unwrap();
        let (query, label) = rest.split_once('#').unwrap();
        let (host, port) = authority.rsplit_once(':').unwrap();
        Self {
            uuid: uuid.to_owned(),
            host: host.to_owned(),
            port: port.parse().unwrap(),
            query: query
                .split('&')
                .map(|pair| pair.split_once('=').unwrap())
                .map(|(name, value)| (name.to_owned(), percent_decode(value)))
                .collect(),
            label: percent_decode(label),
        }
    }

    /// Connects as the URI says, and nothing else: TCP, TLS, upgrade, VLESS.
    async fn connect(&self, ca: &Ca, port: u16) -> Vless<TlsStream<TcpStream>> {
        assert_eq!(self.query["encryption"], "none");
        assert_eq!(self.query["security"], "tls");
        assert_eq!(self.query["type"], "ws");
        let mut roots = RootCertStore::empty();
        roots.add(ca.der.clone()).unwrap();
        let config = ClientConfig::builder_with_provider(provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let tcp = TcpStream::connect((self.host.as_str(), self.port))
            .await
            .unwrap();
        let name = ServerName::try_from(self.query["sni"].clone()).unwrap();
        let tls = TlsConnector::from(Arc::new(config))
            .connect(name, tcp)
            .await
            .unwrap();
        vless_open(
            tls,
            &self.query["host"],
            &self.query["path"],
            &self.uuid,
            port,
        )
        .await
    }
}

/// Runs `qiankui-relay export-vless`, returning its status, stdout and stderr.
async fn export_vless(
    sandbox: &Sandbox,
    arguments: &[&str],
    environment: &[(&str, String)],
) -> (ExitStatus, String, String) {
    let mut command = binary(
        env!("CARGO_BIN_EXE_qiankui-relay"),
        sandbox.directory.path(),
    );
    command.arg("export-vless").args(arguments);
    command.envs(environment.iter().map(|(name, value)| (name, value)));
    let mut process = Proc::spawn("qiankui-relay export-vless", command);
    let status = process.wait_exit().await;
    (status, text(&process.stdout), text(&process.stderr))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e11_the_exported_uri_connects_and_secrets_stay_out_of_sight() {
    let sandbox = Sandbox::new();
    write_compat_files(&sandbox);
    let echo = Echo::start().await;
    let mut relay = start_relay(&sandbox, Mode::H2c, &[echo.port], &COMPAT_ARGS).await;
    let compat = relay.process.address_after("Compat listener on ").await;
    // A share URI names a domain, so the front door's certificate is for one.
    let leaf = sandbox.ca.leaf_for("localhost");
    let front = compat_front_door(&leaf, relay.address, compat).await;

    let port = front.port().to_string();
    let files = [
        "--compat-ws-path-file",
        "compat.path",
        "--compat-ws-uuid-file",
        "compat.toml",
    ];
    let base = [&["--host", "localhost", "--port", &port][..], &files].concat();
    let (status, stdout, stderr) = export_vless(&sandbox, &base, &[]).await;
    assert_eq!(status.code(), Some(0), "{stderr}");
    assert_eq!(stderr, "");
    let uris: Vec<_> = stdout.lines().map(ShareUri::parse).collect();
    assert_eq!(uris.len(), 2, "{} lines", uris.len());
    for (uri, (uuid, label)) in uris.iter().zip([
        (PHONE_UUID, "qiankui-iphone"),
        (LAPTOP_UUID, "qiankui-laptop"),
    ]) {
        assert!(uri.uuid == uuid && uri.label == label, "{}", uri.label);
        assert_eq!((uri.host.as_str(), uri.port), ("localhost", front.port()));
        assert_eq!(uri.query["fp"], "chrome");
        assert!(uri.query["path"] == COMPAT_PATH);
        let mut tunnel = uri.connect(&sandbox.ca, echo.port).await;
        tunnel.exchange(&payload(11, 256 * 1024)).await;
        tunnel.finish().await;
    }
    assert_eq!(echo.accepted(), 2);

    let only = [&base[..], &["--id", "laptop", "--fingerprint", "none"]].concat();
    let (status, stdout, _) = export_vless(&sandbox, &only, &[]).await;
    assert_eq!(status.code(), Some(0));
    assert_eq!(stdout.lines().count(), 1);
    let uri = ShareUri::parse(stdout.trim_end());
    assert!(uri.uuid == LAPTOP_UUID && !uri.query.contains_key("fp"));

    // The variables work too, line endings and all.
    let environment = [
        ("QIANKUI_COMPAT_WS_PATH", format!("{COMPAT_PATH}\r\n")),
        ("QIANKUI_COMPAT_WS_UUID", format!("{PHONE_UUID}\n")),
    ];
    let (status, stdout, stderr) =
        export_vless(&sandbox, &["--host", "relay.example.com"], &environment).await;
    assert_eq!(status.code(), Some(0), "{stderr}");
    let uri = ShareUri::parse(stdout.trim_end());
    assert!(uri.uuid == PHONE_UUID && uri.query["path"] == COMPAT_PATH);
    assert_eq!((uri.port, uri.label.as_str()), (443, "qiankui-default"));

    for (wrong, reason) in [
        ([&base[..], &["--id", PHONE_UUID]].concat(), "no client"),
        (
            [&["--host", "127.0.0.1"][..], &files].concat(),
            "domain name",
        ),
        (vec!["--host", "localhost"], "--compat-ws-path-file"),
    ] {
        let (status, stdout, stderr) = export_vless(&sandbox, &wrong, &[]).await;
        assert_eq!(status.code(), Some(1), "{reason}");
        assert_eq!(stdout, "", "{reason}");
        assert!(stderr.contains(reason), "{stderr}");
        assert_no_secrets(&stderr);
    }

    #[cfg(target_os = "linux")]
    {
        let command_line = fs::read(format!("/proc/{}/cmdline", relay.process.child.id())).unwrap();
        let command_line = String::from_utf8_lossy(&command_line).replace('\0', " ");
        assert!(command_line.contains("--compat-ws-uuid-file compat.toml"));
        assert_no_secrets(&command_line);
    }
    assert!(relay.process.is_running());
    assert_no_secrets(&relay.process.stop());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn compat_startup_is_validated_and_never_prints_secrets() {
    use std::os::unix::fs::PermissionsExt;

    let sandbox = Sandbox::new();
    write_compat_files(&sandbox);
    let relay = |extra: &[&str], environment: &[(&str, String)]| {
        let mut command = binary(
            env!("CARGO_BIN_EXE_qiankui-relay"),
            sandbox.directory.path(),
        );
        command
            .args([
                "--listen",
                "127.0.0.1:0",
                "--h2c",
                "--path-file",
                "relay.path",
            ])
            .args(extra)
            .env("QIANKUI_TOKEN", TOKEN);
        command.envs(environment.iter().map(|(name, value)| (name, value)));
        command
    };
    let listen = ["--compat-ws-listen", "127.0.0.1:0"];
    let path = ("QIANKUI_COMPAT_WS_PATH", format!("{COMPAT_PATH}\n"));
    let uuid = ("QIANKUI_COMPAT_WS_UUID", format!("{PHONE_UUID}\r\n"));
    let native_path = ("QIANKUI_COMPAT_WS_PATH", SECRET_PATH.to_owned());
    let not_a_uuid = ("QIANKUI_COMPAT_WS_UUID", PHONE_UUID[1..].to_owned());

    for (arguments, environment, reason) in [
        (
            &listen[..],
            vec![path.clone()],
            "--compat-ws-uuid-file or QIANKUI_COMPAT_WS_UUID",
        ),
        (
            &listen[..],
            vec![uuid.clone()],
            "--compat-ws-path-file or QIANKUI_COMPAT_WS_PATH",
        ),
        (
            &["--compat-ws-listen", "0.0.0.0:0"][..],
            vec![path.clone(), uuid.clone()],
            "loopback",
        ),
        (&listen[..], vec![native_path, uuid.clone()], "must differ"),
        (&listen[..], vec![path.clone(), not_a_uuid], "UUID"),
    ] {
        let mut process = Proc::spawn("qiankui-relay", relay(arguments, &environment));
        let status = process.wait_exit().await;
        let output = process.output();
        assert_eq!(status.code(), Some(1), "{reason}: {output}");
        assert!(output.contains(reason), "{reason}: {output}");
        assert!(!output.contains("listening on "), "{output}");
        assert_no_secrets(&output);
    }

    // From the variables, the compatibility listener works.
    let echo = Echo::start().await;
    let ports = echo.port.to_string();
    let arguments = [&listen[..], &["--allow-private", "--ports", &ports]].concat();
    let mut process = Proc::spawn("qiankui-relay", relay(&arguments, &[path, uuid]));
    let compat = process.address_after("Compat listener on ").await;
    process.wait_for("Allowed destination ports", 1).await;
    let tcp = TcpStream::connect(compat).await.unwrap();
    let mut tunnel = vless_open(tcp, "localhost", COMPAT_PATH, PHONE_UUID, echo.port).await;
    tunnel.exchange(b"from the environment").await;
    tunnel.finish().await;
    let output = process.stop();
    assert!(output.contains("Compat path: from QIANKUI_COMPAT_WS_PATH"));
    assert!(output.contains("Compat client(s): default (from QIANKUI_COMPAT_WS_UUID)"));
    assert!(!output.contains("accessible by other users"), "{output}");
    assert_eq!(output.matches("listening on ").count(), 1, "{output}");
    assert_no_secrets(&output);

    // Files that others can read are reported, without their contents.
    for file in ["compat.path", "compat.toml"] {
        fs::set_permissions(sandbox.path(file), fs::Permissions::from_mode(0o644)).unwrap();
    }
    let mut process = Proc::spawn("qiankui-relay", relay(&COMPAT_ARGS, &[]));
    process.wait_for("Allowed destination ports", 1).await;
    let output = process.stop();
    assert_eq!(
        output.matches("accessible by other users").count(),
        2,
        "{output}"
    );
    assert_no_secrets(&output);
}

// ---------------------------------------------------------------------------------------
// Interoperability with a real Xray client (optional)
// ---------------------------------------------------------------------------------------

/// Not part of the normal run. With an Xray-core executable:
///
/// ```sh
/// XRAY_BIN=/path/to/xray cargo test --test e2e_binaries -- --ignored interop
/// ```
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs an Xray-core executable in XRAY_BIN"]
async fn interop_a_real_xray_client_transfers_data() {
    let Some(xray) = std::env::var_os("XRAY_BIN") else {
        eprintln!("skipped: XRAY_BIN is not set");
        return;
    };
    let sandbox = Sandbox::new();
    write_compat_files(&sandbox);
    let echo = Echo::start().await;
    let mut relay = start_relay(&sandbox, Mode::H2c, &[echo.port], &COMPAT_ARGS).await;
    let compat = relay.process.address_after("Compat listener on ").await;
    let leaf = sandbox.ca.leaf_for("localhost");
    let front = compat_front_door(&leaf, relay.address, compat).await;
    let socks_address = {
        let free = TcpListener::bind("127.0.0.1:0").await.unwrap();
        free.local_addr().unwrap()
    };
    let ca_path = sandbox.path("ca.pem");
    let ca_path = ca_path
        .to_str()
        .unwrap()
        .replace('\\', "\\\\")
        .replace('"', "\\\"");
    sandbox.write(
        "xray.json",
        &format!(
            r#"{{
  "log": {{"loglevel": "warning"}},
  "inbounds": [{{"listen": "127.0.0.1", "port": {socks}, "protocol": "socks"}}],
  "outbounds": [{{
    "protocol": "vless",
    "settings": {{"address": "127.0.0.1", "port": {port}, "id": "{PHONE_UUID}", "encryption": "none"}},
    "streamSettings": {{
      "network": "ws",
      "security": "tls",
      "tlsSettings": {{"serverName": "localhost", "disableSystemRoot": true,
        "certificates": [{{"usage": "verify", "certificateFile": "{ca_path}"}}]}},
      "wsSettings": {{"path": "{COMPAT_PATH}", "host": "localhost"}}
    }}
  }}]
}}"#,
            socks = socks_address.port(),
            port = front.port(),
        ),
    );
    let mut command = binary(xray.to_str().unwrap(), sandbox.directory.path());
    command.args(["run", "-c", "xray.json"]);
    let _xray = Proc::spawn("xray", command);
    let started = Instant::now();
    while TcpStream::connect(socks_address).await.is_err() {
        assert!(started.elapsed() < STEP, "xray never listened");
        sleep(Duration::from_millis(50)).await;
    }

    let mut stream = socks(socks_address, "127.0.0.1", echo.port).await.unwrap();
    exchange(&mut stream, &payload(12, 4 << 20)).await.unwrap();
    assert_eq!(echo.accepted(), 1);
}
