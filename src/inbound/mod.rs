//! Local inbounds that choose a route per connection.
//!
//! A [`RoutedOpener`] applies the [`Router`] to one inbound: it either connects
//! directly through a [`DirectConnector`] or opens a stream through a relay group.
//! SOCKS5 uses it as an ordinary [`StreamOpener`]; transparent inbounds go through a
//! [`TransparentHandler`], which first sniffs the destination name.

#[cfg(target_os = "linux")]
pub mod linux;

use std::{
    collections::HashMap,
    fmt,
    future::Future,
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket},
    num::NonZeroU16,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

use serde::{Deserialize, Serialize};
use tokio::{
    io::DuplexStream,
    net::{TcpListener, TcpStream},
    time::timeout_at,
};

use crate::{
    Destination, Target,
    bridge::bridge_with_idle_timeout,
    dns::DnsIpMap,
    error::{TARGET_DIAL_STAGE, TransportError},
    limits::ClientLimits,
    routing::{FlowContext, RouteAction, Router},
    sniff::{PrefixedStream, SniffResult, sniff_stream},
    socket,
    status::RingLog,
    transport::{AsyncStream, BoxedStream, OpenContext, StreamOpener},
};

/// Default time allowed for one direct connection attempt.
pub const DEFAULT_DIRECT_TIMEOUT: Duration = Duration::from_secs(10);

/// A client connection that a [`TransparentHandler`] serves.
pub trait ClientStream: AsyncStream {
    /// Makes the coming close tell the client that its stream was cut short.
    fn abort_on_close(&self) {}
}

impl ClientStream for TcpStream {
    fn abort_on_close(&self) {
        socket::abort_on_close(self);
    }
}

/// An in-memory stream has no reset to send.
impl ClientStream for DuplexStream {}

/// How an inbound learns the destination of a connection.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum InboundKind {
    /// The client asks for it with SOCKS5.
    #[default]
    Socks5,
    /// Linux netfilter `REDIRECT`; the destination comes from conntrack.
    Redirect,
    /// Linux netfilter `TPROXY`; the destination is the accepted socket's address.
    Tproxy,
}

impl InboundKind {
    /// Whether clients are intercepted instead of being configured to use a proxy.
    pub fn is_transparent(self) -> bool {
        matches!(self, Self::Redirect | Self::Tproxy)
    }
}

impl fmt::Display for InboundKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Socks5 => "socks5",
            Self::Redirect => "redirect",
            Self::Tproxy => "tproxy",
        })
    }
}

/// Binds the listener for an inbound.
///
/// Transparent kinds fail with [`io::ErrorKind::Unsupported`] outside Linux.
pub async fn bind(kind: InboundKind, listen: &str) -> io::Result<TcpListener> {
    #[cfg(not(target_os = "linux"))]
    if kind.is_transparent() {
        return Err(unsupported(kind));
    }
    #[cfg(target_os = "linux")]
    if kind == InboundKind::Tproxy {
        let address = tokio::net::lookup_host(listen)
            .await?
            .next()
            .ok_or_else(|| io::Error::other("listen address did not resolve"))?;
        return linux::bind_tproxy(address);
    }
    TcpListener::bind(listen).await
}

#[cfg(not(target_os = "linux"))]
fn unsupported(kind: InboundKind) -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        format!("{kind} inbounds are only supported on Linux"),
    )
}

fn self_loop(address: SocketAddr) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("destination {address} is a Qiankui listener; refusing to loop"),
    )
}

/// The local addresses this process listens on.
#[derive(Clone, Debug, Default)]
pub struct SelfListeners(Arc<[SocketAddr]>);

impl SelfListeners {
    pub fn new(addresses: impl IntoIterator<Item = SocketAddr>) -> Self {
        Self(addresses.into_iter().collect())
    }

    /// Whether connecting to `address` would reach one of the listeners.
    pub fn contains(&self, address: SocketAddr) -> bool {
        let ip = address.ip().to_canonical();
        self.0
            .iter()
            .filter(|listener| listener.port() == address.port())
            .any(|listener| {
                let bound = listener.ip().to_canonical();
                bound == ip || (bound.is_unspecified() && is_local_address(ip))
            })
    }
}

/// Whether `ip` is assigned to this machine: only then can a socket bind to it.
fn is_local_address(ip: IpAddr) -> bool {
    ip.is_loopback() || ip.is_unspecified() || UdpSocket::bind((ip, 0)).is_ok()
}

/// Connects to a destination from this machine, bypassing every relay.
pub trait DirectConnector: Send + Sync + 'static {
    fn connect(&self, address: SocketAddr) -> impl Future<Output = io::Result<TcpStream>> + Send;
}

/// The [`DirectConnector`] used outside tests.
///
/// Refuses this process's own listeners, which would loop, and loopback addresses:
/// a remote client must not reach services that trust local connections.
#[derive(Clone, Debug)]
pub struct DirectDialer {
    timeout: Duration,
    mark: Option<u32>,
    listeners: SelfListeners,
    allow_loopback: bool,
}

impl DirectDialer {
    pub fn new(timeout: Duration, listeners: SelfListeners) -> Self {
        Self {
            timeout,
            mark: None,
            listeners,
            allow_loopback: false,
        }
    }

    /// Sets the Linux `SO_MARK` of direct connections.
    pub fn with_mark(mut self, mark: Option<u32>) -> Self {
        self.mark = mark;
        self
    }

    /// Permits loopback destinations, for inbounds that only serve this machine.
    pub fn with_loopback_allowed(mut self) -> Self {
        self.allow_loopback = true;
        self
    }

    fn check(&self, address: SocketAddr) -> io::Result<()> {
        let ip = address.ip().to_canonical();
        // Connecting to the unspecified address reaches loopback.
        if !self.allow_loopback && (ip.is_loopback() || ip.is_unspecified()) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("refusing a direct connection to loopback address {address}"),
            ));
        }
        if self.listeners.contains(address) {
            return Err(self_loop(address));
        }
        Ok(())
    }
}

impl DirectConnector for DirectDialer {
    async fn connect(&self, address: SocketAddr) -> io::Result<TcpStream> {
        self.check(address)?;
        let stream = tokio::time::timeout(self.timeout, socket::connect(address, self.mark))
            .await
            .map_err(|_| {
                io::Error::new(io::ErrorKind::TimedOut, "direct connection timed out")
            })??;
        let _ = stream.set_nodelay(true);
        Ok(stream)
    }
}

/// Relay groups by name.
pub type Groups<O> = Arc<HashMap<String, Arc<O>>>;

/// Routes the streams of one inbound.
pub struct RoutedOpener<O, D = DirectDialer> {
    inbound: String,
    router: Router,
    groups: Groups<O>,
    direct: Arc<D>,
}

impl<O: StreamOpener, D: DirectConnector> RoutedOpener<O, D> {
    pub fn new(
        inbound: impl Into<String>,
        router: Router,
        groups: Groups<O>,
        direct: Arc<D>,
    ) -> Self {
        Self {
            inbound: inbound.into(),
            router,
            groups,
            direct,
        }
    }

    /// Opens the stream for `flow`. A relay is asked for `relay_target`; a direct
    /// connection uses the original destination address when there is one.
    async fn open(
        &self,
        flow: &FlowContext,
        relay_target: Target,
        ctx: &OpenContext,
    ) -> Result<BoxedStream, TransportError> {
        match self.router.decide(flow) {
            RouteAction::Reject => Err(TransportError::PolicyDenied),
            RouteAction::Direct => match flow.dst_ip {
                Some(ip) => {
                    self.open_direct(SocketAddr::new(ip, flow.dst_port), ctx)
                        .await
                }
                None => self.resolve_and_open_direct(&relay_target, ctx).await,
            },
            RouteAction::Group(name) => match self.groups.get(&name) {
                Some(group) => group.open_tcp(relay_target, ctx).await,
                None => Err(TransportError::InvalidConfig(format!(
                    "route names unknown group {name}"
                ))),
            },
        }
    }

    async fn open_direct(
        &self,
        address: SocketAddr,
        ctx: &OpenContext,
    ) -> Result<BoxedStream, TransportError> {
        let timed_out = TransportError::DeadlineExceeded {
            stage: TARGET_DIAL_STAGE,
        };
        match timeout_at(ctx.deadline, self.direct.connect(address)).await {
            Ok(Ok(stream)) => Ok(Box::new(stream)),
            Ok(Err(error)) => Err(match error.kind() {
                io::ErrorKind::TimedOut => timed_out,
                io::ErrorKind::PermissionDenied | io::ErrorKind::InvalidInput => {
                    TransportError::PolicyDenied
                }
                _ => TransportError::TargetConnectFailed,
            }),
            Err(_) => Err(timed_out),
        }
    }

    async fn resolve_and_open_direct(
        &self,
        target: &Target,
        ctx: &OpenContext,
    ) -> Result<BoxedStream, TransportError> {
        let host = target.host_str();
        let lookup = tokio::net::lookup_host((host.as_ref(), target.port()));
        let addresses: Vec<_> = timeout_at(ctx.deadline, lookup)
            .await
            .map_err(|_| TransportError::DeadlineExceeded {
                stage: TARGET_DIAL_STAGE,
            })?
            .map_err(|_| TransportError::TargetDnsFailed)?
            .collect();
        let mut last = TransportError::TargetDnsFailed;
        for address in addresses {
            match self.open_direct(address, ctx).await {
                Ok(stream) => return Ok(stream),
                Err(error) => last = error,
            }
        }
        Err(last)
    }
}

impl<O: StreamOpener, D: DirectConnector> StreamOpener for RoutedOpener<O, D> {
    /// Routes a request that names its own target, such as a SOCKS5 request.
    async fn open_tcp(
        &self,
        target: Target,
        ctx: &OpenContext,
    ) -> Result<BoxedStream, TransportError> {
        let (dst_ip, explicit_domain) = match target.destination() {
            Destination::Ip(ip) => (Some(ip.to_canonical()), None),
            Destination::Domain(domain) => (None, Some(domain.clone())),
        };
        let flow = FlowContext {
            src_ip: ctx
                .source_ip
                .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
                .to_canonical(),
            dst_ip,
            dst_port: target.port(),
            inbound_name: self.inbound.clone(),
            sniffed_domain: None,
            dns_domain: None,
            explicit_domain,
        };
        self.open(&flow, target, ctx).await
    }
}

/// Serves intercepted connections whose original destination is already known.
pub struct TransparentHandler<O, D = DirectDialer> {
    opener: RoutedOpener<O, D>,
    listeners: SelfListeners,
    sniff_timeout: Option<Duration>,
    limits: ClientLimits,
    dns_map: Option<Arc<DnsIpMap>>,
    log: Option<Arc<RingLog>>,
    warned: AtomicBool,
}

impl<O: StreamOpener, D: DirectConnector> TransparentHandler<O, D> {
    /// `sniff_timeout` of `None` disables sniffing.
    pub fn new(
        opener: RoutedOpener<O, D>,
        listeners: SelfListeners,
        sniff_timeout: Option<Duration>,
        limits: ClientLimits,
    ) -> Self {
        Self {
            opener,
            listeners,
            sniff_timeout,
            limits,
            dns_map: None,
            log: None,
            warned: AtomicBool::new(false),
        }
    }

    /// Reports refused connections (once per handler) to `log`.
    pub fn with_log(mut self, log: Arc<RingLog>) -> Self {
        self.log = Some(log);
        self
    }

    /// Uses the names that the split DNS server recently answered with an address to route
    /// connections whose first bytes do not name a host.
    pub fn with_dns_map(mut self, map: Arc<DnsIpMap>) -> Self {
        self.dns_map = Some(map);
        self
    }

    /// Refuses destinations that lead back to this process.
    pub fn check_destination(&self, destination: SocketAddr) -> io::Result<SocketAddr> {
        if self.listeners.contains(destination) {
            Err(self_loop(destination))
        } else {
            Ok(destination)
        }
    }

    /// Refusals come from broken firewall rules and would repeat for every connection.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn warn_once(&self, message: &str) {
        if let Some(log) = &self.log
            && !self.warned.swap(true, Ordering::Relaxed)
        {
            log.warn(&format!("inbound {}: {message}", self.opener.inbound));
        }
    }

    /// Sniffs, routes, and bridges one connection until it ends.
    ///
    /// Rejected and failed connections are simply closed. When an established bridge
    /// fails, the client's connection is reset instead.
    pub async fn handle<S: ClientStream>(
        &self,
        mut stream: S,
        source: IpAddr,
        destination: SocketAddr,
    ) {
        let Some(port) = NonZeroU16::new(destination.port()) else {
            return;
        };
        if self.check_destination(destination).is_err() {
            return;
        }
        let dst_ip = destination.ip().to_canonical();
        // No name can change the route of a LAN destination, so do not delay it.
        let sniff_timeout = self
            .sniff_timeout
            .filter(|_| !self.opener.router.snapshot().is_always_direct(dst_ip));
        let sniffed = match sniff_timeout {
            Some(timeout) => match sniff_stream(&mut stream, timeout).await {
                Ok(sniffed) => sniffed,
                Err(_) => return,
            },
            None => SniffResult::default(),
        };
        let mut stream = PrefixedStream::new(sniffed.buffered, stream);

        // Only a guess, since several names can share an address. A name the client sent
        // itself takes precedence, and the relay still dials the original address.
        let dns_domain = self
            .dns_map
            .as_ref()
            .filter(|_| sniffed.domain.is_none())
            .and_then(|map| map.lookup(dst_ip));

        // Naming the domain lets the relay resolve it near the exit.
        let relay_target = match &sniffed.domain {
            Some(domain) => Target::from_domain(domain.clone(), port),
            None => Target::from_ip(dst_ip, port),
        };
        let source = source.to_canonical();
        let flow = FlowContext {
            src_ip: source,
            dst_ip: Some(dst_ip),
            dst_port: port.get(),
            inbound_name: self.opener.inbound.clone(),
            sniffed_domain: sniffed.domain,
            dns_domain,
            explicit_domain: None,
        };
        let ctx = OpenContext {
            source_ip: Some(source),
            ..OpenContext::with_timeout(self.limits.stream_open_timeout)
        };
        if let Ok(mut upstream) = self.opener.open(&flow, relay_target, &ctx).await {
            let bridged = bridge_with_idle_timeout(
                &mut stream,
                upstream.as_mut(),
                self.limits.bridge_idle_timeout,
            )
            .await;
            if bridged.is_err() {
                stream.get_ref().abort_on_close();
                upstream.abort_on_close();
            }
        }
    }
}

/// Serves a `redirect` or `tproxy` listener created by [`bind`].
///
/// `active` counts the connections currently being served. Fails with
/// [`io::ErrorKind::Unsupported`] outside Linux.
pub async fn serve_transparent<O, D>(
    listener: TcpListener,
    kind: InboundKind,
    handler: Arc<TransparentHandler<O, D>>,
    active: Arc<AtomicUsize>,
) -> io::Result<()>
where
    O: StreamOpener,
    D: DirectConnector,
{
    if !kind.is_transparent() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{kind} is not a transparent inbound"),
        ));
    }
    handler
        .limits
        .validate()
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
    #[cfg(target_os = "linux")]
    {
        linux::serve(listener, kind, handler, active).await
    }
    #[cfg(not(target_os = "linux"))]
    {
        drop((listener, active));
        Err(unsupported(kind))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};

    use super::*;
    use crate::{
        DomainName,
        routing::{CidrTable, DomainRuleSet, RoutingTable, SourceRule},
        selector::{GroupFailurePolicy, RelayGroup, SelectorPolicy},
    };

    const LAN: &str = "192.168.1.10";
    const PUBLIC: &str = "93.184.216.34:80";
    const DOMESTIC: &str = "114.114.114.114:80";

    /// A relay stand-in that records targets and answers with its own name.
    #[derive(Clone)]
    struct FakeRelay {
        name: &'static str,
        targets: Arc<Mutex<Vec<String>>>,
    }

    impl StreamOpener for FakeRelay {
        async fn open_tcp(
            &self,
            target: Target,
            _ctx: &OpenContext,
        ) -> Result<BoxedStream, TransportError> {
            self.targets.lock().unwrap().push(target.to_string());
            Ok(Box::new(answering(self.name)))
        }
    }

    /// A stream whose peer replies `name:` followed by whatever it receives.
    fn answering(name: &'static str) -> DuplexStream {
        let (near, mut far) = duplex(4096);
        tokio::spawn(async move {
            let _ = far.write_all(format!("{name}:").as_bytes()).await;
            let (mut reader, mut writer) = tokio::io::split(far);
            let _ = tokio::io::copy(&mut reader, &mut writer).await;
            let _ = writer.shutdown().await;
        });
        near
    }

    /// Records direct destinations and connects to a local echo server instead.
    struct FakeDirect {
        echo: SocketAddr,
        addresses: Arc<Mutex<Vec<String>>>,
    }

    impl DirectConnector for FakeDirect {
        async fn connect(&self, address: SocketAddr) -> io::Result<TcpStream> {
            self.addresses.lock().unwrap().push(address.to_string());
            TcpStream::connect(self.echo).await
        }
    }

    async fn start_echo() -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let (mut reader, mut writer) = stream.into_split();
                    let _ = tokio::io::copy(&mut reader, &mut writer).await;
                });
            }
        });
        address
    }

    fn table() -> RoutingTable {
        let mut domains = DomainRuleSet::builder();
        for (pattern, action) in [
            ("ads.test", "reject"),
            ("cn.test", "direct"),
            ("video.test", "group:us"),
        ] {
            domains.add(pattern, &action.parse().unwrap()).unwrap();
        }
        RoutingTable::new("jp")
            .with_domains(domains.build())
            .with_direct_cidrs(CidrTable::parse_text("114.114.0.0/16", 1024).unwrap())
            .with_source_rules(vec![SourceRule {
                cidr: "192.168.1.50".parse().unwrap(),
                action: "group:us".parse().unwrap(),
            }])
    }

    struct Harness {
        handler: Arc<TransparentHandler<RelayGroup<FakeRelay>, FakeDirect>>,
        relayed: Arc<Mutex<Vec<String>>>,
        direct: Arc<Mutex<Vec<String>>>,
    }

    impl Harness {
        async fn new(sniff_timeout: Option<Duration>) -> Self {
            Self::with_direct(sniff_timeout, start_echo().await).await
        }

        /// Direct connections go to `server` instead of the real destination.
        async fn with_direct(sniff_timeout: Option<Duration>, server: SocketAddr) -> Self {
            let relayed = Arc::new(Mutex::new(Vec::new()));
            let direct = Arc::new(Mutex::new(Vec::new()));
            let groups = ["jp", "us"]
                .map(|name| {
                    let relay = FakeRelay {
                        name,
                        targets: relayed.clone(),
                    };
                    let group = RelayGroup::new(
                        name,
                        vec![(name.to_owned(), relay)],
                        SelectorPolicy::default(),
                        GroupFailurePolicy::Reject,
                    );
                    (name.to_owned(), Arc::new(group.unwrap()))
                })
                .into();
            let opener = RoutedOpener::new(
                "lan",
                Router::new(table()),
                Arc::new(groups),
                Arc::new(FakeDirect {
                    echo: server,
                    addresses: direct.clone(),
                }),
            );
            Self {
                handler: Arc::new(TransparentHandler::new(
                    opener,
                    SelfListeners::new(["203.0.113.1:7892".parse().unwrap()]),
                    sniff_timeout,
                    ClientLimits::default(),
                )),
                relayed,
                direct,
            }
        }

        /// Sends `request` through the handler over real TCP and returns the reply.
        async fn exchange(&self, source: &str, destination: &str, request: &str) -> String {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mut client = TcpStream::connect(listener.local_addr().unwrap())
                .await
                .unwrap();
            let (accepted, _) = listener.accept().await.unwrap();
            let handler = self.handler.clone();
            let (source, destination) = (source.parse().unwrap(), destination.parse().unwrap());
            let task =
                tokio::spawn(async move { handler.handle(accepted, source, destination).await });
            client.write_all(request.as_bytes()).await.unwrap();
            let _ = client.shutdown().await;
            let mut reply = String::new();
            // A rejected connection may be reset with the request unread.
            let _ = client.read_to_string(&mut reply).await;
            task.await.unwrap();
            reply
        }

        fn relayed(&self) -> Vec<String> {
            std::mem::take(&mut self.relayed.lock().unwrap())
        }

        fn direct(&self) -> Vec<String> {
            std::mem::take(&mut self.direct.lock().unwrap())
        }
    }

    fn request(host: &str) -> String {
        format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n")
    }

    #[tokio::test]
    async fn dispatches_each_action_and_keeps_every_byte() {
        let harness = Harness::new(Some(Duration::from_secs(2))).await;

        // The relay is asked for the sniffed name, not the intercepted address.
        let get = request("site.test");
        let reply = harness.exchange(LAN, PUBLIC, &get).await;
        assert_eq!(reply, format!("jp:{get}"));
        assert_eq!(harness.relayed(), ["site.test:80"]);

        let get = request("video.test");
        let reply = harness.exchange(LAN, PUBLIC, &get).await;
        assert_eq!(reply, format!("us:{get}"));
        assert_eq!(harness.relayed(), ["video.test:80"]);

        // A pinned device uses its group even for a direct domain.
        let get = request("cn.test");
        let reply = harness.exchange("192.168.1.50", PUBLIC, &get).await;
        assert_eq!(reply, format!("us:{get}"));
        assert_eq!(harness.relayed(), ["cn.test:80"]);
        assert_eq!(harness.direct(), Vec::<String>::new());

        // Direct connections keep the original address: by domain, CIDR, and LAN.
        for (destination, host) in [
            (PUBLIC, "cn.test"),
            (DOMESTIC, "site.test"),
            ("192.168.1.1:80", "ads.test"),
        ] {
            let get = request(host);
            assert_eq!(harness.exchange(LAN, destination, &get).await, get);
            assert_eq!(harness.direct(), [destination]);
        }

        let reply = harness.exchange(LAN, DOMESTIC, &request("ads.test")).await;
        assert_eq!(reply, "");
        assert_eq!(harness.relayed(), Vec::<String>::new());
        assert_eq!(harness.direct(), Vec::<String>::new());
    }

    #[tokio::test]
    async fn unnamed_flows_are_relayed_by_address() {
        let harness = Harness::new(Some(Duration::from_secs(2))).await;
        assert_eq!(harness.exchange(LAN, PUBLIC, "\x01raw").await, "jp:\x01raw");
        assert_eq!(harness.relayed(), [PUBLIC]);

        let unsniffed = Harness::new(None).await;
        let get = request("video.test");
        assert_eq!(
            unsniffed.exchange(LAN, PUBLIC, &get).await,
            format!("jp:{get}")
        );
        assert_eq!(unsniffed.relayed(), [PUBLIC]);
    }

    #[tokio::test]
    async fn dns_answers_name_flows_without_a_host_name() {
        let map = Arc::new(DnsIpMap::default());
        for (ip, name) in [
            ("93.184.216.34", "cn.test"),
            ("93.184.216.35", "video.test"),
            ("93.184.216.36", "ads.test"),
        ] {
            map.insert(
                ip.parse().unwrap(),
                DomainName::parse(name).unwrap(),
                Duration::from_secs(60),
            );
        }
        let mut harness = Harness::new(Some(Duration::from_secs(2))).await;
        let handler = Arc::into_inner(harness.handler).unwrap();
        harness.handler = Arc::new(handler.with_dns_map(map));

        assert_eq!(harness.exchange(LAN, PUBLIC, "\x01raw").await, "\x01raw");
        assert_eq!(harness.direct(), [PUBLIC]);
        // The name picks the group, but the relay dials the address the client chose.
        let other = "93.184.216.35:80";
        assert_eq!(harness.exchange(LAN, other, "\x01raw").await, "us:\x01raw");
        assert_eq!(harness.relayed(), [other]);
        let rejected = harness.exchange(LAN, "93.184.216.36:80", "\x01raw").await;
        assert_eq!(rejected, "");

        // A sniffed name wins over the DNS name of a shared address.
        let get = request("site.test");
        let reply = harness.exchange(LAN, PUBLIC, &get).await;
        assert_eq!(reply, format!("jp:{get}"));
        assert_eq!(harness.relayed(), ["site.test:80"]);
    }

    #[tokio::test]
    async fn a_sniffed_name_outside_the_rules_is_not_rejected_for_its_dns_name() {
        // The address last resolved for a blocked name also serves other names.
        let map = Arc::new(DnsIpMap::default());
        map.insert(
            "93.184.216.34".parse().unwrap(),
            DomainName::parse("ads.test").unwrap(),
            Duration::from_secs(60),
        );
        let mut harness = Harness::new(Some(Duration::from_secs(2))).await;
        let handler = Arc::into_inner(harness.handler).unwrap();
        harness.handler = Arc::new(handler.with_dns_map(map));

        assert_eq!(harness.exchange(LAN, PUBLIC, "\x01raw").await, "");
        assert_eq!(harness.relayed(), Vec::<String>::new());

        let get = request("site.test");
        let reply = harness.exchange(LAN, PUBLIC, &get).await;
        assert_eq!(reply, format!("jp:{get}"));
        assert_eq!(harness.relayed(), ["site.test:80"]);
    }

    /// How a transparent client sees its connection end after the upstream ends.
    async fn client_sees_after_the_upstream_ends(reset: bool) -> io::Result<usize> {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server = listener.local_addr().unwrap();
        let (end, ended) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream.write_all(b"partial").await.unwrap();
            let mut request = [0_u8; 4];
            stream.read_exact(&mut request).await.unwrap();
            ended.await.unwrap();
            if reset {
                socket::abort_on_close(&stream);
            }
        });
        let harness = Harness::with_direct(None, server).await;
        let inbound = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut client = TcpStream::connect(inbound.local_addr().unwrap())
            .await
            .unwrap();
        let (accepted, _) = inbound.accept().await.unwrap();
        let handler = harness.handler.clone();
        let task = tokio::spawn(async move {
            handler
                .handle(accepted, LAN.parse().unwrap(), DOMESTIC.parse().unwrap())
                .await;
        });
        client.write_all(b"ping").await.unwrap();
        // Read first, so that a reset cannot discard data that is still in flight.
        let mut partial = [0_u8; 7];
        client.read_exact(&mut partial).await.unwrap();
        assert_eq!(&partial, b"partial");
        end.send(()).unwrap();

        let mut rest = [0_u8; 8];
        let seen = tokio::time::timeout(Duration::from_secs(5), client.read(&mut rest))
            .await
            .expect("the end of the upstream must reach the client");
        drop(client);
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .unwrap()
            .unwrap();
        seen
    }

    #[tokio::test]
    async fn a_broken_bridge_resets_the_transparent_client() {
        let error = client_sees_after_the_upstream_ends(true)
            .await
            .expect_err("a truncated stream must not end like a complete one");
        assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
    }

    #[tokio::test]
    async fn a_finished_upstream_ends_the_transparent_client_cleanly() {
        assert_eq!(client_sees_after_the_upstream_ends(false).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn server_speaks_first_protocols_work() {
        let harness = Harness::new(Some(Duration::from_millis(50))).await;
        let (mut client, stream) = duplex(1024);
        let handler = harness.handler.clone();
        tokio::spawn(async move {
            handler
                .handle(stream, LAN.parse().unwrap(), PUBLIC.parse().unwrap())
                .await;
        });
        // The client stays silent until the banner arrives.
        let mut banner = [0_u8; 3];
        tokio::time::timeout(Duration::from_secs(5), client.read_exact(&mut banner))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&banner, b"jp:");
    }

    #[tokio::test]
    async fn lan_destinations_are_not_delayed_by_sniffing() {
        let harness = Harness::new(Some(Duration::from_secs(60))).await;
        let (_client, stream) = duplex(1024);
        let handler = harness.handler.clone();
        let task = tokio::spawn(async move {
            handler
                .handle(
                    stream,
                    LAN.parse().unwrap(),
                    "192.168.1.1:22".parse().unwrap(),
                )
                .await;
        });
        tokio::time::timeout(Duration::from_secs(5), async {
            while harness.direct.lock().unwrap().is_empty() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("a silent client must reach a LAN server");
        task.abort();
    }

    #[tokio::test]
    async fn destinations_that_loop_back_are_closed() {
        let harness = Harness::new(None).await;
        let reply = harness.exchange(LAN, "203.0.113.1:7892", "hello").await;
        assert_eq!(reply, "");
        assert!(harness.relayed().is_empty() && harness.direct().is_empty());
    }

    #[tokio::test]
    async fn explicit_targets_are_routed_for_socks() {
        let harness = Harness::new(None).await;
        let opener = &harness.handler.opener;
        let open = async |target: &str, source: Option<&str>| {
            let ctx = OpenContext {
                source_ip: source.map(|ip| ip.parse().unwrap()),
                ..OpenContext::with_timeout(Duration::from_secs(5))
            };
            let target = Target::parse_authority(target).unwrap();
            opener.open_tcp(target, &ctx).await.map(drop)
        };
        assert_eq!(open("site.test:443", None).await, Ok(()));
        assert_eq!(open("cn.test:443", Some("192.168.1.50")).await, Ok(()));
        assert_eq!(open("93.184.216.34:443", None).await, Ok(()));
        assert_eq!(
            harness.relayed(),
            ["site.test:443", "cn.test:443", "93.184.216.34:443"]
        );
        assert_eq!(open("114.114.114.114:53", None).await, Ok(()));
        assert_eq!(harness.direct(), ["114.114.114.114:53"]);
        assert_eq!(
            open("x.ads.test:443", None).await,
            Err(TransportError::PolicyDenied)
        );
    }

    #[tokio::test]
    async fn direct_dialer_refuses_loops_and_loopback() {
        let echo = start_echo().await;
        let dialer = DirectDialer::new(Duration::from_secs(2), SelfListeners::default());
        for address in [
            echo,
            SocketAddr::new("::1".parse().unwrap(), echo.port()),
            SocketAddr::new("::ffff:127.0.0.1".parse().unwrap(), echo.port()),
            SocketAddr::new("0.0.0.0".parse().unwrap(), echo.port()),
        ] {
            let error = dialer.connect(address).await.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "{address}");
        }

        let dialer = dialer.with_loopback_allowed();
        let mut stream = dialer.connect(echo).await.unwrap();
        assert!(stream.nodelay().unwrap());
        stream.write_all(b"ping").await.unwrap();
        let mut reply = [0_u8; 4];
        stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"ping");

        for listener in [
            echo,
            SocketAddr::new("0.0.0.0".parse().unwrap(), echo.port()),
        ] {
            let dialer = DirectDialer::new(Duration::from_secs(2), SelfListeners::new([listener]))
                .with_loopback_allowed();
            let error = dialer.connect(echo).await.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{listener}");
        }
    }

    #[test]
    fn self_listeners_match_only_local_addresses() {
        let listeners = SelfListeners::new([
            "0.0.0.0:7892".parse().unwrap(),
            "192.0.2.1:1080".parse().unwrap(),
        ]);
        let contains = |address: &str| listeners.contains(address.parse().unwrap());
        assert!(contains("127.0.0.1:7892"));
        assert!(contains("[::ffff:127.0.0.1]:7892"));
        assert!(contains("192.0.2.1:1080"));
        // Someone else's service on the same port.
        assert!(!contains("93.184.216.34:7892"));
        assert!(!contains("127.0.0.1:443"));
        assert!(!contains("192.0.2.2:1080"));
    }

    #[tokio::test]
    async fn direct_connections_are_time_bounded() {
        struct Never;
        impl DirectConnector for Never {
            async fn connect(&self, _address: SocketAddr) -> io::Result<TcpStream> {
                std::future::pending().await
            }
        }
        let opener: RoutedOpener<RelayGroup<FakeRelay>, _> =
            RoutedOpener::new("lan", Router::new(table()), Arc::default(), Arc::new(Never));
        let error = opener
            .open_tcp(
                Target::new("192.168.1.1", 80).unwrap(),
                &OpenContext::with_timeout(Duration::from_millis(50)),
            )
            .await
            .map(drop)
            .unwrap_err();
        assert_eq!(
            error,
            TransportError::DeadlineExceeded {
                stage: TARGET_DIAL_STAGE
            }
        );
    }

    #[tokio::test]
    async fn serve_transparent_checks_its_kind() {
        let harness = Harness::new(None).await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let error = serve_transparent(
            listener,
            InboundKind::Socks5,
            harness.handler.clone(),
            Arc::default(),
        )
        .await
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }

    #[cfg(not(target_os = "linux"))]
    #[tokio::test]
    async fn transparent_inbounds_need_linux() {
        for kind in [InboundKind::Redirect, InboundKind::Tproxy] {
            let error = bind(kind, "127.0.0.1:0").await.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::Unsupported);
            assert!(error.to_string().contains("only supported on Linux"));
        }
    }
}
