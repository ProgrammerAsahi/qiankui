//! The compatibility listener: VLESS over WebSocket for third-party proxy clients.
//!
//! It serves plaintext HTTP/1.1 behind a TLS-terminating front door on loopback, and
//! shares the egress policy, admission gates and DNS resolver of the native relay it
//! belongs to. Only the handshake gate is its own, so that broken compatibility clients
//! cannot keep native clients from connecting.
//!
//! Nothing is sent that tells one rejection from another: every request that is not the
//! expected upgrade gets the same `404`, and every client that does not authenticate is
//! read until the handshake deadline and then closed.

use std::{
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

use anyhow::bail;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf},
    net::{TcpListener, TcpStream},
    sync::{Notify, watch},
    task::JoinSet,
    time::{Instant, sleep, timeout, timeout_at},
};

use super::{
    Abandonable, HANDSHAKE_TIMEOUT, NOT_FOUND_BODY, RelayConfig, dial_while_wanted, relay_dns,
    shutdown_requested,
};
use crate::{
    Target,
    bridge::bridge_with_idle_timeout,
    compat::{
        CompatCredentials, VlessCommand, VlessError, WsStream, parse_upgrade, read_auth,
        read_command, validate_compat_path,
        vless::{RESPONSE_HEADER, VERSION},
    },
    http_head::read_header,
    limits::{AcceptBackoff, Admission, accept_resilient},
    sniff::PrefixedStream,
    socket::abort_on_close,
};

/// Compatibility connections that have not authenticated yet.
const MAX_HANDSHAKES: usize = 128;
/// How long a `404` may take to be delivered.
const REJECT_TIMEOUT: Duration = Duration::from_secs(1);
/// After a Close: how long the other side has to finish.
const CLOSE_GRACE: Duration = Duration::from_secs(5);

/// The compatibility side of a relay.
pub struct CompatRelayConfig {
    relay: Arc<RelayConfig>,
    path: String,
    credentials: CompatCredentials,
    handshakes: Admission,
    handshake_timeout: Duration,
}

impl CompatRelayConfig {
    /// Accepts upgrades of exactly `path` on behalf of `relay`, which must already be
    /// fully configured: its limits, policy and resolver are shared.
    ///
    /// `path` must differ from the native v2 path. Errors never contain either.
    pub fn new(
        relay: Arc<RelayConfig>,
        path: &str,
        credentials: CompatCredentials,
    ) -> anyhow::Result<Self> {
        let path = validate_compat_path(path)?;
        if path == relay.path {
            bail!("the compatibility path must differ from the native v2 path");
        }
        Ok(Self {
            relay,
            path,
            credentials,
            handshakes: Admission::new("compatibility handshakes", MAX_HANDSHAKES),
            handshake_timeout: HANDSHAKE_TIMEOUT,
        })
    }

    /// Sets the deadline shared by the upgrade request and the VLESS request header.
    pub fn with_handshake_timeout(mut self, handshake_timeout: Duration) -> Self {
        self.handshake_timeout = handshake_timeout;
        self
    }
}

/// Serves compatibility clients until a non-transient listener error occurs.
pub async fn serve_compat(listener: TcpListener, config: Arc<CompatRelayConfig>) -> io::Result<()> {
    let (_never, shutdown) = watch::channel(false);
    serve_compat_with_shutdown(listener, config, shutdown).await
}

/// Like [`serve_compat`], but stops gracefully once `shutdown` becomes `true`.
///
/// The listener is closed and unauthenticated connections are dropped at once; the rest
/// may finish until the relay's drain timeout, and are then aborted.
pub async fn serve_compat_with_shutdown(
    listener: TcpListener,
    config: Arc<CompatRelayConfig>,
    mut shutdown: watch::Receiver<bool>,
) -> io::Result<()> {
    let mut backoff = AcceptBackoff::new();
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            accepted = accept_resilient(&listener, &mut backoff) => {
                let (stream, _) = accepted?;
                let Ok(accepted) = config.relay.admission.accepted.try_acquire() else {
                    drop(stream);
                    continue;
                };
                let config = config.clone();
                let shutdown = shutdown.clone();
                connections.spawn(async move {
                    let _accepted = accepted;
                    handle_connection(stream, &config, shutdown).await;
                });
            }
            Some(_) = connections.join_next(), if !connections.is_empty() => {}
            () = shutdown_requested(&mut shutdown) => break,
        }
    }
    drop(listener);
    let _ = timeout(config.relay.drain_timeout, async {
        while connections.join_next().await.is_some() {}
    })
    .await;
    connections.shutdown().await;
    Ok(())
}

type Client = WsStream<BufReader<TcpStream>>;

impl<S: AsyncRead + AsyncWrite + Unpin> Abandonable for WsStream<S> {}

async fn handle_connection(
    stream: TcpStream,
    config: &CompatRelayConfig,
    mut shutdown: watch::Receiver<bool>,
) {
    let _ = stream.set_nodelay(true);
    let Ok(handshake) = config.handshakes.try_acquire() else {
        return;
    };
    // An unauthenticated client gets no time to drain.
    let opened = tokio::select! {
        biased;
        () = shutdown_requested(&mut shutdown) => return,
        opened = open(stream, config) => opened,
    };
    let Some((mut client, command)) = opened else {
        return;
    };

    let relay = &*config.relay;
    let permits = relay
        .admission
        .authenticated
        .try_acquire()
        .and_then(|authenticated| {
            Ok((authenticated, relay.admission.active_streams.try_acquire()?))
        });
    drop(handshake);
    let Ok(_permits) = permits else {
        close(&mut client).await;
        return;
    };

    match command {
        VlessCommand::Tcp(target) => relay_tcp(client, &target, relay).await,
        VlessCommand::Dns => {
            client.set_write_prefix(RESPONSE_HEADER);
            relay_dns(client, relay).await;
        }
    }
}

/// Why a VLESS request is not served.
enum Rejection {
    /// Not an authenticated, well-formed request.
    Invalid,
    /// Authenticated, but asking for something this relay does not do.
    Unsupported,
}

/// Runs the upgrade and reads the VLESS request under one deadline. A client that is not
/// served is answered and closed here.
async fn open(stream: TcpStream, config: &CompatRelayConfig) -> Option<(Client, VlessCommand)> {
    let deadline = Instant::now() + config.handshake_timeout;
    let mut stream = BufReader::new(stream);
    let head = timeout_at(deadline, read_header(&mut stream)).await;
    let head = head.ok().and_then(Result::ok);
    let Some(accept) = head
        .as_deref()
        .and_then(|head| parse_upgrade(head, &config.path))
    else {
        let is_head = head.is_some_and(|head| head.starts_with(b"HEAD "));
        reject_http(&mut stream, is_head).await;
        return None;
    };
    timeout_at(deadline, async {
        stream.write_all(accept.response()).await?;
        stream.flush().await
    })
    .await
    .ok()?
    .ok()?;

    let mut client = WsStream::new(stream);
    match timeout_at(deadline, read_request(&mut client, &config.credentials)).await {
        Ok(Ok(command)) => return Some((client, command)),
        Ok(Err(Rejection::Unsupported)) => {}
        // Closing as soon as the request is found wrong would show how many bytes were
        // needed to find that out.
        Ok(Err(Rejection::Invalid)) | Err(_) => {
            let _ = timeout_at(deadline, discard(&mut client)).await;
        }
    }
    close(&mut client).await;
    None
}

async fn read_request(
    client: &mut Client,
    credentials: &CompatCredentials,
) -> Result<VlessCommand, Rejection> {
    let auth = read_auth(client).await.map_err(|_| Rejection::Invalid)?;
    let [version, uuid @ ..] = auth;
    let known = credentials.verify(&uuid).is_some();
    if version != VERSION || !known {
        return Err(Rejection::Invalid);
    }
    read_command(client).await.map_err(|error| match error {
        VlessError::UnsupportedCommand | VlessError::UnsupportedFlow => Rejection::Unsupported,
        _ => Rejection::Invalid,
    })
}

/// Answers like an ordinary web server that has nothing at this URL.
async fn reject_http(stream: &mut BufReader<TcpStream>, head: bool) {
    let mut response = format!(
        "HTTP/1.1 404 Not Found\r\n\
         Content-Type: text/html; charset=utf-8\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n",
        NOT_FOUND_BODY.len()
    )
    .into_bytes();
    if !head {
        response.extend_from_slice(NOT_FOUND_BODY);
    }
    let _ = timeout(REJECT_TIMEOUT, async {
        stream.write_all(&response).await?;
        stream.shutdown().await?;
        // Closing with unread input would reset the connection and could lose the answer.
        discard(stream).await;
        io::Result::Ok(())
    })
    .await;
}

/// Reads and drops everything until the end of the stream or an error.
async fn discard<R: AsyncRead + Unpin>(reader: &mut R) {
    let mut sink = [0_u8; 4096];
    while matches!(reader.read(&mut sink).await, Ok(read) if read > 0) {}
}

/// Sends Close 1000 and waits briefly for the peer's Close, so that closing the socket
/// does not reset it.
async fn close(client: &mut Client) {
    let _ = timeout(CLOSE_GRACE, async {
        client.shutdown().await?;
        discard(client).await;
        // Ends the TCP stream, now that the peer is done.
        client.shutdown().await
    })
    .await;
}

async fn relay_tcp(mut client: Client, target: &Target, relay: &RelayConfig) {
    let deadline = Instant::now() + relay.policy.connect_timeout();
    let mut early = Vec::new();
    let dial = relay.policy.dial_with_deadline(target, deadline);
    // WebSocket has no half-close: a client that closes before the answer has given up.
    let Some(Ok(mut outbound)) = dial_while_wanted(&mut client, true, &mut early, dial).await
    else {
        close(&mut client).await;
        return;
    };
    client.set_write_prefix(RESPONSE_HEADER);

    let closed = Notify::new();
    let mut tunnel = CloseWatch {
        inner: PrefixedStream::new(early, &mut client),
        closed: &closed,
    };
    // Once the client has closed, the target has this long to finish.
    let grace = async {
        closed.notified().await;
        sleep(CLOSE_GRACE).await;
    };
    tokio::pin!(grace);
    let bridged = tokio::select! {
        result = bridge_with_idle_timeout(
            &mut tunnel,
            &mut outbound,
            relay.limits.bridge_idle_timeout,
        ) => Some(result),
        () = &mut grace => None,
    };

    if client.peer_closed() {
        // Writing to a closed WebSocket fails, but that truncates nothing the client
        // still wants, and the target has every byte the client sent: no reset.
        if matches!(bridged, Some(Err(_))) {
            let _ = outbound.shutdown().await;
            tokio::select! {
                () = discard(&mut outbound) => {}
                () = &mut grace => {}
            }
        }
        // Flushes the Close echo and ends the TCP stream.
        let _ = client.shutdown().await;
    } else {
        abort_on_close(&outbound);
        abort_on_close(client.get_ref().get_ref());
    }
}

/// Signals the end of the client's data while a bridge holds the stream.
struct CloseWatch<'a, S> {
    inner: S,
    closed: &'a Notify,
}

impl<S: AsyncRead + Unpin> AsyncRead for CloseWatch<'_, S> {
    fn poll_read(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let filled = buffer.filled().len();
        let had_room = buffer.remaining() > 0;
        let result = Pin::new(&mut this.inner).poll_read(context, buffer);
        if had_room && matches!(result, Poll::Ready(Ok(()))) && buffer.filled().len() == filled {
            this.closed.notify_one();
        }
        result
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for CloseWatch<'_, S> {
    fn poll_write(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(context, data)
    }

    fn poll_flush(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(context)
    }

    fn poll_shutdown(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(context)
    }
}
