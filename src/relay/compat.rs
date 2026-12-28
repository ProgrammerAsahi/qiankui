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
    future::Future,
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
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
    Abandonable, AbortOnDropTcp, ArmAbort, HANDSHAKE_TIMEOUT, NOT_FOUND_BODY, RelayConfig,
    dial_while_wanted, relay_dns, shutdown_requested,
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
};

/// Compatibility connections that have not authenticated yet.
const MAX_HANDSHAKES: usize = 128;
/// How long a `404` may take to be delivered.
const REJECT_TIMEOUT: Duration = Duration::from_secs(1);
/// After a Close: how long the other side has to finish.
const CLOSE_GRACE: Duration = Duration::from_secs(5);
/// After the relay's own Close: how long a client has to answer it. Long enough for a
/// slow client to read the end of its download first.
const PEER_CLOSE_TIMEOUT: Duration = Duration::from_secs(30);
/// Once writing to the client fails: how long its upload may make no progress.
const UPLOAD_STALL_TIMEOUT: Duration = Duration::from_secs(30);
/// Most bytes kept from a client that sends before its target is connected. A WebSocket
/// client that gives up is only noticed while it is being read, so this covers the whole
/// of an ordinary first burst.
const MAX_EARLY_BYTES: usize = 256 * 1024;

/// The compatibility side of a relay.
pub struct CompatRelayConfig {
    relay: Arc<RelayConfig>,
    path: String,
    credentials: CompatCredentials,
    handshakes: Admission,
    handshake_timeout: Duration,
    peer_close_timeout: Duration,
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
            peer_close_timeout: PEER_CLOSE_TIMEOUT,
        })
    }

    /// Sets the deadline shared by the upgrade request and the VLESS request header.
    pub fn with_handshake_timeout(mut self, handshake_timeout: Duration) -> Self {
        self.handshake_timeout = handshake_timeout;
        self
    }

    /// Sets how long a client has to answer the Close that the relay sends when a target
    /// ends first. After that the stream is dropped and the target reset.
    pub fn with_peer_close_timeout(mut self, peer_close_timeout: Duration) -> Self {
        self.peer_close_timeout = peer_close_timeout;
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

type Client = WsStream<BufReader<AbortOnDropTcp>>;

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
        VlessCommand::Tcp(target) => {
            relay_tcp(client, &target, relay, config.peer_close_timeout).await;
        }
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
    let mut stream = BufReader::new(AbortOnDropTcp::new(stream));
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
async fn reject_http(stream: &mut BufReader<AbortOnDropTcp>, head: bool) {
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

async fn relay_tcp(
    mut client: Client,
    target: &Target,
    relay: &RelayConfig,
    peer_close_timeout: Duration,
) {
    let deadline = Instant::now() + relay.policy.connect_timeout();
    let mut early = Vec::new();
    let dial = relay.policy.dial_with_deadline(target, deadline);
    // WebSocket has no half-close: a client that closes before the answer has given up.
    let Some(Ok(outbound)) =
        dial_while_wanted(&mut client, true, MAX_EARLY_BYTES, &mut early, dial).await
    else {
        close(&mut client).await;
        return;
    };
    client.set_write_prefix(RESPONSE_HEADER);
    // From here on, any way out that does not disarm a side resets it.
    let mut outbound = AbortOnDropTcp::new(outbound);
    outbound.set_armed(true);
    client.get_mut().get_mut().set_armed(true);

    let closed = Notify::new();
    let close_sent = Notify::new();
    let mut tunnel = CloseWatch::new(
        PrefixedStream::new(early, &mut client),
        &closed,
        &close_sent,
        UPLOAD_STALL_TIMEOUT,
    );
    // Once the client has closed, the target has a short time to finish. Once the relay
    // has closed, the client has a longer one to answer.
    let grace = async {
        tokio::select! {
            () = sleep_after(&closed, CLOSE_GRACE) => {}
            () = sleep_after(&close_sent, peer_close_timeout) => {}
        }
    };
    let bridged = tokio::select! {
        result = bridge_with_idle_timeout(
            &mut tunnel,
            &mut outbound,
            relay.limits.bridge_idle_timeout,
        ) => Some(result),
        () = grace => None,
    };
    let download_sent = tunnel.close_delivered;

    if client.peer_closed() {
        // The target has been handed every byte the client sent: no reset.
        if matches!(bridged, Some(Err(_))) {
            let _ = outbound.shutdown().await;
        }
        outbound.set_armed(false);
        // Flushes the Close echo and ends the TCP stream.
        let _ = client.shutdown().await;
        client.get_mut().get_mut().set_armed(false);
    } else if bridged.is_none() && download_sent {
        // The client never answered the Close. Its download is complete, but its upload
        // may not be, so only the target is reset.
        client.get_mut().get_mut().set_armed(false);
    }
}

/// Resolves `delay` after `signal` is notified.
async fn sleep_after(signal: &Notify, delay: Duration) {
    signal.notified().await;
    sleep(delay).await;
}

/// Watches both ends of the client's stream while a bridge holds it.
///
/// A failed write to the client does not fail the bridge: a client may hang up right
/// after its Close, while that Close and the end of its upload still wait to be read.
/// What the target sends is dropped from then on, and reading the client decides how the
/// stream ended.
struct CloseWatch<'a, S> {
    inner: S,
    /// Notified once the client's data has ended.
    closed: &'a Notify,
    /// Notified once the relay's Close is waiting for the client's answer.
    close_sent: &'a Notify,
    /// Whether that Close was handed to the transport, after all the data.
    close_delivered: bool,
    /// How long an upload may stall after the first write failure.
    upload_stall_timeout: Duration,
    /// Armed by the first failed write, refreshed on real upload progress, and polled on
    /// both reads and writes so a silent target cannot postpone expiration.
    upload_stall: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl<'a, S> CloseWatch<'a, S> {
    fn new(
        inner: S,
        closed: &'a Notify,
        close_sent: &'a Notify,
        upload_stall_timeout: Duration,
    ) -> Self {
        Self {
            inner,
            closed,
            close_sent,
            close_delivered: false,
            upload_stall_timeout,
            upload_stall: None,
        }
    }

    /// Stands in for a write once the client cannot be written to. Arms and polls the
    /// upload-stall timer so a stalled upload expires even if the target goes silent.
    fn discard_write(
        &mut self,
        context: &mut Context<'_>,
        error: Option<io::Error>,
    ) -> io::Result<()> {
        let timeout = self.upload_stall_timeout;
        let stall = self
            .upload_stall
            .get_or_insert_with(|| Box::pin(sleep(timeout)));
        if stall.as_mut().poll(context).is_ready() {
            return Err(error.unwrap_or_else(|| io::ErrorKind::BrokenPipe.into()));
        }
        Ok(())
    }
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
        match Pin::new(&mut this.inner).poll_read(context, buffer) {
            Poll::Ready(Ok(())) => {
                if buffer.filled().len() > filled
                    && let Some(stall) = &mut this.upload_stall
                {
                    stall
                        .as_mut()
                        .reset(Instant::now() + this.upload_stall_timeout);
                }
                if had_room && buffer.filled().len() == filled {
                    this.closed.notify_one();
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => {
                if let Some(stall) = &mut this.upload_stall
                    && stall.as_mut().poll(context).is_ready()
                {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "client upload stalled after write failure",
                    )));
                }
                Poll::Pending
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for CloseWatch<'_, S> {
    fn poll_write(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let error = match this.upload_stall {
            Some(_) => None,
            None => match ready!(Pin::new(&mut this.inner).poll_write(context, data)) {
                Ok(written) => return Poll::Ready(Ok(written)),
                Err(error) => Some(error),
            },
        };
        Poll::Ready(this.discard_write(context, error).map(|()| data.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let error = match this.upload_stall {
            Some(_) => None,
            None => match ready!(Pin::new(&mut this.inner).poll_flush(context)) {
                Ok(()) => return Poll::Ready(Ok(())),
                Err(error) => Some(error),
            },
        };
        Poll::Ready(this.discard_write(context, error))
    }

    fn poll_shutdown(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let error = match this.upload_stall {
            Some(_) => None,
            None => match ready!(Pin::new(&mut this.inner).poll_shutdown(context)) {
                Ok(()) => {
                    this.close_delivered = true;
                    this.close_sent.notify_one();
                    return Poll::Ready(Ok(()));
                }
                Err(error) => {
                    // A client that is there but does not read: bound its stay too.
                    if error.kind() == io::ErrorKind::TimedOut {
                        this.close_sent.notify_one();
                    }
                    Some(error)
                }
            },
        };
        Poll::Ready(this.discard_write(context, error))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::mpsc;

    /// A client stream whose writes always fail with BrokenPipe, while reads are driven
    /// explicitly by a channel (so a stalled upload remains Pending).
    struct WriteFailClient {
        uploads: mpsc::UnboundedReceiver<Vec<u8>>,
    }

    impl AsyncRead for WriteFailClient {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            match ready!(self.uploads.poll_recv(cx)) {
                Some(chunk) => {
                    buf.put_slice(&chunk);
                    Poll::Ready(Ok(()))
                }
                None => Poll::Ready(Ok(())),
            }
        }
    }

    impl AsyncWrite for WriteFailClient {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()))
        }
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_upload_after_write_failure_expires_with_silent_target() {
        const STALL: Duration = Duration::from_secs(30);
        const IDLE: Duration = Duration::from_secs(300);

        // Phase 1: target writes once (triggering write failure), then goes completely
        // silent while the upload stalls -> bridge must time out at STALL (30s), not IDLE.
        {
            let (_tx, rx) = mpsc::unbounded_channel::<Vec<u8>>();
            let (mut target_bridge, mut target_peer) = tokio::io::duplex(4096);
            let bridge = tokio::spawn(async move {
                let closed = Notify::new();
                let close_sent = Notify::new();
                let mut watch =
                    CloseWatch::new(WriteFailClient { uploads: rx }, &closed, &close_sent, STALL);
                bridge_with_idle_timeout(&mut watch, &mut target_bridge, IDLE).await
            });

            target_peer.write_all(b"down").await.unwrap();
            tokio::time::advance(Duration::from_secs(29)).await;
            tokio::task::yield_now().await;
            assert!(!bridge.is_finished(), "timed out before upload stall limit");

            tokio::time::advance(Duration::from_secs(2)).await;
            let err = bridge.await.unwrap().unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        }

        // Phase 2: real upload progress at 20s refreshes the 30s stall timer, and a
        // subsequent silent stall expires 30s after the last upload byte.
        {
            let (tx, rx) = mpsc::unbounded_channel::<Vec<u8>>();
            let (mut target_bridge, mut target_peer) = tokio::io::duplex(4096);
            let bridge = tokio::spawn(async move {
                let closed = Notify::new();
                let close_sent = Notify::new();
                let mut watch =
                    CloseWatch::new(WriteFailClient { uploads: rx }, &closed, &close_sent, STALL);
                bridge_with_idle_timeout(&mut watch, &mut target_bridge, IDLE).await
            });

            target_peer.write_all(b"down").await.unwrap();
            tokio::time::advance(Duration::from_secs(20)).await;
            tx.send(b"progress".to_vec()).unwrap();
            let mut buf = [0_u8; 8];
            target_peer.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"progress");

            // At t=45s (25s after progress, 45s after write failure), still alive.
            tokio::time::advance(Duration::from_secs(25)).await;
            tokio::task::yield_now().await;
            assert!(
                !bridge.is_finished(),
                "stall deadline did not refresh on progress"
            );

            // At t=51s (31s after progress), expires cleanly.
            tokio::time::advance(Duration::from_secs(6)).await;
            let err = bridge.await.unwrap().unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        }
    }
}
