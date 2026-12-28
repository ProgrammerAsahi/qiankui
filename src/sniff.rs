//! Destination name sniffing for transparently intercepted connections.
//!
//! [`sniff_stream`] peeks at the first bytes a client sends and extracts the TLS server
//! name or HTTP host. It never fails a connection over what it finds: unknown,
//! malformed, or missing data yields no name, and every byte read is handed back so
//! that [`PrefixedStream`] can replay it.

use std::{
    io,
    net::IpAddr,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};

use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf},
    time::{Instant, timeout_at},
};

use crate::DomainName;

/// Most bytes ever buffered while looking for a name.
pub const MAX_SNIFF_BYTES: usize = 4096;
/// Default time to wait for the client to speak first.
pub const DEFAULT_SNIFF_TIMEOUT: Duration = Duration::from_millis(200);

const TLS_HANDSHAKE: u8 = 0x16;
const TLS_CLIENT_HELLO: u8 = 0x01;
const TLS_MAX_RECORD_BYTES: usize = 16 * 1024 + 2048;
const EXTENSION_SERVER_NAME: u16 = 0x0000;
const SERVER_NAME_HOST: u8 = 0x00;

const HTTP_METHODS: [&[u8]; 7] = [
    b"GET ",
    b"POST ",
    b"HEAD ",
    b"PUT ",
    b"DELETE ",
    b"OPTIONS ",
    b"PATCH ",
];

/// The outcome of [`sniff_stream`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SniffResult {
    pub domain: Option<DomainName>,
    /// Every byte consumed from the stream, to be replayed upstream.
    pub buffered: Vec<u8>,
}

/// What a parser can tell from the bytes received so far.
#[derive(Debug, Eq, PartialEq)]
enum Parsed {
    Found(DomainName),
    /// No amount of further data will yield a name.
    Nothing,
    /// A name may still follow.
    NeedMore,
}

/// Reads until a name is found, no name can follow, [`MAX_SNIFF_BYTES`] have been read,
/// the client stops sending, or `timeout` elapses.
///
/// Running out of time is not an error: the client may be waiting for the server to
/// speak first.
pub async fn sniff_stream<R: AsyncRead + Unpin>(
    reader: &mut R,
    timeout: Duration,
) -> io::Result<SniffResult> {
    let deadline = Instant::now() + timeout;
    let mut buffered = vec![0_u8; MAX_SNIFF_BYTES];
    let mut len = 0;
    let mut domain = None;
    while len < MAX_SNIFF_BYTES {
        // `read` is cancel safe: a read that times out has consumed nothing.
        let read = match timeout_at(deadline, reader.read(&mut buffered[len..])).await {
            Err(_) => break,
            Ok(read) => read?,
        };
        if read == 0 {
            break;
        }
        len += read;
        match parse(&buffered[..len]) {
            Parsed::Found(name) => {
                domain = Some(name);
                break;
            }
            Parsed::Nothing => break,
            Parsed::NeedMore => {}
        }
    }
    buffered.truncate(len);
    Ok(SniffResult { domain, buffered })
}

fn parse(data: &[u8]) -> Parsed {
    match data.first() {
        None => Parsed::NeedMore,
        Some(&TLS_HANDSHAKE) => parse_tls(data),
        Some(_) => parse_http(data),
    }
}

/// A bounds-checked reader over a byte slice.
struct Cursor<'a>(&'a [u8]);

impl<'a> Cursor<'a> {
    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let (head, tail) = self.0.split_at_checked(len)?;
        self.0 = tail;
        Some(head)
    }

    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|bytes| bytes[0])
    }

    fn u16(&mut self) -> Option<u16> {
        self.take(2)
            .map(|bytes| u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    /// A vector with a one-byte length prefix.
    fn vec8(&mut self) -> Option<&'a [u8]> {
        let len = self.u8()?;
        self.take(len.into())
    }

    /// A vector with a two-byte length prefix.
    fn vec16(&mut self) -> Option<&'a [u8]> {
        let len = self.u16()?;
        self.take(len.into())
    }
}

/// Extracts the server name from a ClientHello, which may span several TLS records.
fn parse_tls(data: &[u8]) -> Parsed {
    let mut records = Cursor(data);
    let mut handshake = Vec::with_capacity(data.len());
    // Set once a record of another type shows that no more of the hello will follow.
    let mut ended = false;
    while !records.0.is_empty() {
        // Check each header byte as soon as it arrives, so other protocols fail fast.
        let header = &records.0[..records.0.len().min(5)];
        if header[0] != TLS_HANDSHAKE {
            // A client may send ChangeCipherSpec or 0-RTT data right behind its hello.
            ended = true;
            break;
        }
        if header.get(1).is_some_and(|major| *major != 0x03) {
            return Parsed::Nothing;
        }
        let &[_, _, _, high, low] = header else {
            break;
        };
        let len = usize::from(u16::from_be_bytes([high, low]));
        if len == 0 || len > TLS_MAX_RECORD_BYTES {
            return Parsed::Nothing;
        }
        records.0 = &records.0[5..];
        let available = len.min(records.0.len());
        handshake.extend_from_slice(&records.0[..available]);
        records.0 = &records.0[available..];
    }

    if handshake
        .first()
        .is_some_and(|kind| *kind != TLS_CLIENT_HELLO)
    {
        return Parsed::Nothing;
    }
    let Some((&[_, a, b, c], body)) = handshake.split_first_chunk::<4>() else {
        return if ended {
            Parsed::Nothing
        } else {
            Parsed::NeedMore
        };
    };
    let len = u32::from_be_bytes([0, a, b, c]) as usize;
    let complete = body.len() >= len;
    if ended && !complete {
        return Parsed::Nothing;
    }
    match client_hello_name(&body[..len.min(body.len())]) {
        Some(Some(name)) => Parsed::Found(name),
        Some(None) => Parsed::Nothing,
        // The hello ended early: malformed if it is all there, else still arriving.
        None if complete => Parsed::Nothing,
        None => Parsed::NeedMore,
    }
}

/// `None` when `body` ends too early, `Some(None)` when there is no usable name.
fn client_hello_name(body: &[u8]) -> Option<Option<DomainName>> {
    let mut hello = Cursor(body);
    hello.take(2 + 32)?; // legacy_version, random
    hello.vec8()?; // legacy_session_id
    hello.vec16()?; // cipher_suites
    hello.vec8()?; // legacy_compression_methods
    if hello.0.is_empty() {
        // Either truncated or a hello without extensions; the caller can tell.
        return None;
    }
    let mut remaining = usize::from(hello.u16()?);
    while remaining > 0 {
        let before = hello.0.len();
        let kind = hello.u16()?;
        let extension = hello.vec16()?;
        if kind == EXTENSION_SERVER_NAME {
            return Some(server_name(extension));
        }
        match remaining.checked_sub(before - hello.0.len()) {
            Some(left) => remaining = left,
            None => return Some(None),
        }
    }
    Some(None)
}

fn server_name(extension: &[u8]) -> Option<DomainName> {
    let mut names = Cursor(Cursor(extension).vec16()?);
    while !names.0.is_empty() {
        let kind = names.u8()?;
        let name = names.vec16()?;
        if kind == SERVER_NAME_HOST {
            return DomainName::parse(std::str::from_utf8(name).ok()?).ok();
        }
    }
    None
}

/// Extracts the `Host` header of an HTTP/1.x request.
fn parse_http(data: &[u8]) -> Parsed {
    if !HTTP_METHODS.iter().any(|method| data.starts_with(method)) {
        let undecided = HTTP_METHODS.iter().any(|method| method.starts_with(data));
        return if undecided {
            Parsed::NeedMore
        } else {
            Parsed::Nothing
        };
    }

    // Only lines that are already terminated are looked at.
    let mut lines = data.split_inclusive(|byte| *byte == b'\n').map(|line| {
        line.strip_suffix(b"\n")
            .map(|line| line.strip_suffix(b"\r").unwrap_or(line))
    });
    match lines.next().flatten() {
        None => return Parsed::NeedMore,
        Some(request) if !request.ends_with(b" HTTP/1.1") && !request.ends_with(b" HTTP/1.0") => {
            return Parsed::Nothing;
        }
        Some(_) => {}
    }
    for line in lines {
        let Some(line) = line else {
            return Parsed::NeedMore;
        };
        if line.is_empty() {
            return Parsed::Nothing;
        }
        let Some(colon) = line.iter().position(|byte| *byte == b':') else {
            continue;
        };
        if line[..colon].eq_ignore_ascii_case(b"host") {
            return host_name(&line[colon + 1..]).map_or(Parsed::Nothing, Parsed::Found);
        }
    }
    Parsed::NeedMore
}

/// Parses a `Host` value, ignoring its port. IP literals yield no name.
fn host_name(value: &[u8]) -> Option<DomainName> {
    let value = std::str::from_utf8(value).ok()?.trim();
    if value.starts_with('[') || value.parse::<IpAddr>().is_ok() {
        return None;
    }
    let host = match value.split_once(':') {
        Some((host, port)) if port.bytes().all(|byte| byte.is_ascii_digit()) => host,
        Some(_) => return None,
        None => value,
    };
    DomainName::parse(host).ok()
}

/// A stream that yields already-consumed bytes again before reading from `S`.
#[derive(Debug)]
pub struct PrefixedStream<S> {
    prefix: Vec<u8>,
    position: usize,
    inner: S,
}

impl<S> PrefixedStream<S> {
    pub fn new(prefix: Vec<u8>, inner: S) -> Self {
        Self {
            prefix,
            position: 0,
            inner,
        }
    }

    pub fn get_ref(&self) -> &S {
        &self.inner
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let pending = &this.prefix[this.position..];
        if pending.is_empty() {
            return Pin::new(&mut this.inner).poll_read(context, buffer);
        }
        let len = pending.len().min(buffer.remaining());
        buffer.put_slice(&pending[..len]);
        this.position += len;
        if this.position == this.prefix.len() {
            // Connections can live for hours; do not keep the buffer around.
            this.prefix = Vec::new();
            this.position = 0;
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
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

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        slices: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write_vectored(context, slices)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use rcgen::{CertifiedKey, generate_simple_self_signed};
    use tokio::io::{AsyncWriteExt, duplex};
    use tokio_rustls::{
        TlsAcceptor, TlsConnector,
        rustls::{
            self, ClientConfig, RootCertStore, ServerConfig,
            pki_types::{PrivateKeyDer, ServerName},
        },
    };

    use super::*;

    const LONG: Duration = Duration::from_secs(5);

    fn name(value: &str) -> DomainName {
        DomainName::parse(value).unwrap()
    }

    fn tls_pair(host: &str) -> (TlsConnector, TlsAcceptor) {
        let CertifiedKey { cert, signing_key } =
            generate_simple_self_signed(vec![host.to_owned()]).unwrap();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut roots = RootCertStore::empty();
        roots.add(cert.der().clone()).unwrap();
        let client = ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let server = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                PrivateKeyDer::Pkcs8(signing_key.serialize_der().into()),
            )
            .unwrap();
        (
            TlsConnector::from(Arc::new(client)),
            TlsAcceptor::from(Arc::new(server)),
        )
    }

    /// The first flight of a real rustls client.
    async fn client_hello(host: &str) -> Vec<u8> {
        let (connector, _) = tls_pair("unused.test");
        let (client, mut wire) = duplex(16 * 1024);
        let server_name = ServerName::try_from(host.to_owned()).unwrap();
        let task = tokio::spawn(connector.connect(server_name, client));
        let mut hello = vec![0_u8; 16 * 1024];
        let len = wire.read(&mut hello).await.unwrap();
        task.abort();
        hello.truncate(len);
        hello
    }

    async fn sniff_bytes(data: &[u8]) -> SniffResult {
        // A slice reader reports end of stream after the data.
        let mut reader = data;
        let result = sniff_stream(&mut reader, LONG).await.unwrap();
        assert_eq!(result.buffered, data[..result.buffered.len()]);
        result
    }

    #[tokio::test]
    async fn extracts_sni_and_replays_a_real_handshake() {
        // The small pipe forces the hello to arrive in several chunks.
        for pipe in [16 * 1024, 100] {
            let (connector, acceptor) = tls_pair("www.example.com");
            let (client, mut server) = duplex(pipe);
            let client = tokio::spawn(async move {
                let host = ServerName::try_from("www.example.com").unwrap();
                let mut tls = connector.connect(host, client).await.unwrap();
                tls.write_all(b"ping").await.unwrap();
                tls.flush().await.unwrap();
                let mut reply = [0_u8; 4];
                tls.read_exact(&mut reply).await.unwrap();
                assert_eq!(&reply, b"pong");
            });

            let sniffed = sniff_stream(&mut server, LONG).await.unwrap();
            assert_eq!(sniffed.domain, Some(name("www.example.com")));
            assert_eq!(sniffed.buffered[0], TLS_HANDSHAKE);

            let replayed = PrefixedStream::new(sniffed.buffered, server);
            let mut tls = acceptor.accept(replayed).await.unwrap();
            let mut request = [0_u8; 4];
            tls.read_exact(&mut request).await.unwrap();
            assert_eq!(&request, b"ping");
            tls.write_all(b"pong").await.unwrap();
            tls.flush().await.unwrap();
            client.await.unwrap();
        }
    }

    #[tokio::test]
    async fn waits_for_a_hello_that_trickles_in() {
        let hello = client_hello("www.example.com").await;
        let (mut client, mut server) = duplex(7);
        let sent = hello.clone();
        tokio::spawn(async move { client.write_all(&sent).await });
        let sniffed = sniff_stream(&mut server, LONG).await.unwrap();
        assert_eq!(sniffed.domain, Some(name("www.example.com")));
        let mut replayed = Vec::new();
        PrefixedStream::new(sniffed.buffered, server)
            .read_to_end(&mut replayed)
            .await
            .unwrap();
        assert_eq!(replayed, hello);
    }

    #[tokio::test]
    async fn truncated_client_hellos_never_panic_or_mislead() {
        let hello = client_hello("www.example.com").await;
        assert_eq!(parse(&hello), Parsed::Found(name("www.example.com")));
        let mut found = false;
        for len in 0..hello.len() {
            match parse(&hello[..len]) {
                Parsed::NeedMore => assert!(!found, "name lost at {len}"),
                Parsed::Found(domain) => {
                    assert_eq!(domain, name("www.example.com"));
                    found = true;
                }
                Parsed::Nothing => panic!("gave up at {len}"),
            }
        }
        // A client that gives up halfway still gets its bytes forwarded.
        let result = sniff_bytes(&hello[..60]).await;
        assert_eq!(result.domain, None);
        assert_eq!(result.buffered.len(), 60);
    }

    #[tokio::test]
    async fn corrupted_client_hellos_never_panic() {
        let hello = client_hello("www.example.com").await;
        for index in 0..hello.len() {
            for value in [0x00, 0x01, 0x7f, 0x80, 0xff, hello[index] ^ 0x10] {
                let mut corrupted = hello.clone();
                corrupted[index] = value;
                let _ = parse(&corrupted);
                let _ = parse(&corrupted[..index + 1]);
            }
        }
        // Deterministic noise behind valid-looking first bytes.
        let mut state = 1_u32;
        for round in 0..2_000 {
            let mut noise: Vec<u8> = (0..round % 300)
                .map(|_| {
                    state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                    (state >> 24) as u8
                })
                .collect();
            let _ = parse(&noise);
            for (index, byte) in [0x16, 0x03, 0x01, 0x01, 0x00, 0x01, 0x00, 0x00, 0x80]
                .into_iter()
                .enumerate()
                .take(noise.len())
            {
                noise[index] = byte;
            }
            let _ = parse(&noise);
        }
    }

    #[tokio::test]
    async fn reassembles_a_hello_split_across_records() {
        let hello = client_hello("www.example.com").await;
        let mut split = Vec::new();
        for chunk in hello[5..].chunks(40) {
            split.extend_from_slice(&[0x16, 0x03, 0x01, 0x00, chunk.len() as u8]);
            split.extend_from_slice(chunk);
        }
        assert_eq!(parse(&split), Parsed::Found(name("www.example.com")));
    }

    #[tokio::test]
    async fn hellos_without_a_usable_name_yield_none() {
        // rustls sends no SNI for IP addresses.
        let hello = client_hello("192.0.2.1").await;
        assert_eq!(parse(&hello), Parsed::Nothing);

        // An IP literal inside the extension is not a domain.
        assert_eq!(server_name(b"\x00\x0c\x00\x00\x09192.0.2.1"), None);
        assert_eq!(
            server_name(b"\x00\x09\x00\x00\x06a.test"),
            Some(name("a.test"))
        );
        // Inner lengths pointing past the extension are malformed.
        assert_eq!(server_name(b"\x00\x09\x00\x00\xffa.test"), None);
        assert_eq!(server_name(b"\xff\xff\x00\x00\x06a.test"), None);
        // A ServerHello is not a ClientHello.
        assert_eq!(
            parse(b"\x16\x03\x03\x00\x04\x02\x00\x00\x00"),
            Parsed::Nothing
        );
        // No extensions block at all.
        let mut bare = vec![0x03, 0x03];
        bare.extend_from_slice(&[0; 32]);
        bare.extend_from_slice(&[0, 0, 2, 0x13, 0x01, 1, 0]);
        let mut record = vec![0x16, 0x03, 0x01, 0, bare.len() as u8 + 4, 1, 0, 0];
        record.push(bare.len() as u8);
        record.extend_from_slice(&bare);
        assert_eq!(parse(&record), Parsed::Nothing);
    }

    #[tokio::test]
    async fn extracts_http_hosts() {
        let request = b"GET / HTTP/1.1\r\nAccept: */*\r\nhOsT:  Example.COM:8080 \r\n\r\nbody";
        let result = sniff_bytes(request).await;
        assert_eq!(result.domain, Some(name("example.com")));
        assert_eq!(result.buffered, request);

        for (request, expected) in [
            (
                "POST /x HTTP/1.0\r\nHost: a.test\r\n",
                Parsed::Found(name("a.test")),
            ),
            ("GET / HTTP/1.1\r\nHost: 192.0.2.1:80\r\n", Parsed::Nothing),
            ("GET / HTTP/1.1\r\nHost: 192.0.2.1\r\n", Parsed::Nothing),
            (
                "GET / HTTP/1.1\r\nHost: [2001:db8::1]:80\r\n",
                Parsed::Nothing,
            ),
            ("GET / HTTP/1.1\r\nHost: a.test:x\r\n", Parsed::Nothing),
            ("GET / HTTP/1.1\r\nHost:\r\n", Parsed::Nothing),
            (
                "GET / HTTP/1.1\r\nX-Host: a.test\r\n\r\nHost: b.test\r\n",
                Parsed::Nothing,
            ),
            // An unterminated value may still grow.
            ("GET / HTTP/1.1\r\nHost: a.te", Parsed::NeedMore),
            ("GET / HT", Parsed::NeedMore),
            ("DEL", Parsed::NeedMore),
            ("GET key\r\n", Parsed::Nothing),
            ("PROPFIND / HTTP/1.1\r\n", Parsed::Nothing),
            ("SSH-2.0-OpenSSH_9.9\r\n", Parsed::Nothing),
        ] {
            assert_eq!(parse(request.as_bytes()), expected, "{request:?}");
        }
    }

    #[tokio::test]
    async fn server_speaks_first_protocols_time_out_cleanly() {
        let (mut client, mut server) = duplex(1024);
        let started = std::time::Instant::now();
        let result = sniff_stream(&mut server, Duration::from_millis(50))
            .await
            .unwrap();
        assert_eq!(result, SniffResult::default());
        assert!(started.elapsed() < Duration::from_secs(2));

        // Nothing sent later is lost.
        client.write_all(b"EHLO test").await.unwrap();
        let mut stream = PrefixedStream::new(result.buffered, server);
        let mut received = [0_u8; 9];
        stream.read_exact(&mut received).await.unwrap();
        assert_eq!(&received, b"EHLO test");
    }

    #[tokio::test]
    async fn partial_data_survives_a_timeout() {
        let (mut client, mut server) = duplex(1024);
        client.write_all(b"GET / HTTP/1.1\r\nHo").await.unwrap();
        let result = sniff_stream(&mut server, Duration::from_millis(50))
            .await
            .unwrap();
        assert_eq!(result.domain, None);
        assert_eq!(result.buffered, b"GET / HTTP/1.1\r\nHo");

        client.write_all(b"st: a.test\r\n\r\n").await.unwrap();
        client.shutdown().await.unwrap();
        let mut replayed = String::new();
        PrefixedStream::new(result.buffered, server)
            .read_to_string(&mut replayed)
            .await
            .unwrap();
        assert_eq!(replayed, "GET / HTTP/1.1\r\nHost: a.test\r\n\r\n");
    }

    #[tokio::test]
    async fn stops_at_the_buffer_limit() {
        let mut request = b"GET / HTTP/1.1\r\nCookie: ".to_vec();
        request.resize(3 * MAX_SNIFF_BYTES, b'x');
        let mut reader = request.as_slice();
        let result = sniff_stream(&mut reader, LONG).await.unwrap();
        assert_eq!(result.domain, None);
        assert_eq!(result.buffered.len(), MAX_SNIFF_BYTES);

        let mut replayed = Vec::new();
        // Reads smaller than the prefix must not skip anything.
        let mut stream = PrefixedStream::new(result.buffered, tokio::io::join(reader, Vec::new()));
        let mut chunk = [0_u8; 1000];
        loop {
            let read = stream.read(&mut chunk).await.unwrap();
            if read == 0 {
                break;
            }
            replayed.extend_from_slice(&chunk[..read]);
        }
        assert_eq!(replayed, request);
    }

    /// Sniffs `data` as it arrives in one read, and checks that buffered plus remaining
    /// bytes are exactly the input.
    async fn sniff_whole(data: &[u8]) -> SniffResult {
        let mut reader = data;
        let result = sniff_stream(&mut reader, LONG).await.unwrap();
        let mut replayed = result.buffered.clone();
        replayed.extend_from_slice(reader);
        assert_eq!(replayed, data, "bytes lost or reordered");
        result
    }

    const CHANGE_CIPHER_SPEC: &[u8] = &[0x14, 0x03, 0x03, 0x00, 0x01, 0x01];

    fn early_data(len: usize) -> Vec<u8> {
        let [high, low] = (len as u16).to_be_bytes();
        let mut record = vec![0x17, 0x03, 0x03, high, low];
        record.resize(5 + len, 0xab);
        record
    }

    // U1
    #[tokio::test]
    async fn records_after_a_complete_hello_do_not_hide_its_name() {
        let hello = client_hello("www.example.com").await;
        let early = early_data(64);
        for (what, trailer) in [
            ("change cipher spec", CHANGE_CIPHER_SPEC.to_vec()),
            ("early data", early.clone()),
            ("both", [CHANGE_CIPHER_SPEC, &early].concat()),
            ("a lone content type byte", vec![0x17]),
            ("early data beyond the sniff limit", early_data(8 * 1024)),
        ] {
            let data = [hello.as_slice(), &trailer].concat();
            let result = sniff_whole(&data).await;
            assert_eq!(result.domain, Some(name("www.example.com")), "{what}");
        }
    }

    /// A ClientHello in one record with the given extensions.
    fn hello_with(extensions: &[(u16, Vec<u8>)]) -> Vec<u8> {
        let mut block = Vec::new();
        for (kind, body) in extensions {
            block.extend_from_slice(&kind.to_be_bytes());
            block.extend_from_slice(&(body.len() as u16).to_be_bytes());
            block.extend_from_slice(body);
        }
        let mut hello = vec![0x03, 0x03];
        hello.extend_from_slice(&[7; 32]);
        hello.extend_from_slice(&[0, 0, 2, 0x13, 0x01, 1, 0]);
        hello.extend_from_slice(&(block.len() as u16).to_be_bytes());
        hello.extend_from_slice(&block);
        let mut record = vec![0x16, 0x03, 0x01];
        record.extend_from_slice(&(hello.len() as u16 + 4).to_be_bytes());
        record.extend_from_slice(&[1, 0]);
        record.extend_from_slice(&(hello.len() as u16).to_be_bytes());
        record.extend_from_slice(&hello);
        record
    }

    fn sni(host: &str) -> Vec<u8> {
        let mut body = (host.len() as u16 + 3).to_be_bytes().to_vec();
        body.push(SERVER_NAME_HOST);
        body.extend_from_slice(&(host.len() as u16).to_be_bytes());
        body.extend_from_slice(host.as_bytes());
        body
    }

    // U2
    #[tokio::test]
    async fn a_partial_hello_followed_by_another_record_gives_up_at_once() {
        let padding = (0x0015_u16, vec![0; 200]);
        let server_name = (EXTENSION_SERVER_NAME, sni("www.example.com"));
        // One hello is cut before its name, the other one behind it.
        for extensions in [
            [padding.clone(), server_name.clone()],
            [server_name, padding],
        ] {
            let whole = hello_with(&extensions);
            let kept = whole.len() - 5 - 100;
            let mut partial = vec![0x16, 0x03, 0x01];
            partial.extend_from_slice(&(kept as u16).to_be_bytes());
            partial.extend_from_slice(&whole[5..5 + kept]);
            for trailer in [early_data(64), CHANGE_CIPHER_SPEC.to_vec()] {
                let data = [partial.as_slice(), &trailer].concat();
                assert_eq!(parse(&data), Parsed::Nothing);
                assert_eq!(sniff_whole(&data).await.domain, None);
            }
        }
        // Not even the handshake header is complete.
        let data = [&[0x16, 0x03, 0x01, 0, 2, 1, 0][..], &early_data(8)].concat();
        assert_eq!(parse(&data), Parsed::Nothing);
        assert_eq!(parse(&data[..7]), Parsed::NeedMore);
    }

    // U3
    #[tokio::test]
    async fn grease_and_padding_before_the_name_up_to_the_sniff_limit() {
        let grease = (0x0a0a_u16, vec![0]);
        let server_name = (EXTENSION_SERVER_NAME, sni("www.example.com"));
        let data = hello_with(&[grease.clone(), server_name.clone()]);
        let result = sniff_whole(&data).await;
        assert_eq!(result.domain, Some(name("www.example.com")));

        // The padding extension moves the last byte of the name to an exact offset.
        let ending_at = |end: usize| {
            let padded = |len: usize| {
                let padding = (0x0015_u16, vec![0; len]);
                hello_with(&[grease.clone(), padding, server_name.clone()])
            };
            let data = padded(end - padded(0).len());
            assert_eq!(data.len(), end);
            data
        };
        let data = ending_at(MAX_SNIFF_BYTES);
        let result = sniff_whole(&data).await;
        assert_eq!(result.domain, Some(name("www.example.com")));
        assert_eq!(result.buffered.len(), MAX_SNIFF_BYTES);

        let data = ending_at(MAX_SNIFF_BYTES + 1);
        let result = sniff_whole(&data).await;
        assert_eq!(result.domain, None);
        assert_eq!(result.buffered.len(), MAX_SNIFF_BYTES);
    }

    // U4
    #[tokio::test]
    async fn host_header_variants() {
        let found = |host: &str| Parsed::Found(name(host));
        for (headers, expected) in [
            ("HOST: a.test\r\n", found("a.test")),
            ("Host: h:443\r\n", found("h")),
            ("Host: [::1]:80\r\n", Parsed::Nothing),
            ("Host: h:abc\r\n", Parsed::Nothing),
            ("Host: a.test.\r\n", found("a.test")),
            ("Host: a.test.:8080\r\n", found("a.test")),
            // The first one counts.
            ("Host: a.test\r\nHost: b.test\r\n", found("a.test")),
            ("Host: h:abc\r\nHost: b.test\r\n", Parsed::Nothing),
        ] {
            let request = format!("GET / HTTP/1.1\r\n{headers}\r\n");
            assert_eq!(parse(request.as_bytes()), expected, "{request:?}");
            let result = sniff_whole(request.as_bytes()).await;
            assert_eq!(
                result.domain.map_or(Parsed::Nothing, Parsed::Found),
                expected,
                "{request:?}"
            );
            // Bare line feeds end lines just as well.
            let bare = request.replace("\r\n", "\n");
            assert_eq!(parse(bare.as_bytes()), expected, "{bare:?}");
        }
    }

    #[tokio::test]
    async fn prefixed_stream_passes_writes_through() {
        let (mut client, server) = duplex(1024);
        let mut stream = PrefixedStream::new(b"early".to_vec(), server);
        stream.write_all(b"reply").await.unwrap();
        stream.shutdown().await.unwrap();
        let mut reply = Vec::new();
        client.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply, b"reply");
        let mut early = [0_u8; 5];
        stream.read_exact(&mut early).await.unwrap();
        assert_eq!(&early, b"early");
    }
}
