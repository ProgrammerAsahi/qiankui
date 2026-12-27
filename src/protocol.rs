//! The v2 stream framing carried inside every `h2-stream` request body.
//!
//! See `docs/PROTOCOL.md` for the normative description. Every decoder in this module
//! reads incrementally from an [`AsyncRead`] and allocates at most a fixed, small
//! amount of memory, so malformed or hostile input can never cause unbounded
//! allocation.

use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    num::NonZeroU16,
};

use bytes::{BufMut, Bytes, BytesMut};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::{
    Destination, DomainName, Target, TargetError, error::TransportError, policy::PolicyError,
    target::MAX_DOMAIN_BYTES,
};

/// Version byte that opens every v2 stream preamble.
pub const PROTOCOL_VERSION_V2: u8 = 0x02;
/// Largest padding a preamble may carry.
pub const MAX_PADDING_BYTES: usize = 1024;
/// Largest DNS wire message carried on a `cmd = DNS` stream.
pub const MAX_DNS_MESSAGE_BYTES: usize = 4096;
/// Size of the opaque `cmd = PING` nonce.
pub const PING_NONCE_BYTES: usize = 8;

const CMD_TCP: u8 = 0x01;
const CMD_DNS: u8 = 0x02;
const CMD_PING: u8 = 0x03;

const ATYP_IPV4: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x03;
const ATYP_IPV6: u8 = 0x04;

/// The operation requested by a v2 stream.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Command {
    /// Open an outbound TCP stream to the target.
    Tcp(Target),
    /// Exchange length-prefixed DNS messages with the relay's trusted resolver.
    Dns,
    /// End-to-end health probe; the relay echoes the nonce.
    Ping([u8; PING_NONCE_BYTES]),
}

impl Command {
    pub fn code(&self) -> u8 {
        match self {
            Self::Tcp(_) => CMD_TCP,
            Self::Dns => CMD_DNS,
            Self::Ping(_) => CMD_PING,
        }
    }
}

/// The 1-byte in-band status a relay sends at the start of every authenticated response.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[repr(u8)]
pub enum StreamStatus {
    Ok = 0x00,
    PolicyDenied = 0x01,
    TargetDnsFailed = 0x02,
    TargetConnectFailed = 0x03,
    UnsupportedCommand = 0x04,
    Overloaded = 0x05,
}

impl StreamStatus {
    pub fn from_u8(value: u8) -> Option<Self> {
        Some(match value {
            0x00 => Self::Ok,
            0x01 => Self::PolicyDenied,
            0x02 => Self::TargetDnsFailed,
            0x03 => Self::TargetConnectFailed,
            0x04 => Self::UnsupportedCommand,
            0x05 => Self::Overloaded,
            _ => return None,
        })
    }

    pub fn as_u8(self) -> u8 {
        self as u8
    }

    /// The status a relay reports for a failed outbound dial.
    ///
    /// A target that does not answer before the relay's own dial deadline is reported
    /// as a connect failure: it is still target-scoped and never counts against the relay.
    pub fn from_policy_error(error: &PolicyError) -> Self {
        match error {
            PolicyError::PortDenied | PolicyError::AddressDenied => Self::PolicyDenied,
            PolicyError::ResolveFailed => Self::TargetDnsFailed,
            PolicyError::ConnectFailed | PolicyError::TimedOut => Self::TargetConnectFailed,
            PolicyError::Overloaded(_) => Self::Overloaded,
        }
    }

    /// The client-side error for this status, or `Ok(())` for [`StreamStatus::Ok`].
    pub fn into_result(self) -> Result<(), TransportError> {
        match self {
            Self::Ok => Ok(()),
            Self::PolicyDenied => Err(TransportError::PolicyDenied),
            Self::TargetDnsFailed => Err(TransportError::TargetDnsFailed),
            Self::TargetConnectFailed => Err(TransportError::TargetConnectFailed),
            Self::UnsupportedCommand => Err(TransportError::UnsupportedCapability("v2 command")),
            Self::Overloaded => Err(TransportError::RelayOverloaded),
        }
    }

    /// The status that represents `error`, when one exists.
    pub fn from_transport_error(error: &TransportError) -> Option<Self> {
        Some(match error {
            TransportError::PolicyDenied => Self::PolicyDenied,
            TransportError::TargetDnsFailed => Self::TargetDnsFailed,
            TransportError::TargetConnectFailed => Self::TargetConnectFailed,
            TransportError::UnsupportedCapability(_) => Self::UnsupportedCommand,
            TransportError::RelayOverloaded => Self::Overloaded,
            _ => return None,
        })
    }
}

impl From<StreamStatus> for u8 {
    fn from(status: StreamStatus) -> Self {
        status.as_u8()
    }
}

#[derive(Debug, Error)]
pub enum ProtocolError {
    #[error("unsupported protocol version {0:#04x}")]
    UnsupportedVersion(u8),
    #[error("unsupported command {0:#04x}")]
    UnsupportedCommand(u8),
    #[error("padding of {0} bytes exceeds the {MAX_PADDING_BYTES}-byte limit")]
    PaddingTooLarge(u16),
    #[error("unsupported address type {0:#04x}")]
    InvalidAddressType(u8),
    #[error("invalid target: {0}")]
    InvalidTarget(#[from] TargetError),
    #[error("DNS message length {0} is outside 1..={MAX_DNS_MESSAGE_BYTES}")]
    InvalidDnsLength(usize),
    #[error("stream ended inside a frame")]
    Truncated,
    #[error(transparent)]
    Io(io::Error),
}

impl From<io::Error> for ProtocolError {
    fn from(error: io::Error) -> Self {
        if error.kind() == io::ErrorKind::UnexpectedEof {
            Self::Truncated
        } else {
            Self::Io(error)
        }
    }
}

/// Encodes a client stream preamble with `pad_len` zero bytes of padding.
///
/// `pad_len` is clamped to [`MAX_PADDING_BYTES`].
pub fn encode_preamble(command: &Command, pad_len: u16) -> Bytes {
    let pad_len = pad_len.min(MAX_PADDING_BYTES as u16);
    let mut out = BytesMut::with_capacity(4 + usize::from(pad_len) + 4 + MAX_DOMAIN_BYTES);
    out.put_u8(PROTOCOL_VERSION_V2);
    out.put_u8(command.code());
    out.put_u16(pad_len);
    out.put_bytes(0, usize::from(pad_len));
    match command {
        Command::Tcp(target) => encode_target(&mut out, target),
        Command::Dns => {}
        Command::Ping(nonce) => out.put_slice(nonce),
    }
    out.freeze()
}

fn encode_target(out: &mut BytesMut, target: &Target) {
    match target.destination() {
        Destination::Ip(IpAddr::V4(ip)) => {
            out.put_u8(ATYP_IPV4);
            out.put_slice(&ip.octets());
        }
        Destination::Ip(IpAddr::V6(ip)) => {
            out.put_u8(ATYP_IPV6);
            out.put_slice(&ip.octets());
        }
        Destination::Domain(domain) => {
            // `DomainName` guarantees 1..=253 ASCII bytes.
            let name = domain.as_str().as_bytes();
            out.put_u8(ATYP_DOMAIN);
            out.put_u8(name.len() as u8);
            out.put_slice(name);
        }
    }
    out.put_u16(target.port());
}

/// Reads and validates a client stream preamble.
///
/// The version and padding length are checked before anything else is read, padding is
/// discarded through a fixed stack buffer, and targets are validated by [`Target`].
pub async fn read_preamble<R>(reader: &mut R) -> Result<Command, ProtocolError>
where
    R: AsyncRead + Unpin + ?Sized,
{
    let mut header = [0_u8; 4];
    reader.read_exact(&mut header).await?;
    let [version, command, pad_high, pad_low] = header;
    if version != PROTOCOL_VERSION_V2 {
        return Err(ProtocolError::UnsupportedVersion(version));
    }
    let pad_len = u16::from_be_bytes([pad_high, pad_low]);
    if usize::from(pad_len) > MAX_PADDING_BYTES {
        return Err(ProtocolError::PaddingTooLarge(pad_len));
    }
    let mut padding = [0_u8; MAX_PADDING_BYTES];
    reader
        .read_exact(&mut padding[..usize::from(pad_len)])
        .await?;

    match command {
        CMD_TCP => Ok(Command::Tcp(read_target(reader).await?)),
        CMD_DNS => Ok(Command::Dns),
        CMD_PING => {
            let mut nonce = [0_u8; PING_NONCE_BYTES];
            reader.read_exact(&mut nonce).await?;
            Ok(Command::Ping(nonce))
        }
        other => Err(ProtocolError::UnsupportedCommand(other)),
    }
}

async fn read_target<R>(reader: &mut R) -> Result<Target, ProtocolError>
where
    R: AsyncRead + Unpin + ?Sized,
{
    let atyp = reader.read_u8().await?;
    let destination = match atyp {
        ATYP_IPV4 => {
            let mut octets = [0_u8; 4];
            reader.read_exact(&mut octets).await?;
            Destination::Ip(IpAddr::V4(Ipv4Addr::from(octets)))
        }
        ATYP_IPV6 => {
            let mut octets = [0_u8; 16];
            reader.read_exact(&mut octets).await?;
            Destination::Ip(IpAddr::V6(Ipv6Addr::from(octets)))
        }
        ATYP_DOMAIN => {
            let length = usize::from(reader.read_u8().await?);
            if length == 0 || length > MAX_DOMAIN_BYTES {
                return Err(TargetError::InvalidHost.into());
            }
            let mut name = [0_u8; MAX_DOMAIN_BYTES];
            reader.read_exact(&mut name[..length]).await?;
            let name =
                std::str::from_utf8(&name[..length]).map_err(|_| TargetError::InvalidHost)?;
            Destination::Domain(DomainName::parse(name)?)
        }
        other => return Err(ProtocolError::InvalidAddressType(other)),
    };
    let port = NonZeroU16::new(reader.read_u16().await?).ok_or(TargetError::InvalidPort)?;
    Ok(match destination {
        Destination::Ip(ip) => Target::from_ip(ip, port),
        Destination::Domain(domain) => Target::from_domain(domain, port),
    })
}

/// Writes one length-prefixed DNS message (RFC 1035 TCP framing).
pub async fn write_dns_frame<W>(writer: &mut W, message: &[u8]) -> Result<(), ProtocolError>
where
    W: AsyncWrite + Unpin + ?Sized,
{
    if message.is_empty() || message.len() > MAX_DNS_MESSAGE_BYTES {
        return Err(ProtocolError::InvalidDnsLength(message.len()));
    }
    let mut frame = BytesMut::with_capacity(2 + message.len());
    frame.put_u16(message.len() as u16);
    frame.put_slice(message);
    writer.write_all(&frame).await?;
    writer.flush().await?;
    Ok(())
}

/// Reads one length-prefixed DNS message.
///
/// Returns `Ok(None)` on a clean end of stream before a new frame starts. The length is
/// validated before the message buffer is allocated.
pub async fn read_dns_frame<R>(reader: &mut R) -> Result<Option<Vec<u8>>, ProtocolError>
where
    R: AsyncRead + Unpin + ?Sized,
{
    let mut prefix = [0_u8; 2];
    let first = reader.read(&mut prefix[..1]).await?;
    if first == 0 {
        return Ok(None);
    }
    reader.read_exact(&mut prefix[1..]).await?;
    let length = usize::from(u16::from_be_bytes(prefix));
    if length == 0 || length > MAX_DNS_MESSAGE_BYTES {
        return Err(ProtocolError::InvalidDnsLength(length));
    }
    let mut message = vec![0_u8; length];
    reader.read_exact(&mut message).await?;
    Ok(Some(message))
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn decode(bytes: &[u8]) -> Result<Command, ProtocolError> {
        let mut reader = bytes;
        read_preamble(&mut reader).await
    }

    #[tokio::test]
    async fn round_trips_every_command() {
        let commands = [
            Command::Tcp(Target::new("192.0.2.7", 443).unwrap()),
            Command::Tcp(Target::new("2001:db8::1", 8443).unwrap()),
            Command::Tcp(Target::new("Example.COM", 80).unwrap()),
            Command::Dns,
            Command::Ping(*b"\x01\x02\x03\x04\x05\x06\x07\x08"),
        ];
        for command in commands {
            for pad_len in [0, 1, 17, MAX_PADDING_BYTES as u16] {
                let encoded = encode_preamble(&command, pad_len);
                assert_eq!(encoded[0], PROTOCOL_VERSION_V2);
                assert_eq!(encoded[1], command.code());
                assert_eq!(u16::from_be_bytes([encoded[2], encoded[3]]), pad_len);
                let decoded = decode(&encoded).await.unwrap();
                assert_eq!(decoded, command);
            }
        }
    }

    #[test]
    fn encodes_targets_in_the_documented_layout() {
        let ipv4 = encode_preamble(&Command::Tcp(Target::new("192.0.2.7", 443).unwrap()), 0);
        assert_eq!(&ipv4[..], &[2, 1, 0, 0, 1, 192, 0, 2, 7, 0x01, 0xbb]);

        let ipv6 = encode_preamble(&Command::Tcp(Target::new("::1", 80).unwrap()), 0);
        let mut expected = vec![2, 1, 0, 0, 4];
        expected.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
        expected.extend_from_slice(&[0, 80]);
        assert_eq!(&ipv6[..], &expected[..]);

        let domain = encode_preamble(&Command::Tcp(Target::new("Example.com", 80).unwrap()), 0);
        let mut expected = vec![2, 1, 0, 0, 3, 11];
        expected.extend_from_slice(b"example.com");
        expected.extend_from_slice(&[0, 80]);
        assert_eq!(&domain[..], &expected[..]);

        assert_eq!(&encode_preamble(&Command::Dns, 0)[..], &[2, 2, 0, 0]);
        assert_eq!(
            &encode_preamble(&Command::Ping([9; 8]), 0)[..],
            &[2, 3, 0, 0, 9, 9, 9, 9, 9, 9, 9, 9]
        );
    }

    #[tokio::test]
    async fn skips_nonzero_padding_bytes() {
        let mut bytes = vec![2, 3, 0, 5, 0xaa, 0xbb, 0xcc, 0xdd, 0xee];
        bytes.extend_from_slice(b"nonce-08");
        bytes.extend_from_slice(b"stream data");
        let mut reader = &bytes[..];
        assert_eq!(
            read_preamble(&mut reader).await.unwrap(),
            Command::Ping(*b"nonce-08")
        );
        assert_eq!(reader, b"stream data");
    }

    #[test]
    fn clamps_encoded_padding() {
        let encoded = encode_preamble(&Command::Dns, u16::MAX);
        assert_eq!(encoded.len(), 4 + MAX_PADDING_BYTES);
    }

    #[tokio::test]
    async fn rejects_oversized_padding_before_reading_it() {
        let error = decode(&[2, 2, 0x04, 0x01]).await.unwrap_err();
        assert!(matches!(error, ProtocolError::PaddingTooLarge(1025)));
        let error = decode(&[2, 2, 0xff, 0xff]).await.unwrap_err();
        assert!(matches!(error, ProtocolError::PaddingTooLarge(u16::MAX)));
    }

    #[tokio::test]
    async fn rejects_invalid_versions_commands_and_address_types() {
        assert!(matches!(
            decode(&[1, 1, 0, 0]).await.unwrap_err(),
            ProtocolError::UnsupportedVersion(1)
        ));
        assert!(matches!(
            decode(&[2, 9, 0, 0]).await.unwrap_err(),
            ProtocolError::UnsupportedCommand(9)
        ));
        assert!(matches!(
            decode(&[2, 1, 0, 0, 2, 1, 2, 3, 4, 0, 80])
                .await
                .unwrap_err(),
            ProtocolError::InvalidAddressType(2)
        ));
    }

    #[tokio::test]
    async fn rejects_invalid_targets() {
        // Port zero.
        assert!(matches!(
            decode(&[2, 1, 0, 0, 1, 1, 2, 3, 4, 0, 0])
                .await
                .unwrap_err(),
            ProtocolError::InvalidTarget(TargetError::InvalidPort)
        ));
        // Empty domain.
        assert!(matches!(
            decode(&[2, 1, 0, 0, 3, 0, 0, 80]).await.unwrap_err(),
            ProtocolError::InvalidTarget(TargetError::InvalidHost)
        ));
        // Domain longer than 253 bytes.
        let mut long = vec![2, 1, 0, 0, 3, 254];
        long.extend(std::iter::repeat_n(b'a', 254));
        long.extend_from_slice(&[0, 80]);
        assert!(matches!(
            decode(&long).await.unwrap_err(),
            ProtocolError::InvalidTarget(TargetError::InvalidHost)
        ));
        // Whitespace, slashes, non-ASCII, and IP literals are not hostnames.
        for name in [&b"a b"[..], b"a/b", b"\xc3\xa9", b"127.0.0.1"] {
            let mut bytes = vec![2, 1, 0, 0, 3, name.len() as u8];
            bytes.extend_from_slice(name);
            bytes.extend_from_slice(&[0, 80]);
            assert!(
                matches!(
                    decode(&bytes).await.unwrap_err(),
                    ProtocolError::InvalidTarget(_)
                ),
                "{name:?}"
            );
        }
    }

    #[tokio::test]
    async fn reports_truncated_preambles() {
        for bytes in [
            &[][..],
            &[2, 1],
            &[2, 1, 0, 4, 0],
            &[2, 1, 0, 0, 1, 127, 0],
            &[2, 3, 0, 0, 1, 2, 3],
        ] {
            assert!(
                matches!(decode(bytes).await.unwrap_err(), ProtocolError::Truncated),
                "{bytes:?}"
            );
        }
    }

    #[tokio::test]
    async fn dns_frames_round_trip_within_bounds() {
        let mut buffer = Vec::new();
        write_dns_frame(&mut buffer, b"query-1").await.unwrap();
        write_dns_frame(&mut buffer, &[7; MAX_DNS_MESSAGE_BYTES])
            .await
            .unwrap();
        assert_eq!(&buffer[..2], &[0, 7]);

        let mut reader = &buffer[..];
        assert_eq!(
            read_dns_frame(&mut reader).await.unwrap().unwrap(),
            b"query-1"
        );
        assert_eq!(
            read_dns_frame(&mut reader).await.unwrap().unwrap().len(),
            MAX_DNS_MESSAGE_BYTES
        );
        assert!(read_dns_frame(&mut reader).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn dns_frames_reject_invalid_lengths() {
        let mut sink = Vec::new();
        assert!(matches!(
            write_dns_frame(&mut sink, b"").await.unwrap_err(),
            ProtocolError::InvalidDnsLength(0)
        ));
        assert!(matches!(
            write_dns_frame(&mut sink, &[0; MAX_DNS_MESSAGE_BYTES + 1])
                .await
                .unwrap_err(),
            ProtocolError::InvalidDnsLength(4097)
        ));
        assert!(sink.is_empty());

        for prefix in [[0_u8, 0], [0x10, 0x01], [0xff, 0xff]] {
            let mut reader = &prefix[..];
            assert!(matches!(
                read_dns_frame(&mut reader).await.unwrap_err(),
                ProtocolError::InvalidDnsLength(_)
            ));
        }
        let mut truncated = &[0_u8, 5, 1, 2][..];
        assert!(matches!(
            read_dns_frame(&mut truncated).await.unwrap_err(),
            ProtocolError::Truncated
        ));
        let mut half_prefix = &[0_u8][..];
        assert!(matches!(
            read_dns_frame(&mut half_prefix).await.unwrap_err(),
            ProtocolError::Truncated
        ));
    }

    #[test]
    fn status_codes_map_to_structured_errors() {
        for value in 0..=5 {
            let status = StreamStatus::from_u8(value).unwrap();
            assert_eq!(status.as_u8(), value);
            match status.into_result() {
                Ok(()) => assert_eq!(status, StreamStatus::Ok),
                Err(error) => {
                    assert_eq!(StreamStatus::from_transport_error(&error), Some(status));
                    assert!(!error.counts_against_relay() || status == StreamStatus::Overloaded);
                }
            }
        }
        assert!(StreamStatus::from_u8(6).is_none());
        assert_eq!(
            StreamStatus::from_policy_error(&PolicyError::PortDenied),
            StreamStatus::PolicyDenied
        );
        assert_eq!(
            StreamStatus::from_policy_error(&PolicyError::AddressDenied),
            StreamStatus::PolicyDenied
        );
        assert_eq!(
            StreamStatus::from_policy_error(&PolicyError::ResolveFailed),
            StreamStatus::TargetDnsFailed
        );
        assert_eq!(
            StreamStatus::from_policy_error(&PolicyError::TimedOut),
            StreamStatus::TargetConnectFailed
        );
        assert_eq!(
            StreamStatus::from_policy_error(&PolicyError::Overloaded("dials")),
            StreamStatus::Overloaded
        );
        assert_eq!(
            StreamStatus::from_transport_error(&TransportError::SessionClosed),
            None
        );
    }

    /// A stream that delivers `bytes` one at a time, then ends.
    fn trickled(bytes: Vec<u8>) -> tokio::io::DuplexStream {
        let (mut writer, reader) = tokio::io::duplex(1);
        tokio::spawn(async move {
            let _ = writer.write_all(&bytes).await;
        });
        reader
    }

    // U1
    #[tokio::test]
    async fn one_byte_reads_decode_like_bulk_reads() {
        for command in [
            Command::Tcp(Target::new("192.0.2.7", 443).unwrap()),
            Command::Tcp(Target::new("2001:db8::1", 8443).unwrap()),
            Command::Tcp(Target::new("example.com", 80).unwrap()),
            Command::Dns,
            Command::Ping(*b"nonce-08"),
        ] {
            let encoded = encode_preamble(&command, 33);
            let bulk = decode(&encoded).await.unwrap();
            let mut reader = trickled(encoded.to_vec());
            assert_eq!(read_preamble(&mut reader).await.unwrap(), bulk);
            assert_eq!(bulk, command);
        }

        let mut frames = Vec::new();
        write_dns_frame(&mut frames, b"first query").await.unwrap();
        write_dns_frame(&mut frames, &[7; MAX_DNS_MESSAGE_BYTES])
            .await
            .unwrap();
        let mut bulk = &frames[..];
        let mut slow = trickled(frames.clone());
        for _ in 0..3 {
            assert_eq!(
                read_dns_frame(&mut slow).await.unwrap(),
                read_dns_frame(&mut bulk).await.unwrap()
            );
        }

        // Half a length prefix is a cut-off frame, not a clean end of stream.
        let mut half = trickled(vec![0]);
        assert!(matches!(
            read_dns_frame(&mut half).await,
            Err(ProtocolError::Truncated)
        ));
    }

    // U2
    #[tokio::test]
    async fn payload_arriving_with_the_preamble_stays_in_the_reader() {
        for command in [
            Command::Tcp(Target::new("192.0.2.7", 443).unwrap()),
            Command::Tcp(Target::new("2001:db8::1", 8443).unwrap()),
            Command::Tcp(Target::new("example.com", 80).unwrap()),
            Command::Dns,
        ] {
            let mut bytes = encode_preamble(&command, 5).to_vec();
            bytes.extend_from_slice(b"\x00\x05hello, early payload");
            let (mut writer, mut reader) = tokio::io::duplex(4096);
            // One write, so one read can see the preamble and the payload together.
            writer.write_all(&bytes).await.unwrap();
            drop(writer);

            assert_eq!(read_preamble(&mut reader).await.unwrap(), command);
            let mut rest = Vec::new();
            reader.read_to_end(&mut rest).await.unwrap();
            assert_eq!(rest, b"\x00\x05hello, early payload", "{command:?}");
        }
    }
}
