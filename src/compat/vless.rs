//! The server side of the VLESS v0 request header.
//!
//! ```text
//! request:  00 | uuid[16] | addons_len:u8 | addons | cmd:u8 | port:u16be | atyp | addr | data
//! atyp:     01 = IPv4 (4)   02 = domain (len:u8 + bytes)   03 = IPv6 (16)
//! response: 00 00 | data
//! ```
//!
//! The address types differ from the native protocol, and the port precedes the address.

use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    num::NonZeroU16,
};

use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt};

use crate::{Target, TargetError};

/// The only protocol version.
pub const VERSION: u8 = 0;
/// Version byte plus UUID.
pub const AUTH_BYTES: usize = 17;
/// Sent ahead of the first downstream payload: version and an empty addons block.
pub const RESPONSE_HEADER: &[u8] = &[VERSION, 0];

const COMMAND_TCP: u8 = 0x01;
const COMMAND_UDP: u8 = 0x02;
const ADDRESS_IPV4: u8 = 0x01;
const ADDRESS_DOMAIN: u8 = 0x02;
const ADDRESS_IPV6: u8 = 0x03;
const DNS_PORT: u16 = 53;
/// Protobuf field number of `flow` in the addons message.
const FLOW_FIELD: u64 = 1;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum VlessCommand {
    Tcp(Target),
    /// UDP to port 53. Payloads are DNS messages with a u16 length prefix; the requested
    /// address is ignored in favour of the relay's own resolver.
    Dns,
}

#[derive(Debug, Error)]
pub enum VlessError {
    #[error("could not read the VLESS request")]
    Io(#[from] io::Error),
    #[error("VLESS addons are malformed")]
    InvalidAddons,
    #[error("VLESS flow control is not supported")]
    UnsupportedFlow,
    #[error("VLESS command is not supported")]
    UnsupportedCommand,
    #[error("VLESS address is invalid")]
    InvalidAddress,
    #[error(transparent)]
    Target(#[from] TargetError),
}

/// Reads the version byte and UUID. The caller authenticates them before reading on.
pub async fn read_auth<R>(reader: &mut R) -> io::Result<[u8; AUTH_BYTES]>
where
    R: AsyncRead + Unpin + ?Sized,
{
    let mut auth = [0_u8; AUTH_BYTES];
    reader.read_exact(&mut auth).await?;
    Ok(auth)
}

/// Reads the rest of the request header, consuming nothing beyond it.
pub async fn read_command<R>(reader: &mut R) -> Result<VlessCommand, VlessError>
where
    R: AsyncRead + Unpin + ?Sized,
{
    let mut addons = [0_u8; u8::MAX as usize];
    let addons_len = usize::from(reader.read_u8().await?);
    reader.read_exact(&mut addons[..addons_len]).await?;
    check_addons(&addons[..addons_len])?;

    // Mux and unknown commands carry no address, so nothing more is read for them.
    match reader.read_u8().await? {
        COMMAND_TCP => Ok(VlessCommand::Tcp(read_target(reader).await?)),
        COMMAND_UDP => {
            if read_target(reader).await?.port() == DNS_PORT {
                Ok(VlessCommand::Dns)
            } else {
                Err(VlessError::UnsupportedCommand)
            }
        }
        _ => Err(VlessError::UnsupportedCommand),
    }
}

async fn read_target<R>(reader: &mut R) -> Result<Target, VlessError>
where
    R: AsyncRead + Unpin + ?Sized,
{
    let port = reader.read_u16().await?;
    let ip = match reader.read_u8().await? {
        ADDRESS_IPV4 => {
            let mut octets = [0_u8; 4];
            reader.read_exact(&mut octets).await?;
            IpAddr::V4(Ipv4Addr::from(octets))
        }
        ADDRESS_IPV6 => {
            let mut octets = [0_u8; 16];
            reader.read_exact(&mut octets).await?;
            IpAddr::V6(Ipv6Addr::from(octets))
        }
        ADDRESS_DOMAIN => {
            let mut name = [0_u8; u8::MAX as usize];
            let length = usize::from(reader.read_u8().await?);
            reader.read_exact(&mut name[..length]).await?;
            let name =
                std::str::from_utf8(&name[..length]).map_err(|_| VlessError::InvalidAddress)?;
            // An IP literal sent as a domain becomes an IP, so the policy sees it.
            return Ok(Target::new(name, port)?);
        }
        _ => return Err(VlessError::InvalidAddress),
    };
    let port = NonZeroU16::new(port).ok_or(TargetError::InvalidPort)?;
    Ok(Target::from_ip(ip, port))
}

/// Largest field number allowed by the protobuf wire format (`2^29 - 1`).
const MAX_PROTOBUF_FIELD: u64 = (1 << 29) - 1;

/// Walks the protobuf fields of the addons message.
///
/// A requested flow (such as Vision) changes how the payload is framed, so ignoring it
/// would corrupt the stream. Every other well-formed field is skipped.
fn check_addons(mut bytes: &[u8]) -> Result<(), VlessError> {
    while !bytes.is_empty() {
        let tag = take_varint(&mut bytes)?;
        let (field, wire_type) = (tag >> 3, tag & 7);
        if field == 0 || field > MAX_PROTOBUF_FIELD || (field == FLOW_FIELD && wire_type != 2) {
            return Err(VlessError::InvalidAddons);
        }
        let skip = match wire_type {
            0 => {
                take_varint(&mut bytes)?;
                0
            }
            1 => 8,
            2 => take_varint(&mut bytes)?,
            5 => 4,
            _ => return Err(VlessError::InvalidAddons),
        };
        let skip = usize::try_from(skip).map_err(|_| VlessError::InvalidAddons)?;
        let rest = bytes.get(skip..).ok_or(VlessError::InvalidAddons)?;
        if field == FLOW_FIELD && skip > 0 {
            return Err(VlessError::UnsupportedFlow);
        }
        bytes = rest;
    }
    Ok(())
}

fn take_varint(bytes: &mut &[u8]) -> Result<u64, VlessError> {
    let mut value = 0_u64;
    for index in 0..10 {
        let (&byte, rest) = bytes.split_first().ok_or(VlessError::InvalidAddons)?;
        *bytes = rest;
        // The tenth byte may only contribute the last bit of a u64.
        if index == 9 && byte > 1 {
            break;
        }
        value |= u64::from(byte & 0x7f) << (7 * index);
        if byte & 0x80 == 0 {
            return Ok(value);
        }
    }
    Err(VlessError::InvalidAddons)
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncWriteExt, duplex};

    use super::*;

    /// Feeds `input` one byte at a time, then closes. Returns the result and what was
    /// left unread.
    async fn decode(input: &[u8]) -> (Result<VlessCommand, VlessError>, Vec<u8>) {
        let (mut client, mut server) = duplex(1);
        let input = input.to_vec();
        let writer = tokio::spawn(async move {
            // Fails once a rejecting reader goes away.
            let _ = client.write_all(&input).await;
            let _ = client.shutdown().await;
            client
        });
        let result = read_command(&mut server).await;
        let mut rest = Vec::new();
        if result.is_ok() {
            server.read_to_end(&mut rest).await.unwrap();
        }
        drop(server);
        writer.await.unwrap();
        (result, rest)
    }

    fn tcp(host: &str, port: u16) -> VlessCommand {
        VlessCommand::Tcp(Target::new(host, port).unwrap())
    }

    const IPV4: &[u8] = &[0x00, 0x01, 0x01, 0xbb, 0x01, 192, 0, 2, 7];
    const DOMAIN: &[u8] = b"\x00\x01\x00\x50\x02\x0bexample.com";
    const IPV6: &[u8] = &[
        0x00, 0x01, 0x20, 0xfb, 0x03, 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
    ];
    const DNS: &[u8] = &[0x00, 0x02, 0x00, 0x35, 0x01, 1, 1, 1, 1];
    const EMPTY_FLOW: &[u8] = &[0x02, 0x0a, 0x00, 0x01, 0x01, 0xbb, 0x01, 192, 0, 2, 7];

    fn vectors() -> [(&'static [u8], VlessCommand); 5] {
        [
            (IPV4, tcp("192.0.2.7", 443)),
            (DOMAIN, tcp("example.com", 80)),
            (IPV6, tcp("2001:db8::1", 8443)),
            (DNS, VlessCommand::Dns),
            (EMPTY_FLOW, tcp("192.0.2.7", 443)),
        ]
    }

    #[tokio::test]
    async fn auth_is_version_then_uuid() {
        let mut input = vec![0x00];
        input.extend(1..=16_u8);
        input.extend_from_slice(b"next");
        let (mut client, mut server) = duplex(1);
        let sent = input.clone();
        let writer = tokio::spawn(async move { client.write_all(&sent).await.map(|()| client) });
        assert_eq!(read_auth(&mut server).await.unwrap()[..], input[..17]);
        let mut rest = [0_u8; 4];
        server.read_exact(&mut rest).await.unwrap();
        assert_eq!(&rest, b"next");
        writer.await.unwrap().unwrap();

        for length in 0..AUTH_BYTES {
            let error = read_auth(&mut &input[..length]).await.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof, "{length}");
        }
    }

    #[tokio::test]
    async fn decodes_every_address_type_and_leaves_the_payload() {
        for (vector, expected) in vectors() {
            let input = [vector, b"\x00\x05hello"].concat();
            let (result, rest) = decode(&input).await;
            assert_eq!(result.unwrap(), expected, "{vector:02x?}");
            assert_eq!(rest, b"\x00\x05hello");
        }
    }

    #[tokio::test]
    async fn every_truncation_point_is_an_error() {
        for (vector, _) in vectors() {
            for length in 0..vector.len() {
                let (result, _) = decode(&vector[..length]).await;
                assert!(
                    matches!(&result, Err(VlessError::Io(error))
                        if error.kind() == io::ErrorKind::UnexpectedEof),
                    "{vector:02x?} cut to {length}: {result:?}"
                );
            }
        }
    }

    #[tokio::test]
    async fn ip_literals_sent_as_domains_become_ips() {
        for (name, ip) in [("127.0.0.1", "127.0.0.1"), ("::1", "::1")] {
            let mut input = vec![0x00, 0x01, 0x00, 0x50, 0x02, name.len() as u8];
            input.extend_from_slice(name.as_bytes());
            let Ok(VlessCommand::Tcp(target)) = decode(&input).await.0 else {
                panic!("{name} was not accepted");
            };
            assert_eq!(
                target.destination(),
                &crate::Destination::Ip(ip.parse().unwrap())
            );
        }
    }

    #[tokio::test]
    async fn udp_is_only_allowed_to_port_53() {
        for input in [
            &[0x00, 0x02, 0x00, 0x35, 0x02, 3, b'd', b'n', b's'][..],
            &[
                0x00, 0x02, 0x00, 0x35, 0x03, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
            ],
        ] {
            assert_eq!(decode(input).await.0.unwrap(), VlessCommand::Dns);
        }
        for port in [52_u16, 54, 443, 5353, 0x3500] {
            let mut input = vec![0x00, 0x02];
            input.extend_from_slice(&port.to_be_bytes());
            input.extend_from_slice(&[0x01, 1, 1, 1, 1]);
            assert!(
                matches!(decode(&input).await.0, Err(VlessError::UnsupportedCommand)),
                "{port}"
            );
        }
    }

    #[tokio::test]
    async fn mux_and_unknown_commands_are_rejected_at_once() {
        for command in [0x00, 0x03, 0x04, 0xff] {
            // Nothing follows the command byte.
            assert!(
                matches!(
                    decode(&[0x00, command]).await.0,
                    Err(VlessError::UnsupportedCommand)
                ),
                "{command}"
            );
        }
    }

    #[tokio::test]
    async fn rejects_bad_addresses() {
        for input in [
            &[0x00, 0x01, 0x00, 0x50, 0x00][..],
            &[0x00, 0x01, 0x00, 0x50, 0x04, 1, 1, 1, 1],
            &[0x00, 0x01, 0x00, 0x50, 0x02, 1, 0xff],
            &[0x00, 0x02, 0x00, 0x35, 0x09],
        ] {
            assert!(
                matches!(decode(input).await.0, Err(VlessError::InvalidAddress)),
                "{input:02x?}"
            );
        }
        for input in [
            &[0x00, 0x01, 0x00, 0x00, 0x01, 1, 1, 1, 1][..],
            &[0x00, 0x01, 0x00, 0x00, 0x02, 1, b'a'],
            &[0x00, 0x01, 0x00, 0x50, 0x02, 0],
            &[0x00, 0x01, 0x00, 0x50, 0x02, 3, b'a', b' ', b'b'],
        ] {
            assert!(
                matches!(decode(input).await.0, Err(VlessError::Target(_))),
                "{input:02x?}"
            );
        }
    }

    fn with_addons(addons: &[u8]) -> Vec<u8> {
        let mut input = vec![addons.len() as u8];
        input.extend_from_slice(addons);
        input.extend_from_slice(&IPV4[1..]);
        input
    }

    #[tokio::test]
    async fn a_requested_flow_is_rejected() {
        let vision = b"\x0a\x10xtls-rprx-vision";
        for addons in [
            &b"\x0a\x04abcd"[..],
            vision,
            // After another field, and followed by an empty repeat.
            b"\x12\x02hi\x0a\x01x",
            b"\x0a\x01x\x0a\x00",
        ] {
            assert!(
                matches!(
                    decode(&with_addons(addons)).await.0,
                    Err(VlessError::UnsupportedFlow)
                ),
                "{addons:02x?}"
            );
        }
    }

    #[tokio::test]
    async fn other_addon_fields_are_ignored() {
        let mut longest = vec![0x12, 0xfc, 0x01];
        longest.resize(255, 0x0a);
        for addons in [
            &b""[..],
            b"\x0a\x00",
            b"\x12\x04seed",
            b"\x0a\x00\x10\x96\x01",
            b"\x19\x01\x02\x03\x04\x05\x06\x07\x08",
            b"\x25\x01\x02\x03\x04",
            // Largest legal protobuf field number (2^29 - 1), wire type 0, value 0.
            b"\xf8\xff\xff\xff\x0f\x00",
            &longest,
        ] {
            let (result, _) = decode(&with_addons(addons)).await;
            assert_eq!(result.unwrap(), tcp("192.0.2.7", 443), "{addons:02x?}");
        }
    }

    #[tokio::test]
    async fn malformed_addons_are_rejected() {
        for addons in [
            &b"\x80"[..],
            b"\x0a",
            b"\x0a\x80",
            b"\x0a\x05abcd",
            b"\x12\x05abcd",
            b"\x10",
            b"\x19\x01\x02",
            b"\x25\x01",
            // Field zero, out-of-range field (2^29), group wire types, and wrong flow wire type.
            b"\x02\x00",
            b"\x80\x80\x80\x80\x10\x00",
            b"\x13",
            b"\x16",
            b"\x08\x01",
            // Overlong varints.
            b"\x10\xff\xff\xff\xff\xff\xff\xff\xff\xff\x02",
            b"\x10\x80\x80\x80\x80\x80\x80\x80\x80\x80\x80\x01",
            b"\x12\xff\xff\xff\xff\xff\xff\xff\xff\xff\x01",
        ] {
            assert!(
                matches!(
                    decode(&with_addons(addons)).await.0,
                    Err(VlessError::InvalidAddons)
                ),
                "{addons:02x?}"
            );
        }
    }
}
