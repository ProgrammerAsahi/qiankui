//! Linux socket plumbing for transparent inbounds.
//!
//! With `REDIRECT`, netfilter rewrites the destination to the listener and conntrack
//! remembers the original one. With `TPROXY`, nothing is rewritten: the kernel hands
//! over a socket whose local address *is* the original destination.

use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    os::fd::{AsFd, AsRawFd},
    sync::{Arc, atomic::AtomicUsize},
};

use libc::{c_int, c_void, socklen_t};
use tokio::net::{TcpListener, TcpSocket, TcpStream};

use super::{InboundKind, TransparentHandler};
use crate::{
    limits::{AcceptBackoff, Admission, DropReporter, accept_resilient},
    socks5::ActiveGuard,
    transport::StreamOpener,
};

const LISTEN_BACKLOG: u32 = 1024;

fn set_option<T: Copy>(socket: &impl AsFd, level: c_int, name: c_int, value: T) -> io::Result<()> {
    // SAFETY: the descriptor is borrowed for the duration of the call, and the pointer
    // and length describe `value`, which outlives it.
    let result = unsafe {
        libc::setsockopt(
            socket.as_fd().as_raw_fd(),
            level,
            name,
            (&raw const value).cast::<c_void>(),
            size_of::<T>() as socklen_t,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Reads a socket option that fills a `T`, a plain C struct.
///
/// # Safety
///
/// Every bit pattern, including all zeroes, must be a valid `T`.
unsafe fn get_option<T>(socket: &impl AsFd, level: c_int, name: c_int) -> io::Result<T> {
    let mut value = std::mem::MaybeUninit::<T>::zeroed();
    let mut len = size_of::<T>() as socklen_t;
    // SAFETY: the kernel writes at most `len` bytes, the size of `value`.
    let result = unsafe {
        libc::getsockopt(
            socket.as_fd().as_raw_fd(),
            level,
            name,
            value.as_mut_ptr().cast::<c_void>(),
            &raw mut len,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    if len as usize != size_of::<T>() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected socket option size",
        ));
    }
    // SAFETY: the value started zeroed and the caller guarantees any contents are valid.
    Ok(unsafe { value.assume_init() })
}

/// Tags every packet of `socket` with a firewall mark. Needs `CAP_NET_ADMIN`.
pub fn set_socket_mark(socket: &impl AsFd, mark: u32) -> io::Result<()> {
    set_option(socket, libc::SOL_SOCKET, libc::SO_MARK, mark)
}

/// Binds a listener that can accept `TPROXY` connections for any destination address.
///
/// `IP_TRANSPARENT` is set before `bind()`. Needs `CAP_NET_ADMIN`.
pub fn bind_tproxy(address: SocketAddr) -> io::Result<TcpListener> {
    let (socket, level, name) = if address.is_ipv4() {
        (TcpSocket::new_v4()?, libc::SOL_IP, libc::IP_TRANSPARENT)
    } else {
        (TcpSocket::new_v6()?, libc::SOL_IPV6, libc::IPV6_TRANSPARENT)
    };
    let enabled: c_int = 1;
    set_option(&socket, level, name, enabled).map_err(|error| {
        io::Error::new(
            error.kind(),
            format!("could not enable IP_TRANSPARENT (CAP_NET_ADMIN is required): {error}"),
        )
    })?;
    socket.set_reuseaddr(true)?;
    socket.bind(address)?;
    socket.listen(LISTEN_BACKLOG)
}

/// The destination a `REDIRECT`ed client originally connected to.
///
/// Fails when the connection was not redirected, including when a client connected to
/// the listener itself: proxying that would loop straight back.
pub fn redirect_original_dst(stream: &TcpStream) -> io::Result<SocketAddr> {
    let local = canonical(stream.local_addr()?);
    let original = conntrack_original_dst(stream, local.is_ipv4()).map_err(|error| {
        io::Error::new(
            error.kind(),
            format!("no original destination; was the connection redirected? ({error})"),
        )
    })?;
    if original == local {
        return Err(super::self_loop(original));
    }
    Ok(original)
}

fn conntrack_original_dst(stream: &TcpStream, ipv4: bool) -> io::Result<SocketAddr> {
    if ipv4 {
        // SAFETY: `sockaddr_in` consists of integers only.
        let address: libc::sockaddr_in =
            unsafe { get_option(stream, libc::SOL_IP, libc::SO_ORIGINAL_DST)? };
        check_family(address.sin_family, libc::AF_INET)?;
        // Both fields are stored in network byte order.
        let ip = Ipv4Addr::from_bits(u32::from_be(address.sin_addr.s_addr));
        Ok((ip, u16::from_be(address.sin_port)).into())
    } else {
        // SAFETY: `sockaddr_in6` consists of integers only.
        let address: libc::sockaddr_in6 =
            unsafe { get_option(stream, libc::SOL_IPV6, libc::IP6T_SO_ORIGINAL_DST)? };
        check_family(address.sin6_family, libc::AF_INET6)?;
        let ip = Ipv6Addr::from(address.sin6_addr.s6_addr);
        Ok((ip, u16::from_be(address.sin6_port)).into())
    }
}

fn check_family(found: libc::sa_family_t, expected: c_int) -> io::Result<()> {
    if c_int::from(found) == expected {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected original destination address family",
        ))
    }
}

/// The destination a `TPROXY` client connected to: the socket's own local address.
///
/// Fails when that is the address the listener is bound to.
pub fn tproxy_original_dst(stream: &TcpStream, bound: SocketAddr) -> io::Result<SocketAddr> {
    let original = canonical(stream.local_addr()?);
    if original == canonical(bound) {
        return Err(super::self_loop(original));
    }
    Ok(original)
}

fn canonical(address: SocketAddr) -> SocketAddr {
    match address.ip().to_canonical() {
        IpAddr::V4(ip) => (ip, address.port()).into(),
        IpAddr::V6(_) => address,
    }
}

/// Accepts intercepted connections until a non-transient listener error occurs.
pub(super) async fn serve<O, D>(
    listener: TcpListener,
    kind: InboundKind,
    handler: Arc<TransparentHandler<O, D>>,
    active: Arc<AtomicUsize>,
) -> io::Result<()>
where
    O: StreamOpener,
    D: super::DirectConnector,
{
    let bound = listener.local_addr()?;
    let admission = Admission::new(
        "inbound connections",
        handler.limits.max_inbound_connections,
    );
    let mut drops = DropReporter::new(handler.opener.inbound.to_string(), handler.log.clone());
    let mut backoff = AcceptBackoff::new();
    loop {
        let (stream, peer) = accept_resilient(&listener, &mut backoff).await?;
        let Ok(permit) = admission.try_acquire() else {
            drops.record(admission.capacity());
            continue;
        };
        let original = match kind {
            InboundKind::Tproxy => tproxy_original_dst(&stream, bound),
            _ => redirect_original_dst(&stream),
        };
        let original = match original.and_then(|address| handler.check_destination(address)) {
            Ok(address) => address,
            Err(error) => {
                // This machine connecting to the listener itself is a health check, not a
                // broken firewall rule.
                let own = stream
                    .local_addr()
                    .is_ok_and(|local| local.ip() == peer.ip());
                if !own {
                    handler.warn_once(&format!("refused a connection from {peer}: {error}"));
                }
                continue;
            }
        };
        let _ = stream.set_nodelay(true);
        let handler = handler.clone();
        let active = ActiveGuard::new(active.clone());
        tokio::spawn(async move {
            let _permit = permit;
            let _active = active;
            handler.handle(stream, peer.ip(), original).await;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn connected(listener: &TcpListener) -> (TcpStream, TcpStream) {
        let client = TcpStream::connect(listener.local_addr().unwrap());
        let (client, accepted) = tokio::join!(client, listener.accept());
        (client.unwrap(), accepted.unwrap().0)
    }

    #[tokio::test]
    async fn refuses_connections_made_to_the_listener_itself() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let bound = listener.local_addr().unwrap();
        let (_client, accepted) = connected(&listener).await;
        // Without conntrack there is no original destination; with it, the original
        // destination is the listener. Both must be refused.
        assert!(redirect_original_dst(&accepted).is_err());

        let error = tproxy_original_dst(&accepted, bound).unwrap_err();
        assert!(error.to_string().contains("loop"), "{error}");
        // The accepted socket's own address is the original destination.
        let other = "127.0.0.1:1".parse().unwrap();
        assert_eq!(tproxy_original_dst(&accepted, other).unwrap(), bound);
    }

    #[test]
    fn an_original_destination_of_the_wrong_family_is_refused() {
        let v4 = libc::AF_INET as libc::sa_family_t;
        let v6 = libc::AF_INET6 as libc::sa_family_t;
        assert!(check_family(v4, libc::AF_INET).is_ok());
        assert!(check_family(v6, libc::AF_INET6).is_ok());
        for (found, expected) in [
            (v4, libc::AF_INET6),
            (v6, libc::AF_INET),
            (0, libc::AF_INET),
        ] {
            let error = check_family(found, expected).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        }
    }

    #[test]
    fn ipv4_mapped_destinations_become_plain_ipv4() {
        for (address, expected) in [
            ("[::ffff:192.0.2.7]:443", "192.0.2.7:443"),
            ("192.0.2.7:443", "192.0.2.7:443"),
            ("[2001:db8::7]:443", "[2001:db8::7]:443"),
            // Only the mapped prefix stands for IPv4.
            ("[::192.0.2.7]:443", "[::192.0.2.7]:443"),
        ] {
            let normalized = canonical(address.parse().unwrap());
            assert_eq!(normalized, expected.parse().unwrap(), "{address}");
        }
    }

    #[test]
    fn socket_marks_either_apply_or_report_missing_privileges() {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        match set_socket_mark(&socket, 0x51) {
            Ok(()) => {
                // SAFETY: any integer is valid.
                let mark: u32 =
                    unsafe { get_option(&socket, libc::SOL_SOCKET, libc::SO_MARK).unwrap() };
                assert_eq!(mark, 0x51);
            }
            Err(error) => assert_eq!(error.kind(), io::ErrorKind::PermissionDenied),
        }
    }

    #[tokio::test]
    async fn transparent_listeners_either_bind_or_report_missing_privileges() {
        for address in ["127.0.0.1:0", "[::1]:0"] {
            match bind_tproxy(address.parse().unwrap()) {
                Ok(listener) => assert_ne!(listener.local_addr().unwrap().port(), 0),
                Err(error) => assert!(
                    error.kind() != io::ErrorKind::PermissionDenied
                        || error.to_string().contains("CAP_NET_ADMIN"),
                    "{error}"
                ),
            }
        }
    }
}
