//! Outbound socket creation with an optional Linux `SO_MARK`.
//!
//! Every socket the client opens on its own behalf (relay sessions, bootstrap DNS, and
//! direct connections) goes through this module, so policy routing can tell the
//! client's own traffic apart from the traffic it intercepts.

use std::{io, net::SocketAddr};

use tokio::net::{TcpSocket, TcpStream};

/// Connects to `address`, tagging the socket with `mark` before the first packet.
pub(crate) async fn connect(address: SocketAddr, mark: Option<u32>) -> io::Result<TcpStream> {
    let socket = if address.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    apply_mark(&socket, mark)?;
    socket.connect(address).await
}

/// Makes the coming close of `stream` send `RST` instead of `FIN`.
///
/// Used when a bridge fails, so that the peer cannot take a truncated stream for a
/// complete one.
pub(crate) fn abort_on_close(stream: &TcpStream) {
    // Best effort: without it the peer sees an ordinary close.
    let _ = stream.set_zero_linger();
}

/// Applies `mark`, if any, to a socket.
#[cfg(target_os = "linux")]
pub(crate) fn apply_mark(socket: &impl std::os::fd::AsFd, mark: Option<u32>) -> io::Result<()> {
    match mark {
        Some(mark) => crate::inbound::linux::set_socket_mark(socket, mark),
        None => Ok(()),
    }
}

/// Fails when a mark is requested: `SO_MARK` exists only on Linux.
#[cfg(not(target_os = "linux"))]
pub(crate) fn apply_mark<S>(_socket: &S, mark: Option<u32>) -> io::Result<()> {
    match mark {
        Some(_) => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "outbound socket marks are only supported on Linux",
        )),
        None => Ok(()),
    }
}

/// Checks that this process may set `mark`, so a missing capability fails at startup
/// instead of on every connection.
pub fn check_mark(mark: Option<u32>) -> io::Result<()> {
    if mark.is_none() {
        return Ok(());
    }
    let socket = std::net::UdpSocket::bind("127.0.0.1:0")?;
    apply_mark(&socket, mark)
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::os::fd::AsRawFd;

    use super::*;

    fn mark_of(stream: &TcpStream) -> u32 {
        let mut mark = 0_u32;
        let mut length = size_of::<u32>() as libc::socklen_t;
        // SAFETY: the descriptor is open, and `mark` and `length` describe a writable
        // buffer of exactly that size.
        let result = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_MARK,
                (&raw mut mark).cast(),
                &raw mut length,
            )
        };
        assert_eq!(result, 0, "{}", io::Error::last_os_error());
        mark
    }

    // U12: setting a mark needs CAP_NET_ADMIN, so either outcome is possible, but an
    // unmarked connection never is.
    #[tokio::test]
    async fn a_marked_connection_is_marked_or_not_made_at_all() {
        const MARK: u32 = 0x5157;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        match connect(listener.local_addr().unwrap(), Some(MARK)).await {
            Ok(stream) => assert_eq!(mark_of(&stream), MARK),
            Err(error) => {
                assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "{error}");
                assert_eq!(
                    listener.accept().unwrap_err().kind(),
                    io::ErrorKind::WouldBlock
                );
            }
        }
    }
}
