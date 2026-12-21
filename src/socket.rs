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
