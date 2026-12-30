//! Safe loopback TCP and UDP socket binding with Windows `SO_EXCLUSIVEADDRUSE` hardening.

use std::io;
use std::net::{Ipv4Addr, SocketAddr};

use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use tokio::net::{TcpListener, UdpSocket};

/// Binds a `127.0.0.1:<port>` TCP listener hardened against local port hijacking.
///
/// - On Windows: sets `SO_EXCLUSIVEADDRUSE` via `socket2` so another unprivileged
///   process cannot bind the same loopback port.
/// - On Unix: keeps `SO_REUSEADDR` disabled on loopback listeners so a second process
///   cannot hijack an active listener port.
pub fn bind_exclusive_loopback(port: u16) -> io::Result<TcpListener> {
    let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;

    #[cfg(windows)]
    {
        socket.set_exclusive_address(true)?;
    }

    #[cfg(not(windows))]
    {
        socket.set_reuse_address(false)?;
    }

    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    socket.bind(&SockAddr::from(addr))?;
    socket.listen(128)?;
    socket.set_nonblocking(true)?;

    let std_listener: std::net::TcpListener = socket.into();
    TcpListener::from_std(std_listener)
}

/// Binds a `127.0.0.1:<port>` UDP socket hardened against local port hijacking.
///
/// - On Windows: sets `SO_EXCLUSIVEADDRUSE` via `socket2` so another unprivileged
///   process cannot bind the same loopback UDP port.
/// - On Unix: keeps `SO_REUSEADDR` disabled on loopback UDP sockets.
pub fn bind_exclusive_loopback_udp(port: u16) -> io::Result<UdpSocket> {
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;

    #[cfg(windows)]
    {
        socket.set_exclusive_address(true)?;
    }

    #[cfg(not(windows))]
    {
        socket.set_reuse_address(false)?;
    }

    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    socket.bind(&SockAddr::from(addr))?;
    socket.set_nonblocking(true)?;

    let std_socket: std::net::UdpSocket = socket.into();
    UdpSocket::from_std(std_socket)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn binds_ephemeral_loopback_port() {
        let listener = bind_exclusive_loopback(0).expect("bind ephemeral loopback");
        let addr = listener.local_addr().expect("local_addr");
        assert_eq!(addr.ip(), Ipv4Addr::LOCALHOST);
        assert_ne!(addr.port(), 0);
    }

    #[tokio::test]
    async fn binds_exclusive_ephemeral_loopback_udp_port() {
        let socket = bind_exclusive_loopback_udp(0).expect("bind ephemeral loopback UDP");
        let addr = socket.local_addr().expect("local_addr");
        assert_eq!(addr.ip(), Ipv4Addr::LOCALHOST);
        assert_ne!(addr.port(), 0);
        assert!(
            bind_exclusive_loopback_udp(addr.port()).is_err(),
            "second bind on occupied exclusive loopback UDP port must fail"
        );
    }
}
