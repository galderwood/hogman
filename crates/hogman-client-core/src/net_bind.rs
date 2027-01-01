//! Safe loopback TCP and UDP socket binding with Windows `SO_EXCLUSIVEADDRUSE` hardening.

use std::io;
use std::net::{Ipv4Addr, SocketAddr};

use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use tokio::net::{TcpListener, UdpSocket};

/// Binds a `127.0.0.1:<port>` TCP listener hardened against local port hijacking.
///
/// - On Windows: sets `SO_EXCLUSIVEADDRUSE` via `socket2` (never `SO_REUSEADDR`) so another
///   unprivileged process cannot bind or share the same loopback port.
/// - On Unix: sets `SO_REUSEADDR` **only** for explicit fixed-port binds (`port != 0`) and
///   never sets `SO_REUSEPORT`. Ephemeral binds (`port == 0`) keep `SO_REUSEADDR` disabled.
///   For explicit fixed ports, enabling `SO_REUSEADDR` without `SO_REUSEPORT` allows immediate
///   restart/reload rebind when closed connections from the prior listener remain in `TIME_WAIT`
///   on `127.0.0.1:<port>`, while an active `LISTEN` socket on `127.0.0.1:<port>` still rejects
///   any competing `127.0.0.1:<port>` bind with `EADDRINUSE` (`AddrInUse`) and any wildcard
///   `0.0.0.0:<port>` bind is either rejected (Linux) or lower-specificity than our explicit
///   `127.0.0.1:<port>` listener (macOS/BSD) so loopback traffic is never stolen.
pub fn bind_exclusive_loopback(port: u16) -> io::Result<TcpListener> {
    let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;

    #[cfg(windows)]
    {
        socket.set_exclusive_address(true)?;
    }

    #[cfg(not(windows))]
    {
        socket.set_reuse_address(port != 0)?;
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

/// Best-effort write-half shutdown on a Unix fd when it refers to a socket (such as an OpenSSH
/// `ProxyCommand` `socketpair(AF_UNIX, SOCK_STREAM)`).
///
/// Calls `shutdown(SHUT_WR)` without closing the fd (avoiding fd-reuse hazards) and without
/// shutting down its read side (preserving upload-only half-close sinks). On non-socket fds
/// (pipes, TTYs, regular files), `shutdown()` safely returns `ENOTSOCK` and is ignored.
#[cfg(unix)]
pub fn shutdown_write_if_socket<S: std::os::fd::AsFd>(stream: &S) {
    let _ = socket2::SockRef::from(stream).shutdown(std::net::Shutdown::Write);
}

/// Best-effort write-half shutdown on process `stdout` (fd 1) when `stdout` is a socket.
#[cfg(unix)]
pub fn shutdown_stdout_write_if_socket() {
    let stdout = std::io::stdout();
    shutdown_write_if_socket(&stdout);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pick_unused_loopback_port() -> u16 {
        let probe = bind_exclusive_loopback(0).expect("bind ephemeral loopback probe");
        let port = probe.local_addr().expect("probe local_addr").port();
        assert_ne!(port, 0);
        drop(probe);
        port
    }

    #[tokio::test]
    async fn binds_ephemeral_loopback_port() {
        let listener = bind_exclusive_loopback(0).expect("bind ephemeral loopback");
        let addr = listener.local_addr().expect("local_addr");
        assert_eq!(addr.ip(), Ipv4Addr::LOCALHOST);
        assert_ne!(addr.port(), 0);

        #[cfg(unix)]
        {
            let reuse = socket2::SockRef::from(&listener)
                .reuse_address()
                .expect("read SO_REUSEADDR");
            assert!(
                !reuse,
                "ephemeral port == 0 loopback bind must keep SO_REUSEADDR disabled on Unix"
            );
        }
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

    #[cfg(unix)]
    #[tokio::test]
    async fn fixed_loopback_port_rebinds_immediately_with_time_wait_socket_present() {
        use std::time::Duration;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpStream;

        let port = pick_unused_loopback_port();
        let listener = bind_exclusive_loopback(port).expect("bind fixed loopback port");
        assert!(
            socket2::SockRef::from(&listener)
                .reuse_address()
                .expect("read SO_REUSEADDR"),
            "explicit fixed port != 0 loopback bind must enable SO_REUSEADDR on Unix"
        );

        let (client_res, server_res) = tokio::join!(
            TcpStream::connect((Ipv4Addr::LOCALHOST, port)),
            listener.accept(),
        );
        let mut client = client_res.expect("connect initial client");
        let (mut server, _peer) = server_res.expect("accept initial client");

        client.write_all(b"a").await.expect("client write");
        let mut got = [0u8; 1];
        server.read_exact(&mut got).await.expect("server read");
        assert_eq!(&got, b"a");
        server.write_all(b"b").await.expect("server write");
        client.read_exact(&mut got).await.expect("client read");
        assert_eq!(&got, b"b");

        // Close server-side accepted stream FIRST so the server endpoint on 127.0.0.1:<port>
        // performs the active close and transitions into TIME_WAIT once the client closes.
        server.shutdown().await.expect("server shutdown");
        drop(server);
        let mut eof_buf = [0u8; 1];
        assert_eq!(
            client
                .read(&mut eof_buf)
                .await
                .expect("client observes server FIN"),
            0
        );
        drop(client);
        drop(listener);

        // Give loopback FIN/ACK a brief moment to settle in kernel TIME_WAIT, then confirm a
        // raw SO_REUSEADDR=false bind is blocked while bind_exclusive_loopback(port) succeeds
        // immediately and serves a new connection.
        tokio::time::sleep(Duration::from_millis(20)).await;
        let raw_no_reuse = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).unwrap();
        raw_no_reuse.set_reuse_address(false).unwrap();
        let no_reuse_err = raw_no_reuse
            .bind(&SockAddr::from(SocketAddr::from((
                Ipv4Addr::LOCALHOST,
                port,
            ))))
            .expect_err("TIME_WAIT socket on 127.0.0.1:<port> must block SO_REUSEADDR=false bind");
        assert_eq!(no_reuse_err.kind(), io::ErrorKind::AddrInUse);

        let rebound = bind_exclusive_loopback(port)
            .expect("fixed-port bind_exclusive_loopback must rebind immediately over TIME_WAIT");
        let (client2_res, server2_res) = tokio::join!(
            TcpStream::connect((Ipv4Addr::LOCALHOST, port)),
            rebound.accept(),
        );
        let mut client2 = client2_res.expect("connect to rebound listener");
        let (mut server2, _peer2) = server2_res.expect("accept on rebound listener");
        client2.write_all(b"ok").await.expect("client2 write");
        let mut buf2 = [0u8; 2];
        server2.read_exact(&mut buf2).await.expect("server2 read");
        assert_eq!(&buf2, b"ok");
    }

    #[tokio::test]
    async fn active_fixed_loopback_listener_rejects_second_bind_on_same_port() {
        let port = pick_unused_loopback_port();
        let _active_listener = bind_exclusive_loopback(port).expect("bind fixed loopback port");

        // 1. Second bind_exclusive_loopback(port) must fail with AddrInUse.
        let second_err = bind_exclusive_loopback(port)
            .expect_err("second bind_exclusive_loopback on active port must fail");
        assert_eq!(second_err.kind(), io::ErrorKind::AddrInUse);

        // 2. Raw socket2::Socket binding 127.0.0.1:<port> with SO_REUSEADDR=false must fail.
        let raw_no_reuse = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).unwrap();
        raw_no_reuse.set_reuse_address(false).unwrap();
        let no_reuse_err = raw_no_reuse
            .bind(&SockAddr::from(SocketAddr::from((
                Ipv4Addr::LOCALHOST,
                port,
            ))))
            .expect_err("raw bind with SO_REUSEADDR=false on active port must fail");
        assert_eq!(no_reuse_err.kind(), io::ErrorKind::AddrInUse);

        // 3. On Unix, a raw socket2::Socket binding 127.0.0.1:<port> with SO_REUSEADDR=true
        //    (without SO_REUSEPORT) must ALSO fail with AddrInUse while our listener is active.
        #[cfg(unix)]
        {
            let raw_reuse = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).unwrap();
            raw_reuse.set_reuse_address(true).unwrap();
            let reuse_err = raw_reuse
                .bind(&SockAddr::from(SocketAddr::from((
                    Ipv4Addr::LOCALHOST,
                    port,
                ))))
                .expect_err(
                    "raw Unix bind with SO_REUSEADDR=true (no SO_REUSEPORT) on active port must fail",
                );
            assert_eq!(reuse_err.kind(), io::ErrorKind::AddrInUse);
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn wildcard_bind_does_not_steal_fixed_loopback_listener_traffic() {
        use std::time::Duration;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpStream;

        let port = pick_unused_loopback_port();
        let our_listener = bind_exclusive_loopback(port).expect("bind fixed loopback port");

        let wildcard = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).unwrap();
        wildcard.set_reuse_address(true).unwrap();
        let wildcard_addr = SocketAddr::from((Ipv4Addr::UNSPECIFIED, port));

        match wildcard.bind(&SockAddr::from(wildcard_addr)) {
            Err(err) => {
                // Linux rejects binding 0.0.0.0:<port> alongside an active 127.0.0.1:<port> listener.
                assert_eq!(err.kind(), io::ErrorKind::AddrInUse);
            }
            Ok(()) => {
                // macOS/BSD permits binding 0.0.0.0:<port> alongside 127.0.0.1:<port> when
                // SO_REUSEADDR is set, but routes loopback traffic strictly to the specific
                // 127.0.0.1:<port> listener. Prove our listener accepts it, not 0.0.0.0:<port>.
                wildcard.listen(128).unwrap();
                wildcard.set_nonblocking(true).unwrap();
                let wildcard_listener =
                    TcpListener::from_std(std::net::TcpListener::from(wildcard)).unwrap();

                let client_task = tokio::spawn(async move {
                    let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
                        .await
                        .expect("connect to 127.0.0.1:<port>");
                    stream
                        .write_all(b"loopback-only")
                        .await
                        .expect("client write");
                    let mut reply = [0u8; 4];
                    stream.read_exact(&mut reply).await.expect("client read");
                    reply
                });

                tokio::select! {
                    res = our_listener.accept() => {
                        let (mut srv, _peer) = res.expect("our loopback listener must accept");
                        let mut buf = [0u8; 13];
                        srv.read_exact(&mut buf).await.expect("server read");
                        assert_eq!(&buf, b"loopback-only");
                        srv.write_all(b"ours").await.expect("server write");
                    }
                    res = wildcard_listener.accept() => {
                        panic!("wildcard 0.0.0.0:<port> listener stole loopback connection: {res:?}");
                    }
                    _ = tokio::time::sleep(Duration::from_secs(2)) => {
                        panic!("timed out waiting for loopback listener accept");
                    }
                }

                let reply = client_task.await.expect("client task");
                assert_eq!(&reply, b"ours");
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn shutdown_write_if_socket_sends_eof_preserving_read_half_and_ignores_non_sockets() {
        use std::io::{Read, Write};
        use std::os::unix::net::UnixStream;

        // 1. On an OpenSSH ProxyCommand-style AF_UNIX socketpair, shutting down the write half
        //    delivers immediate EOF to the peer without closing our fd or our read half.
        let (mut proxy_end, mut ssh_end) = UnixStream::pair().expect("socketpair");
        proxy_end.write_all(b"SSH-2.0-remote\r\n").unwrap();
        shutdown_write_if_socket(&proxy_end);

        let mut from_proxy = Vec::new();
        ssh_end.read_to_end(&mut from_proxy).unwrap();
        assert_eq!(from_proxy, b"SSH-2.0-remote\r\n");

        // Peer can still upload bytes to our still-open read half (upload-only half-close sink!).
        ssh_end.write_all(b"upload-still-open").unwrap();
        let mut uploaded = [0u8; 17];
        proxy_end.read_exact(&mut uploaded).unwrap();
        assert_eq!(&uploaded, b"upload-still-open");

        // 2. Non-socket fds (pipes, TTYs, regular files) harmlessly ignore ENOTSOCK.
        let dev_null = std::fs::File::open("/dev/null").expect("open /dev/null");
        shutdown_write_if_socket(&dev_null);
    }
}
