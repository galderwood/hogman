use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::{Request, Response, StatusCode, header};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::server::conn::http1 as server_http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use url::Url;

use super::*;
use crate::transport::BoxFuture;

/// Test connector that pipes CONNECT tunnels for the allowlisted relay host to a local
/// loopback echo server without relaxing any production CONNECT validation rules.
#[derive(Debug)]
struct LocalEchoConnector {
    echo_addr: SocketAddr,
}

impl UpstreamConnector for LocalEchoConnector {
    fn connect_tunnel(
        &self,
        _host: &str,
        port: u16,
    ) -> BoxFuture<'_, std::result::Result<BoxedTunnelStream, UpstreamConnectError>> {
        assert_eq!(port, ALLOWED_CONNECT_PORT);
        let addr = self.echo_addr;
        Box::pin(async move {
            let s = TcpStream::connect(addr)
                .await
                .map_err(|e| UpstreamConnectError::Io(e.to_string()))?;
            Ok(Box::new(s) as BoxedTunnelStream)
        })
    }
}

async fn spawn_echo_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                while let Ok(n) = sock.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if sock.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    addr
}

async fn send_raw_http(addr: SocketAddr, raw: &[u8]) -> (String, TcpStream) {
    let mut sock = TcpStream::connect(addr).await.unwrap();
    sock.write_all(raw).await.unwrap();
    let mut buf = vec![0u8; 4096];
    let n = sock.read(&mut buf).await.unwrap();
    let resp = String::from_utf8_lossy(&buf[..n]).into_owned();
    (resp, sock)
}

#[tokio::test]
async fn loopback_proxy_enforces_auth_connect_allowlist_and_masked_debug() {
    let echo_addr = spawn_echo_server().await;
    let cfg = LoopbackProxyConfig::new(["relay-1.example.com".to_string()]);
    let forwarder = LoopbackProxyForwarder::start_with_connector(
        cfg,
        Arc::new(LocalEchoConnector { echo_addr }),
    )
    .await
    .expect("start forwarder");

    let url = forwarder.proxy_url();
    assert_eq!(url.username(), LOOPBACK_PROXY_USERNAME);
    let secret_hex = url.password().expect("hex64 password");
    assert_eq!(secret_hex.len(), 64);
    assert!(
        secret_hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    );

    // Masked Debug MUST NOT expose the 64-hex secret anywhere!
    let dbg_str = format!("{forwarder:?}");
    assert!(
        !dbg_str.contains(secret_hex),
        "Debug leaked proxy secret: {dbg_str}"
    );
    let redacted = forwarder.redacted_proxy_url();
    assert!(!redacted.contains(secret_hex));

    let valid_auth = basic_proxy_auth_header_from_url(&url)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let addr = forwarder.local_addr();

    // 1. Valid hex64 auth + configured relay host:443 PASSES and tunnels bytes!
    let req = format!(
        "CONNECT relay-1.example.com:443 HTTP/1.1\r\nHost: relay-1.example.com:443\r\nProxy-Authorization: {valid_auth}\r\n\r\n"
    );
    let (resp, mut sock) = send_raw_http(addr, req.as_bytes()).await;
    assert!(
        resp.starts_with("HTTP/1.1 200"),
        "expected 200 CONNECT, got: {resp}"
    );
    sock.write_all(b"ping-through-tunnel").await.unwrap();
    let mut echo = [0u8; 19];
    sock.read_exact(&mut echo).await.unwrap();
    assert_eq!(&echo, b"ping-through-tunnel");
    drop(sock);

    // 2. Wrong auth -> 407
    let bad_auth =
        base64_encode(b"hogman:0000000000000000000000000000000000000000000000000000000000000000");
    let req = format!(
        "CONNECT relay-1.example.com:443 HTTP/1.1\r\nHost: relay-1.example.com:443\r\nProxy-Authorization: Basic {bad_auth}\r\n\r\n"
    );
    let (resp, _) = send_raw_http(addr, req.as_bytes()).await;
    assert!(
        resp.starts_with("HTTP/1.1 407"),
        "expected 407, got: {resp}"
    );

    // Missing auth -> 407
    let (resp, _) = send_raw_http(
        addr,
        b"CONNECT relay-1.example.com:443 HTTP/1.1\r\nHost: relay-1.example.com:443\r\n\r\n",
    )
    .await;
    assert!(
        resp.starts_with("HTTP/1.1 407"),
        "expected 407, got: {resp}"
    );

    // 3. Plain HTTP GET rejected (405)
    let req = format!(
        "GET http://relay-1.example.com/generate_204 HTTP/1.1\r\nHost: relay-1.example.com\r\nProxy-Authorization: {valid_auth}\r\n\r\n"
    );
    let (resp, _) = send_raw_http(addr, req.as_bytes()).await;
    assert!(
        resp.starts_with("HTTP/1.1 405"),
        "expected 405, got: {resp}"
    );

    // 4. Non-443 port rejected (403)
    let req = format!(
        "CONNECT relay-1.example.com:8443 HTTP/1.1\r\nHost: relay-1.example.com:8443\r\nProxy-Authorization: {valid_auth}\r\n\r\n"
    );
    let (resp, _) = send_raw_http(addr, req.as_bytes()).await;
    assert!(
        resp.starts_with("HTTP/1.1 403"),
        "expected 403, got: {resp}"
    );

    // 5. IP literals, loopback, RFC 1918, IMDS, and non-configured hosts rejected (403)
    for bad_target in [
        "127.0.0.1:443",
        "169.254.169.254:443",
        "10.0.0.1:443",
        "192.168.1.1:443",
        "[::1]:443",
        "localhost:443",
        "metadata.google.internal:443",
        "evil.example.com:443",
    ] {
        let req = format!(
            "CONNECT {bad_target} HTTP/1.1\r\nHost: {bad_target}\r\nProxy-Authorization: {valid_auth}\r\n\r\n"
        );
        let (resp, _) = send_raw_http(addr, req.as_bytes()).await;
        assert!(
            resp.starts_with("HTTP/1.1 403"),
            "expected 403 for {bad_target}, got: {resp}"
        );
    }

    forwarder.shutdown().await;
}

#[tokio::test]
async fn upstream_proxy_strips_loopback_auth_and_honors_no_proxy() {
    // Mock corporate proxy that inspects received Proxy-Authorization header and tunnels to echo.
    let echo_addr = spawn_echo_server().await;
    let corp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let corp_addr = corp_listener.local_addr().unwrap();
    let observed_auth = Arc::new(tokio::sync::Mutex::new(None::<String>));
    let observed_clone = observed_auth.clone();

    tokio::spawn(async move {
        let (stream, _) = corp_listener.accept().await.unwrap();
        let svc = service_fn(move |req: Request<Incoming>| {
            let obs = observed_clone.clone();
            async move {
                let auth = req
                    .headers()
                    .get(header::PROXY_AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .map(ToOwned::to_owned);
                *obs.lock().await = auth;
                let mut upstream = TcpStream::connect(echo_addr).await.unwrap();
                tokio::spawn(async move {
                    let upgraded = hyper::upgrade::on(req).await.unwrap();
                    let mut client = TokioIo::new(upgraded);
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                });
                Ok::<_, std::convert::Infallible>(
                    Response::builder()
                        .status(StatusCode::OK)
                        .body(Full::new(Bytes::new()))
                        .unwrap(),
                )
            }
        });
        let _ = server_http1::Builder::new()
            .serve_connection(TokioIo::new(stream), svc)
            .with_upgrades()
            .await;
    });

    let upstream_url = Url::parse(&format!("http://corpuser:corppass@{corp_addr}")).unwrap();
    let cfg = LoopbackProxyConfig::new(["relay.example.com".to_string()])
        .with_upstream_proxy(upstream_url, vec!["bypass.example.com".to_string()]);
    let cfg_dbg = format!("{cfg:?}");
    assert!(!cfg_dbg.contains("corppass"), "Debug leaked upstream pass!");

    let forwarder = LoopbackProxyForwarder::start(cfg).await.unwrap();
    let lb_url = forwarder.proxy_url();
    let lb_secret = lb_url.password().unwrap().to_string();
    let lb_auth = basic_proxy_auth_header_from_url(&lb_url)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();

    let req = format!(
        "CONNECT relay.example.com:443 HTTP/1.1\r\nHost: relay.example.com:443\r\nProxy-Authorization: {lb_auth}\r\n\r\n"
    );
    let (resp, mut sock) = send_raw_http(forwarder.local_addr(), req.as_bytes()).await;
    assert!(resp.starts_with("HTTP/1.1 200"), "got: {resp}");
    sock.write_all(b"corp-ok").await.unwrap();
    let mut buf = [0u8; 7];
    sock.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"corp-ok");
    drop(sock);

    // Verify upstream received ONLY corpuser:corppass, NEVER the loopback hex64 secret!
    let upstream_hdr = observed_auth.lock().await.clone().unwrap();
    assert_eq!(
        upstream_hdr,
        format!("Basic {}", base64_encode(b"corpuser:corppass"))
    );
    assert!(!upstream_hdr.contains(&lb_secret));

    // Verify NO_PROXY rules (including port matching!)
    assert!(should_bypass_proxy(
        "relay.bypass.example.com",
        443,
        &[".bypass.example.com".to_string()]
    ));
    assert!(should_bypass_proxy(
        "bypass.example.com",
        443,
        &["bypass.example.com".to_string()]
    ));
    assert!(should_bypass_proxy(
        "bypass.example.com",
        443,
        &["bypass.example.com:443".to_string()]
    ));
    assert!(!should_bypass_proxy(
        "bypass.example.com",
        443,
        &["bypass.example.com:8080".to_string()]
    ));
    assert!(!should_bypass_proxy(
        "notbypass.example.com",
        443,
        &["bypass.example.com".to_string()]
    ));

    // RX-17: Unbracketed/bracketed IPv6 literals, single trailing root dot, and double-dot rejection.
    assert!(should_bypass_proxy("[::1]", 443, &["::1".to_string()]));
    assert!(should_bypass_proxy("[::1]", 443, &["[::1]".to_string()]));
    assert!(should_bypass_proxy("::1", 443, &["[::1]:443".to_string()]));
    assert!(!should_bypass_proxy(
        "::1",
        8443,
        &["[::1]:443".to_string()]
    ));
    assert!(should_bypass_proxy(
        "relay.example.com.",
        443,
        &["example.com".to_string()]
    ));
    assert!(should_bypass_proxy(
        "relay.example.com",
        443,
        &[".example.com.".to_string()]
    ));
    assert!(!should_bypass_proxy(
        "relay.example.com",
        443,
        &["..example.com".to_string()]
    ));
    assert!(!should_bypass_proxy(
        "relay.example.com",
        443,
        &["example.com..".to_string()]
    ));

    forwarder.shutdown().await;
}

#[test]
fn forbidden_ip_checks_cover_imds_loopback_and_private_ranges() {
    assert!(is_forbidden_ip("127.0.0.1".parse().unwrap()));
    assert!(is_forbidden_ip("169.254.169.254".parse().unwrap()));
    assert!(is_forbidden_ip("10.0.0.1".parse().unwrap()));
    assert!(is_forbidden_ip("172.16.0.1".parse().unwrap()));
    assert!(is_forbidden_ip("192.168.0.1".parse().unwrap()));
    assert!(is_forbidden_ip("100.64.0.1".parse().unwrap()));
    assert!(is_forbidden_ip("::1".parse().unwrap()));
    assert!(is_forbidden_ip("fe80::1".parse().unwrap()));
    assert!(is_forbidden_ip("fd00::1".parse().unwrap()));
    assert!(is_forbidden_ip("::ffff:169.254.169.254".parse().unwrap()));
    // Transition, NAT64, 6to4, Teredo, documentation, discard, IPv4-compat/translated:
    assert!(is_forbidden_ip("64:ff9b::169.254.169.254".parse().unwrap()));
    assert!(is_forbidden_ip("64:ff9b:1::10.0.0.1".parse().unwrap()));
    assert!(is_forbidden_ip("::127.0.0.1".parse().unwrap()));
    assert!(is_forbidden_ip("::ffff:0:169.254.169.254".parse().unwrap()));
    assert!(is_forbidden_ip("2002:7f00:0001::1".parse().unwrap()));
    assert!(is_forbidden_ip(
        "2001:0000:4136:e378:8000:63bf:3fff:fdd2".parse().unwrap()
    ));
    assert!(is_forbidden_ip("2001:db8::1".parse().unwrap()));
    assert!(is_forbidden_ip("100::1".parse().unwrap()));
    assert!(!is_forbidden_ip("1.1.1.1".parse().unwrap()));
    assert!(!is_forbidden_ip("2606:4700:4700::1111".parse().unwrap()));
    assert!(!is_forbidden_ip("2001:4860:4860::8888".parse().unwrap()));
}

#[tokio::test]
async fn redteam_a_m6_407_sockets_do_not_hold_keepalive_permits() {
    let echo_addr = spawn_echo_server().await;
    let cfg = LoopbackProxyConfig::new(["relay-1.example.com".to_string()])
        .with_max_concurrent_sockets(2);
    let forwarder = LoopbackProxyForwarder::start_with_connector(
        cfg,
        Arc::new(LocalEchoConnector { echo_addr }),
    )
    .await
    .unwrap();

    let addr = forwarder.local_addr();
    let unauthed_req =
        b"CONNECT relay-1.example.com:443 HTTP/1.1\r\nHost: relay-1.example.com:443\r\n\r\n";

    // Hold open client handles to 10 rejected 407 sockets; server MUST close each
    // immediately (keep_alive = false) so permits are freed and never exhausted!
    let mut held = Vec::new();
    for _ in 0..10 {
        let (resp, mut sock) = send_raw_http(addr, unauthed_req).await;
        assert!(resp.starts_with("HTTP/1.1 407"), "got: {resp}");
        // Wait until server closes socket (EOF) confirming connection ended.
        let mut eof_buf = [0u8; 16];
        let n = tokio::time::timeout(Duration::from_secs(2), sock.read(&mut eof_buf))
            .await
            .expect("server must close 407 socket promptly")
            .unwrap();
        assert_eq!(n, 0, "expected EOF after 407 with keep_alive=false");
        held.push(sock);
    }

    // Legitimate authenticated CONNECT still succeeds immediately!
    let url = forwarder.proxy_url();
    let auth = basic_proxy_auth_header_from_url(&url)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let req = format!(
        "CONNECT relay-1.example.com:443 HTTP/1.1\r\nHost: relay-1.example.com:443\r\nProxy-Authorization: {auth}\r\n\r\n"
    );
    let (resp, _sock) = send_raw_http(addr, req.as_bytes()).await;
    assert!(resp.starts_with("HTTP/1.1 200"), "got: {resp}");
    drop(held);
    forwarder.shutdown().await;
}

#[tokio::test]
async fn loopback_proxy_enforces_concurrent_socket_cap() {
    let echo_addr = spawn_echo_server().await;
    let cfg = LoopbackProxyConfig::new(["relay-1.example.com".to_string()])
        .with_max_concurrent_sockets(2);
    let forwarder = LoopbackProxyForwarder::start_with_connector(
        cfg,
        Arc::new(LocalEchoConnector { echo_addr }),
    )
    .await
    .unwrap();

    let url = forwarder.proxy_url();
    let auth = basic_proxy_auth_header_from_url(&url)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let req = format!(
        "CONNECT relay-1.example.com:443 HTTP/1.1\r\nHost: relay-1.example.com:443\r\nProxy-Authorization: {auth}\r\n\r\n"
    );

    let (r1, _s1) = send_raw_http(forwarder.local_addr(), req.as_bytes()).await;
    assert!(r1.starts_with("HTTP/1.1 200"));
    let (r2, _s2) = send_raw_http(forwarder.local_addr(), req.as_bytes()).await;
    assert!(r2.starts_with("HTTP/1.1 200"));

    // 3rd concurrent socket exceeds cap=2 and must be dropped immediately (EOF or reset).
    let mut s3 = TcpStream::connect(forwarder.local_addr()).await.unwrap();
    let _ = s3.write_all(req.as_bytes()).await;
    let mut buf = [0u8; 64];
    let third_res = tokio::time::timeout(Duration::from_secs(2), s3.read(&mut buf))
        .await
        .expect("3rd socket should close promptly");
    assert!(
        matches!(third_res, Ok(0) | Err(_)),
        "expected dropped 3rd socket, got {third_res:?}"
    );

    forwarder.shutdown().await;
}

#[tokio::test]
async fn loopback_proxy_shutdown_cancels_active_upgraded_connect_tunnel() {
    fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
    assert_zeroize_on_drop::<ProxySecret>();

    // Silent upstream server that accepts the connection and holds it open indefinitely
    // (never sending data or closing on its own).
    let silent_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let silent_addr = silent_listener.local_addr().unwrap();
    let upstream_closed = Arc::new(tokio::sync::Notify::new());
    let upstream_closed_tx = Arc::clone(&upstream_closed);
    let silent_task = tokio::spawn(async move {
        let (mut sock, _) = silent_listener.accept().await.unwrap();
        let mut buf = [0u8; 64];
        loop {
            match sock.read(&mut buf).await {
                Ok(0) | Err(_) => {
                    upstream_closed_tx.notify_one();
                    break;
                }
                Ok(_) => {}
            }
        }
    });

    let cfg = LoopbackProxyConfig::new(["relay-1.example.com".to_string()]);
    let forwarder = LoopbackProxyForwarder::start_with_connector(
        cfg,
        Arc::new(LocalEchoConnector {
            echo_addr: silent_addr,
        }),
    )
    .await
    .unwrap();

    let url = forwarder.proxy_url();
    let auth = basic_proxy_auth_header_from_url(&url)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let req = format!(
        "CONNECT relay-1.example.com:443 HTTP/1.1\r\nHost: relay-1.example.com:443\r\nProxy-Authorization: {auth}\r\n\r\n"
    );
    let (resp, mut client_sock) = send_raw_http(forwarder.local_addr(), req.as_bytes()).await;
    assert!(resp.starts_with("HTTP/1.1 200"), "got: {resp}");

    // Trigger forwarder shutdown while the upgraded tunnel is idle inside copy_bidirectional.
    forwarder.shutdown().await;

    // Both client and upstream ends MUST observe EOF/close promptly.
    let mut eof_buf = [0u8; 16];
    let client_read = tokio::time::timeout(Duration::from_secs(2), client_sock.read(&mut eof_buf))
        .await
        .expect("upgraded CONNECT client must observe close promptly on forwarder shutdown");
    assert!(
        matches!(client_read, Ok(0) | Err(_)),
        "expected EOF/reset on client tunnel, got {client_read:?}"
    );
    tokio::time::timeout(Duration::from_secs(2), upstream_closed.notified())
        .await
        .expect("upgraded CONNECT upstream must observe close promptly on forwarder shutdown");

    let _ = silent_task.await;
}
