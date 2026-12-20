use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[test]
fn validate_connect_target_enforces_single_label_pen_and_port_443() {
    let ok_root = validate_pen_connect_target(
        &"photos--myfarm.pens.example:443".parse().unwrap(),
        "myfarm",
        "pens.example",
    )
    .expect("valid root share");
    assert_eq!(ok_root.canonical_fqdn, "photos--myfarm.pens.example");
    assert_eq!(ok_root.label.share(), "photos");
    assert_eq!(ok_root.label.subpen(), None);
    assert_eq!(ok_root.label.pen(), "myfarm");

    let ok_sub = validate_pen_connect_target(
        &"WIKI--DEV--MYFARM.PENS.EXAMPLE:443".parse().unwrap(),
        "myfarm",
        "pens.example",
    )
    .expect("valid subpen share");
    assert_eq!(ok_sub.canonical_fqdn, "wiki--dev--myfarm.pens.example");
    assert_eq!(ok_sub.label.subpen(), Some("dev"));

    // Reject wrong port, multi-label prefix, wrong pen, partial suffix, reserved slugs, IP literals.
    for bad in [
        "photos--myfarm.pens.example:8443",
        "photos--myfarm.pens.example:80",
        "a.photos--myfarm.pens.example:443",
        "photos--xmyfarm.pens.example:443",
        "photos--other.pens.example:443",
        "photos--myfarm.evil.example:443",
        "admin--myfarm.pens.example:443",
        "home--myfarm.pens.example:443",
        "ns1--myfarm.pens.example:443",
        "127.0.0.1:443",
        "[::1]:443",
        "user@photos--myfarm.pens.example:443",
        "https://photos--myfarm.pens.example:443/",
    ] {
        let uri: Uri = bad.parse().expect("parse test uri");
        assert!(
            validate_pen_connect_target(&uri, "myfarm", "pens.example").is_err(),
            "expected rejection for {bad}"
        );
    }
}

fn build_minimal_client_hello_record(sni: &str) -> Vec<u8> {
    let mut extensions = Vec::new();
    let sni_bytes = sni.as_bytes();
    let list_len = 1 + 2 + sni_bytes.len();
    let ext_len = 2 + list_len;
    extensions.extend_from_slice(&0x0000u16.to_be_bytes());
    extensions.extend_from_slice(&(ext_len as u16).to_be_bytes());
    extensions.extend_from_slice(&(list_len as u16).to_be_bytes());
    extensions.push(0x00);
    extensions.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
    extensions.extend_from_slice(sni_bytes);

    // supported_versions: TLS 1.3
    extensions.extend_from_slice(&0x002bu16.to_be_bytes());
    extensions.extend_from_slice(&3u16.to_be_bytes());
    extensions.push(2);
    extensions.extend_from_slice(&0x0304u16.to_be_bytes());

    // supported_groups: X25519 (0x001d)
    extensions.extend_from_slice(&0x000au16.to_be_bytes());
    extensions.extend_from_slice(&4u16.to_be_bytes());
    extensions.extend_from_slice(&2u16.to_be_bytes());
    extensions.extend_from_slice(&0x001du16.to_be_bytes());

    // signature_algorithms: ed25519 (0x0807)
    extensions.extend_from_slice(&0x000du16.to_be_bytes());
    extensions.extend_from_slice(&4u16.to_be_bytes());
    extensions.extend_from_slice(&2u16.to_be_bytes());
    extensions.extend_from_slice(&0x0807u16.to_be_bytes());

    // key_share: X25519 (32-byte share)
    let x25519_share = [0x24u8; 32];
    let entry_len = 2 + 2 + x25519_share.len();
    extensions.extend_from_slice(&0x0033u16.to_be_bytes());
    extensions.extend_from_slice(&((2 + entry_len) as u16).to_be_bytes());
    extensions.extend_from_slice(&(entry_len as u16).to_be_bytes());
    extensions.extend_from_slice(&0x001du16.to_be_bytes());
    extensions.extend_from_slice(&(x25519_share.len() as u16).to_be_bytes());
    extensions.extend_from_slice(&x25519_share);

    let mut body = Vec::new();
    body.extend_from_slice(&0x0303u16.to_be_bytes());
    body.extend_from_slice(&[0x11u8; 32]);
    body.push(0x00);
    body.extend_from_slice(&2u16.to_be_bytes());
    body.extend_from_slice(&0x1301u16.to_be_bytes());
    body.push(0x01);
    body.push(0x00);
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);

    let mut hs = Vec::with_capacity(4 + body.len());
    hs.push(0x01);
    let len_be = (body.len() as u32).to_be_bytes();
    hs.extend_from_slice(&len_be[1..4]);
    hs.extend_from_slice(&body);

    let mut rec = Vec::with_capacity(5 + hs.len());
    rec.push(0x16);
    rec.extend_from_slice(&[0x03, 0x01]);
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

#[derive(Debug)]
struct HangingDialer {
    entered: Arc<tokio::sync::Notify>,
}

impl PenTunnelDialer for HangingDialer {
    fn dial_share(&self, _target: ShareLabel, _fqdn: String) -> DialFuture<'_> {
        let entered = self.entered.clone();
        Box::pin(async move {
            entered.notify_one();
            std::future::pending::<Result<BoxedPenTunnelStream, BlindProxyError>>().await
        })
    }
}

async fn connect_and_read_200(addr: SocketAddr, host: &str) -> tokio::net::TcpStream {
    let mut s = tokio::net::TcpStream::connect(addr).await.expect("connect");
    let req = format!("CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n");
    s.write_all(req.as_bytes()).await.expect("write connect");
    s.flush().await.expect("flush connect");
    let mut resp = Vec::new();
    let mut buf = [0u8; 512];
    loop {
        let n = s.read(&mut buf).await.expect("read connect head");
        assert!(n > 0, "unexpected EOF waiting for 200");
        resp.extend_from_slice(&buf[..n]);
        if resp.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    assert!(
        String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 200"),
        "unexpected head: {}",
        String::from_utf8_lossy(&resp)
    );
    s
}

#[tokio::test]
async fn dial_share_timeout_enforces_limit_and_releases_permit() {
    let entered = Arc::new(tokio::sync::Notify::new());
    let dialer = Arc::new(HangingDialer {
        entered: entered.clone(),
    });
    let mut cfg = BlindProxyConfig::new("myfarm", "pens.example").expect("cfg");
    cfg.max_connections = 1;
    cfg.upstream_dial_timeout = Duration::from_millis(80);
    let proxy = BlindConnectProxy::start(cfg, dialer)
        .await
        .expect("start proxy");

    let host = "photos--myfarm.pens.example";
    let ch = build_minimal_client_hello_record(host);

    let mut s1 = connect_and_read_200(proxy.local_addr(), host).await;
    s1.write_all(&ch).await.unwrap();
    tokio::time::timeout(Duration::from_secs(1), entered.notified())
        .await
        .expect("dial_share should be invoked");

    // Must time out around 80ms and close client socket cleanly.
    let mut buf = [0u8; 16];
    let n = tokio::time::timeout(Duration::from_secs(1), s1.read(&mut buf))
        .await
        .expect("hanging dial_share did not time out")
        .unwrap_or(0);
    assert_eq!(n, 0, "timed-out dial_share must close client socket");

    // Because max_connections = 1, a subsequent request proves the permit was released!
    let mut s2 = connect_and_read_200(proxy.local_addr(), host).await;
    s2.write_all(&ch).await.unwrap();
    let n2 = tokio::time::timeout(Duration::from_secs(1), s2.read(&mut buf))
        .await
        .expect("second request did not complete after permit release")
        .unwrap_or(0);
    assert_eq!(n2, 0);

    proxy.shutdown().await;
}

#[tokio::test]
async fn shutdown_cancels_in_flight_client_hello_and_upstream_dial_immediately() {
    let entered = Arc::new(tokio::sync::Notify::new());
    let dialer = Arc::new(HangingDialer {
        entered: entered.clone(),
    });
    let mut cfg = BlindProxyConfig::new("myfarm", "pens.example").expect("cfg");
    cfg.client_hello_timeout = Duration::from_secs(30);
    cfg.upstream_dial_timeout = Duration::from_secs(30);
    let proxy = BlindConnectProxy::start(cfg, dialer)
        .await
        .expect("start proxy");

    let host = "photos--myfarm.pens.example";
    // Connection A: stalled waiting for ClientHello bytes (30s timeout).
    let mut stalled_ch = connect_and_read_200(proxy.local_addr(), host).await;

    // Connection B: sent valid ClientHello, now stalled inside HangingDialer (30s timeout).
    let mut stalled_dial = connect_and_read_200(proxy.local_addr(), host).await;
    let ch = build_minimal_client_hello_record(host);
    stalled_dial.write_all(&ch).await.unwrap();
    tokio::time::timeout(Duration::from_secs(1), entered.notified())
        .await
        .expect("dial_share should be entered");

    // Shutdown cancels `cancel`, which must immediately tear down BOTH in-flight tasks.
    proxy.shutdown().await;

    let mut buf = [0u8; 16];
    let n_ch = tokio::time::timeout(Duration::from_millis(500), stalled_ch.read(&mut buf))
        .await
        .expect("stalled ClientHello was not cancelled on shutdown")
        .unwrap_or(0);
    assert_eq!(n_ch, 0);

    let n_dial = tokio::time::timeout(Duration::from_millis(500), stalled_dial.read(&mut buf))
        .await
        .expect("stalled dial_share was not cancelled on shutdown")
        .unwrap_or(0);
    assert_eq!(n_dial, 0);
}
