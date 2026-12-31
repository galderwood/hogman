//! Minimal loopback TCP selective fault-injection reverse proxy for client/ops tests.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use url::Url;

/// Spawns a local TCP reverse proxy that intercepts HTTP requests whose request line contains
/// `intercept_substr` while `fault_enabled` is `true`, returning `status_line`, and forwards all
/// other requests verbatim to `upstream_addr`.
pub async fn spawn_selective_fault_proxy(
    upstream_addr: SocketAddr,
    intercept_substr: &'static str,
    status_line: &'static str,
    fault_enabled: Arc<AtomicBool>,
) -> (Url, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback fault proxy");
    let proxy_addr = listener.local_addr().expect("fault proxy local addr");
    let handle = tokio::spawn(async move {
        while let Ok((mut client_sock, _)) = listener.accept().await {
            let fault = Arc::clone(&fault_enabled);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let header_end = loop {
                    let Ok(n) = client_sock.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                };
                let headers_str = String::from_utf8_lossy(&buf[..header_end]).into_owned();
                let content_len: usize = headers_str
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        if k.eq_ignore_ascii_case("content-length") {
                            v.trim().parse().ok()
                        } else {
                            None
                        }
                    })
                    .unwrap_or(0);
                while buf.len() < header_end + content_len {
                    let Ok(n) = client_sock.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                }
                let first_line = headers_str.lines().next().unwrap_or("");
                if fault.load(Ordering::SeqCst) && first_line.contains(intercept_substr) {
                    let resp = format!(
                        "{status_line}\r\nContent-Length: 17\r\nConnection: close\r\n\r\ninjected failure\n"
                    );
                    let _ = client_sock.write_all(resp.as_bytes()).await;
                    let _ = client_sock.shutdown().await;
                    return;
                }
                let Ok(mut upstream) = TcpStream::connect(upstream_addr).await else {
                    return;
                };
                let rewritten = headers_str.replace("\r\n\r\n", "\r\nConnection: close\r\n\r\n");
                let _ = upstream.write_all(rewritten.as_bytes()).await;
                let _ = upstream.write_all(&buf[header_end..]).await;
                let _ = tokio::io::copy(&mut upstream, &mut client_sock).await;
                let _ = client_sock.shutdown().await;
            });
        }
    });
    (
        Url::parse(&format!("http://{proxy_addr}")).expect("parse fault proxy url"),
        handle,
    )
}
