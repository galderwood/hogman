//! Minimal local HTTPS/1.1 mock server and JWS helpers for ACME & `ns1` integration tests.

use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;

use data_encoding::BASE64URL_NOPAD;
use rustls::ServerConfig;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

/// Parsed incoming HTTP/1.1 request passed to a mock HTTPS server handler.
#[derive(Debug, Clone)]
pub struct MockHttpReq {
    pub method: String,
    pub path: String,
    pub body: Vec<u8>,
}

/// Outgoing HTTP/1.1 response emitted by a mock HTTPS server handler.
#[derive(Debug, Clone)]
pub struct MockHttpResp {
    pub status: u16,
    pub reason: &'static str,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl MockHttpResp {
    /// Builds a JSON response with `Content-Type: application/json`.
    pub fn json(status: u16, reason: &'static str, value: &Value) -> Self {
        Self {
            status,
            reason,
            headers: vec![("Content-Type".into(), "application/json".into())],
            body: serde_json::to_vec(value).expect("serialize JSON mock response"),
        }
    }

    /// Builds an RFC 7807 / RFC 8555 ACME problem response (`application/problem+json`).
    pub fn problem(status: u16, reason: &'static str, ty: &str, detail: &str) -> Self {
        Self {
            status,
            reason,
            headers: vec![("Content-Type".into(), "application/problem+json".into())],
            body: serde_json::to_vec(&json!({
                "type": ty,
                "detail": detail,
                "status": status,
            }))
            .expect("serialize problem JSON mock response"),
        }
    }

    /// Appends an HTTP response header.
    pub fn with_header(mut self, k: impl Into<String>, v: impl Into<String>) -> Self {
        self.headers.push((k.into(), v.into()));
        self
    }
}

/// Bound loopback HTTPS mock server handle whose background accept task is aborted cleanly on
/// [`Drop`].
pub struct MockHttpsHandle {
    pub addr: SocketAddr,
    task: tokio::task::JoinHandle<()>,
}

impl fmt::Debug for MockHttpsHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MockHttpsHandle")
            .field("addr", &self.addr)
            .finish_non_exhaustive()
    }
}

impl Drop for MockHttpsHandle {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Spawns a minimal loopback HTTPS/1.1 server bound to `127.0.0.1:0` that aborts its accept loop
/// automatically when the returned [`MockHttpsHandle`] is dropped.
pub async fn spawn_https_server<F>(tls_cfg: Arc<ServerConfig>, handler: F) -> MockHttpsHandle
where
    F: Fn(MockHttpReq) -> MockHttpResp + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback HTTPS mock listener");
    let addr = listener.local_addr().expect("mock listener local_addr");
    let acceptor = TlsAcceptor::from(tls_cfg);
    let handler = Arc::new(handler);

    let task = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            let handler = Arc::clone(&handler);
            tokio::spawn(async move {
                let Ok(mut stream) = acceptor.accept(tcp).await else {
                    return;
                };
                loop {
                    let Some(req) = read_http_request(&mut stream).await else {
                        break;
                    };
                    let resp = handler(req);
                    if write_http_response(&mut stream, &resp).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    MockHttpsHandle { addr, task }
}

/// Reads a single HTTP/1.1 request (headers + `Content-Length` body) from `stream`.
pub async fn read_http_request<S: AsyncReadExt + Unpin>(stream: &mut S) -> Option<MockHttpReq> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 2048];
    let header_end;
    loop {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = find_subsequence(&buf, b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
    }

    let header_str = std::str::from_utf8(&buf[..header_end]).ok()?;
    let mut lines = header_str.split("\r\n");
    let req_line = lines.next()?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?.to_owned();
    let path = parts.next()?.to_owned();

    let mut content_length = 0usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':')
            && k.eq_ignore_ascii_case("content-length")
        {
            content_length = v.trim().parse::<usize>().unwrap_or(0);
        }
    }

    let mut body = buf[header_end..].to_vec();
    while body.len() < content_length {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(content_length);

    Some(MockHttpReq { method, path, body })
}

/// Writes an HTTP/1.1 response with `Content-Length` and `Connection: close` to `stream`.
pub async fn write_http_response<S: AsyncWriteExt + Unpin>(
    stream: &mut S,
    resp: &MockHttpResp,
) -> std::io::Result<()> {
    let mut out = format!("HTTP/1.1 {} {}\r\n", resp.status, resp.reason);
    for (k, v) in &resp.headers {
        out.push_str(&format!("{k}: {v}\r\n"));
    }
    out.push_str(&format!(
        "Content-Length: {}\r\nConnection: close\r\n\r\n",
        resp.body.len()
    ));
    stream.write_all(out.as_bytes()).await?;
    stream.write_all(&resp.body).await?;
    stream.flush().await?;
    Ok(())
}

/// Decodes the base64url JWS `"payload"` field of an ACME request body into JSON.
pub fn decode_jws_payload(body: &[u8]) -> Value {
    let jws: Value = serde_json::from_slice(body).expect("parse ACME JWS envelope");
    let payload_b64 = jws["payload"].as_str().unwrap_or("");
    if payload_b64.is_empty() {
        return json!({});
    }
    let decoded = BASE64URL_NOPAD
        .decode(payload_b64.as_bytes())
        .expect("decode JWS base64url payload");
    serde_json::from_slice(&decoded).expect("parse JWS JSON payload")
}

fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}
