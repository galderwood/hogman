use std::time::{SystemTime, UNIX_EPOCH};

use hogman_dag::Ed25519SecretKey;

use super::push::MAX_LOG_PUSH_FRAME_BYTES;
use crate::{HostdError, Result};

/// Domain prefix for `hogman-registry` Ed25519 HTTP request proofs.
pub const REGISTRY_REQUEST_AUTH_DOMAIN: &str = "hogman-registry-auth-v2";

/// Normalizes a target `url::Url` into its canonical lowercase ASCII `host[:port]` authority
/// (omitting default `:443` for `https` and `:80` for `http`).
pub fn normalized_url_authority(url: &url::Url) -> Result<String> {
    let host = url
        .host_str()
        .ok_or_else(|| HostdError::Config("registry URL missing host".to_owned()))?
        .to_ascii_lowercase();
    match url.port() {
        Some(port) => Ok(format!("{host}:{port}")),
        None => Ok(host),
    }
}

/// Builds the canonical 7-line `\n`-terminated `hogman-registry` HTTP request-proof
/// signing message (Wave-2 contract):
///
/// ```text
/// hogman-registry-auth-v2\n
/// {authority}\n
/// {method}\n
/// {path_and_query}\n
/// {timestamp_unix}\n
/// {nonce_hex}\n
/// {body_hash_hex}\n
/// ```
pub fn canonical_request_auth_message(
    authority: &str,
    method: &str,
    path_and_query: &str,
    timestamp_unix: i64,
    nonce_hex: &str,
    body: &[u8],
) -> String {
    let body_hash_hex = hex::encode(blake3::hash(body).as_bytes());
    format!(
        "{REGISTRY_REQUEST_AUTH_DOMAIN}\n{authority}\n{method}\n{path_and_query}\n{timestamp_unix}\n{nonce_hex}\n{body_hash_hex}\n"
    )
}

fn attach_registry_auth_headers_with_rng<F>(
    req: reqwest::RequestBuilder,
    host_sk: Option<&Ed25519SecretKey>,
    authority: &str,
    method: &str,
    path_and_query: &str,
    body: &[u8],
    fill_nonce: F,
) -> Result<reqwest::RequestBuilder>
where
    F: FnOnce(&mut [u8]) -> std::result::Result<(), rustls::crypto::GetRandomFailed>,
{
    let req = req.header(http::header::HOST, authority);
    let Some(sk) = host_sk else {
        return Ok(req);
    };
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let mut nonce_bytes = [0u8; 16];
    fill_nonce(&mut nonce_bytes).map_err(|_| {
        HostdError::Protocol("OS CSPRNG failed generating registry request auth nonce".to_owned())
    })?;
    let nonce_hex = hex::encode(nonce_bytes);
    let msg =
        canonical_request_auth_message(authority, method, path_and_query, ts, &nonce_hex, body);
    let sig = sk.sign(msg.as_bytes());
    Ok(req
        .header("x-hogman-pubkey", sk.public_key().to_hex())
        .header("x-hogman-timestamp", ts.to_string())
        .header("x-hogman-nonce", nonce_hex)
        .header("x-hogman-signature", hex::encode(sig.as_bytes())))
}

pub(super) fn attach_registry_auth_headers(
    req: reqwest::RequestBuilder,
    host_sk: Option<&Ed25519SecretKey>,
    authority: &str,
    method: &str,
    path_and_query: &str,
    body: &[u8],
) -> Result<reqwest::RequestBuilder> {
    attach_registry_auth_headers_with_rng(
        req,
        host_sk,
        authority,
        method,
        path_and_query,
        body,
        |buf| {
            rustls::crypto::aws_lc_rs::default_provider()
                .secure_random
                .fill(buf)
        },
    )
}

/// One parsed Server-Sent Events (SSE) message frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SseMessage {
    pub event: Option<String>,
    pub data: String,
}

/// Bounded streaming SSE parser enforcing a hard `max_frame_bytes` ceiling (default 4 MiB).
///
/// Never silently truncates or drops bytes past the limit (`#4322` Low): any line or event
/// payload exceeding `max_frame_bytes` immediately fails closed with [`HostdError::Protocol`].
#[derive(Debug, Clone)]
pub struct SseStreamParser {
    line_buf: Vec<u8>,
    event_type: Option<String>,
    data_buf: String,
    max_frame_bytes: usize,
    keepalive_count: u64,
}

impl Default for SseStreamParser {
    fn default() -> Self {
        Self::new(MAX_LOG_PUSH_FRAME_BYTES)
    }
}

impl SseStreamParser {
    /// Creates a new bounded SSE parser with `max_frame_bytes` limit.
    pub fn new(max_frame_bytes: usize) -> Self {
        Self {
            line_buf: Vec::new(),
            event_type: None,
            data_buf: String::new(),
            max_frame_bytes,
            keepalive_count: 0,
        }
    }

    /// Returns and resets the number of SSE comment/keepalive lines (`:...`) observed
    /// since the previous call.
    pub fn take_keepalive_count(&mut self) -> u64 {
        std::mem::take(&mut self.keepalive_count)
    }

    /// Feeds raw bytes from the SSE response stream, returning all complete [`SseMessage`]s
    /// dispatched by blank-line event boundaries or failing closed if any line/event exceeds
    /// `max_frame_bytes` or contains invalid UTF-8.
    pub fn push_bytes(&mut self, chunk: &[u8]) -> Result<Vec<SseMessage>> {
        let mut messages = Vec::new();
        for &b in chunk {
            if b == b'\n' {
                if let Some(msg) = self.process_line_buf()? {
                    messages.push(msg);
                }
            } else {
                if self.line_buf.len() >= self.max_frame_bytes {
                    return Err(HostdError::Protocol(format!(
                        "SSE watch line exceeded maximum {} byte frame limit",
                        self.max_frame_bytes
                    )));
                }
                self.line_buf.push(b);
            }
        }
        Ok(messages)
    }

    /// Flushes any trailing partial line and buffered event upon clean stream EOF.
    pub fn finish(&mut self) -> Result<Vec<SseMessage>> {
        let mut messages = Vec::new();
        if !self.line_buf.is_empty()
            && let Some(msg) = self.process_line_buf()?
        {
            messages.push(msg);
        }
        if let Some(msg) = self.flush_event() {
            messages.push(msg);
        }
        Ok(messages)
    }

    fn process_line_buf(&mut self) -> Result<Option<SseMessage>> {
        if self.line_buf.last() == Some(&b'\r') {
            self.line_buf.pop();
        }
        let line = match std::str::from_utf8(&self.line_buf) {
            Ok(s) => s,
            Err(err) => {
                self.line_buf.clear();
                return Err(HostdError::Protocol(format!(
                    "invalid UTF-8 in SSE watch line: {err}"
                )));
            }
        };

        let dispatched = if line.is_empty() {
            self.flush_event()
        } else if line.starts_with(':') {
            // SSE comment / keepalive.
            self.keepalive_count = self.keepalive_count.saturating_add(1);
            None
        } else if let Some(ev) = line.strip_prefix("event:") {
            self.event_type = Some(ev.trim().to_owned());
            None
        } else if let Some(raw_data) = line.strip_prefix("data:") {
            let piece = raw_data.strip_prefix(' ').unwrap_or(raw_data);
            let extra = if self.data_buf.is_empty() {
                piece.len()
            } else {
                piece.len().saturating_add(1)
            };
            if self.data_buf.len().saturating_add(extra) > self.max_frame_bytes {
                self.line_buf.clear();
                return Err(HostdError::Protocol(format!(
                    "SSE event data exceeded maximum {} byte frame limit",
                    self.max_frame_bytes
                )));
            }
            if !self.data_buf.is_empty() {
                self.data_buf.push('\n');
            }
            self.data_buf.push_str(piece);
            None
        } else {
            // Ignore `id:` / `retry:` / unrecognized SSE fields per WHATWG SSE spec.
            None
        };

        self.line_buf.clear();
        Ok(dispatched)
    }

    fn flush_event(&mut self) -> Option<SseMessage> {
        if self.event_type.is_none() && self.data_buf.is_empty() {
            return None;
        }
        let event = self.event_type.take();
        let data = std::mem::take(&mut self.data_buf);
        Some(SseMessage { event, data })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cc09a_attach_registry_auth_headers_fails_closed_on_csprng_error() {
        let client = reqwest::Client::new();
        let sk = Ed25519SecretKey::generate().expect("host key");

        // OS CSPRNG failure MUST fail closed rather than signing an all-zero nonce.
        let err = attach_registry_auth_headers_with_rng(
            client.get("https://registry.example/v2/pens/aa/entries"),
            Some(&sk),
            "registry.example",
            "GET",
            "/v2/pens/aa/entries",
            &[],
            |_buf| Err(rustls::crypto::GetRandomFailed),
        )
        .expect_err("CSPRNG failure must fail closed");
        assert!(
            matches!(err, HostdError::Protocol(ref msg) if msg.contains("CSPRNG")),
            "unexpected error: {err:?}"
        );

        // Unauthenticated requests skip CSPRNG cleanly and attach HOST.
        let unsigned = attach_registry_auth_headers_with_rng(
            client.get("https://registry.example/v2/pens/aa/entries"),
            None,
            "registry.example",
            "GET",
            "/v2/pens/aa/entries",
            &[],
            |_buf| Err(rustls::crypto::GetRandomFailed),
        )
        .expect("unsigned request does not require CSPRNG")
        .build()
        .expect("build unsigned request");
        assert_eq!(unsigned.headers()[http::header::HOST], "registry.example");
        assert!(!unsigned.headers().contains_key("x-hogman-nonce"));

        // Healthy CSPRNG attaches verifiable auth headers with non-zero nonce.
        let signed = attach_registry_auth_headers(
            client.get("https://registry.example/v2/pens/aa/entries"),
            Some(&sk),
            "registry.example",
            "GET",
            "/v2/pens/aa/entries",
            b"payload",
        )
        .expect("healthy CSPRNG signs request")
        .build()
        .expect("build signed request");
        assert_eq!(
            signed.headers()["x-hogman-pubkey"],
            sk.public_key().to_hex().as_str()
        );
        let nonce_hex = signed.headers()["x-hogman-nonce"]
            .to_str()
            .expect("nonce utf8");
        assert_eq!(nonce_hex.len(), 32);
        let ts: i64 = signed.headers()["x-hogman-timestamp"]
            .to_str()
            .expect("ts utf8")
            .parse()
            .expect("ts i64");
        let sig_bytes = hex::decode(
            signed.headers()["x-hogman-signature"]
                .to_str()
                .expect("sig utf8"),
        )
        .expect("sig hex");
        let sig_arr: [u8; 64] = sig_bytes.try_into().expect("64-byte ed25519 sig");
        let msg = canonical_request_auth_message(
            "registry.example",
            "GET",
            "/v2/pens/aa/entries",
            ts,
            nonce_hex,
            b"payload",
        );
        sk.public_key()
            .verify_strict(
                msg.as_bytes(),
                &hogman_dag::Ed25519Signature::from_bytes(sig_arr),
            )
            .expect("attached Ed25519 auth signature must verify");
    }
}
