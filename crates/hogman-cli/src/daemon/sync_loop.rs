//! Signed Server-Sent Events (SSE) `/v2/pens/{group_id}/watch?since_seq={head_seq}`
//! listener with bounded line/event framing, clean cancellation, and exponential backoff.
//!
//! Whenever the registry pushes `event: log_entry`, `event: directory_updated`,
//! `event: host_shares`, or `event: resync`, this listener immediately wakes the per-pen
//! reconciliation loop via [`tokio::sync::Notify`].

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use http::header;
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};
use url::Url;

use hogman_dag::{Ed25519SecretKey, GroupId};

use crate::registry_client::{
    HEADER_NONCE, HEADER_PUBKEY, HEADER_SIGNATURE, HEADER_TIMESTAMP,
    canonical_request_auth_message, normalized_url_authority,
};
use crate::state::validate_control_plane_url;

/// Hard upper bound on any single SSE line or event payload read from `/watch` (4 MiB).
pub const MAX_SSE_FRAME_BYTES: usize = 4 * 1024 * 1024;

/// Parsed SSE frame emitted by [`SseLineParser`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SseEvent {
    pub event: Option<String>,
    pub data: String,
}

/// Bounded streaming SSE parser enforcing a hard `max_bytes` line/payload limit.
#[derive(Debug, Clone)]
pub struct SseLineParser {
    line_buf: Vec<u8>,
    event: Option<String>,
    data: String,
    max_bytes: usize,
}

impl Default for SseLineParser {
    fn default() -> Self {
        Self::new(MAX_SSE_FRAME_BYTES)
    }
}

impl SseLineParser {
    /// Creates a new bounded SSE parser.
    pub fn new(max_bytes: usize) -> Self {
        Self {
            line_buf: Vec::new(),
            event: None,
            data: String::new(),
            max_bytes: max_bytes.max(128),
        }
    }

    /// Feeds incoming bytes and returns all complete [`SseEvent`]s separated by blank lines.
    pub fn push_bytes(&mut self, chunk: &[u8]) -> Result<Vec<SseEvent>, String> {
        let mut out = Vec::new();
        for &b in chunk {
            if b == b'\n' {
                if let Some(ev) = self.process_line()? {
                    out.push(ev);
                }
            } else {
                if self.line_buf.len() >= self.max_bytes {
                    return Err(format!(
                        "SSE line exceeded maximum {} byte limit",
                        self.max_bytes
                    ));
                }
                self.line_buf.push(b);
            }
        }
        Ok(out)
    }

    /// Flushes any trailing line/event on clean EOF.
    pub fn finish(&mut self) -> Result<Vec<SseEvent>, String> {
        let mut out = Vec::new();
        if !self.line_buf.is_empty()
            && let Some(ev) = self.process_line()?
        {
            out.push(ev);
        }
        if let Some(ev) = self.flush_event() {
            out.push(ev);
        }
        Ok(out)
    }

    fn process_line(&mut self) -> Result<Option<SseEvent>, String> {
        if self.line_buf.last() == Some(&b'\r') {
            self.line_buf.pop();
        }
        let line = match std::str::from_utf8(&self.line_buf) {
            Ok(s) => s,
            Err(err) => {
                self.line_buf.clear();
                return Err(format!("invalid UTF-8 in SSE line: {err}"));
            }
        };
        let dispatched = if line.is_empty() {
            self.flush_event()
        } else if line.starts_with(':') {
            None
        } else if let Some(ev_name) = line.strip_prefix("event:") {
            self.event = Some(ev_name.trim().to_owned());
            None
        } else if let Some(raw_data) = line.strip_prefix("data:") {
            let piece = raw_data.strip_prefix(' ').unwrap_or(raw_data);
            let extra = if self.data.is_empty() {
                piece.len()
            } else {
                piece.len().saturating_add(1)
            };
            if self.data.len().saturating_add(extra) > self.max_bytes {
                self.line_buf.clear();
                return Err(format!(
                    "SSE data payload exceeded maximum {} byte limit",
                    self.max_bytes
                ));
            }
            if !self.data.is_empty() {
                self.data.push('\n');
            }
            self.data.push_str(piece);
            None
        } else {
            None
        };
        self.line_buf.clear();
        Ok(dispatched)
    }

    fn flush_event(&mut self) -> Option<SseEvent> {
        if self.event.is_none() && self.data.is_empty() {
            return None;
        }
        Some(SseEvent {
            event: self.event.take(),
            data: std::mem::take(&mut self.data),
        })
    }
}

/// Configuration for one pen's signed SSE `/watch` listener task.
pub(super) struct PenSseWatchParams {
    pub group_id: GroupId,
    pub registry_url: Url,
    pub proxy: Option<Url>,
    pub sk_transport: Ed25519SecretKey,
    pub head_seq: Arc<AtomicU64>,
    pub sync_notify: Arc<Notify>,
    pub allow_insecure_http: bool,
    pub initial_backoff: Duration,
    pub max_backoff: Duration,
    pub cancel: CancellationToken,
}

/// Validates a registry base URL for SSE watch, enforcing the control-plane scheme/host
/// policy and rejecting any query string or fragment (matching `RegistryClient::new`).
pub(super) fn validate_sse_registry_url(
    registry_url: &Url,
    allow_insecure_http: bool,
) -> Result<(), String> {
    validate_control_plane_url("registry", registry_url, allow_insecure_http)
        .map_err(|err| err.to_string())?;
    if registry_url.query().is_some() || registry_url.fragment().is_some() {
        return Err("registry base URL must not include query string or fragment".to_owned());
    }
    Ok(())
}

/// Spawns a signed SSE `/v2/pens/{group_id}/watch?since_seq={head_seq}` background listener
/// that wakes `sync_notify` whenever `log_entry`, `directory_updated`, `host_shares`, or `resync` arrives.
pub(super) fn spawn_pen_sse_watcher(params: PenSseWatchParams) -> JoinHandle<()> {
    tokio::spawn(async move {
        if let Err(err) =
            validate_sse_registry_url(&params.registry_url, params.allow_insecure_http)
        {
            warn!(%err, "refusing to start daemon SSE watch with invalid registry URL");
            return;
        }
        let authority = match normalized_url_authority(&params.registry_url) {
            Ok(a) => a,
            Err(err) => {
                warn!(%err, "daemon SSE watch missing registry URL authority");
                return;
            }
        };
        let builder = reqwest::Client::builder()
            .https_only(!params.allow_insecure_http)
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(10));
        let builder = match crate::config::apply_proxy_for_upstream(
            builder,
            &params.registry_url,
            params.proxy.as_ref(),
        ) {
            Ok(b) => b,
            Err(err) => {
                warn!(%err, "failed configuring proxy for daemon SSE watch");
                return;
            }
        };
        let http = match builder.build() {
            Ok(c) => c,
            Err(err) => {
                warn!(%err, "failed creating HTTP client for daemon SSE watch");
                return;
            }
        };

        let base_prefix = params.registry_url.path().trim_end_matches('/').to_owned();
        let base_trimmed = params
            .registry_url
            .as_str()
            .trim_end_matches('/')
            .to_owned();
        let group_hex = params.group_id.to_hex();
        let min_backoff = params.initial_backoff.max(Duration::from_millis(100));
        let max_backoff = params.max_backoff.max(min_backoff);
        let mut backoff = min_backoff;

        loop {
            if params.cancel.is_cancelled() {
                break;
            }

            let since_seq = params.head_seq.load(Ordering::Acquire);
            let rel_path_and_query = format!("/v2/pens/{group_hex}/watch?since_seq={since_seq}");
            let full_path_and_query = format!("{base_prefix}{rel_path_and_query}");
            let url = format!("{base_trimmed}{rel_path_and_query}");

            let req = match build_signed_sse_request(
                &http,
                &url,
                &authority,
                &full_path_and_query,
                &params.sk_transport,
            ) {
                Ok(r) => r,
                Err(err) => {
                    warn!(%err, "failed signing daemon SSE watch request");
                    break;
                }
            };

            let resp = tokio::select! {
                biased;
                _ = params.cancel.cancelled() => break,
                res = req.send() => res,
            };

            match resp {
                Ok(mut r) if r.status().is_success() => {
                    backoff = min_backoff;
                    let mut parser = SseLineParser::new(MAX_SSE_FRAME_BYTES);
                    loop {
                        let next_chunk = tokio::select! {
                            biased;
                            _ = params.cancel.cancelled() => return,
                            chunk = r.chunk() => chunk,
                        };
                        match next_chunk {
                            Ok(Some(bytes)) => match parser.push_bytes(&bytes) {
                                Ok(events) => {
                                    for ev in events {
                                        if should_wake_sync(&ev) {
                                            params.sync_notify.notify_one();
                                        }
                                    }
                                }
                                Err(err) => {
                                    warn!(%err, group_id = %group_hex, "daemon SSE frame failed validation; reconnecting");
                                    break;
                                }
                            },
                            Ok(None) => {
                                if let Ok(events) = parser.finish() {
                                    for ev in events {
                                        if should_wake_sync(&ev) {
                                            params.sync_notify.notify_one();
                                        }
                                    }
                                }
                                // Clean EOF (e.g. server restart or auth change): nudge sync once.
                                params.sync_notify.notify_one();
                                break;
                            }
                            Err(err) => {
                                debug!(%err, group_id = %group_hex, "daemon SSE read error; reconnecting");
                                break;
                            }
                        }
                    }
                }
                Ok(r) => {
                    let status = r.status();
                    debug!(%status, group_id = %group_hex, "daemon SSE watch returned non-2xx; backing off");
                    if status == http::StatusCode::FORBIDDEN {
                        params.sync_notify.notify_one();
                    }
                }
                Err(err) => {
                    debug!(%err, group_id = %group_hex, "daemon SSE watch unreachable; continuing offline");
                }
            }

            tokio::select! {
                biased;
                _ = params.cancel.cancelled() => break,
                _ = tokio::time::sleep(backoff) => {}
            }
            backoff = (backoff * 2).min(max_backoff);
        }
    })
}

pub(super) fn should_wake_sync(ev: &SseEvent) -> bool {
    matches!(
        ev.event.as_deref(),
        None | Some("log_entry") | Some("directory_updated") | Some("host_shares") | Some("resync")
    )
}

fn build_signed_sse_request(
    http: &reqwest::Client,
    url: &str,
    authority: &str,
    path_and_query: &str,
    sk: &Ed25519SecretKey,
) -> Result<reqwest::RequestBuilder, String> {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let mut nonce = [0u8; 16];
    SystemRandom::new()
        .fill(&mut nonce)
        .map_err(|_| "OS CSPRNG failed generating SSE nonce".to_owned())?;
    let nonce_hex = hex::encode(nonce);
    let msg = canonical_request_auth_message(authority, "GET", path_and_query, ts, &nonce_hex, &[]);
    let sig = sk.sign(&msg);
    Ok(http
        .get(url)
        .header(header::HOST, authority)
        .header(header::ACCEPT, "text/event-stream")
        .header(HEADER_PUBKEY, sk.public_key().to_hex())
        .header(HEADER_TIMESTAMP, ts.to_string())
        .header(HEADER_NONCE, nonce_hex)
        .header(HEADER_SIGNATURE, hex::encode(sig.as_bytes())))
}
