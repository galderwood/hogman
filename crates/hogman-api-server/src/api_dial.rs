//! Opt-in local `<state_dir>/api/dial.sock` programmatic `ALPN_STREAM` dial server
//! (Compute Substrate v4 §4).
//!
//! Security & compile-time isolation invariants:
//! - **Compile-time `sk_owner` isolation (`#5608`):** This module is 100% free of `DaemonInner`,
//!   `ClientStore`, `store_lock`, and any keychain or Owner types/imports. Stream opening is
//!   injected strictly through the narrow [`ApiStreamDialer`] trait.
//! - **Container `:ro` safe layout:** Lives at `<state_dir>/api/dial.sock` inside the `0700`
//!   `<state_dir>/api/` directory (`0600` staged atomic rename) and verifies `SO_PEERCRED` UID
//!   equality on every `accept()` via [`verify_api_peer_uid`].
//! - **Strict 1-line JSON handshake (`Sec P1-3`, `Sec P2-2`, `DX P0-4`):**
//!   - Acquires a separate handshake permit (`MAX_API_DIAL_HANDSHAKES = 32`, `5 s` timeout)
//!     BEFORE reading so zero-byte slowloris clients cannot pin active stream permits.
//!   - Reads 1 bounded UTF-8 JSON line (`<= 4096 B` via `fill_buf`/`consume`, never `read_line`).
//!   - Strictly forbids pre-ack pipelining (`!reader.buffer().is_empty()` or unread bytes ready
//!     -> `"bad_request"` + `send_dial_error_and_drain`).
//!   - Swaps the handshake permit for `(global_permit: 256, per_peer_permit: 32)` (keyed strictly
//!     by `peer_id`) after passing the token bucket (`burst 128`, `100/sec` refill).
//!   - On success writes 1 JSON line + `\n` + flush and enters full-duplex `64 KiB`
//!     `splice_quic_and_stream` (`STOP_SENDING`-safe).

#![forbid(unsafe_code)]
#![cfg_attr(not(unix), allow(dead_code))]

use std::collections::HashMap;
use std::fmt;
#[cfg(unix)]
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

#[cfg(unix)]
use iroh::endpoint::VarInt;
use serde::{Deserialize, Serialize};
#[cfg(unix)]
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
#[cfg(unix)]
use tokio::task::{JoinHandle, JoinSet};
#[cfg(unix)]
use tokio_util::sync::CancellationToken;
#[cfg(unix)]
use tracing::debug;

#[cfg(unix)]
use hogman_desktop_platform::unix_sock::{
    UnixSocketError, bind_hardened_unix_listener, current_effective_uid,
};
use hogman_dag::names::validate_pen_slug;
use hogman_dag::Ed25519PublicKey;
#[cfg(unix)]
use hogman_net::stream::{graceful_ephemeral_drain_and_close, splice_quic_and_stream};
use hogman_net::stream::{EphemeralStreamToken, validate_stream_service_slug};

#[cfg(unix)]
use crate::api_server::verify_api_peer_uid;
use crate::api_server::default_api_socket_dir;
pub use crate::api_traits::{ApiDialParams, ApiDialTarget, ApiStreamDialer, OpenedApiStream};
use crate::developer_api_config::DeveloperApiConfig;

/// Filename of the opt-in programmatic stream dial socket inside `<state_dir>/api/`.
pub const API_DIAL_SOCKET_FILE_NAME: &str = "dial.sock";

/// Hard upper bound on the 1-line JSON dial request frame (including trailing `\n`, `4 KiB`).
pub const MAX_API_DIAL_REQUEST_BYTES: usize = 4096;

/// Maximum simultaneous in-flight handshakes reading client JSON requests (`Sec P1-3`).
pub const MAX_API_DIAL_HANDSHAKES: usize = 32;

/// Maximum time allowed for a client to finish sending its 1-line JSON dial request (`5 s`).
pub const API_DIAL_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

/// Maximum simultaneous active dialed streams across all peers on `dial.sock`.
pub const MAX_API_DIAL_GLOBAL_STREAMS: usize = 256;

/// Maximum simultaneous active dialed streams per `peer_id` on `dial.sock`.
pub const MAX_API_DIAL_PER_PEER_STREAMS: usize = 32;

/// Global token-bucket burst size for pooled stream opens (`DX P0-3`).
pub const API_DIAL_TOKEN_BUCKET_BURST: u64 = 128;

/// Global token-bucket steady refill rate (tokens/sec = `6,000/min`, `DX P0-3`).
pub const API_DIAL_TOKEN_BUCKET_REFILL_PER_SEC: u64 = 100;

/// Default dial timeout for direct-only requests (`5 s`).
pub const API_DIAL_DEFAULT_DIRECT_TIMEOUT_MS: u64 = 5_000;

/// Default dial timeout for explicitly relay-permitted requests (`10 s`).
pub const API_DIAL_DEFAULT_RELAY_TIMEOUT_MS: u64 = 10_000;

/// Minimum clamped `timeout_ms` accepted on `dial.sock` (`500 ms`).
pub const API_DIAL_MIN_TIMEOUT_MS: u64 = 500;

/// Maximum clamped `timeout_ms` accepted on `dial.sock` (`15 s`).
pub const API_DIAL_MAX_TIMEOUT_MS: u64 = 15_000;

/// Fixed uniform error string returned for remote `StreamBindAck::Denied` (anti-oracle).
pub const API_DIAL_UNIFORM_DENIED_MESSAGE: &str = "remote peer denied stream bind";

/// Error message returned when a client pipelines payload bytes before receiving the JSON ack.
pub const API_DIAL_PRE_ACK_PIPELINING_MESSAGE: &str =
    "wait for dial response before sending stream bytes";

const API_DIAL_STREAM_ABORT_CODE: u32 = 1;
const TOKEN_SCALE_MICROS: u128 = 1_000_000;

/// Returns `<state_dir>/api/dial.sock`.
pub fn default_api_dial_socket_path(state_dir: &Path) -> PathBuf {
    default_api_socket_dir(state_dir).join(API_DIAL_SOCKET_FILE_NAME)
}

/// Resolves the `dial.sock` path as a sibling of a custom `api_socket_path` when set,
/// or `<state_dir>/api/dial.sock` by default.
pub fn resolve_api_dial_socket_path(state_dir: &Path, api_socket_path: Option<&Path>) -> PathBuf {
    match api_socket_path {
        Some(custom_api) => match custom_api.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => {
                parent.join(API_DIAL_SOCKET_FILE_NAME)
            }
            _ => default_api_dial_socket_path(state_dir),
        },
        None => default_api_dial_socket_path(state_dir),
    }
}

/// Unlinks `path` ONLY when it is a real Unix socket owned by the current effective UID inside
/// a real, owner-owned non-symlink parent directory (never following symlinks or deleting
/// regular files / foreign sockets).
#[cfg(unix)]
pub fn unlink_owned_socket(path: &Path) {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};

    let Ok(expected_uid) = current_effective_uid() else {
        return;
    };
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        let Ok(pmeta) = std::fs::symlink_metadata(parent) else {
            return;
        };
        if pmeta.file_type().is_symlink()
            || !pmeta.file_type().is_dir()
            || pmeta.uid() != expected_uid
        {
            return;
        }
    }
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return;
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
        return;
    }
    if meta.uid() != expected_uid {
        return;
    }
    let _ = std::fs::remove_file(path);
}

/// Configurable concurrency, timeout, and rate-limit bounds for `<state_dir>/api/dial.sock`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApiDialServerLimits {
    pub max_handshakes: usize,
    pub handshake_timeout: Duration,
    pub max_global_streams: usize,
    pub max_per_peer_streams: usize,
    pub token_bucket_burst: u64,
    pub token_bucket_refill_per_sec: u64,
}

impl Default for ApiDialServerLimits {
    fn default() -> Self {
        Self {
            max_handshakes: MAX_API_DIAL_HANDSHAKES,
            handshake_timeout: API_DIAL_HANDSHAKE_TIMEOUT,
            max_global_streams: MAX_API_DIAL_GLOBAL_STREAMS,
            max_per_peer_streams: MAX_API_DIAL_PER_PEER_STREAMS,
            token_bucket_burst: API_DIAL_TOKEN_BUCKET_BURST,
            token_bucket_refill_per_sec: API_DIAL_TOKEN_BUCKET_REFILL_PER_SEC,
        }
    }
}

/// Canonical error codes returned on `<state_dir>/api/dial.sock`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApiDialErrorCode {
    BadRequest,
    Forbidden,
    NotFound,
    Conflict,
    RateLimited,
    DirectRequired,
    Denied,
    Timeout,
    Unavailable,
}

impl ApiDialErrorCode {
    /// Returns the canonical wire `"code"` string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BadRequest => "bad_request",
            Self::Forbidden => "forbidden",
            Self::NotFound => "not_found",
            Self::Conflict => "conflict",
            Self::RateLimited => "rate_limited",
            Self::DirectRequired => "direct_required",
            Self::Denied => "denied",
            Self::Timeout => "timeout",
            Self::Unavailable => "unavailable",
        }
    }
}

/// Structured error returned on `<state_dir>/api/dial.sock`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiDialError {
    pub code: ApiDialErrorCode,
    pub message: String,
    pub retry_after_ms: Option<u64>,
}

impl ApiDialError {
    pub fn new(code: ApiDialErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            retry_after_ms: None,
        }
    }

    pub fn with_retry_after_ms(
        code: ApiDialErrorCode,
        message: impl Into<String>,
        retry_after_ms: u64,
    ) -> Self {
        Self {
            code,
            message: message.into(),
            retry_after_ms: Some(retry_after_ms.max(1)),
        }
    }

    pub fn bad_request(message: impl Into<String>) -> Self {
        Self::new(ApiDialErrorCode::BadRequest, message)
    }

    pub fn forbidden(message: impl Into<String>) -> Self {
        Self::new(ApiDialErrorCode::Forbidden, message)
    }

    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(ApiDialErrorCode::NotFound, message)
    }

    pub fn conflict(message: impl Into<String>) -> Self {
        Self::new(ApiDialErrorCode::Conflict, message)
    }

    pub fn rate_limited(message: impl Into<String>, retry_after_ms: u64) -> Self {
        Self::with_retry_after_ms(ApiDialErrorCode::RateLimited, message, retry_after_ms)
    }

    pub fn direct_required(message: impl Into<String>) -> Self {
        Self::new(ApiDialErrorCode::DirectRequired, message)
    }

    pub fn denied(message: impl Into<String>) -> Self {
        Self::new(ApiDialErrorCode::Denied, message)
    }

    pub fn remote_denied() -> Self {
        Self::new(ApiDialErrorCode::Denied, API_DIAL_UNIFORM_DENIED_MESSAGE)
    }

    pub fn timeout(message: impl Into<String>) -> Self {
        Self::new(ApiDialErrorCode::Timeout, message)
    }

    pub fn unavailable(message: impl Into<String>) -> Self {
        Self::new(ApiDialErrorCode::Unavailable, message)
    }
}

/// Wire JSON request sent as a single `\n`-terminated UTF-8 line over `dial.sock`.
///
/// Exactly one of `service` or `ephemeral_token` MUST be provided (`ephemeral_token` requires
/// `allow_ephemeral_streams = true` in `developer_api.json`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApiDialRequest {
    pub pen: String,
    pub peer_id: String,
    #[serde(default)]
    pub service: Option<String>,
    #[serde(default)]
    pub ephemeral_token: Option<String>,
    #[serde(default)]
    pub allow_relay: bool,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
}

#[cfg(unix)]
#[derive(Debug, Serialize)]
struct ApiDialSuccessResponse {
    ok: bool,
    pen: String,
    group_id: String,
    peer_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    service: Option<String>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    ephemeral: bool,
    relayed: bool,
}

#[derive(Debug, Serialize)]
struct ApiDialErrorResponse {
    ok: bool,
    code: &'static str,
    error: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    retry_after_ms: Option<u64>,
}

pub(crate) fn is_lower_hex_64(raw: &str) -> bool {
    raw.len() == 64 && raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Validates and normalizes an [`ApiDialRequest`] against `config`.
pub fn validate_api_dial_request(
    req: ApiDialRequest,
    config: &DeveloperApiConfig,
) -> Result<ApiDialParams, ApiDialError> {
    if !is_lower_hex_64(&req.pen) && validate_pen_slug(&req.pen).is_err() {
        return Err(ApiDialError::bad_request(
            "invalid `pen`: expected a valid pen slug or 64-char lowercase hex group_id",
        ));
    }

    if !is_lower_hex_64(&req.peer_id) {
        return Err(ApiDialError::bad_request(
            "invalid `peer_id`: expected 64 lowercase hex chars",
        ));
    }
    let peer_id = Ed25519PublicKey::from_hex(&req.peer_id)
        .map_err(|_| ApiDialError::bad_request("invalid `peer_id`: invalid Ed25519 public key"))?;
    peer_id
        .validate()
        .map_err(|_| ApiDialError::bad_request("invalid `peer_id`: invalid Ed25519 public key"))?;

    if !config.is_dial_enabled() {
        return Err(ApiDialError::forbidden(
            "dial.sock is disabled in developer_api.json",
        ));
    }

    let target = match (req.service, req.ephemeral_token) {
        (Some(service), None) => {
            if validate_stream_service_slug(&service).is_err() {
                return Err(ApiDialError::bad_request(
                    "invalid `service`: expected 3..=32 lowercase ASCII [a-z0-9-] slug",
                ));
            }
            if !config.is_dial_service_allowed(&service) {
                return Err(ApiDialError::forbidden(
                    "service is not permitted by developer_api.json allowed_dial_services",
                ));
            }
            ApiDialTarget::Service(service)
        }
        (None, Some(raw_token)) => {
            if !config.is_ephemeral_streams_enabled() {
                return Err(ApiDialError::forbidden(
                    "ephemeral streams are disabled in developer_api.json (set allow_ephemeral_streams: true)",
                ));
            }
            if !is_lower_hex_64(&raw_token) {
                return Err(ApiDialError::bad_request(
                    "invalid `ephemeral_token`: expected 64 lowercase hex chars",
                ));
            }
            let token = EphemeralStreamToken::from_hex(&raw_token).map_err(|_| {
                ApiDialError::bad_request(
                    "invalid `ephemeral_token`: expected 64 lowercase hex chars",
                )
            })?;
            ApiDialTarget::Ephemeral(token)
        }
        (Some(_), Some(_)) => {
            return Err(ApiDialError::bad_request(
                "dial request must specify exactly one of `service` or `ephemeral_token`, not both",
            ));
        }
        (None, None) => {
            return Err(ApiDialError::bad_request(
                "dial request must specify either `service` or `ephemeral_token`",
            ));
        }
    };

    if req.allow_relay && !config.allow_dial_relay {
        return Err(ApiDialError::forbidden(
            "relayed dial is not permitted by developer_api.json allow_dial_relay",
        ));
    }

    let default_ms = if req.allow_relay {
        API_DIAL_DEFAULT_RELAY_TIMEOUT_MS
    } else {
        API_DIAL_DEFAULT_DIRECT_TIMEOUT_MS
    };
    let clamped_ms = req
        .timeout_ms
        .unwrap_or(default_ms)
        .clamp(API_DIAL_MIN_TIMEOUT_MS, API_DIAL_MAX_TIMEOUT_MS);

    Ok(ApiDialParams {
        pen: req.pen,
        peer_id,
        target,
        allow_relay: req.allow_relay,
        timeout: Duration::from_millis(clamped_ms),
    })
}

/// Exact integer micro-token bucket rate limiter returning `retry_after_ms >= 1` on rejection.
#[derive(Debug)]
pub struct TokenBucketRateLimiter {
    capacity_micros: u128,
    refill_per_sec: u64,
    state: StdMutex<(u128, Instant)>,
}

impl TokenBucketRateLimiter {
    pub fn new(burst: u64, refill_per_sec: u64) -> Self {
        Self::new_at(burst, refill_per_sec, Instant::now())
    }

    pub fn new_at(burst: u64, refill_per_sec: u64, now: Instant) -> Self {
        let cap = (burst.max(1) as u128).saturating_mul(TOKEN_SCALE_MICROS);
        Self {
            capacity_micros: cap,
            refill_per_sec: refill_per_sec.max(1),
            state: StdMutex::new((cap, now)),
        }
    }

    pub fn check_and_take(&self) -> Result<(), u64> {
        self.check_and_take_at(Instant::now())
    }

    pub fn check_and_take_at(&self, now: Instant) -> Result<(), u64> {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let (tokens, last) = &mut *guard;
        let elapsed_us = now.saturating_duration_since(*last).as_micros();
        if elapsed_us > 0 {
            let added = elapsed_us.saturating_mul(self.refill_per_sec as u128);
            *tokens = tokens.saturating_add(added).min(self.capacity_micros);
            *last = now;
        }
        if *tokens >= TOKEN_SCALE_MICROS {
            *tokens -= TOKEN_SCALE_MICROS;
            Ok(())
        } else {
            let deficit = TOKEN_SCALE_MICROS - *tokens;
            let wait_us = deficit.div_ceil(self.refill_per_sec as u128);
            let wait_ms = (wait_us.div_ceil(1_000) as u64).max(1);
            Err(wait_ms)
        }
    }
}

/// Per-peer active stream concurrency limiter keyed strictly by [`Ed25519PublicKey`]
/// (NEVER by `(peer_id, service, allow_relay)` so 2 dead peers cannot exhaust global permits).
#[derive(Debug)]
pub struct PerPeerSemaphoreMap {
    max_per_peer: usize,
    peers: Arc<StdMutex<HashMap<Ed25519PublicKey, Arc<Semaphore>>>>,
}

impl PerPeerSemaphoreMap {
    pub fn new(max_per_peer: usize) -> Self {
        Self {
            max_per_peer: max_per_peer.max(1),
            peers: Arc::new(StdMutex::new(HashMap::new())),
        }
    }

    pub fn try_acquire(&self, peer_id: Ed25519PublicKey) -> Option<PerPeerStreamPermit> {
        let sem = {
            let mut map = self.peers.lock().unwrap_or_else(|e| e.into_inner());
            Arc::clone(
                map.entry(peer_id)
                    .or_insert_with(|| Arc::new(Semaphore::new(self.max_per_peer))),
            )
        };
        let permit = sem.try_acquire_owned().ok()?;
        Some(PerPeerStreamPermit {
            peer_id,
            max_per_peer: self.max_per_peer,
            permit: Some(permit),
            peers: Arc::clone(&self.peers),
        })
    }

    #[cfg(test)]
    fn tracked_peers_len(&self) -> usize {
        self.peers.lock().unwrap_or_else(|e| e.into_inner()).len()
    }
}

/// RAII permit releasing the per-peer concurrency slot and pruning empty map entries.
pub struct PerPeerStreamPermit {
    peer_id: Ed25519PublicKey,
    max_per_peer: usize,
    permit: Option<OwnedSemaphorePermit>,
    peers: Arc<StdMutex<HashMap<Ed25519PublicKey, Arc<Semaphore>>>>,
}

impl fmt::Debug for PerPeerStreamPermit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PerPeerStreamPermit")
            .field("peer_id", &self.peer_id)
            .field("max_per_peer", &self.max_per_peer)
            .finish_non_exhaustive()
    }
}

impl Drop for PerPeerStreamPermit {
    fn drop(&mut self) {
        // Drop the semaphore permit FIRST so available_permits() reflects release immediately.
        drop(self.permit.take());
        let mut map = self.peers.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(sem) = map.get(&self.peer_id)
            && sem.available_permits() == self.max_per_peer
            && Arc::strong_count(sem) == 1
        {
            map.remove(&self.peer_id);
        }
    }
}

#[cfg(unix)]
#[derive(Debug)]
pub(crate) enum ReadLineError {
    Eof,
    UnexpectedEof,
    TooLarge,
    Timeout,
    Cancelled,
    Io(io::Error),
}

/// Reads strictly 1 `\n`-terminated line up to `max_bytes` using `fill_buf()`/`consume()`
/// (NEVER `AsyncBufReadExt::read_line()`, preserving any trailing bytes in `reader.buffer()`
/// so pre-ack pipelining is detected deterministically).
#[cfg(unix)]
pub(crate) async fn read_bounded_dial_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
    timeout: Duration,
    cancel: &CancellationToken,
) -> Result<Vec<u8>, ReadLineError> {
    let deadline = tokio::time::Instant::now() + timeout;
    let mut line = Vec::new();
    let mut total_bytes: usize = 0;

    loop {
        let avail = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Err(ReadLineError::Cancelled),
            res = tokio::time::timeout_at(deadline, reader.fill_buf()) => match res {
                Ok(Ok(buf)) => buf,
                Ok(Err(err)) => return Err(ReadLineError::Io(err)),
                Err(_) => return Err(ReadLineError::Timeout),
            },
        };
        if avail.is_empty() {
            return if total_bytes == 0 {
                Err(ReadLineError::Eof)
            } else {
                Err(ReadLineError::UnexpectedEof)
            };
        }

        if let Some(newline_pos) = avail.iter().position(|&b| b == b'\n') {
            let chunk_with_nl = newline_pos + 1;
            if total_bytes.saturating_add(chunk_with_nl) > max_bytes {
                reader.consume(chunk_with_nl);
                return Err(ReadLineError::TooLarge);
            }
            line.extend_from_slice(&avail[..newline_pos]);
            reader.consume(chunk_with_nl);
            if line.ends_with(b"\r") {
                line.pop();
            }
            return Ok(line);
        }

        let avail_len = avail.len();
        if total_bytes.saturating_add(avail_len) > max_bytes {
            reader.consume(avail_len);
            return Err(ReadLineError::TooLarge);
        }
        line.extend_from_slice(avail);
        total_bytes += avail_len;
        reader.consume(avail_len);
    }
}

/// Writes a single JSON error response line, flushes, half-closes write (`SHUT_WR`), and drains
/// bounded unread input briefly so `ECONNRESET` never discards the JSON error before the client
/// reads it (`DX P0-4`).
#[cfg(unix)]
pub(crate) async fn send_dial_error_and_drain<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    writer: &mut W,
    reader: &mut R,
    err: ApiDialError,
) {
    const MAX_ERROR_DRAIN_BYTES: usize = 8 * 1024;
    let payload = ApiDialErrorResponse {
        ok: false,
        code: err.code.as_str(),
        error: err.message,
        retry_after_ms: err.retry_after_ms,
    };
    if let Ok(mut wire) = serde_json::to_vec(&payload) {
        wire.push(b'\n');
        let _ = tokio::time::timeout(Duration::from_secs(1), async {
            let _ = writer.write_all(&wire).await;
            let _ = writer.flush().await;
        })
        .await;
    }
    let _ = writer.shutdown().await;
    let _ = tokio::time::timeout(Duration::from_millis(250), async {
        let mut drained: usize = 0;
        let mut buf = [0u8; 512];
        while drained < MAX_ERROR_DRAIN_BYTES {
            match reader.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => drained = drained.saturating_add(n),
            }
        }
    })
    .await;
}

/// Shared state for `<state_dir>/api/dial.sock` handlers (`#5608`: zero keychain or `DaemonInner`
/// handles).
#[cfg(unix)]
pub struct ApiDialServerState {
    pub(crate) config: DeveloperApiConfig,
    pub(crate) dialer: Arc<dyn ApiStreamDialer>,
    pub(crate) handshake_sem: Arc<Semaphore>,
    pub(crate) handshake_timeout: Duration,
    pub(crate) global_stream_sem: Arc<Semaphore>,
    pub(crate) per_peer_streams: Arc<PerPeerSemaphoreMap>,
    pub(crate) rate_limiter: Arc<TokenBucketRateLimiter>,
    pub(crate) cancel: CancellationToken,
}

#[cfg(unix)]
impl ApiDialServerState {
    pub fn new(
        config: DeveloperApiConfig,
        dialer: Arc<dyn ApiStreamDialer>,
        limits: ApiDialServerLimits,
        cancel: CancellationToken,
    ) -> Self {
        Self {
            config,
            dialer,
            handshake_sem: Arc::new(Semaphore::new(limits.max_handshakes.max(1))),
            handshake_timeout: limits.handshake_timeout,
            global_stream_sem: Arc::new(Semaphore::new(limits.max_global_streams.max(1))),
            per_peer_streams: Arc::new(PerPeerSemaphoreMap::new(limits.max_per_peer_streams)),
            rate_limiter: Arc::new(TokenBucketRateLimiter::new(
                limits.token_bucket_burst,
                limits.token_bucket_refill_per_sec,
            )),
            cancel,
        }
    }
}

#[cfg(unix)]
impl fmt::Debug for ApiDialServerState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApiDialServerState")
            .field("dial_enabled", &self.config.is_dial_enabled())
            .field(
                "allowed_dial_services_count",
                &self.config.allowed_dial_services.len(),
            )
            .field("allow_dial_relay", &self.config.allow_dial_relay)
            .finish_non_exhaustive()
    }
}

/// Pre-bound `0600` Unix listener for `<state_dir>/api/dial.sock` inside a verified `0700`
/// owner-only directory, atomically renamed into place for Linux `:ro` container bind-mounts.
#[cfg(unix)]
#[derive(Debug)]
pub struct BoundApiDialSocket {
    socket_path: PathBuf,
    listener: Option<tokio::net::UnixListener>,
    expected_uid: u32,
}

#[cfg(unix)]
impl BoundApiDialSocket {
    pub fn bind(socket_path: PathBuf) -> Result<Self, UnixSocketError> {
        let (listener, expected_uid) = bind_hardened_unix_listener(&socket_path)?;
        Ok(Self {
            socket_path,
            listener: Some(listener),
            expected_uid,
        })
    }
}

#[cfg(unix)]
impl Drop for BoundApiDialSocket {
    fn drop(&mut self) {
        if self.listener.is_some() {
            unlink_owned_socket(&self.socket_path);
        }
    }
}

/// Opt-in local `<state_dir>/api/dial.sock` programmatic stream dial server.
#[cfg(unix)]
pub struct UnixApiDialServer {
    socket_path: PathBuf,
    cancel: CancellationToken,
    accept_task: Option<JoinHandle<()>>,
}

#[cfg(unix)]
impl fmt::Debug for UnixApiDialServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnixApiDialServer")
            .field("socket_path", &self.socket_path)
            .finish()
    }
}

#[cfg(unix)]
async fn handle_api_dial_connection(
    stream: tokio::net::UnixStream,
    state: Arc<ApiDialServerState>,
    handshake_permit: OwnedSemaphorePermit,
    conn_cancel: CancellationToken,
) {
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::with_capacity(MAX_API_DIAL_REQUEST_BYTES + 64, read_half);

    let raw_line = match read_bounded_dial_line(
        &mut reader,
        MAX_API_DIAL_REQUEST_BYTES,
        state.handshake_timeout,
        &conn_cancel,
    )
    .await
    {
        Ok(line) => line,
        Err(ReadLineError::Eof | ReadLineError::Cancelled) => return,
        Err(ReadLineError::UnexpectedEof) => {
            send_dial_error_and_drain(
                &mut write_half,
                &mut reader,
                ApiDialError::bad_request("incomplete dial request line (missing trailing newline)"),
            )
            .await;
            return;
        }
        Err(ReadLineError::TooLarge) => {
            send_dial_error_and_drain(
                &mut write_half,
                &mut reader,
                ApiDialError::bad_request(format!(
                    "dial request exceeds maximum {MAX_API_DIAL_REQUEST_BYTES} bytes"
                )),
            )
            .await;
            return;
        }
        Err(ReadLineError::Timeout) => {
            send_dial_error_and_drain(
                &mut write_half,
                &mut reader,
                ApiDialError::timeout("timed out reading dial request"),
            )
            .await;
            return;
        }
        Err(ReadLineError::Io(err)) => {
            debug!(%err, "dial.sock I/O error reading request");
            return;
        }
    };

    // Strictly forbid pre-ack pipelining (`DX P0-4`, `Sec P2-2`): client MUST wait for the
    // 1-line JSON response before transmitting any stream payload bytes.
    let mut probe = [0u8; 1];
    let has_pipelined_bytes = !reader.buffer().is_empty()
        || matches!(reader.get_ref().try_read(&mut probe), Ok(n) if n > 0);
    if has_pipelined_bytes {
        send_dial_error_and_drain(
            &mut write_half,
            &mut reader,
            ApiDialError::bad_request(API_DIAL_PRE_ACK_PIPELINING_MESSAGE),
        )
        .await;
        return;
    }

    let line_str = match std::str::from_utf8(&raw_line) {
        Ok(s) => s,
        Err(_) => {
            send_dial_error_and_drain(
                &mut write_half,
                &mut reader,
                ApiDialError::bad_request("dial request must be valid UTF-8 JSON"),
            )
            .await;
            return;
        }
    };
    let parsed_req: ApiDialRequest = match serde_json::from_str(line_str) {
        Ok(req) => req,
        Err(err) => {
            send_dial_error_and_drain(
                &mut write_half,
                &mut reader,
                ApiDialError::bad_request(format!("invalid dial request JSON: {err}")),
            )
            .await;
            return;
        }
    };

    let params = match validate_api_dial_request(parsed_req, &state.config) {
        Ok(p) => p,
        Err(err) => {
            send_dial_error_and_drain(&mut write_half, &mut reader, err).await;
            return;
        }
    };

    if let Err(retry_after_ms) = state.rate_limiter.check_and_take() {
        send_dial_error_and_drain(
            &mut write_half,
            &mut reader,
            ApiDialError::rate_limited("dial rate limit exceeded", retry_after_ms),
        )
        .await;
        return;
    }

    // Swap handshake permit for `(global_permit, per_peer_permit)` keyed strictly by `peer_id`.
    let Ok(global_permit) = Arc::clone(&state.global_stream_sem).try_acquire_owned() else {
        send_dial_error_and_drain(
            &mut write_half,
            &mut reader,
            ApiDialError::rate_limited("maximum concurrent dial streams reached", 100),
        )
        .await;
        return;
    };
    let Some(per_peer_permit) = state.per_peer_streams.try_acquire(params.peer_id) else {
        drop(global_permit);
        send_dial_error_and_drain(
            &mut write_half,
            &mut reader,
            ApiDialError::rate_limited("maximum concurrent dial streams for peer reached", 100),
        )
        .await;
        return;
    };
    drop(handshake_permit);

    let _global_permit = global_permit;
    let _per_peer_permit = per_peer_permit;

    let opened = match state.dialer.dial_stream(params, conn_cancel.clone()).await {
        Ok(o) => o,
        Err(err) => {
            send_dial_error_and_drain(&mut write_half, &mut reader, err).await;
            return;
        }
    };

    if conn_cancel.is_cancelled()
        || opened.cancel.is_cancelled()
        || opened.direct_loss_cancel.is_cancelled()
    {
        let mut send = opened.send;
        let mut recv = opened.recv;
        let _ = send.reset(VarInt::from_u32(API_DIAL_STREAM_ABORT_CODE));
        let _ = recv.stop(VarInt::from_u32(API_DIAL_STREAM_ABORT_CODE));
        let err = if opened.direct_loss_cancel.is_cancelled() {
            ApiDialError::direct_required("direct P2P path lost")
        } else if opened.cancel.is_cancelled() {
            ApiDialError::denied("peer is not an active host in this pen")
        } else {
            ApiDialError::unavailable("daemon is shutting down")
        };
        send_dial_error_and_drain(&mut write_half, &mut reader, err).await;
        return;
    }

    let is_ephemeral = opened.service.is_none();
    let ok_resp = ApiDialSuccessResponse {
        ok: true,
        pen: opened.pen_slug,
        group_id: opened.group_id.to_hex(),
        peer_id: opened.peer_id.to_hex(),
        service: opened.service,
        ephemeral: is_ephemeral,
        relayed: opened.relayed,
    };
    let mut wire = match serde_json::to_vec(&ok_resp) {
        Ok(b) => b,
        Err(_) => {
            let mut send = opened.send;
            let mut recv = opened.recv;
            let _ = send.reset(VarInt::from_u32(API_DIAL_STREAM_ABORT_CODE));
            let _ = recv.stop(VarInt::from_u32(API_DIAL_STREAM_ABORT_CODE));
            return;
        }
    };
    wire.push(b'\n');

    let write_ok = tokio::select! {
        biased;
        _ = conn_cancel.cancelled() => false,
        _ = opened.cancel.cancelled() => false,
        _ = opened.direct_loss_cancel.cancelled() => false,
        res = tokio::time::timeout(Duration::from_secs(2), async {
            write_half.write_all(&wire).await?;
            write_half.flush().await
        }) => matches!(res, Ok(Ok(()))),
    };
    if !write_ok {
        let mut send = opened.send;
        let mut recv = opened.recv;
        let _ = send.reset(VarInt::from_u32(API_DIAL_STREAM_ABORT_CODE));
        let _ = recv.stop(VarInt::from_u32(API_DIAL_STREAM_ABORT_CODE));
        return;
    }

    // Enter raw full-duplex `64 KiB` splice (`STOP_SENDING`-safe), ensuring any cancellation
    // signal flows into `splice_quic_and_stream` so `send.reset` / `recv.stop` run cleanly.
    let splice_cancel = CancellationToken::new();
    let splice_done = CancellationToken::new();
    let peer_cancel = opened.cancel;
    let direct_loss_cancel = opened.direct_loss_cancel;
    let ephemeral_conn = opened.ephemeral_conn;
    let _stream_guard = opened._guard;

    let cancel_bridge = async {
        tokio::select! {
            biased;
            _ = splice_done.cancelled() => {}
            _ = conn_cancel.cancelled() => splice_cancel.cancel(),
            _ = peer_cancel.cancelled() => splice_cancel.cancel(),
            _ = direct_loss_cancel.cancelled() => splice_cancel.cancel(),
        }
    };
    let run_splice = async {
        let completed_cleanly = splice_quic_and_stream(
            opened.send,
            opened.recv,
            reader.into_inner(),
            write_half,
            Vec::new(),
            splice_cancel.clone(),
        )
        .await;
        if let Some(ref conn) = ephemeral_conn {
            graceful_ephemeral_drain_and_close(conn, completed_cleanly, &splice_cancel).await;
        }
        splice_done.cancel();
    };
    tokio::join!(run_splice, cancel_bridge);
}

#[cfg(unix)]
impl UnixApiDialServer {
    pub fn start(mut bound: BoundApiDialSocket, state: Arc<ApiDialServerState>) -> Self {
        let socket_path = bound.socket_path.clone();
        let listener = bound
            .listener
            .take()
            .expect("BoundApiDialSocket listener taken once");
        let expected_uid = bound.expected_uid;
        let cancel = state.cancel.child_token();
        let server_cancel = cancel.clone();

        let accept_task = tokio::spawn(async move {
            let mut active_tasks: JoinSet<()> = JoinSet::new();

            loop {
                tokio::select! {
                    biased;
                    _ = server_cancel.cancelled() => break,
                    Some(_) = active_tasks.join_next(), if !active_tasks.is_empty() => {}
                    accepted = listener.accept() => {
                        let (stream, _addr) = match accepted {
                            Ok(pair) => pair,
                            Err(err) => {
                                debug!(%err, "dial.sock accept error");
                                continue;
                            }
                        };

                        let peer_check = stream
                            .peer_cred()
                            .map_err(|err| format!("peer_cred error: {err}"))
                            .and_then(|cred| {
                                verify_api_peer_uid(cred.uid(), expected_uid, cred.pid())
                            });
                        if let Err(reason) = peer_check {
                            debug!(%reason, "rejected dial.sock peer");
                            drop(stream);
                            continue;
                        }

                        let Ok(handshake_permit) = Arc::clone(&state.handshake_sem).try_acquire_owned() else {
                            debug!(
                                max_handshakes = MAX_API_DIAL_HANDSHAKES,
                                "rejecting dial.sock connection: max concurrent handshakes reached"
                            );
                            drop(stream);
                            continue;
                        };

                        let conn_state = Arc::clone(&state);
                        let conn_cancel = server_cancel.clone();
                        active_tasks.spawn(async move {
                            handle_api_dial_connection(
                                stream,
                                conn_state,
                                handshake_permit,
                                conn_cancel,
                            )
                            .await;
                        });
                    }
                }
            }

            let drain = async { while active_tasks.join_next().await.is_some() {} };
            if tokio::time::timeout(Duration::from_secs(3), drain)
                .await
                .is_err()
            {
                active_tasks.shutdown().await;
            }
        });

        Self {
            socket_path,
            cancel,
            accept_task: Some(accept_task),
        }
    }

    pub async fn shutdown(mut self) {
        self.cancel.cancel();
        if let Some(task) = self.accept_task.take() {
            let _ = task.await;
        }
        unlink_owned_socket(&self.socket_path);
    }
}

#[cfg(unix)]
impl Drop for UnixApiDialServer {
    fn drop(&mut self) {
        self.cancel.cancel();
        unlink_owned_socket(&self.socket_path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hogman_dag::Ed25519SecretKey;

    #[test]
    fn token_bucket_enforces_burst_refill_and_retry_after_ms() {
        let start = Instant::now();
        let limiter = TokenBucketRateLimiter::new_at(
            API_DIAL_TOKEN_BUCKET_BURST,
            API_DIAL_TOKEN_BUCKET_REFILL_PER_SEC,
            start,
        );
        for i in 0..API_DIAL_TOKEN_BUCKET_BURST {
            assert!(
                limiter.check_and_take_at(start).is_ok(),
                "burst call {i} must succeed"
            );
        }
        let retry_ms = limiter
            .check_and_take_at(start)
            .expect_err("129th instantaneous call must be rate limited");
        assert_eq!(retry_ms, 10, "100/sec refill requires 10 ms for 1 token");

        // After 5 ms, still < 1 token, retry_after_ms == 5.
        let retry_half = limiter
            .check_and_take_at(start + Duration::from_millis(5))
            .expect_err("5 ms should not have refilled 1 full token");
        assert_eq!(retry_half, 5);

        // After 10 ms total, exactly 1 token refilled.
        assert!(
            limiter
                .check_and_take_at(start + Duration::from_millis(10))
                .is_ok()
        );
        assert!(
            limiter
                .check_and_take_at(start + Duration::from_millis(10))
                .is_err()
        );
    }

    #[test]
    fn per_peer_semaphore_enforces_cap_and_prunes_when_released() {
        let map = PerPeerSemaphoreMap::new(2);
        let p1 = Ed25519SecretKey::generate().unwrap().public_key();
        let p2 = Ed25519SecretKey::generate().unwrap().public_key();

        let a = map.try_acquire(p1).expect("p1 #1");
        let b = map.try_acquire(p1).expect("p1 #2");
        assert!(map.try_acquire(p1).is_none(), "p1 #3 must be rejected");
        let c = map.try_acquire(p2).expect("p2 #1 independent of p1");
        assert_eq!(map.tracked_peers_len(), 2);

        drop(a);
        assert_eq!(map.tracked_peers_len(), 2);
        drop(b);
        assert_eq!(map.tracked_peers_len(), 1, "idle p1 entry must be pruned");
        drop(c);
        assert_eq!(map.tracked_peers_len(), 0, "idle p2 entry must be pruned");
    }

    #[test]
    fn validate_request_enforces_allowlists_relay_gate_and_timeout_clamping() {
        let peer = Ed25519SecretKey::generate().unwrap().public_key();
        let cfg = DeveloperApiConfig {
            enabled: true,
            allowed_pens: vec!["lab".to_owned()],
            allowed_dial_services: vec!["ollama".to_owned()],
            allow_dial_relay: false,
            allow_ephemeral_streams: false,
        };

        // Direct request with small timeout_ms clamps up to 500 ms.
        let ok_low = validate_api_dial_request(
            ApiDialRequest {
                pen: "lab".to_owned(),
                peer_id: peer.to_hex(),
                service: Some("ollama".to_owned()),
                ephemeral_token: None,
                allow_relay: false,
                timeout_ms: Some(10),
            },
            &cfg,
        )
        .unwrap();
        assert_eq!(ok_low.timeout, Duration::from_millis(API_DIAL_MIN_TIMEOUT_MS));

        // Direct request with huge timeout_ms clamps down to 15_000 ms.
        let ok_high = validate_api_dial_request(
            ApiDialRequest {
                pen: "lab".to_owned(),
                peer_id: peer.to_hex(),
                service: Some("ollama".to_owned()),
                ephemeral_token: None,
                allow_relay: false,
                timeout_ms: Some(999_999),
            },
            &cfg,
        )
        .unwrap();
        assert_eq!(
            ok_high.timeout,
            Duration::from_millis(API_DIAL_MAX_TIMEOUT_MS)
        );

        // Default direct timeout is 5_000 ms.
        let ok_def = validate_api_dial_request(
            ApiDialRequest {
                pen: "lab".to_owned(),
                peer_id: peer.to_hex(),
                service: Some("ollama".to_owned()),
                ephemeral_token: None,
                allow_relay: false,
                timeout_ms: None,
            },
            &cfg,
        )
        .unwrap();
        assert_eq!(
            ok_def.timeout,
            Duration::from_millis(API_DIAL_DEFAULT_DIRECT_TIMEOUT_MS)
        );

        // Unlisted service -> forbidden.
        let err_svc = validate_api_dial_request(
            ApiDialRequest {
                pen: "lab".to_owned(),
                peer_id: peer.to_hex(),
                service: Some("whisper".to_owned()),
                ephemeral_token: None,
                allow_relay: false,
                timeout_ms: None,
            },
            &cfg,
        )
        .unwrap_err();
        assert_eq!(err_svc.code, ApiDialErrorCode::Forbidden);

        // Ephemeral token rejected fail-closed when allow_ephemeral_streams == false.
        let tok_hex = "ab".repeat(32);
        let err_eph_off = validate_api_dial_request(
            ApiDialRequest {
                pen: "lab".to_owned(),
                peer_id: peer.to_hex(),
                service: None,
                ephemeral_token: Some(tok_hex.clone()),
                allow_relay: false,
                timeout_ms: None,
            },
            &cfg,
        )
        .unwrap_err();
        assert_eq!(err_eph_off.code, ApiDialErrorCode::Forbidden);

        // Ephemeral token accepted when allow_ephemeral_streams == true, while service XOR token enforced.
        let mut eph_cfg = cfg.clone();
        eph_cfg.allow_ephemeral_streams = true;
        let ok_eph = validate_api_dial_request(
            ApiDialRequest {
                pen: "lab".to_owned(),
                peer_id: peer.to_hex(),
                service: None,
                ephemeral_token: Some(tok_hex.clone()),
                allow_relay: false,
                timeout_ms: None,
            },
            &eph_cfg,
        )
        .unwrap();
        assert!(matches!(ok_eph.target, ApiDialTarget::Ephemeral(_)));

        let err_both = validate_api_dial_request(
            ApiDialRequest {
                pen: "lab".to_owned(),
                peer_id: peer.to_hex(),
                service: Some("ollama".to_owned()),
                ephemeral_token: Some(tok_hex),
                allow_relay: false,
                timeout_ms: None,
            },
            &eph_cfg,
        )
        .unwrap_err();
        assert_eq!(err_both.code, ApiDialErrorCode::BadRequest);

        let err_neither = validate_api_dial_request(
            ApiDialRequest {
                pen: "lab".to_owned(),
                peer_id: peer.to_hex(),
                service: None,
                ephemeral_token: None,
                allow_relay: false,
                timeout_ms: None,
            },
            &eph_cfg,
        )
        .unwrap_err();
        assert_eq!(err_neither.code, ApiDialErrorCode::BadRequest);

        // allow_relay: true with allow_dial_relay: false -> forbidden.
        let err_relay = validate_api_dial_request(
            ApiDialRequest {
                pen: "lab".to_owned(),
                peer_id: peer.to_hex(),
                service: Some("ollama".to_owned()),
                ephemeral_token: None,
                allow_relay: true,
                timeout_ms: None,
            },
            &cfg,
        )
        .unwrap_err();
        assert_eq!(err_relay.code, ApiDialErrorCode::Forbidden);

        // With allow_dial_relay: true, default relay timeout is 10_000 ms.
        let mut relay_cfg = cfg.clone();
        relay_cfg.allow_dial_relay = true;
        let ok_relay = validate_api_dial_request(
            ApiDialRequest {
                pen: "lab".to_owned(),
                peer_id: peer.to_hex(),
                service: Some("ollama".to_owned()),
                ephemeral_token: None,
                allow_relay: true,
                timeout_ms: None,
            },
            &relay_cfg,
        )
        .unwrap();
        assert_eq!(
            ok_relay.timeout,
            Duration::from_millis(API_DIAL_DEFAULT_RELAY_TIMEOUT_MS)
        );

        // Unknown JSON field fails deserialization via deny_unknown_fields.
        let bad_json = serde_json::from_str::<ApiDialRequest>(&format!(
            r#"{{"pen":"lab","peer_id":"{}","service":"ollama","extra":1}}"#,
            peer.to_hex()
        ));
        assert!(bad_json.is_err());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn dial_sock_rejects_pipelining_oversize_unknown_fields_and_rate_limits() {
        use std::os::unix::fs::PermissionsExt;
        use tokio::net::UnixStream;
        use crate::api_traits::ApiBoxFuture;

        struct RejectDialer;
        impl ApiStreamDialer for RejectDialer {
            fn dial_stream<'a>(
                &'a self,
                _params: ApiDialParams,
                _server_cancel: CancellationToken,
            ) -> ApiBoxFuture<'a, Result<OpenedApiStream, ApiDialError>> {
                Box::pin(async { Err(ApiDialError::remote_denied()) })
            }
        }

        let mut rnd = [0u8; 6];
        aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd)
            .unwrap();
        let dir = std::env::temp_dir().join(format!("hm-dial-unit-{}", hex::encode(rnd)));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();

        let sock_path = default_api_dial_socket_path(&dir);
        let bound = BoundApiDialSocket::bind(sock_path.clone()).expect("bind dial.sock");
        let peer = Ed25519SecretKey::generate().unwrap().public_key();
        let state = Arc::new(ApiDialServerState::new(
            DeveloperApiConfig {
                enabled: true,
                allowed_pens: vec!["lab".to_owned()],
                allowed_dial_services: vec!["ollama".to_owned()],
                allow_dial_relay: false,
                allow_ephemeral_streams: false,
            },
            Arc::new(RejectDialer),
            ApiDialServerLimits {
                token_bucket_burst: 2,
                token_bucket_refill_per_sec: 1,
                ..ApiDialServerLimits::default()
            },
            CancellationToken::new(),
        ));
        let server = UnixApiDialServer::start(bound, state);

        let send_raw = |payload: Vec<u8>| {
            let sock = sock_path.clone();
            async move {
                let mut stream = UnixStream::connect(&sock).await.expect("connect dial.sock");
                stream.write_all(&payload).await.expect("write");
                stream.flush().await.expect("flush");
                let mut buf = Vec::new();
                stream.read_to_end(&mut buf).await.expect("read response");
                let text = String::from_utf8(buf).expect("utf8 response");
                let line = text.trim_end_matches('\n');
                serde_json::from_str::<serde_json::Value>(line)
                    .unwrap_or_else(|e| panic!("invalid JSON {line:?}: {e}"))
            }
        };

        // 1. Pre-ack pipelining rejected deterministically before touching dialer.
        let req_line = serde_json::json!({
            "pen": "lab",
            "peer_id": peer.to_hex(),
            "service": "ollama"
        })
        .to_string();
        let piped = format!("{req_line}\nGET / HTTP/1.1\r\n\r\n");
        let resp = send_raw(piped.into_bytes()).await;
        assert_eq!(resp["ok"], false);
        assert_eq!(resp["code"], "bad_request");
        assert_eq!(resp["error"], API_DIAL_PRE_ACK_PIPELINING_MESSAGE);

        // 2. Oversized request (> 4096 B) rejected with bad_request.
        let mut oversized = vec![b' '; MAX_API_DIAL_REQUEST_BYTES + 16];
        oversized.push(b'\n');
        let resp = send_raw(oversized).await;
        assert_eq!(resp["ok"], false);
        assert_eq!(resp["code"], "bad_request");

        // 3. Unknown JSON field rejected with bad_request.
        let resp = send_raw(
            format!(
                r#"{{"pen":"lab","peer_id":"{}","service":"ollama","bogus":true}}"#,
                peer.to_hex()
            )
            .into_bytes()
            .into_iter()
            .chain(std::iter::once(b'\n'))
            .collect(),
        )
        .await;
        assert_eq!(resp["ok"], false);
        assert_eq!(resp["code"], "bad_request");

        // 4. First 2 valid requests hit RejectDialer (uniform denied anti-oracle); 3rd hits rate limit.
        let valid_payload = format!("{req_line}\n").into_bytes();
        let r1 = send_raw(valid_payload.clone()).await;
        assert_eq!(r1["ok"], false);
        assert_eq!(r1["code"], "denied");
        assert_eq!(r1["error"], API_DIAL_UNIFORM_DENIED_MESSAGE);

        let r2 = send_raw(valid_payload.clone()).await;
        assert_eq!(r2["ok"], false);
        assert_eq!(r2["code"], "denied");

        let r3 = send_raw(valid_payload).await;
        assert_eq!(r3["ok"], false);
        assert_eq!(r3["code"], "rate_limited");
        assert!(
            r3["retry_after_ms"].as_u64().is_some_and(|ms| ms >= 1),
            "rate_limited MUST include retry_after_ms: {r3}"
        );

        server.shutdown().await;
        assert!(!sock_path.exists(), "dial.sock must be unlinked on shutdown");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
