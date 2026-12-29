//! Opt-in local `<state_dir>/api/api.sock` HTTP/1.1 + JSON/SSE daemon server (`§3.2`–`§3.4`,
//! `§5.1`, `§5.2`).
//!
//! Security & compile-time isolation invariants:
//! - **Compile-time `sk_owner` isolation (`#5608`):** `ApiServerState` holds ZERO
//!   keychain handles and this module imports ZERO keychain or Owner-authority types or ops.
//!   Outbound PO Box messaging is injected strictly through the narrow `ApiPoboxSender` trait.
//! - **Container `:ro` safe layout:** Placed inside its own `0700` directory (`<state_dir>/api/`)
//!   and atomically renamed onto `<state_dir>/api/api.sock` (`0600`) so read-only container
//!   bind-mounts (`-v "$HOME/.hogman/api:/run/hogman:ro"`) survive daemon restarts while hiding
//!   `keys/`, `config.json`, `ipc.sock`, and `pobox/`.
//! - **Cross-PID-namespace UID auth (`#5614`/`#5618`):** Every `accept()` verifies
//!   `verify_api_peer_uid(cred.uid(), expected_uid, cred.pid())`, explicitly permitting
//!   Linux cross-PID-namespace `pid == 0` when `uid` matches `expected_uid`.
//! - **One shared pen authorization extractor:** Every `{pen}` route and `/v1/events?pen=`
//!   validates `{pen}` strictly via `validate_pen_slug` or 64-hex `GroupId` (`409 Conflict`
//!   if multiple active pens share a slug), enforces `DeveloperApiConfig::is_pen_allowed`
//!   (fail-closed if `allowed_pens` is empty), and re-verifies `PenLifecycleStatus::Active` +
//!   live `AuthorityState` on every request.
//! - **Fail-closed `D-56` bounds:** Max `16` concurrent HTTP connections, `60 req/min` read/delete
//!   rate limit, dedicated `60 req/min` local `POST` rate limit enforced before `ApiPoboxSender`,
//!   `5 s` header and body timeouts, hard body caps (`0 B` GET/DELETE, `64 KiB` POST `/messages`,
//!   `32 KiB` POST `/shouts`) returning `413 Payload Too Large` on overshoot.

#![forbid(unsafe_code)]
#![cfg_attr(not(unix), allow(dead_code))]

use std::collections::{HashMap, VecDeque};
use std::convert::Infallible;
use std::fmt;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex as StdMutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
#[cfg(unix)]
use http::{Method, Request};
use http::{HeaderValue, Response, StatusCode, header};
use http_body_util::{BodyExt, Limited};
use hyper::body::{Body as HttpBody, Frame, Incoming};
#[cfg(unix)]
use hyper::server::conn::http1 as server_http1;
#[cfg(unix)]
use hyper::service::service_fn;
#[cfg(unix)]
use hyper_util::rt::{TokioIo, TokioTimer};
use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex, OwnedSemaphorePermit, Semaphore, mpsc};
#[cfg(unix)]
use tokio::task::{JoinHandle, JoinSet};
use tokio_util::sync::CancellationToken;
use tracing::debug;

use hogman_dag::names::validate_pen_slug;
use hogman_dag::pobox::{MAX_AGENT_RESULT_BYTES, MAX_TEXT_MESSAGE_BYTES};
use hogman_dag::{
    AuthorityState, Ed25519PublicKey, GroupId, LogOp, normalize_member_handle,
};

#[cfg(unix)]
use crate::native_host::{NativeHostError, bind_hardened_unix_listener};
use crate::ops::pobox::{
    RecipientTarget, parse_msg_id_hex, query_local_messages, query_local_shouts,
};
use crate::ops::{
    ShareCertStatus, default_cert_status_path, default_shares_file_path,
    format_short_device_fingerprint, load_cert_status_file_optional, resolve_effective_pen_shares,
    resolve_effective_stream_services, unix_now_secs,
};
use crate::state::{
    AgentResultEnvelope, ClientStore, PenClientRecord, PenLifecycleStatus, ValidatedAuthorityCache,
    delete_agent_result, list_agent_results_filtered, list_inbox_entries_in_dir,
    list_sealed_secrets_in_dir, validate_agent_result_app, validate_agent_result_content_type,
};

#[cfg(unix)]
use super::api_dial::unlink_owned_socket;
use super::api_pobox::{ApiPoboxSender, ApiProxyPortLookup};
use super::developer_api_config::{DeveloperApiConfig, PenAllowMatch};
use super::events::{DAEMON_EVENT_BUS_CAPACITY, DaemonEventBus, format_directory_etag};

/// Subdirectory inside `<state_dir>` isolating `api.sock` for `:ro` container bind-mounts.
pub const API_SOCKET_DIR_NAME: &str = "api";

/// Filename of the opt-in local HTTP/JSON daemon socket inside `<state_dir>/api/`.
pub const API_SOCKET_FILE_NAME: &str = "api.sock";

/// Hard upper bound on simultaneous HTTP connections served on `api.sock` (`§3.2`, `§3.4`).
pub const MAX_API_CONCURRENT_CONNS: usize = 16;

/// Hard upper bound on simultaneous `/v1/events` SSE/NDJSON streams (`§3.4`).
pub const MAX_API_EVENT_STREAMS: usize = 16;

/// Maximum read/delete requests per 60-second sliding window (`§3.4`).
pub const API_READ_RATE_LIMIT_PER_MIN: usize = 60;

/// Maximum local `POST` requests (`/messages` + `/shouts`) per 60-second sliding window (`#5652`),
/// enforced BEFORE invoking `ApiPoboxSender` so a runaway local bot hits a local `429` before
/// burning the registry's PO Box budget.
pub const API_POST_RATE_LIMIT_PER_MIN: usize = 60;

/// Configurable rate-limit and concurrency bounds for `<state_dir>/api/api.sock`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApiServerLimits {
    /// Maximum read/delete requests per `rate_limit_window`.
    pub read_rate_limit: usize,
    /// Maximum `POST` (`/messages` + `/shouts`) requests per `rate_limit_window`.
    pub post_rate_limit: usize,
    /// Sliding window duration for both read/delete and `POST` rate-limit buckets.
    pub rate_limit_window: Duration,
    /// Maximum simultaneous `/v1/events` SSE/NDJSON streams.
    pub max_event_streams: usize,
    /// Maximum simultaneous HTTP connections accepted on `api.sock`.
    pub max_concurrent_conns: usize,
}

impl Default for ApiServerLimits {
    fn default() -> Self {
        Self {
            read_rate_limit: API_READ_RATE_LIMIT_PER_MIN,
            post_rate_limit: API_POST_RATE_LIMIT_PER_MIN,
            rate_limit_window: Duration::from_secs(60),
            max_event_streams: MAX_API_EVENT_STREAMS,
            max_concurrent_conns: MAX_API_CONCURRENT_CONNS,
        }
    }
}

/// Maximum time allowed to read HTTP request headers (`§3.2`).
pub const API_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(5);

/// Maximum time allowed to read HTTP request bodies (`§3.2`).
pub const API_BODY_READ_TIMEOUT: Duration = Duration::from_secs(5);

/// Hard JSON request body cap for `POST /v1/pens/{pen}/messages` (`64 KiB`, `D-56`).
pub const MAX_API_POST_MESSAGE_BODY_BYTES: usize = 64 * 1024;

/// Hard JSON request body cap for `POST /v1/pens/{pen}/shouts` (`32 KiB`, `D-56`).
pub const MAX_API_POST_SHOUT_BODY_BYTES: usize = 32 * 1024;

/// Default page limit for `GET /messages` and `GET /shouts`.
pub const DEFAULT_API_LIST_LIMIT: usize = 100;

/// Maximum allowed `limit` query parameter on `GET /messages` and `GET /shouts`.
pub const MAX_API_LIST_LIMIT: usize = 500;

/// Returns `<state_dir>/api`.
pub fn default_api_socket_dir(state_dir: &Path) -> PathBuf {
    state_dir.join(API_SOCKET_DIR_NAME)
}

/// Returns `<state_dir>/api/api.sock`.
pub fn default_api_socket_path(state_dir: &Path) -> PathBuf {
    default_api_socket_dir(state_dir).join(API_SOCKET_FILE_NAME)
}

/// Verifies Unix `SO_PEERCRED` UID match on `api.sock` (`#5614`/`#5618`).
///
/// Explicitly permits Linux cross-PID-namespace `peer_pid == Some(0)` (and `None` on platforms
/// without PID reporting) whenever `peer_uid == expected_uid`.
pub fn verify_api_peer_uid(
    peer_uid: u32,
    expected_uid: u32,
    peer_pid: Option<i32>,
) -> Result<(), String> {
    if peer_uid != expected_uid {
        return Err(format!(
            "api.sock peer uid {peer_uid} does not match expected owner uid {expected_uid} (pid={peer_pid:?})"
        ));
    }
    // Linux cross-PID-namespace `SO_PEERCRED` sets pid=0 when UID matches; explicitly permitted.
    let _ = peer_pid;
    Ok(())
}

/// Sliding-window rate limiter enforcing `max_per_window` requests per `window`.
#[derive(Debug)]
pub(crate) struct ApiRateLimiter {
    max_per_window: usize,
    window: Duration,
    timestamps: StdMutex<VecDeque<Instant>>,
}

impl ApiRateLimiter {
    pub(crate) fn new(max_per_window: usize, window: Duration) -> Self {
        Self {
            max_per_window,
            window,
            timestamps: StdMutex::new(VecDeque::with_capacity(max_per_window)),
        }
    }

    pub(crate) fn check_and_record(&self) -> Result<(), u64> {
        self.check_and_record_at(Instant::now())
    }

    /// Checks and records one request at `now`.
    ///
    /// Returns `Ok(())` when allowed, or `Err(retry_after_secs)` (`>= 1`) indicating how many
    /// seconds until the oldest request in the sliding window expires.
    pub(crate) fn check_and_record_at(&self, now: Instant) -> Result<(), u64> {
        let mut q = self
            .timestamps
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        while let Some(&front) = q.front() {
            if now.duration_since(front) >= self.window {
                q.pop_front();
            } else {
                break;
            }
        }
        if q.len() >= self.max_per_window {
            let retry_after_secs = q
                .front()
                .map(|&oldest| {
                    let remaining = self.window.saturating_sub(now.duration_since(oldest));
                    let secs = remaining.as_secs();
                    if remaining.subsec_nanos() > 0 {
                        secs.saturating_add(1)
                    } else {
                        secs
                    }
                    .max(1)
                })
                .unwrap_or_else(|| self.window.as_secs().max(1));
            return Err(retry_after_secs);
        }
        q.push_back(now);
        Ok(())
    }
}

/// Shared state for `<state_dir>/api/api.sock` HTTP handlers.
///
/// Compile-time invariant (`#5608`): contains ZERO keychain handles (`KeychainStore`,
/// `LocalFileKeychain`, `KeychainSlot`) and ZERO references to `DaemonInner` or Owner ops.
pub(crate) struct ApiServerState {
    pub(crate) state_dir: PathBuf,
    pub(crate) store_lock: Arc<Mutex<()>>,
    pub(crate) authority_cache: Arc<ValidatedAuthorityCache>,
    pub(crate) config: DeveloperApiConfig,
    pub(crate) dial_socket_available: bool,
    pub(crate) event_bus: DaemonEventBus,
    pub(crate) pobox_sender: Arc<dyn ApiPoboxSender>,
    pub(crate) proxy_ports: Arc<dyn ApiProxyPortLookup>,
    pub(crate) rate_limiter: Arc<ApiRateLimiter>,
    pub(crate) post_rate_limiter: Arc<ApiRateLimiter>,
    pub(crate) event_stream_semaphore: Arc<Semaphore>,
    #[cfg(unix)]
    pub(crate) max_concurrent_conns: usize,
    pub(crate) cancel: CancellationToken,
}

impl ApiServerState {
    #[cfg(unix)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        state_dir: PathBuf,
        store_lock: Arc<Mutex<()>>,
        authority_cache: Arc<ValidatedAuthorityCache>,
        config: DeveloperApiConfig,
        dial_socket_available: bool,
        event_bus: DaemonEventBus,
        pobox_sender: Arc<dyn ApiPoboxSender>,
        proxy_ports: Arc<dyn ApiProxyPortLookup>,
        limits: ApiServerLimits,
        cancel: CancellationToken,
    ) -> Self {
        Self {
            state_dir,
            store_lock,
            authority_cache,
            config,
            dial_socket_available,
            event_bus,
            pobox_sender,
            proxy_ports,
            rate_limiter: Arc::new(ApiRateLimiter::new(
                limits.read_rate_limit,
                limits.rate_limit_window,
            )),
            post_rate_limiter: Arc::new(ApiRateLimiter::new(
                limits.post_rate_limit,
                limits.rate_limit_window,
            )),
            event_stream_semaphore: Arc::new(Semaphore::new(limits.max_event_streams)),
            max_concurrent_conns: limits.max_concurrent_conns,
            cancel,
        }
    }
}

impl fmt::Debug for ApiServerState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApiServerState")
            .field("state_dir", &self.state_dir)
            .field("enabled", &self.config.enabled)
            .field("allowed_pens_count", &self.config.allowed_pens.len())
            .finish_non_exhaustive()
    }
}

/// HTTP response body supporting both buffered JSON responses and bounded streaming SSE/NDJSON.
pub(crate) enum ApiBody {
    Full(Option<Bytes>),
    Stream {
        rx: mpsc::Receiver<Bytes>,
        _permit: OwnedSemaphorePermit,
    },
}

impl HttpBody for ApiBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match &mut *self {
            Self::Full(slot) => Poll::Ready(slot.take().map(|b| Ok(Frame::data(b)))),
            Self::Stream { rx, .. } => match rx.poll_recv(cx) {
                Poll::Ready(Some(bytes)) => Poll::Ready(Some(Ok(Frame::data(bytes)))),
                Poll::Ready(None) => Poll::Ready(None),
                Poll::Pending => Poll::Pending,
            },
        }
    }

    fn is_end_stream(&self) -> bool {
        match self {
            Self::Full(None) => true,
            Self::Full(Some(b)) => b.is_empty(),
            Self::Stream { .. } => false,
        }
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        match self {
            Self::Full(Some(b)) => hyper::body::SizeHint::with_exact(b.len() as u64),
            Self::Full(None) => hyper::body::SizeHint::with_exact(0),
            Self::Stream { .. } => hyper::body::SizeHint::default(),
        }
    }
}

fn json_response<T: Serialize>(status: StatusCode, payload: &T) -> Response<ApiBody> {
    let body = serde_json::to_vec(payload).unwrap_or_else(|_| b"{}".to_vec());
    let mut builder = Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, HeaderValue::from_static("application/json"))
        .header(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if matches!(
        status,
        StatusCode::PAYLOAD_TOO_LARGE | StatusCode::REQUEST_TIMEOUT
    ) {
        builder = builder.header(header::CONNECTION, HeaderValue::from_static("close"));
    }
    builder
        .body(ApiBody::Full(Some(Bytes::from(body))))
        .expect("valid JSON response")
}

fn error_response(status: StatusCode, message: impl Into<String>) -> Response<ApiBody> {
    #[derive(Serialize)]
    struct ErrBody {
        error: String,
    }
    json_response(
        status,
        &ErrBody {
            error: message.into(),
        },
    )
}

#[derive(Debug)]
struct ApiError {
    status: StatusCode,
    message: String,
    retry_after_secs: Option<u64>,
}

impl ApiError {
    fn new(status: StatusCode, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
            retry_after_secs: None,
        }
    }

    fn bad_request(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, msg)
    }

    fn forbidden(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, msg)
    }

    fn not_found(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, msg)
    }

    fn conflict(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, msg)
    }

    fn payload_too_large(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::PAYLOAD_TOO_LARGE, msg)
    }

    fn too_many_requests(msg: impl Into<String>, retry_after_secs: u64) -> Self {
        Self {
            status: StatusCode::TOO_MANY_REQUESTS,
            message: msg.into(),
            retry_after_secs: Some(retry_after_secs.max(1)),
        }
    }

    fn request_timeout(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::REQUEST_TIMEOUT, msg)
    }

    fn service_unavailable(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::SERVICE_UNAVAILABLE, msg)
    }

    fn internal(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, msg)
    }

    fn into_response(self) -> Response<ApiBody> {
        let mut resp = error_response(self.status, self.message);
        if let Some(secs) = self.retry_after_secs
            && let Ok(val) = HeaderValue::from_str(&secs.to_string())
        {
            resp.headers_mut().insert(header::RETRY_AFTER, val);
        }
        resp
    }
}

fn is_lower_hex_of_len(raw: &str, len: usize) -> bool {
    raw.len() == len && raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

async fn read_bounded_request_body(
    headers: &http::HeaderMap,
    body: Incoming,
    max_bytes: usize,
) -> Result<Bytes, ApiError> {
    if let Some(cl_val) = headers.get(header::CONTENT_LENGTH) {
        let cl_str = cl_val
            .to_str()
            .map_err(|_| ApiError::bad_request("invalid Content-Length header"))?;
        let cl_num = cl_str
            .trim()
            .parse::<usize>()
            .map_err(|_| ApiError::bad_request("invalid Content-Length header"))?;
        if cl_num > max_bytes {
            return Err(ApiError::payload_too_large(format!(
                "request body length {cl_num} exceeds maximum {max_bytes} bytes"
            )));
        }
    }

    let limited = Limited::new(body, max_bytes);
    let collected = tokio::time::timeout(API_BODY_READ_TIMEOUT, limited.collect())
        .await
        .map_err(|_| ApiError::request_timeout("timed out reading request body"))?;

    match collected {
        Ok(col) => Ok(col.to_bytes()),
        Err(err) => {
            if err.is::<http_body_util::LengthLimitError>() {
                Err(ApiError::payload_too_large(format!(
                    "request body exceeds maximum {max_bytes} bytes"
                )))
            } else {
                Err(ApiError::bad_request(format!(
                    "failed reading request body: {err}"
                )))
            }
        }
    }
}

async fn enforce_empty_body(headers: &http::HeaderMap, body: Incoming) -> Result<(), ApiError> {
    let bytes = read_bounded_request_body(headers, body, 0).await?;
    if !bytes.is_empty() {
        return Err(ApiError::payload_too_large(
            "request body must be empty (max 0 bytes) for this endpoint",
        ));
    }
    Ok(())
}

fn enforce_read_rate_limit(state: &ApiServerState) -> Result<(), ApiError> {
    if let Err(retry_after_secs) = state.rate_limiter.check_and_record() {
        return Err(ApiError::too_many_requests(
            "rate limit exceeded",
            retry_after_secs,
        ));
    }
    Ok(())
}

fn enforce_post_rate_limit(state: &ApiServerState) -> Result<(), ApiError> {
    if let Err(retry_after_secs) = state.post_rate_limiter.check_and_record() {
        return Err(ApiError::too_many_requests(
            "rate limit exceeded",
            retry_after_secs,
        ));
    }
    Ok(())
}

/// Verified active pen returned by the single shared authorization extractor.
struct AuthorizedPen {
    rec: PenClientRecord,
    authority: Arc<AuthorityState>,
}

fn is_authority_active_for_local_device(rec: &PenClientRecord, auth: &AuthorityState) -> bool {
    matches!(rec.status, PenLifecycleStatus::Active)
        && rec.head_seq > 0
        && !auth.is_frozen()
        && !auth.is_pending_delete()
        && !auth.revoked_pubkeys().contains(&rec.device_pubkey)
        && auth.active_devices().contains_key(&rec.device_pubkey)
}

/// Single shared pen authorization extractor enforced across ALL `{pen}` routes and
/// `/v1/events?pen=<p>` (`§3.2`, `§3.4`).
async fn authorize_active_pen(
    state: &ApiServerState,
    raw_pen: &str,
) -> Result<AuthorizedPen, ApiError> {
    if !state.config.enabled || state.config.allowed_pens.is_empty() {
        return Err(ApiError::forbidden(
            "developer API has no allowed_pens configured (fail-closed)",
        ));
    }

    let is_gid = is_lower_hex_of_len(raw_pen, 64);
    let parsed_gid = if is_gid {
        Some(
            GroupId::from_hex(raw_pen)
                .map_err(|_| ApiError::bad_request("invalid 64-hex group_id"))?,
        )
    } else {
        validate_pen_slug(raw_pen).map_err(|_| {
            ApiError::bad_request(
                "invalid pen selector: expected a valid pen slug or 64-char lowercase hex group_id",
            )
        })?;
        None
    };

    let state_dir = state.state_dir.clone();
    let cfg = state.config.clone();
    let raw_pen_owned = raw_pen.to_owned();
    let authority_cache = Arc::clone(&state.authority_cache);

    let _guard = state.store_lock.lock().await;
    tokio::task::spawn_blocking(move || -> Result<AuthorizedPen, ApiError> {
        let store = ClientStore::open_readonly(state_dir)
            .map_err(|err| ApiError::internal(format!("failed opening local state: {err}")))?;

        let all_pens = store.list_pens();
        let mut active_slug_counts: HashMap<&str, usize> = HashMap::new();
        for p in &all_pens {
            if matches!(p.status, PenLifecycleStatus::Active) {
                *active_slug_counts.entry(p.pen_slug.as_str()).or_insert(0) += 1;
            }
        }

        let rec = if let Some(gid) = parsed_gid {
            match store.get_pen(&gid) {
                Some(r) => match cfg.pen_allow_match(&r.group_id, &r.pen_slug) {
                    PenAllowMatch::Denied => {
                        return Err(ApiError::forbidden(
                            "pen is not permitted by developer_api.json allowed_pens",
                        ));
                    }
                    PenAllowMatch::SlugOnly
                        if active_slug_counts
                            .get(r.pen_slug.as_str())
                            .copied()
                            .unwrap_or(0)
                            > 1 =>
                    {
                        // Sec P1-2: fail closed when >1 active pen shares a slug-only allowlist
                        // entry, even when addressed by 64-hex group_id.
                        return Err(ApiError::conflict(format!(
                            "multiple active pens share slug '{}'; pin the 64-hex group_id in developer_api.json allowed_pens",
                            r.pen_slug
                        )));
                    }
                    PenAllowMatch::Explicit | PenAllowMatch::SlugOnly => r.clone(),
                },
                None => {
                    if !cfg.is_pen_allowed(&gid, "") {
                        return Err(ApiError::forbidden(
                            "pen is not permitted by developer_api.json allowed_pens",
                        ));
                    }
                    return Err(ApiError::not_found("pen not found"));
                }
            }
        } else {
            // NEVER use non-deterministic `find_by_slug`: collect ALL matching pens and
            // fail closed with `409 Conflict` if multiple active pens share a slug.
            let all_matching: Vec<&PenClientRecord> = all_pens
                .into_iter()
                .filter(|r| r.pen_slug == raw_pen_owned)
                .collect();
            let active_matching: Vec<&PenClientRecord> = all_matching
                .iter()
                .copied()
                .filter(|r| matches!(r.status, PenLifecycleStatus::Active))
                .collect();

            if active_matching.len() > 1 {
                let any_allowed = active_matching
                    .iter()
                    .any(|r| cfg.is_pen_allowed(&r.group_id, &r.pen_slug));
                if !any_allowed {
                    return Err(ApiError::forbidden(
                        "pen is not permitted by developer_api.json allowed_pens",
                    ));
                }
                return Err(ApiError::conflict(format!(
                    "multiple active pens share slug '{raw_pen_owned}'; specify the 64-hex group_id"
                )));
            }

            if let Some(&single) = active_matching.first() {
                if !cfg.is_pen_allowed(&single.group_id, &single.pen_slug) {
                    return Err(ApiError::forbidden(
                        "pen is not permitted by developer_api.json allowed_pens",
                    ));
                }
                single.clone()
            } else if let Some(&inactive) = all_matching.first() {
                if !cfg.is_pen_allowed(&inactive.group_id, &inactive.pen_slug) {
                    return Err(ApiError::forbidden(
                        "pen is not permitted by developer_api.json allowed_pens",
                    ));
                }
                return Err(ApiError::forbidden("pen is not active"));
            } else {
                let dummy_gid = GroupId([0u8; 32]);
                if !cfg.is_pen_allowed(&dummy_gid, &raw_pen_owned) {
                    return Err(ApiError::forbidden(
                        "pen is not permitted by developer_api.json allowed_pens",
                    ));
                }
                return Err(ApiError::not_found("pen not found"));
            }
        };

        if !matches!(rec.status, PenLifecycleStatus::Active) || rec.head_seq == 0 {
            return Err(ApiError::forbidden("pen is not active"));
        }

        let authority = authority_cache
            .get_or_load_readonly(&store, &rec)
            .map_err(|err| {
                ApiError::internal(format!("failed verifying local authority log: {err}"))
            })?
            .ok_or_else(|| {
                ApiError::forbidden("pen has no verified local Layer-0 authority state")
            })?;

        if !is_authority_active_for_local_device(&rec, &authority) {
            return Err(ApiError::forbidden(
                "pen is revoked, frozen, pending deletion, or local device is inactive",
            ));
        }

        Ok(AuthorizedPen { rec, authority })
    })
    .await
    .map_err(|err| ApiError::internal(format!("pen authorization task panicked: {err}")))?
}

/// Loads all currently active, verified, and `allowed_pens`-permitted pens (strictly fail-closed).
async fn load_allowed_active_pens(state: &ApiServerState) -> Result<Vec<AuthorizedPen>, ApiError> {
    if !state.config.enabled || state.config.allowed_pens.is_empty() {
        return Ok(Vec::new());
    }
    let state_dir = state.state_dir.clone();
    let cfg = state.config.clone();
    let authority_cache = Arc::clone(&state.authority_cache);
    let _guard = state.store_lock.lock().await;
    tokio::task::spawn_blocking(move || -> Result<Vec<AuthorizedPen>, ApiError> {
        let store = ClientStore::open_readonly(state_dir)
            .map_err(|err| ApiError::internal(format!("failed opening local state: {err}")))?;
        let all_pens = store.list_pens();
        let mut active_slug_counts: HashMap<&str, usize> = HashMap::new();
        for rec in &all_pens {
            if matches!(rec.status, PenLifecycleStatus::Active) {
                *active_slug_counts.entry(rec.pen_slug.as_str()).or_insert(0) += 1;
            }
        }
        let mut out = Vec::new();
        for rec in all_pens {
            if !matches!(rec.status, PenLifecycleStatus::Active) || rec.head_seq == 0 {
                continue;
            }
            match cfg.pen_allow_match(&rec.group_id, &rec.pen_slug) {
                PenAllowMatch::Denied => continue,
                PenAllowMatch::SlugOnly
                    if active_slug_counts
                        .get(rec.pen_slug.as_str())
                        .copied()
                        .unwrap_or(0)
                        > 1 =>
                {
                    // Sec P1-2: omit colliding slug-only pens from GET /v1/pens and /v1/status.
                    continue;
                }
                PenAllowMatch::Explicit | PenAllowMatch::SlugOnly => {}
            }
            let Ok(Some(authority)) = authority_cache.get_or_load_readonly(&store, rec) else {
                continue;
            };
            if !is_authority_active_for_local_device(rec, &authority) {
                continue;
            }
            out.push(AuthorizedPen {
                rec: rec.clone(),
                authority,
            });
        }
        out.sort_by(|a, b| {
            a.rec
                .pen_slug
                .cmp(&b.rec.pen_slug)
                .then_with(|| a.rec.group_id.cmp(&b.rec.group_id))
        });
        Ok(out)
    })
    .await
    .map_err(|err| ApiError::internal(format!("pen listing task panicked: {err}")))?
}

/// Computes local role (`"owner"` vs `"member"`) strictly from verified Layer-0 `AuthorityState`
/// and decrypted `DirectorySnapshot` — NEVER reading `sk_owner` from disk (`#5608`).
fn infer_role_without_keychain(rec: &PenClientRecord, authority: &AuthorityState) -> &'static str {
    let pk_owner = authority.pk_owner();
    if rec.device_pubkey == pk_owner {
        return "owner";
    }
    if let Some(dir) = rec.directory.as_ref() {
        let my_handle = dir
            .members
            .get(&rec.device_pubkey)
            .and_then(|p| normalize_member_handle(&p.handle).ok());
        if let Some(ref mh) = my_handle {
            let owner_handle = dir
                .members
                .get(&pk_owner)
                .and_then(|p| normalize_member_handle(&p.handle).ok())
                .or_else(|| {
                    if authority.owner_epoch() == 1
                        && let Some(entry) = authority.entry(1)
                        && let LogOp::Genesis(ref g) = entry.body.op
                        && authority
                            .active_devices()
                            .contains_key(&g.initial_device_pubkey)
                    {
                        dir.members
                            .get(&g.initial_device_pubkey)
                            .and_then(|p| normalize_member_handle(&p.handle).ok())
                    } else {
                        None
                    }
                });
            if owner_handle.as_deref() == Some(mh.as_str()) {
                return "owner";
            }
        }
    }
    "member"
}

fn parse_query_params(query: Option<&str>) -> HashMap<String, String> {
    let mut map = HashMap::new();
    if let Some(q) = query {
        for (k, v) in url::form_urlencoded::parse(q.as_bytes()) {
            map.insert(k.into_owned(), v.into_owned());
        }
    }
    map
}

fn parse_limit_param(params: &HashMap<String, String>) -> Result<usize, ApiError> {
    let Some(raw) = params.get("limit") else {
        return Ok(DEFAULT_API_LIST_LIMIT);
    };
    let parsed = raw
        .parse::<usize>()
        .map_err(|_| ApiError::bad_request("invalid limit query parameter"))?;
    if parsed == 0 || parsed > MAX_API_LIST_LIMIT {
        return Err(ApiError::bad_request(format!(
            "limit must be in 1..={MAX_API_LIST_LIMIT}"
        )));
    }
    Ok(parsed)
}

async fn handle_get_status(state: &ApiServerState) -> Result<Response<ApiBody>, ApiError> {
    let pens = load_allowed_active_pens(state).await?;
    let ports = state.proxy_ports.active_proxy_ports().await;

    let pen_summaries: Vec<serde_json::Value> = pens
        .iter()
        .map(|p| {
            serde_json::json!({
                "pen_slug": p.rec.pen_slug,
                "group_id": p.rec.group_id.to_hex(),
                "proxy_up": ports.contains_key(&p.rec.group_id),
            })
        })
        .collect();

    Ok(json_response(
        StatusCode::OK,
        &serde_json::json!({
            "version": crate::CRATE_VERSION,
            "healthy": true,
            "dial_socket_available": state.dial_socket_available,
            "allowed_active_pens": pens.len(),
            "pens": pen_summaries,
        }),
    ))
}

async fn handle_get_pens(state: &ApiServerState) -> Result<Response<ApiBody>, ApiError> {
    let pens = load_allowed_active_pens(state).await?;
    let ports = state.proxy_ports.active_proxy_ports().await;
    let state_dir = state.state_dir.clone();

    let views = tokio::task::spawn_blocking(move || -> Vec<serde_json::Value> {
        pens.into_iter()
            .map(|p| {
                let owner_epoch = p.authority.owner_epoch();
                let gmk_epoch = p.authority.gmk_epoch();
                let dir_seq = p.rec.directory_seq;
                let directory_etag = format_directory_etag(owner_epoch, gmk_epoch, dir_seq);
                let pen_name = p
                    .rec
                    .directory
                    .as_ref()
                    .map(|d| d.pen_name.clone())
                    .filter(|n| !n.is_empty())
                    .unwrap_or_else(|| p.rec.pen_slug.clone());
                let role = infer_role_without_keychain(&p.rec, &p.authority);
                let is_host = p.authority.is_host_active(&p.rec.device_pubkey);
                let proxy_url = ports
                    .get(&p.rec.group_id)
                    .map(|port| format!("http://127.0.0.1:{port}"));
                let inbox_count = list_inbox_entries_in_dir(&state_dir, &p.rec.group_id)
                    .map(|v| v.len())
                    .unwrap_or(0);
                let secret_count = list_sealed_secrets_in_dir(&state_dir, &p.rec.group_id)
                    .map(|v| v.len())
                    .unwrap_or(0);
                let ar_count =
                    list_agent_results_filtered(&state_dir, &p.rec.group_id, None, None, None)
                        .map(|v| v.len())
                        .unwrap_or(0);
                let unread_count = inbox_count
                    .saturating_add(secret_count)
                    .saturating_add(ar_count);

                serde_json::json!({
                    "pen_slug": p.rec.pen_slug,
                    "pen_name": pen_name,
                    "group_id": p.rec.group_id.to_hex(),
                    "role": role,
                    "is_host": is_host,
                    "owner_epoch": owner_epoch,
                    "gmk_epoch": gmk_epoch,
                    "dir_seq": dir_seq,
                    "directory_etag": directory_etag,
                    "proxy_url": proxy_url,
                    "unread_count": unread_count,
                })
            })
            .collect()
    })
    .await
    .map_err(|err| ApiError::internal(format!("pen view builder task panicked: {err}")))?;

    Ok(json_response(
        StatusCode::OK,
        &serde_json::json!({ "pens": views }),
    ))
}

async fn handle_get_members(
    state: &ApiServerState,
    raw_pen: &str,
) -> Result<Response<ApiBody>, ApiError> {
    let auth = authorize_active_pen(state, raw_pen).await?;
    let owner_epoch = auth.authority.owner_epoch();
    let gmk_epoch = auth.authority.gmk_epoch();
    let dir_seq = auth.rec.directory_seq;
    let directory_etag = format_directory_etag(owner_epoch, gmk_epoch, dir_seq);
    let dir = auth.rec.directory.as_ref();

    let mut members: Vec<serde_json::Value> = auth
        .authority
        .active_devices()
        .iter()
        .map(|(pk, dev_rec)| {
            let pk_hex = pk.to_hex();
            let profile = dir.and_then(|d| d.members.get(pk));
            let handle = profile
                .map(|p| p.handle.clone())
                .unwrap_or_else(|| pk_hex[..12].to_owned());
            let device_name = profile
                .map(|p| p.device_name.clone())
                .unwrap_or_else(|| "device".to_owned());
            let member_id = profile.and_then(|p| p.member_id).map(hex::encode);
            let is_host = dev_rec.is_host && auth.authority.is_host_active(pk);
            let is_self = *pk == auth.rec.device_pubkey;
            serde_json::json!({
                "handle": handle,
                "device_name": device_name,
                "member_id": member_id,
                "peer_id": pk_hex,
                "fingerprint": format_short_device_fingerprint(pk),
                "is_host": is_host,
                "is_self": is_self,
            })
        })
        .collect();

    members.sort_by(|a, b| {
        let ka = (
            a["handle"].as_str().unwrap_or(""),
            a["device_name"].as_str().unwrap_or(""),
            a["peer_id"].as_str().unwrap_or(""),
        );
        let kb = (
            b["handle"].as_str().unwrap_or(""),
            b["device_name"].as_str().unwrap_or(""),
            b["peer_id"].as_str().unwrap_or(""),
        );
        ka.cmp(&kb)
    });

    let member_ids_active = dir.is_some_and(hogman_dag::DirectorySnapshot::is_phase_b_identity_active);
    let handles_exhausted = dir.is_some_and(hogman_dag::DirectorySnapshot::handles_exhausted);
    let handles_exhausted_at_unix = dir.and_then(|d| d.handles_exhausted_at_unix);
    let members_can_host = dir.is_none_or(|d| d.members_can_host);
    let retired_handles: Vec<serde_json::Value> = dir
        .map(|d| {
            d.retired_handles
                .iter()
                .map(|(h, mid)| {
                    serde_json::json!({
                        "handle": h,
                        "member_id": hex::encode(mid),
                    })
                })
                .collect()
        })
        .unwrap_or_default();

    Ok(json_response(
        StatusCode::OK,
        &serde_json::json!({
            "pen_slug": auth.rec.pen_slug,
            "group_id": auth.rec.group_id.to_hex(),
            "owner_epoch": owner_epoch,
            "gmk_epoch": gmk_epoch,
            "dir_seq": dir_seq,
            "directory_etag": directory_etag,
            "member_ids_active": member_ids_active,
            "handles_exhausted": handles_exhausted,
            "handles_exhausted_at_unix": handles_exhausted_at_unix,
            "members_can_host": members_can_host,
            "retired_handles": retired_handles,
            "members": members,
        }),
    ))
}

async fn handle_get_shares(
    state: &ApiServerState,
    raw_pen: &str,
) -> Result<Response<ApiBody>, ApiError> {
    let auth = authorize_active_pen(state, raw_pen).await?;
    let state_dir = state.state_dir.clone();
    let now_unix = unix_now_secs();

    let (shares_json, stream_services_json) = tokio::task::spawn_blocking(
        move || -> (Vec<serde_json::Value>, Vec<serde_json::Value>) {
            let cert_path =
                default_cert_status_path(&default_shares_file_path(&state_dir, &auth.rec.group_id));
            let cert_file = load_cert_status_file_optional(&cert_path).ok().flatten();
            let mut resolved = resolve_effective_pen_shares(&auth.authority, &auth.rec, now_unix);
            resolved.sort_by(|a, b| a.fqdn.cmp(&b.fqdn));

            let shares = resolved
                .into_iter()
                .map(|r| {
                    let cert_ready = if !r.kind.requires_cert_grant() {
                        false
                    } else {
                        let key = r.fqdn.trim().trim_end_matches('.').to_ascii_lowercase();
                        matches!(
                            cert_file.as_ref().and_then(|f| f.shares.get(&key)),
                            Some(ShareCertStatus::Ready { .. })
                        )
                    };
                    let local_owned = r.host_pubkey == auth.rec.device_pubkey;
                    serde_json::json!({
                        "share_slug": r.share_slug,
                        "fqdn": r.fqdn,
                        "kind": r.kind,
                        "host_peer_id": r.host_pubkey.to_hex(),
                        "cert_ready": cert_ready,
                        "local_owned": local_owned,
                    })
                })
                .collect();

            let stream_services = resolve_effective_stream_services(&auth.authority, &auth.rec)
                .into_iter()
                .map(|s| {
                    serde_json::json!({
                        "slug": s.slug,
                        "host_peer_id": s.host_peer_id.to_hex(),
                        "host_handle": s.host_handle,
                        "host_device_name": s.host_device_name,
                        "http_identity": s.http_identity,
                        "allow_relay": s.allow_relay,
                        "local_owned": s.local_owned,
                    })
                })
                .collect();

            (shares, stream_services)
        },
    )
    .await
    .map_err(|err| ApiError::internal(format!("share resolution task panicked: {err}")))?;

    Ok(json_response(
        StatusCode::OK,
        &serde_json::json!({
            "shares": shares_json,
            "stream_services": stream_services_json,
        }),
    ))
}

async fn handle_get_events(
    state: &Arc<ApiServerState>,
    headers: &http::HeaderMap,
    query: Option<&str>,
) -> Result<Response<ApiBody>, ApiError> {
    let params = parse_query_params(query);
    let filter_gid_hex = if let Some(raw_pen) = params.get("pen") {
        let auth = authorize_active_pen(state, raw_pen).await?;
        Some(auth.rec.group_id.to_hex())
    } else {
        None
    };

    let Ok(permit) = Arc::clone(&state.event_stream_semaphore).try_acquire_owned() else {
        return Err(ApiError::service_unavailable(format!(
            "maximum concurrent event streams reached ({MAX_API_EVENT_STREAMS})"
        )));
    };

    let wants_ndjson = headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|s| s.contains("application/x-ndjson"));

    // Subscribe BEFORE returning the response stream so events emitted immediately after
    // connecting are not missed.
    let mut bus_rx = state.event_bus.subscribe();
    let (tx, rx) = mpsc::channel::<Bytes>(DAEMON_EVENT_BUS_CAPACITY);
    let cfg = state.config.clone();
    let proxy_ports = Arc::clone(&state.proxy_ports);
    let cancel = state.cancel.clone();

    tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                _ = tx.closed() => break,
                recv = bus_rx.recv() => {
                    match recv {
                        Ok(ev) => {
                            if !ev.is_api_visible() {
                                continue;
                            }
                            let Ok(ev_gid) = GroupId::from_hex(ev.group_id()) else {
                                continue;
                            };
                            match cfg.pen_allow_match(&ev_gid, ev.pen()) {
                                PenAllowMatch::Denied => continue,
                                PenAllowMatch::SlugOnly => {
                                    if filter_gid_hex.is_none()
                                        && proxy_ports
                                            .colliding_pen_slugs()
                                            .await
                                            .contains(ev.pen())
                                    {
                                        continue;
                                    }
                                }
                                PenAllowMatch::Explicit => {}
                            }
                            if let Some(ref want_gid) = filter_gid_hex
                                && ev.group_id() != want_gid.as_str()
                            {
                                continue;
                            }
                            let Ok(json_line) = serde_json::to_string(&ev) else {
                                continue;
                            };
                            let frame = if wants_ndjson {
                                Bytes::from(format!("{json_line}\n"))
                            } else {
                                Bytes::from(format!(
                                    "event: {}\ndata: {json_line}\n\n",
                                    ev.event_type()
                                ))
                            };
                            // Bounded 64-event queue: if reader stalls and channel is full,
                            // disconnect slow reader cleanly immediately (§3.4).
                            if tx.try_send(frame).is_err() {
                                debug!("disconnecting slow or closed api.sock /v1/events client");
                                break;
                            }
                            if filter_gid_hex.is_some() && ev.is_pen_revoked() {
                                break;
                            }
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                            debug!(skipped, "disconnecting slow api.sock /v1/events client after broadcast lag");
                            break;
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    }
                }
            }
        }
    });

    let mut builder = Response::builder()
        .status(StatusCode::OK)
        .header(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    if wants_ndjson {
        builder = builder.header(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/x-ndjson"),
        );
    } else {
        builder = builder.header(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/event-stream"),
        );
    }

    Ok(builder
        .body(ApiBody::Stream {
            rx,
            _permit: permit,
        })
        .expect("valid streaming response"))
}

async fn handle_get_messages(
    state: &ApiServerState,
    raw_pen: &str,
    query: Option<&str>,
) -> Result<Response<ApiBody>, ApiError> {
    let auth = authorize_active_pen(state, raw_pen).await?;
    let params = parse_query_params(query);
    let app_filter = params.get("app").cloned();
    if let Some(ref app) = app_filter {
        validate_agent_result_app(app)
            .map_err(|err| ApiError::bad_request(err.to_string()))?;
    }
    let since = params.get("since").cloned();
    let limit = parse_limit_param(&params)?;
    let state_dir = state.state_dir.clone();

    let pen_slug = auth.rec.pen_slug.clone();
    let messages = tokio::task::spawn_blocking(move || {
        query_local_messages(
            &state_dir,
            &auth.rec.group_id,
            &auth.rec.pen_slug,
            auth.rec.directory.as_ref(),
            app_filter.as_deref(),
            since.as_deref(),
            Some(limit),
            false,
        )
    })
    .await
    .map_err(|err| ApiError::internal(format!("messages query task panicked: {err}")))?
    .map_err(|err| ApiError::bad_request(err.to_string()))?;

    let next_cursor = messages.last().map(|m| m.cursor.clone());
    Ok(json_response(
        StatusCode::OK,
        &serde_json::json!({
            "pen": pen_slug,
            "messages": messages,
            "next_cursor": next_cursor,
        }),
    ))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ApiSendMessageRequest {
    #[serde(default)]
    recipient: Option<String>,
    #[serde(default)]
    peer_id: Option<String>,
    #[serde(default)]
    text: Option<String>,
    #[serde(default)]
    app: Option<String>,
    #[serde(default)]
    content_type: Option<String>,
    #[serde(default)]
    body: Option<serde_json::Value>,
    #[serde(default)]
    body_b64: Option<String>,
}

async fn handle_post_messages(
    state: &ApiServerState,
    raw_pen: &str,
    headers: &http::HeaderMap,
    body: Incoming,
) -> Result<Response<ApiBody>, ApiError> {
    let raw_body =
        read_bounded_request_body(headers, body, MAX_API_POST_MESSAGE_BODY_BYTES).await?;
    enforce_post_rate_limit(state)?;
    let auth = authorize_active_pen(state, raw_pen).await?;

    let req: ApiSendMessageRequest = serde_json::from_slice(&raw_body)
        .map_err(|err| ApiError::bad_request(format!("invalid JSON body: {err}")))?;

    if let Some(app) = req.app {
        if req.text.is_some() {
            return Err(ApiError::bad_request(
                "specify either `text` or `app` payload, not both",
            ));
        }
        if req.recipient.is_some() {
            return Err(ApiError::bad_request(
                "`app` messages require exact 64-hex `peer_id`; `recipient` handle fan-out is forbidden",
            ));
        }
        let peer_hex = req.peer_id.ok_or_else(|| {
            ApiError::bad_request("`peer_id` (64-hex) is required when `app` is set")
        })?;
        if !is_lower_hex_of_len(&peer_hex, 64) {
            return Err(ApiError::bad_request(
                "invalid `peer_id`: expected 64 lowercase hex chars",
            ));
        }
        let recipient_pk = Ed25519PublicKey::from_hex(&peer_hex)
            .map_err(|err| ApiError::bad_request(format!("invalid `peer_id`: {err}")))?;
        recipient_pk
            .validate()
            .map_err(|err| ApiError::bad_request(format!("invalid `peer_id`: {err}")))?;

        validate_agent_result_app(&app).map_err(|err| ApiError::bad_request(err.to_string()))?;
        let content_type = req
            .content_type
            .unwrap_or_else(|| "application/json".to_owned());
        validate_agent_result_content_type(&content_type)
            .map_err(|err| ApiError::bad_request(err.to_string()))?;

        let raw_payload: Vec<u8> = match (req.body, req.body_b64) {
            (Some(_), Some(_)) => {
                return Err(ApiError::bad_request(
                    "specify either `body` or `body_b64`, not both",
                ));
            }
            (None, None) => {
                return Err(ApiError::bad_request(
                    "`body` or `body_b64` is required when `app` is set",
                ));
            }
            (None, Some(b64)) => data_encoding::BASE64
                .decode(b64.as_bytes())
                .map_err(|err| ApiError::bad_request(format!("invalid `body_b64`: {err}")))?,
            (Some(val), None) => {
                if content_type == "application/json" {
                    serde_json::to_vec(&val)
                        .map_err(|err| ApiError::bad_request(format!("invalid JSON body: {err}")))?
                } else if content_type.starts_with("text/") {
                    let Some(s) = val.as_str() else {
                        return Err(ApiError::bad_request(
                            "inline `body` for text/* content_type must be a JSON string",
                        ));
                    };
                    s.as_bytes().to_vec()
                } else {
                    return Err(ApiError::bad_request(
                        "non-JSON/non-text `content_type` requires `body_b64`",
                    ));
                }
            }
        };

        // Fail-closed validation (depth <= 32, MIME, CBOR <= 44 KiB) before sending.
        let env = AgentResultEnvelope::new(&app, &content_type, raw_payload.clone())
            .map_err(|err| ApiError::bad_request(err.to_string()))?;
        env.validate_for_send()
            .map_err(|err| ApiError::bad_request(err.to_string()))?;
        let encoded = env.to_canonical_cbor().map_err(|err| {
            let msg = err.to_string();
            if msg.contains("exceeds maximum") {
                ApiError::payload_too_large(msg)
            } else {
                ApiError::bad_request(msg)
            }
        })?;
        if encoded.len() > MAX_AGENT_RESULT_BYTES {
            return Err(ApiError::payload_too_large(format!(
                "AgentResult CBOR exceeds {MAX_AGENT_RESULT_BYTES} bytes"
            )));
        }

        let outcome = state
            .pobox_sender
            .send_agent_result(
                auth.rec.group_id,
                recipient_pk,
                app,
                content_type,
                raw_payload,
            )
            .await
            .map_err(|err| ApiError::bad_request(err.to_string()))?;

        return Ok(json_response(
            StatusCode::OK,
            &serde_json::json!({
                "pen": auth.rec.pen_slug,
                "target_devices": outcome.target_devices.len(),
                "accepted": outcome.accepted_msg_ids.iter().map(hex::encode).collect::<Vec<_>>(),
                "rejected": outcome.rejected.iter().map(|r| serde_json::json!({
                    "recipient_device_pubkey": r.recipient_device_pubkey.to_hex(),
                    "msg_id": hex::encode(r.msg_id),
                    "reason": r.reason,
                })).collect::<Vec<_>>(),
            }),
        ));
    }

    // Plaintext DM mode.
    if req.content_type.is_some() || req.body.is_some() || req.body_b64.is_some() {
        return Err(ApiError::bad_request(
            "`content_type`, `body`, and `body_b64` require `app`",
        ));
    }
    let text = req
        .text
        .ok_or_else(|| ApiError::bad_request("`text` is required for direct messages"))?;
    if text.len() > MAX_TEXT_MESSAGE_BYTES {
        return Err(ApiError::payload_too_large(format!(
            "text message ({} bytes) exceeds maximum {MAX_TEXT_MESSAGE_BYTES} bytes",
            text.len()
        )));
    }
    let target = match (req.peer_id, req.recipient) {
        (Some(_), Some(_)) => {
            return Err(ApiError::bad_request(
                "specify either `peer_id` or `recipient`, not both",
            ));
        }
        (None, None) => {
            return Err(ApiError::bad_request(
                "`peer_id` or `recipient` is required for direct messages",
            ));
        }
        (Some(peer_hex), None) => {
            if !is_lower_hex_of_len(&peer_hex, 64) {
                return Err(ApiError::bad_request(
                    "invalid `peer_id`: expected 64 lowercase hex chars",
                ));
            }
            let pk = Ed25519PublicKey::from_hex(&peer_hex)
                .map_err(|err| ApiError::bad_request(format!("invalid `peer_id`: {err}")))?;
            pk.validate()
                .map_err(|err| ApiError::bad_request(format!("invalid `peer_id`: {err}")))?;
            RecipientTarget::Device(pk)
        }
        (None, Some(handle)) => RecipientTarget::Handle(handle),
    };

    let outcome = state
        .pobox_sender
        .send_text_dm(auth.rec.group_id, target, text)
        .await
        .map_err(|err| ApiError::bad_request(err.to_string()))?;

    Ok(json_response(
        StatusCode::OK,
        &serde_json::json!({
            "pen": auth.rec.pen_slug,
            "target_devices": outcome.target_devices.len(),
            "accepted": outcome.accepted_msg_ids.iter().map(hex::encode).collect::<Vec<_>>(),
            "rejected": outcome.rejected.iter().map(|r| serde_json::json!({
                "recipient_device_pubkey": r.recipient_device_pubkey.to_hex(),
                "msg_id": hex::encode(r.msg_id),
                "reason": r.reason,
            })).collect::<Vec<_>>(),
        }),
    ))
}

async fn handle_get_shouts(
    state: &ApiServerState,
    raw_pen: &str,
    query: Option<&str>,
) -> Result<Response<ApiBody>, ApiError> {
    let auth = authorize_active_pen(state, raw_pen).await?;
    let params = parse_query_params(query);
    let since = params.get("since").cloned();
    let limit = parse_limit_param(&params)?;
    let state_dir = state.state_dir.clone();

    let pen_slug = auth.rec.pen_slug.clone();
    let shouts = tokio::task::spawn_blocking(move || {
        query_local_shouts(
            &state_dir,
            &auth.rec.group_id,
            &auth.rec.pen_slug,
            auth.rec.directory.as_ref(),
            since.as_deref(),
            Some(limit),
        )
    })
    .await
    .map_err(|err| ApiError::internal(format!("shouts query task panicked: {err}")))?
    .map_err(|err| ApiError::bad_request(err.to_string()))?;

    let next_cursor = shouts.last().map(|s| s.cursor.clone());
    Ok(json_response(
        StatusCode::OK,
        &serde_json::json!({
            "pen": pen_slug,
            "shouts": shouts,
            "next_cursor": next_cursor,
        }),
    ))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ApiSendShoutRequest {
    text: String,
    #[serde(default)]
    pin: Option<bool>,
}

async fn handle_post_shouts(
    state: &ApiServerState,
    raw_pen: &str,
    headers: &http::HeaderMap,
    body: Incoming,
) -> Result<Response<ApiBody>, ApiError> {
    let raw_body = read_bounded_request_body(headers, body, MAX_API_POST_SHOUT_BODY_BYTES).await?;
    enforce_post_rate_limit(state)?;
    let auth = authorize_active_pen(state, raw_pen).await?;

    let req: ApiSendShoutRequest = serde_json::from_slice(&raw_body)
        .map_err(|err| ApiError::bad_request(format!("invalid JSON body: {err}")))?;

    if req.pin == Some(true) {
        return Err(ApiError::forbidden(
            "pinned shouts are Owner-only and strictly forbidden over api.sock",
        ));
    }
    if req.text.len() > MAX_TEXT_MESSAGE_BYTES {
        return Err(ApiError::payload_too_large(format!(
            "shout text ({} bytes) exceeds maximum {MAX_TEXT_MESSAGE_BYTES} bytes",
            req.text.len()
        )));
    }

    let outcome = state
        .pobox_sender
        .send_shout(auth.rec.group_id, req.text)
        .await
        .map_err(|err| ApiError::bad_request(err.to_string()))?;

    Ok(json_response(
        StatusCode::OK,
        &serde_json::json!({
            "pen": auth.rec.pen_slug,
            "msg_id": hex::encode(outcome.msg_id),
            "gmk_epoch": outcome.gmk_epoch,
            "pinned": false,
            "seq": outcome.seq,
        }),
    ))
}

async fn handle_delete_message(
    state: &ApiServerState,
    raw_pen: &str,
    sender_peer_id_hex: &str,
    msg_id_hex: &str,
) -> Result<Response<ApiBody>, ApiError> {
    let auth = authorize_active_pen(state, raw_pen).await?;
    if !is_lower_hex_of_len(sender_peer_id_hex, 64) {
        return Err(ApiError::bad_request(
            "invalid sender_peer_id: expected 64 lowercase hex chars",
        ));
    }
    let sender_pk = Ed25519PublicKey::from_hex(sender_peer_id_hex)
        .map_err(|err| ApiError::bad_request(format!("invalid sender_peer_id: {err}")))?;
    if !is_lower_hex_of_len(msg_id_hex, 32) {
        return Err(ApiError::bad_request(
            "invalid msg_id: expected 32 lowercase hex chars",
        ));
    }
    let msg_id = parse_msg_id_hex(msg_id_hex)
        .map_err(|err| ApiError::bad_request(format!("invalid msg_id: {err}")))?;

    let state_dir = state.state_dir.clone();
    let gid = auth.rec.group_id;
    let deleted = tokio::task::spawn_blocking(move || {
        delete_agent_result(&state_dir, &gid, &sender_pk, &msg_id)
    })
    .await
    .map_err(|err| ApiError::internal(format!("delete agent result task panicked: {err}")))?
    .map_err(|err| ApiError::internal(err.to_string()))?;

    if !deleted {
        return Err(ApiError::not_found("agent result not found"));
    }

    Ok(json_response(
        StatusCode::OK,
        &serde_json::json!({
            "deleted": true,
            "pen": auth.rec.pen_slug,
            "sender_peer_id": sender_peer_id_hex,
            "msg_id": msg_id_hex,
        }),
    ))
}

async fn enforce_empty_body_and_rate_limit(
    headers: &http::HeaderMap,
    body: Incoming,
    state: &ApiServerState,
) -> Result<(), ApiError> {
    enforce_empty_body(headers, body).await?;
    enforce_read_rate_limit(state)?;
    Ok(())
}

/// Top-level HTTP request dispatcher for `<state_dir>/api/api.sock`.
#[cfg(unix)]
async fn handle_api_request(
    req: Request<Incoming>,
    state: Arc<ApiServerState>,
) -> Response<ApiBody> {
    let (parts, body) = req.into_parts();
    let method = parts.method;
    let raw_path = parts.uri.path();
    let query = parts.uri.query();

    // Reject path traversal or percent-encoded path tricks fail-closed.
    if raw_path.contains("..") || raw_path.contains('%') || raw_path.contains('\\') {
        return error_response(StatusCode::BAD_REQUEST, "invalid request path");
    }

    let trimmed = raw_path.trim_start_matches('/').trim_end_matches('/');
    let segments: Vec<&str> = if trimmed.is_empty() {
        Vec::new()
    } else {
        trimmed.split('/').collect()
    };

    let result: Result<Response<ApiBody>, ApiError> = match (method, segments.as_slice()) {
        (Method::GET, ["v1", "status"]) => {
            match enforce_empty_body_and_rate_limit(&parts.headers, body, &state).await {
                Ok(()) => handle_get_status(&state).await,
                Err(e) => Err(e),
            }
        }
        (Method::GET, ["v1", "pens"]) => {
            match enforce_empty_body_and_rate_limit(&parts.headers, body, &state).await {
                Ok(()) => handle_get_pens(&state).await,
                Err(e) => Err(e),
            }
        }
        (Method::GET, ["v1", "events"]) => {
            match enforce_empty_body_and_rate_limit(&parts.headers, body, &state).await {
                Ok(()) => handle_get_events(&state, &parts.headers, query).await,
                Err(e) => Err(e),
            }
        }
        (Method::GET, ["v1", "pens", pen, "members"]) => {
            match enforce_empty_body_and_rate_limit(&parts.headers, body, &state).await {
                Ok(()) => handle_get_members(&state, pen).await,
                Err(e) => Err(e),
            }
        }
        (Method::GET, ["v1", "pens", pen, "shares"]) => {
            match enforce_empty_body_and_rate_limit(&parts.headers, body, &state).await {
                Ok(()) => handle_get_shares(&state, pen).await,
                Err(e) => Err(e),
            }
        }
        (Method::GET, ["v1", "pens", pen, "messages"]) => {
            match enforce_empty_body_and_rate_limit(&parts.headers, body, &state).await {
                Ok(()) => handle_get_messages(&state, pen, query).await,
                Err(e) => Err(e),
            }
        }
        (Method::POST, ["v1", "pens", pen, "messages"]) => {
            handle_post_messages(&state, pen, &parts.headers, body).await
        }
        (Method::GET, ["v1", "pens", pen, "shouts"]) => {
            match enforce_empty_body_and_rate_limit(&parts.headers, body, &state).await {
                Ok(()) => handle_get_shouts(&state, pen, query).await,
                Err(e) => Err(e),
            }
        }
        (Method::POST, ["v1", "pens", pen, "shouts"]) => {
            handle_post_shouts(&state, pen, &parts.headers, body).await
        }
        (Method::DELETE, ["v1", "pens", pen, "messages", sender_peer_id, msg_id]) => {
            match enforce_empty_body_and_rate_limit(&parts.headers, body, &state).await {
                Ok(()) => handle_delete_message(&state, pen, sender_peer_id, msg_id).await,
                Err(e) => Err(e),
            }
        }
        // Known read-only paths with a disallowed HTTP method return 405 Method Not Allowed.
        (
            _,
            ["v1", "status"]
            | ["v1", "pens"]
            | ["v1", "events"]
            | ["v1", "pens", _, "members"]
            | ["v1", "pens", _, "shares"]
            | ["v1", "pens", _, "messages"]
            | ["v1", "pens", _, "shouts"]
            | ["v1", "pens", _, "messages", _, _],
        ) => Err(ApiError::new(
            StatusCode::METHOD_NOT_ALLOWED,
            "method not allowed on api.sock endpoint",
        )),
        // All other paths (including any Owner ops, `/tunnels`, `/kick`, `/approve`, etc.) are
        // strictly absent and fail closed with 404 Not Found.
        _ => Err(ApiError::not_found("endpoint not found")),
    };

    match result {
        Ok(resp) => resp,
        Err(err) => err.into_response(),
    }
}

#[cfg(unix)]
fn unlink_if_socket(path: &Path) {
    unlink_owned_socket(path);
}

/// Pre-bound `0600` Unix listener for `<state_dir>/api/api.sock` inside a verified `0700`
/// owner-only directory (`<state_dir>/api/`), atomically renamed into place so Linux `:ro`
/// container bind-mounts of `<state_dir>/api` survive daemon restarts.
#[cfg(unix)]
pub(crate) struct BoundApiSocket {
    socket_path: PathBuf,
    listener: Option<tokio::net::UnixListener>,
    expected_uid: u32,
}

#[cfg(unix)]
impl BoundApiSocket {
    pub(crate) fn bind(socket_path: PathBuf) -> Result<Self, NativeHostError> {
        let (listener, expected_uid) = bind_hardened_unix_listener(&socket_path)?;
        Ok(Self {
            socket_path,
            listener: Some(listener),
            expected_uid,
        })
    }
}

#[cfg(unix)]
impl Drop for BoundApiSocket {
    fn drop(&mut self) {
        if self.listener.is_some() {
            unlink_if_socket(&self.socket_path);
        }
    }
}

/// Opt-in local `<state_dir>/api/api.sock` HTTP/JSON daemon server.
#[cfg(unix)]
pub(crate) struct UnixDeveloperApiServer {
    socket_path: PathBuf,
    cancel: CancellationToken,
    accept_task: Option<JoinHandle<()>>,
}

#[cfg(unix)]
impl fmt::Debug for UnixDeveloperApiServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnixDeveloperApiServer")
            .field("socket_path", &self.socket_path)
            .finish()
    }
}

#[cfg(unix)]
impl UnixDeveloperApiServer {
    pub(crate) fn start(mut bound: BoundApiSocket, state: Arc<ApiServerState>) -> Self {
        let socket_path = bound.socket_path.clone();
        let listener = bound
            .listener
            .take()
            .expect("BoundApiSocket listener taken once");
        let expected_uid = bound.expected_uid;
        let cancel = state.cancel.child_token();
        let server_cancel = cancel.clone();
        let conn_semaphore = Arc::new(Semaphore::new(state.max_concurrent_conns));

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
                                debug!(%err, "developer API socket accept error");
                                continue;
                            }
                        };

                        // Strict owner-UID verification on EVERY accept(), permitting Linux
                        // cross-PID-namespace pid == 0 when uid matches (`#5614`/`#5618`).
                        let peer_check = stream
                            .peer_cred()
                            .map_err(|err| format!("peer_cred error: {err}"))
                            .and_then(|cred| {
                                verify_api_peer_uid(cred.uid(), expected_uid, cred.pid())
                            });
                        if let Err(reason) = peer_check {
                            debug!(%reason, "rejected api.sock peer");
                            drop(stream);
                            continue;
                        }

                        let Ok(conn_permit) = Arc::clone(&conn_semaphore).try_acquire_owned() else {
                            debug!(
                                max_conns = MAX_API_CONCURRENT_CONNS,
                                "rejecting api.sock connection: max concurrent connections reached"
                            );
                            drop(stream);
                            continue;
                        };

                        let conn_state = Arc::clone(&state);
                        let conn_cancel = server_cancel.clone();
                        active_tasks.spawn(async move {
                            let _permit = conn_permit;
                            let io = TokioIo::new(stream);
                            let svc = service_fn(move |req: Request<Incoming>| {
                                let st = Arc::clone(&conn_state);
                                async move {
                                    Ok::<_, Infallible>(handle_api_request(req, st).await)
                                }
                            });
                            let conn = server_http1::Builder::new()
                                .timer(TokioTimer::new())
                                .header_read_timeout(API_HEADER_READ_TIMEOUT)
                                .preserve_header_case(false)
                                .serve_connection(io, svc);
                            tokio::select! {
                                biased;
                                _ = conn_cancel.cancelled() => {}
                                res = conn => {
                                    if let Err(err) = res {
                                        debug!(%err, "api.sock HTTP/1.1 connection ended");
                                    }
                                }
                            }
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

    pub(crate) async fn shutdown(mut self) {
        self.cancel.cancel();
        if let Some(task) = self.accept_task.take() {
            let _ = task.await;
        }
        unlink_if_socket(&self.socket_path);
    }
}

#[cfg(unix)]
impl Drop for UnixDeveloperApiServer {
    fn drop(&mut self) {
        self.cancel.cancel();
        unlink_if_socket(&self.socket_path);
    }
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_api_peer_uid_allows_linux_cross_pid_namespace_zero_and_rejects_wrong_uid() {
        assert!(verify_api_peer_uid(1000, 1000, Some(12345)).is_ok());
        // Linux cross-PID-namespace SO_PEERCRED delivers pid == 0 while uid matches (`#5614`/`#5618`).
        assert!(verify_api_peer_uid(1000, 1000, Some(0)).is_ok());
        assert!(verify_api_peer_uid(1000, 1000, None).is_ok());

        assert!(verify_api_peer_uid(1001, 1000, Some(12345)).is_err());
        assert!(verify_api_peer_uid(0, 1000, Some(0)).is_err());
        assert!(verify_api_peer_uid(1000, 0, None).is_err());
    }

    #[test]
    fn api_rate_limiter_enforces_60_per_minute_and_recovers_after_window() {
        let limiter = ApiRateLimiter::new(API_READ_RATE_LIMIT_PER_MIN, Duration::from_secs(60));
        let start = Instant::now();
        for i in 0..API_READ_RATE_LIMIT_PER_MIN {
            assert!(
                limiter.check_and_record_at(start).is_ok(),
                "request {i} must be allowed within 60/min budget"
            );
        }
        let retry_after = limiter
            .check_and_record_at(start + Duration::from_secs(30))
            .expect_err("61st request inside 60s window must be rejected (429)");
        assert_eq!(retry_after, 30);
        assert!(
            limiter
                .check_and_record_at(start + Duration::from_secs(61))
                .is_ok(),
            "request after 60s window expires must be allowed again"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn api_sock_post_rate_limit_returns_429_with_retry_after_and_skips_pobox_sender() {
        use std::os::unix::fs::PermissionsExt;
        use std::sync::atomic::{AtomicUsize, Ordering};

        use http_body_util::Full;
        use tokio::net::UnixStream;

        use hogman_dag::{
            DirectorySnapshot, Ed25519SecretKey, EntryHash, GeneratedRecoveryBundle, GenesisOp,
            Gmk, HybridKemKeyPair, MemberProfile, PROTOCOL_VERSION, SigAlg, UnsignedLogEntry,
            WrapAlg, compute_key_commit, encrypt_directory, sign_device_pop, wrap_gmk,
        };

        use super::super::api_pobox::ApiBoxFuture;
        use crate::ops::pobox::{SendDirectOutcome, SendShoutOutcome};

        struct CountingPoboxSender {
            dm_calls: AtomicUsize,
            agent_calls: AtomicUsize,
            shout_calls: AtomicUsize,
        }

        impl CountingPoboxSender {
            fn total_calls(&self) -> usize {
                self.dm_calls.load(Ordering::SeqCst)
                    + self.agent_calls.load(Ordering::SeqCst)
                    + self.shout_calls.load(Ordering::SeqCst)
            }
        }

        impl ApiPoboxSender for CountingPoboxSender {
            fn send_text_dm<'a>(
                &'a self,
                _group_id: GroupId,
                _target: RecipientTarget,
                _text: String,
            ) -> ApiBoxFuture<'a, anyhow::Result<SendDirectOutcome>> {
                self.dm_calls.fetch_add(1, Ordering::SeqCst);
                Box::pin(async {
                    Ok(SendDirectOutcome {
                        target_devices: vec![],
                        accepted_msg_ids: vec![[0x11; 16]],
                        accepted_devices: vec![],
                        rejected: vec![],
                    })
                })
            }

            fn send_agent_result<'a>(
                &'a self,
                _group_id: GroupId,
                recipient_device: Ed25519PublicKey,
                _app: String,
                _content_type: String,
                _body: Vec<u8>,
            ) -> ApiBoxFuture<'a, anyhow::Result<SendDirectOutcome>> {
                self.agent_calls.fetch_add(1, Ordering::SeqCst);
                Box::pin(async move {
                    Ok(SendDirectOutcome {
                        target_devices: vec![recipient_device],
                        accepted_msg_ids: vec![[0x22; 16]],
                        accepted_devices: vec![recipient_device],
                        rejected: vec![],
                    })
                })
            }

            fn send_shout<'a>(
                &'a self,
                _group_id: GroupId,
                _text: String,
            ) -> ApiBoxFuture<'a, anyhow::Result<SendShoutOutcome>> {
                self.shout_calls.fetch_add(1, Ordering::SeqCst);
                Box::pin(async {
                    Ok(SendShoutOutcome {
                        msg_id: [0x33; 16],
                        gmk_epoch: 1,
                        pinned: false,
                        seq: 1,
                    })
                })
            }
        }

        struct EmptyProxyPorts;
        impl ApiProxyPortLookup for EmptyProxyPorts {
            fn active_proxy_ports(&self) -> ApiBoxFuture<'_, HashMap<GroupId, u16>> {
                Box::pin(async { HashMap::new() })
            }
        }

        let mut rnd = [0u8; 6];
        aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd)
            .unwrap();
        let state_dir = std::env::temp_dir().join(format!("hm-api-rl-{}", hex::encode(rnd)));
        std::fs::create_dir_all(&state_dir).unwrap();
        std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700)).unwrap();

        // Seed one valid active pen in ClientStore.
        let sk_owner = Ed25519SecretKey::generate().unwrap();
        let (group_id, rec_bundle) = GeneratedRecoveryBundle::generate_for_genesis(
            &sk_owner.public_key(),
            WrapAlg::X25519MlKem768,
        )
        .unwrap();
        let sk_dev = Ed25519SecretKey::generate().unwrap();
        let dev_pk = sk_dev.public_key();
        let dev_kem = HybridKemKeyPair::generate().unwrap();
        let dev_ek = dev_kem.public_key().unwrap();
        let dev_pop = sign_device_pop(&sk_dev, &group_id, &dev_ek).unwrap();
        let gmk = Gmk::generate().unwrap();
        let key_commit = compute_key_commit(&group_id, 1, 1, &gmk);
        let dev_wrap = wrap_gmk(&gmk, &dev_ek, &group_id, 1, 1, &dev_pk).unwrap();
        let rec_wrap = wrap_gmk(
            &gmk,
            &rec_bundle.ek_recovery,
            &group_id,
            1,
            1,
            &rec_bundle.pk_recovery,
        )
        .unwrap();
        let mut dir = DirectorySnapshot {
            pen_name: "Rate Limit Test".to_owned(),
            pen_slug: "rllab".to_owned(),
            ..Default::default()
        };
        dir.members.insert(
            dev_pk,
            MemberProfile {
                handle: "alice".to_owned(),
                device_name: "box".to_owned(),
                member_id: None,
            },
        );
        let enc_dir =
            encrypt_directory(&gmk, &group_id, 1, 1, 1, &sk_owner.public_key(), &dir).unwrap();
        let genesis = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id,
            seq: 1,
            prev_hash: EntryHash::ZERO,
            owner_epoch: 1,
            recovery_epoch: 1,
            author: sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::Genesis(Box::new(GenesisOp {
                pk_owner: sk_owner.public_key(),
                owner_key_alg: SigAlg::Ed25519,
                pk_recovery: rec_bundle.pk_recovery,
                recovery_key_alg: SigAlg::Ed25519,
                ek_recovery: rec_bundle.ek_recovery,
                enc_dk_recovery: rec_bundle.enc_dk_recovery,
                initial_device_pubkey: dev_pk,
                initial_device_key_alg: SigAlg::Ed25519,
                initial_device_ek: dev_ek,
                initial_device_pop: dev_pop,
                initial_device_is_host: true,
                initial_device_wrap: dev_wrap,
                recovery_wrap: rec_wrap,
                key_commit,
                directory: enc_dir,
                min_sig_alg: SigAlg::Ed25519,
                min_wrap_alg: WrapAlg::X25519MlKem768,
                freshness_attestation: hogman_dag::sign_genesis_freshness_attestation(
                    &rec_bundle.sk_recovery,
                    group_id,
                    unix_now_secs() - 60,
                )
                .unwrap(),
                owner_ek_hash: None,
            })),
        }
        .sign(&sk_owner)
        .unwrap();
        let auth_state = AuthorityState::from_genesis(genesis).unwrap();

        let mut store = ClientStore::open(state_dir.clone()).unwrap();
        let mut rec = PenClientRecord::new_joined_pin(
            group_id,
            auth_state.genesis_hash(),
            sk_owner.public_key(),
            dev_pk,
        );
        rec.pen_slug = "rllab".to_owned();
        rec.record_verified_authority_head(&auth_state);
        rec.directory = Some(dir);
        rec.directory_seq = 1;
        store.upsert_pen(rec).unwrap();
        store.save_pen_authority_log(&auth_state).unwrap();

        let sock_path = default_api_socket_path(&state_dir);
        let bound = BoundApiSocket::bind(sock_path.clone()).expect("bind test api.sock");
        let sender = Arc::new(CountingPoboxSender {
            dm_calls: AtomicUsize::new(0),
            agent_calls: AtomicUsize::new(0),
            shout_calls: AtomicUsize::new(0),
        });
        let limits = ApiServerLimits {
            post_rate_limit: 3,
            ..ApiServerLimits::default()
        };
        let state = Arc::new(ApiServerState::new(
            state_dir.clone(),
            Arc::new(Mutex::new(())),
            Arc::new(ValidatedAuthorityCache::new()),
            DeveloperApiConfig {
                enabled: true,
                allowed_pens: vec!["rllab".to_owned()],
                allowed_dial_services: Vec::new(),
                allow_dial_relay: false,
            },
            false,
            DaemonEventBus::new(),
            Arc::clone(&sender) as Arc<dyn ApiPoboxSender>,
            Arc::new(EmptyProxyPorts),
            limits,
            CancellationToken::new(),
        ));
        let server = UnixDeveloperApiServer::start(bound, state);

        let send_req = |method: Method, uri: &'static str, body: Bytes| {
            let sock = sock_path.clone();
            async move {
                let stream = UnixStream::connect(&sock).await.expect("connect api.sock");
                let io = TokioIo::new(stream);
                let (mut client, conn) = hyper::client::conn::http1::handshake(io)
                    .await
                    .expect("http1 handshake");
                let conn_task = tokio::spawn(async move {
                    let _ = conn.await;
                });
                let req = Request::builder()
                    .method(method)
                    .uri(uri)
                    .header(header::HOST, "localhost")
                    .body(Full::new(body))
                    .unwrap();
                let resp = client.send_request(req).await.unwrap();
                let status = resp.status();
                let retry_after = resp
                    .headers()
                    .get(header::RETRY_AFTER)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned);
                let bytes = resp.into_body().collect().await.unwrap().to_bytes();
                conn_task.abort();
                (status, retry_after, bytes)
            }
        };

        let dm_body = Bytes::from(serde_json::to_vec(&serde_json::json!({
            "peer_id": dev_pk.to_hex(),
            "text": "hello dm"
        })).unwrap());
        let agent_body = Bytes::from(serde_json::to_vec(&serde_json::json!({
            "peer_id": dev_pk.to_hex(),
            "app": "ci.bot",
            "body": {"ok": true}
        })).unwrap());
        let shout_body = Bytes::from(serde_json::to_vec(&serde_json::json!({
            "text": "hello shout"
        })).unwrap());

        // First 3 POST requests (mixed /messages and /shouts) succeed and invoke ApiPoboxSender.
        let (st1, _, _) = send_req(Method::POST, "/v1/pens/rllab/messages", dm_body.clone()).await;
        assert_eq!(st1, StatusCode::OK);
        let (st2, _, _) =
            send_req(Method::POST, "/v1/pens/rllab/messages", agent_body.clone()).await;
        assert_eq!(st2, StatusCode::OK);
        let (st3, _, _) = send_req(Method::POST, "/v1/pens/rllab/shouts", shout_body.clone()).await;
        assert_eq!(st3, StatusCode::OK);
        assert_eq!(sender.total_calls(), 3);

        // 4th and 5th POST requests MUST return 429 Too Many Requests with Retry-After and
        // MUST NEVER invoke ApiPoboxSender!
        for (uri, body) in [
            ("/v1/pens/rllab/messages", dm_body),
            ("/v1/pens/rllab/shouts", shout_body),
        ] {
            let (status, retry_after, resp_bytes) = send_req(Method::POST, uri, body).await;
            assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
            let ra_secs: u64 = retry_after
                .expect("429 response must include Retry-After header")
                .parse()
                .expect("Retry-After must be a positive integer");
            assert!(
                (1..=60).contains(&ra_secs),
                "unexpected Retry-After={ra_secs}"
            );
            let parsed: serde_json::Value = serde_json::from_slice(&resp_bytes).unwrap();
            assert_eq!(parsed, serde_json::json!({"error": "rate limit exceeded"}));
        }
        assert_eq!(
            sender.total_calls(),
            3,
            "rate-limited POST requests MUST NEVER invoke ApiPoboxSender"
        );

        // Independent GET read/delete rate limit bucket remains unaffected.
        let (st_get, _, _) = send_req(Method::GET, "/v1/status", Bytes::new()).await;
        assert_eq!(st_get, StatusCode::OK);

        server.shutdown().await;
        let _ = std::fs::remove_dir_all(&state_dir);
    }

    #[test]
    fn compile_time_sk_owner_isolation_5608_source_audit() {
        let strip_tests_and_comments = |src: &str| -> String {
            let prod = src
                .find("#[cfg(test)]\nmod tests")
                .map_or(src, |idx| &src[..idx]);
            prod.lines()
                .filter(|l| !l.trim().starts_with("//"))
                .collect::<Vec<_>>()
                .join("\n")
        };

        let strict_forbidden = [
            "KeychainStore",
            "LocalFileKeychain",
            "KeychainSlot",
            "HotKeychain",
            "HotKeychainStore",
            "open_hot_keychain",
            "OwnerKeyVault",
            "OwnerKeyVaultStore",
            "open_owner_vault",
            "DeviceKeychains",
            "open_device_keychains",
            "OwnerUnlockContext",
            "Hgo1",
            "HGO1",
            "argon2",
            "ClientStore::open(",
            "sync_pen_lock_free",
            "owner_key",
            "load_owner_secret_key",
            "sk_owner",
            "sk_recovery",
            "kick_device",
            "approve_",
            "open_pobox_door",
        ];

        // 1. `daemon/api_server.rs`
        let prod_server_code = strip_tests_and_comments(include_str!("api_server.rs"));
        for forbidden in strict_forbidden {
            assert!(
                !prod_server_code.contains(forbidden),
                "api_server.rs production code MUST NOT reference `{forbidden}` (`#5608`)"
            );
        }

        // 2. `daemon/api_pobox.rs` narrow adapter (permitted strictly `HotKeychain` device/GMK access;
        //    zero KeychainStore/LocalFileKeychain/OwnerKeyVault/DeviceKeychains/Owner/recovery ops)
        let prod_pobox_code = strip_tests_and_comments(include_str!("api_pobox.rs"));
        for forbidden in [
            "KeychainStore",
            "LocalFileKeychain",
            "KeychainSlot",
            "OwnerKeyVault",
            "OwnerKeyVaultStore",
            "open_owner_vault",
            "DeviceKeychains",
            "open_device_keychains",
            "OwnerUnlockContext",
            "Hgo1",
            "HGO1",
            "argon2",
            "owner_key",
            "pending_owner_key",
            "owner_kem_key",
            "load_owner_secret_key",
            "sk_owner",
            "sk_recovery",
            "recovery",
            "sync_pen_lock_free",
            "kick_device",
            "approve_",
            "open_pobox_door",
        ] {
            assert!(
                !prod_pobox_code.contains(forbidden),
                "api_pobox.rs production code MUST NOT reference `{forbidden}` (`#5608`)"
            );
        }

        // 3. `daemon/api_dial.rs` (100% free of DaemonInner, ClientStore, store_lock, keychain, Owner ops)
        let prod_dial_code = strip_tests_and_comments(include_str!("api_dial.rs"));
        for forbidden in strict_forbidden
            .into_iter()
            .chain(["DaemonInner", "ClientStore", "store_lock"])
        {
            assert!(
                !prod_dial_code.contains(forbidden),
                "api_dial.rs production code MUST NOT reference `{forbidden}` (`#5608`)"
            );
        }

        // 4. `daemon/api_dial_adapter.rs` (narrow Weak<DaemonInner> adapter: zero ClientStore, store_lock, keychain, Owner ops)
        let prod_dial_adapter_code =
            strip_tests_and_comments(include_str!("api_dial_adapter.rs"));
        for forbidden in strict_forbidden
            .into_iter()
            .chain(["ClientStore", "store_lock"])
        {
            assert!(
                !prod_dial_adapter_code.contains(forbidden),
                "api_dial_adapter.rs production code MUST NOT reference `{forbidden}` (`#5608`)"
            );
        }

        // 5. `daemon/wake_dispatch.rs` (zero keychain handles, zero DaemonInner, zero ClientStore::open, zero store_lock, zero Owner ops)
        let prod_wake_dispatch_code =
            strip_tests_and_comments(include_str!("wake_dispatch.rs"));
        for forbidden in strict_forbidden
            .into_iter()
            .chain(["DaemonInner", "store_lock"])
        {
            assert!(
                !prod_wake_dispatch_code.contains(forbidden),
                "wake_dispatch.rs production code MUST NOT reference `{forbidden}` (`#5608`)"
            );
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn v0215_api_members_exposes_phase_b_member_id_retired_handles_and_members_can_host() {
        use super::super::api_pobox::ApiBoxFuture;
        use crate::ops::pobox::{RecipientTarget, SendDirectOutcome, SendShoutOutcome};
        use http_body_util::BodyExt as _;
        use hogman_dag::{
            AuthorityState, DirectorySnapshot, Ed25519PublicKey, Ed25519SecretKey, EntryHash,
            GeneratedRecoveryBundle, GenesisOp, Gmk, HybridKemKeyPair, LogOp, MemberProfile,
            PROTOCOL_VERSION, SigAlg, UnsignedLogEntry, WrapAlg, compute_key_commit,
            encrypt_directory, sign_device_pop, wrap_gmk,
        };

        struct NoopSender;
        impl ApiPoboxSender for NoopSender {
            fn send_text_dm<'a>(
                &'a self,
                _: GroupId,
                _: RecipientTarget,
                _: String,
            ) -> ApiBoxFuture<'a, anyhow::Result<SendDirectOutcome>> {
                unreachable!()
            }
            fn send_agent_result<'a>(
                &'a self,
                _: GroupId,
                _: Ed25519PublicKey,
                _: String,
                _: String,
                _: Vec<u8>,
            ) -> ApiBoxFuture<'a, anyhow::Result<SendDirectOutcome>> {
                unreachable!()
            }
            fn send_shout<'a>(
                &'a self,
                _: GroupId,
                _: String,
            ) -> ApiBoxFuture<'a, anyhow::Result<SendShoutOutcome>> {
                unreachable!()
            }
        }
        struct EmptyPorts;
        impl ApiProxyPortLookup for EmptyPorts {
            fn active_proxy_ports(&self) -> ApiBoxFuture<'_, HashMap<GroupId, u16>> {
                Box::pin(async { HashMap::new() })
            }
        }

        let mut rnd = [0u8; 6];
        aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd)
            .unwrap();
        let state_dir = std::env::temp_dir().join(format!("hm-api-pb-{}", hex::encode(rnd)));
        std::fs::create_dir_all(&state_dir).unwrap();

        let sk_owner = Ed25519SecretKey::generate().unwrap();
        let (group_id, rb) = GeneratedRecoveryBundle::generate_for_genesis(
            &sk_owner.public_key(),
            WrapAlg::X25519MlKem768,
        )
        .unwrap();
        let sk_dev = Ed25519SecretKey::generate().unwrap();
        let dev_pk = sk_dev.public_key();
        let dev_kem = HybridKemKeyPair::generate().unwrap();
        let dev_ek = dev_kem.public_key().unwrap();
        let gmk = Gmk::generate().unwrap();
        let mut dir = DirectorySnapshot {
            pen_name: "Ident Lab".to_owned(),
            pen_slug: "identlab".to_owned(),
            members_can_host: false,
            handles_exhausted_at_unix: Some(1_780_000_000),
            ..Default::default()
        };
        dir.members.insert(
            dev_pk,
            MemberProfile {
                handle: "alice".to_owned(),
                device_name: "mac".to_owned(),
                member_id: Some([0x11u8; 16]),
            },
        );
        dir.retired_handles.insert("oldbob".to_owned(), [0x22u8; 16]);
        let genesis = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id,
            seq: 1,
            prev_hash: EntryHash::ZERO,
            owner_epoch: 1,
            recovery_epoch: 1,
            author: sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::Genesis(Box::new(GenesisOp {
                pk_owner: sk_owner.public_key(),
                owner_key_alg: SigAlg::Ed25519,
                pk_recovery: rb.pk_recovery,
                recovery_key_alg: SigAlg::Ed25519,
                ek_recovery: rb.ek_recovery.clone(),
                enc_dk_recovery: rb.enc_dk_recovery.clone(),
                initial_device_pubkey: dev_pk,
                initial_device_key_alg: SigAlg::Ed25519,
                initial_device_ek: dev_ek.clone(),
                initial_device_pop: sign_device_pop(&sk_dev, &group_id, &dev_ek).unwrap(),
                initial_device_is_host: true,
                initial_device_wrap: wrap_gmk(&gmk, &dev_ek, &group_id, 1, 1, &dev_pk).unwrap(),
                recovery_wrap: wrap_gmk(&gmk, &rb.ek_recovery, &group_id, 1, 1, &rb.pk_recovery)
                    .unwrap(),
                key_commit: compute_key_commit(&group_id, 1, 1, &gmk),
                directory: encrypt_directory(&gmk, &group_id, 1, 1, 1, &sk_owner.public_key(), &dir)
                    .unwrap(),
                min_sig_alg: SigAlg::Ed25519,
                min_wrap_alg: WrapAlg::X25519MlKem768,
                freshness_attestation: hogman_dag::sign_genesis_freshness_attestation(
                    &rb.sk_recovery,
                    group_id,
                    unix_now_secs() - 60,
                )
                .unwrap(),
                owner_ek_hash: None,
            })),
        }
        .sign(&sk_owner)
        .unwrap();
        let auth_state = AuthorityState::from_genesis(genesis).unwrap();

        let mut store = ClientStore::open(state_dir.clone()).unwrap();
        let mut rec = PenClientRecord::new_joined_pin(
            group_id,
            auth_state.genesis_hash(),
            sk_owner.public_key(),
            dev_pk,
        );
        rec.pen_slug = "identlab".to_owned();
        rec.record_verified_authority_head(&auth_state);
        rec.directory = Some(dir);
        rec.directory_seq = 1;
        store.upsert_pen(rec).unwrap();
        store.save_pen_authority_log(&auth_state).unwrap();

        let state = ApiServerState::new(
            state_dir.clone(),
            Arc::new(Mutex::new(())),
            Arc::new(ValidatedAuthorityCache::new()),
            DeveloperApiConfig {
                enabled: true,
                allowed_pens: vec!["identlab".to_owned()],
                allowed_dial_services: Vec::new(),
                allow_dial_relay: false,
            },
            false,
            DaemonEventBus::new(),
            Arc::new(NoopSender),
            Arc::new(EmptyPorts),
            ApiServerLimits::default(),
            CancellationToken::new(),
        );
        let resp = handle_get_members(&state, "identlab").await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body_bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let parsed: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
        assert_eq!(parsed["member_ids_active"], true);
        assert_eq!(parsed["handles_exhausted"], true);
        assert_eq!(parsed["handles_exhausted_at_unix"], 1_780_000_000);
        assert_eq!(parsed["members_can_host"], false);
        assert_eq!(parsed["members"][0]["member_id"], "11".repeat(16));
        assert_eq!(parsed["retired_handles"][0]["handle"], "oldbob");
        assert_eq!(parsed["retired_handles"][0]["member_id"], "22".repeat(16));

        let _ = std::fs::remove_dir_all(&state_dir);
    }
}
