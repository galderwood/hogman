//! Public Client / `hostd` HTTP API (`axum`) for `hogman-registry`:
//! - Strict Ed25519 request-proof authentication (`verify_strict`, ±120 s skew, single-use nonce cache)
//! - Owner Priority Write Lane for `pk_owner` / `pk_recovery` mutations
//! - Linear log serialization (`409 Conflict` with current head on sequence mismatch)
//! - Self-only `1.15 KB` `WrappedGmk` fetches, out-of-line `CheckpointBlob` fetches
//! - Overwritten out-of-log `RevocationAck` receipts
//! - Domain-separated 2-step `submit_token` invites (registry never sees `bind_key`)
//! - Live `<1s` Server-Sent Events (SSE) watch stream (zero cloud kill-switch)

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::extract::{DefaultBodyLimit, Request, State};
use axum::handler::Handler;
use axum::http::StatusCode;
use axum::middleware::{self, Next};
use axum::response::Response;
use axum::routing::{get, post, put};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::relay_sync::RelaySyncService;
pub use crate::store::{
    DEFAULT_ENTRIES_PAGE_LIMIT, DirectorySnapshotMeta, DirectoryUpdateEvent, EntriesResponse,
    MAX_DIRECTORY_BODY_BYTES, MAX_ENTRIES_PAGE_BYTES, MAX_ENTRIES_PAGE_LIMIT,
};
use crate::store::{RegistryStore, WrapUpload};
use crate::{PlanTier, sha256_bytes, unix_now_secs};

mod auth;
mod handlers;
mod rate_limit;
mod resources;
mod server;
mod watch;

#[cfg(test)]
mod tests;

pub use auth::{
    RequestAuthHeaders, canonical_request_auth_message, normalize_authority, sign_request_auth,
};
pub use rate_limit::normalize_rate_limit_ip;
pub use server::{
    BoundedTcpListener, PermittedTcpStream, PublicConnectInfo, PublicHttpServer, PublicServerConfig,
};

use handlers::{
    handle_append_entry, handle_create_pen, handle_get_entries, handle_healthz,
    handle_submit_equivocation, json_no_store,
};
use rate_limit::{GenesisRateLimiter, InviteBundleRateLimiter, NonceCache, SseConnectionTracker};
use resources::{
    handle_fetch_invite_bundle, handle_get_checkpoint, handle_get_directory, handle_get_invite,
    handle_get_wrap, handle_list_revocation_acks, handle_put_directory, handle_put_revocation_ack,
    handle_register_invite, handle_submit_invite,
};
use watch::handle_watch_sse;

/// Domain prefix signed by clients and `hostd` for Ed25519 HTTP request proofs.
pub const REQUEST_AUTH_DOMAIN: &str = "hogman-registry-auth-v2";

/// Request header carrying the caller's 64-hex Ed25519 public key.
pub const HEADER_PUBKEY: &str = "x-hogman-pubkey";

/// Request header carrying the Unix timestamp (seconds) bound into the signature.
pub const HEADER_TIMESTAMP: &str = "x-hogman-timestamp";

/// Request header carrying a single-use 16..=64 hex nonce.
pub const HEADER_NONCE: &str = "x-hogman-nonce";

/// Request header carrying the 128-hex Ed25519 signature (`verify_strict`).
pub const HEADER_SIGNATURE: &str = "x-hogman-signature";

/// Request header carrying a Step-2 invite `submit_token` (alternative to `Authorization: Bearer`).
pub const HEADER_SUBMIT_TOKEN: &str = "x-hogman-submit-token";

/// Maximum allowed clock skew for signed public HTTP requests (`±120` seconds).
pub const MAX_REQUEST_CLOCK_SKEW_SECS: i64 = 120;

/// Maximum request body size on small JSON/auth/invite/ack/GET routes (64 KiB).
pub const MAX_SMALL_BODY_BYTES: usize = 64 * 1024;

/// Maximum request body size on Genesis, entry append, and equivocation upload routes (2 MiB).
pub const MAX_LARGE_BODY_BYTES: usize = 2 * 1024 * 1024;

/// Default maximum concurrent public TCP connections accepted by the HTTP listener.
pub const DEFAULT_MAX_PUBLIC_CONNECTIONS: usize = 2_048;

/// Default HTTP/1.1 header-read timeout on the public listener (`10 s`, `#4324`).
/// Bounds both initial slowloris header reads and idle HTTP/1.1 keep-alive sockets.
pub const DEFAULT_PUBLIC_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);

/// Default socket I/O idle timeout on the public listener (`60 s`, `#4324`).
/// Strictly exceeds the `15 s` SSE keep-alive interval so healthy `/watch` streams stay open
/// indefinitely while stalled or half-open sockets are reclaimed cleanly.
pub const DEFAULT_PUBLIC_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

/// Default per-request handler timeout on non-SSE public HTTP routes (30 s).
pub const DEFAULT_PUBLIC_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Default maximum concurrent SSE watch streams per pen (`503` when exceeded).
pub const DEFAULT_MAX_SSE_PER_PEN: usize = 64;

/// Default maximum concurrent SSE watch streams per verified caller public key (`503` when exceeded; `#4324`).
pub const DEFAULT_MAX_SSE_PER_CALLER: usize = 8;

/// Default maximum concurrent SSE watch streams globally (`503` when exceeded; `#4324`).
/// Strictly less than [`DEFAULT_MAX_PUBLIC_CONNECTIONS`] (`2048`), reserving 1,536 TCP slots
/// for normal API traffic even under peak SSE load.
pub const DEFAULT_MAX_SSE_GLOBAL: usize = 512;

/// Default maximum tracked unexpired auth nonces globally (fail-closed 503 when full).
pub const DEFAULT_MAX_NONCE_CACHE_ENTRIES: usize = 65_536;

/// Default maximum tracked unexpired auth nonces per caller public key (fail-closed 503 when full).
pub const DEFAULT_MAX_NONCES_PER_CALLER: usize = 1_024;

/// Default sliding window duration (seconds) for `POST /v2/pens` Genesis creation rate limiting.
pub const DEFAULT_GENESIS_RATE_WINDOW_SECS: i64 = 3_600;

/// Default maximum `POST /v2/pens` Genesis creations allowed per source IP per window.
pub const DEFAULT_GENESIS_MAX_PER_IP_PER_WINDOW: usize = 20;

/// Default maximum `POST /v2/pens` Genesis creations allowed globally per window.
pub const DEFAULT_GENESIS_MAX_GLOBAL_PER_WINDOW: usize = 1_000;

/// Default sliding window duration (seconds) for `POST /v2/invites/{invite_id}/bundle` rate limiting.
pub const DEFAULT_INVITE_BUNDLE_RATE_WINDOW_SECS: i64 = 3_600;

/// Default maximum `POST /v2/invites/{invite_id}/bundle` fetches per source IP (`/32` IPv4, `/64` IPv6) per window.
pub const DEFAULT_INVITE_BUNDLE_MAX_PER_IP_PER_WINDOW: usize = 60;

/// Default maximum `POST /v2/invites/{invite_id}/bundle` attempts per `invite_id` per window.
pub const DEFAULT_INVITE_BUNDLE_MAX_PER_INVITE_PER_WINDOW: usize = 16;

/// Clock provider function type (defaults to wall-clock Unix seconds; injectable in tests).
pub type ClockFn = Arc<dyn Fn() -> i64 + Send + Sync>;

/// Public HTTP API hardening configuration (nonce quotas, Genesis rate limits, admission gate,
/// SSE concurrency caps, per-request timeout, and optional canonical authority pinning).
#[derive(Clone)]
pub struct PublicApiConfig {
    /// Maximum unexpired auth nonces tracked globally (fails closed with 503 when full).
    pub max_nonce_cache_entries: usize,
    /// Maximum unexpired auth nonces tracked per caller public key (fails closed with 503 when full).
    pub max_nonces_per_caller: usize,
    /// Sliding window length (seconds) for `POST /v2/pens` Genesis rate limiting.
    pub genesis_rate_window_secs: i64,
    /// Maximum `POST /v2/pens` Genesis requests per source IP (`/32` IPv4, `/64` IPv6) per window (`0` disables per-IP cap).
    pub genesis_max_per_ip_per_window: usize,
    /// Maximum `POST /v2/pens` Genesis requests globally per window (`0` disables global cap).
    pub genesis_max_global_per_window: usize,
    /// Optional shared Bearer admission token required on `POST /v2/pens` via
    /// `Authorization: Bearer <token>` (compared in constant time).
    pub genesis_admission_token: Option<String>,
    /// Maximum concurrent SSE watch streams per pen (`503` when exceeded).
    pub max_sse_per_pen: usize,
    /// Maximum concurrent SSE watch streams per verified caller `Ed25519PublicKey` (`503` when exceeded; `#4324`).
    pub max_sse_per_caller: usize,
    /// Maximum concurrent SSE watch streams globally (`503` when exceeded).
    pub max_sse_global: usize,
    /// Per-request handler timeout for non-SSE public routes (never applied to SSE `/watch`).
    pub request_timeout: Duration,
    /// Optional canonical public registry authority (`host` or `host:port`, normalized lowercase
    /// without default `:443`/`:80`). When `Some`, incoming `Host` MUST match and request
    /// signatures are verified strictly against this authority to prevent staging↔prod replay.
    pub public_authority: Option<String>,
    /// Sliding window length (seconds) for `POST /v2/invites/{invite_id}/bundle` rate limiting.
    pub invite_bundle_rate_window_secs: i64,
    /// Maximum `POST /v2/invites/{invite_id}/bundle` fetches per source IP (`/32` IPv4, `/64` IPv6) per window (`0` disables).
    pub invite_bundle_max_per_ip_per_window: usize,
    /// Maximum `POST /v2/invites/{invite_id}/bundle` attempts per `invite_id` per window (`0` disables).
    pub invite_bundle_max_per_invite_per_window: usize,
}

impl Default for PublicApiConfig {
    fn default() -> Self {
        Self {
            max_nonce_cache_entries: DEFAULT_MAX_NONCE_CACHE_ENTRIES,
            max_nonces_per_caller: DEFAULT_MAX_NONCES_PER_CALLER,
            genesis_rate_window_secs: DEFAULT_GENESIS_RATE_WINDOW_SECS,
            genesis_max_per_ip_per_window: DEFAULT_GENESIS_MAX_PER_IP_PER_WINDOW,
            genesis_max_global_per_window: DEFAULT_GENESIS_MAX_GLOBAL_PER_WINDOW,
            genesis_admission_token: None,
            max_sse_per_pen: DEFAULT_MAX_SSE_PER_PEN,
            max_sse_per_caller: DEFAULT_MAX_SSE_PER_CALLER,
            max_sse_global: DEFAULT_MAX_SSE_GLOBAL,
            request_timeout: DEFAULT_PUBLIC_REQUEST_TIMEOUT,
            public_authority: None,
            invite_bundle_rate_window_secs: DEFAULT_INVITE_BUNDLE_RATE_WINDOW_SECS,
            invite_bundle_max_per_ip_per_window: DEFAULT_INVITE_BUNDLE_MAX_PER_IP_PER_WINDOW,
            invite_bundle_max_per_invite_per_window:
                DEFAULT_INVITE_BUNDLE_MAX_PER_INVITE_PER_WINDOW,
        }
    }
}

impl fmt::Debug for PublicApiConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PublicApiConfig")
            .field("max_nonce_cache_entries", &self.max_nonce_cache_entries)
            .field("max_nonces_per_caller", &self.max_nonces_per_caller)
            .field("genesis_rate_window_secs", &self.genesis_rate_window_secs)
            .field(
                "genesis_max_per_ip_per_window",
                &self.genesis_max_per_ip_per_window,
            )
            .field(
                "genesis_max_global_per_window",
                &self.genesis_max_global_per_window,
            )
            .field(
                "has_genesis_admission_token",
                &self.genesis_admission_token.is_some(),
            )
            .field("max_sse_per_pen", &self.max_sse_per_pen)
            .field("max_sse_per_caller", &self.max_sse_per_caller)
            .field("max_sse_global", &self.max_sse_global)
            .field("request_timeout", &self.request_timeout)
            .field("public_authority", &self.public_authority)
            .field(
                "invite_bundle_rate_window_secs",
                &self.invite_bundle_rate_window_secs,
            )
            .field(
                "invite_bundle_max_per_ip_per_window",
                &self.invite_bundle_max_per_ip_per_window,
            )
            .field(
                "invite_bundle_max_per_invite_per_window",
                &self.invite_bundle_max_per_invite_per_window,
            )
            .finish()
    }
}

/// Shared state mounted into the public `axum` [`Router`].
#[derive(Clone)]
pub struct PublicApiState {
    pub store: Arc<RegistryStore>,
    pub relay_sync: Arc<RelaySyncService>,
    nonce_cache: Arc<NonceCache>,
    genesis_rate_limiter: Arc<GenesisRateLimiter>,
    invite_bundle_rate_limiter: Arc<InviteBundleRateLimiter>,
    genesis_admission_token_sha256: Option<[u8; 32]>,
    sse_tracker: Arc<SseConnectionTracker>,
    request_timeout: Duration,
    public_authority: Option<std::result::Result<String, String>>,
    clock: ClockFn,
}

impl fmt::Debug for PublicApiState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PublicApiState")
            .field("store", &self.store)
            .field("relay_sync", &self.relay_sync)
            .field(
                "has_genesis_admission_token",
                &self.genesis_admission_token_sha256.is_some(),
            )
            .field("request_timeout", &self.request_timeout)
            .field("has_public_authority", &self.public_authority.is_some())
            .finish()
    }
}

impl PublicApiState {
    /// Constructs a new [`PublicApiState`] backed by the wall-clock Unix timer and default config.
    pub fn new(store: Arc<RegistryStore>, relay_sync: Arc<RelaySyncService>) -> Self {
        Self::with_config(store, relay_sync, PublicApiConfig::default())
    }

    /// Constructs a [`PublicApiState`] with custom [`PublicApiConfig`] and wall-clock Unix timer.
    pub fn with_config(
        store: Arc<RegistryStore>,
        relay_sync: Arc<RelaySyncService>,
        config: PublicApiConfig,
    ) -> Self {
        Self::with_config_and_clock(store, relay_sync, config, Arc::new(unix_now_secs))
    }

    /// Constructs a [`PublicApiState`] with a custom clock and default config (for deterministic time tests).
    pub fn with_clock(
        store: Arc<RegistryStore>,
        relay_sync: Arc<RelaySyncService>,
        clock: ClockFn,
    ) -> Self {
        Self::with_config_and_clock(store, relay_sync, PublicApiConfig::default(), clock)
    }

    /// Constructs a [`PublicApiState`] with both custom [`PublicApiConfig`] and custom clock.
    pub fn with_config_and_clock(
        store: Arc<RegistryStore>,
        relay_sync: Arc<RelaySyncService>,
        config: PublicApiConfig,
        clock: ClockFn,
    ) -> Self {
        let genesis_admission_token_sha256 = config
            .genesis_admission_token
            .as_deref()
            .filter(|t| !t.is_empty())
            .map(|t| sha256_bytes(t.as_bytes()));
        let public_authority = config
            .public_authority
            .as_deref()
            .map(|raw| normalize_authority(raw).map_err(|e| e.to_string()));
        Self {
            store,
            relay_sync,
            nonce_cache: Arc::new(NonceCache::new(
                config.max_nonce_cache_entries,
                config.max_nonces_per_caller,
            )),
            genesis_rate_limiter: Arc::new(GenesisRateLimiter::new(
                config.genesis_rate_window_secs,
                config.genesis_max_per_ip_per_window,
                config.genesis_max_global_per_window,
            )),
            invite_bundle_rate_limiter: Arc::new(InviteBundleRateLimiter::new(
                config.invite_bundle_rate_window_secs,
                config.invite_bundle_max_per_ip_per_window,
                config.invite_bundle_max_per_invite_per_window,
            )),
            genesis_admission_token_sha256,
            sse_tracker: Arc::new(SseConnectionTracker::new(
                config.max_sse_per_pen,
                config.max_sse_per_caller,
                config.max_sse_global,
            )),
            request_timeout: if config.request_timeout.is_zero() {
                DEFAULT_PUBLIC_REQUEST_TIMEOUT
            } else {
                config.request_timeout
            },
            public_authority,
            clock,
        }
    }

    fn now_unix(&self) -> i64 {
        (self.clock)()
    }
}

async fn request_timeout_middleware(
    State(state): State<PublicApiState>,
    req: Request,
    next: Next,
) -> Response {
    match tokio::time::timeout(state.request_timeout, next.run(req)).await {
        Ok(resp) => resp,
        Err(_) => json_no_store(
            StatusCode::REQUEST_TIMEOUT,
            serde_json::json!({ "error": "request timed out" }),
        ),
    }
}

/// Builds the complete public client / `hostd` HTTP [`Router`] with tight per-route body caps
/// (`64 KiB` small JSON/auth/invite/ack/GET routes, `2 MiB` Genesis/entries/equivocation routes)
/// and bounded per-request handler timeouts on non-SSE routes (`#4322 #10`).
pub fn build_public_router(state: PublicApiState) -> Router {
    let non_sse_routes = Router::new()
        .route("/healthz", get(handle_healthz))
        .route(
            "/v2/pens",
            post(handle_create_pen.layer(DefaultBodyLimit::max(MAX_LARGE_BODY_BYTES))),
        )
        .route(
            "/v2/pens/{group_id}/entries",
            post(handle_append_entry.layer(DefaultBodyLimit::max(MAX_LARGE_BODY_BYTES)))
                .get(handle_get_entries),
        )
        .route(
            "/v2/pens/{group_id}/equivocation",
            post(handle_submit_equivocation.layer(DefaultBodyLimit::max(MAX_LARGE_BODY_BYTES))),
        )
        .route(
            "/v2/pens/{group_id}/wraps/{owner_epoch}/{gmk_epoch}/{device_pubkey}",
            get(handle_get_wrap),
        )
        .route(
            "/v2/pens/{group_id}/checkpoints/{blob_hash}",
            get(handle_get_checkpoint),
        )
        .route(
            "/v2/pens/{group_id}/directory",
            put(handle_put_directory.layer(DefaultBodyLimit::max(MAX_DIRECTORY_BODY_BYTES)))
                .get(handle_get_directory),
        )
        .route(
            "/v2/pens/{group_id}/revocation-ack",
            put(handle_put_revocation_ack).post(handle_put_revocation_ack),
        )
        .route(
            "/v2/pens/{group_id}/revocation-acks",
            get(handle_list_revocation_acks),
        )
        .route(
            "/v2/invites/{invite_id}/bundle",
            post(handle_fetch_invite_bundle),
        )
        .route("/v2/pens/{group_id}/invites", post(handle_register_invite))
        .route(
            "/v2/pens/{group_id}/invites/{invite_id}",
            get(handle_get_invite),
        )
        .route(
            "/v2/pens/{group_id}/invites/{invite_id}/submit",
            post(handle_submit_invite),
        )
        .layer(DefaultBodyLimit::max(MAX_SMALL_BODY_BYTES))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            request_timeout_middleware,
        ));

    // Long-lived SSE watch stream intentionally omits the non-SSE request timeout middleware.
    let sse_routes = Router::new()
        .route("/v2/pens/{group_id}/watch", get(handle_watch_sse))
        .layer(DefaultBodyLimit::max(MAX_SMALL_BODY_BYTES));

    non_sse_routes.merge(sse_routes).with_state(state)
}

// ---- Wire request & response structs ----

/// Request body for `POST /v2/pens`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreatePenRequest {
    pub entry_cbor_hex: String,
    #[serde(default)]
    pub wraps: Vec<WrapUpload>,
}

/// Request body for `POST /v2/pens/{group_id}/entries`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppendEntryRequest {
    pub entry_cbor_hex: String,
    #[serde(default)]
    pub checkpoint_blob_cbor_hex: Option<String>,
    #[serde(default)]
    pub wraps: Vec<WrapUpload>,
}

/// Request body for `POST /v2/pens/{group_id}/equivocation`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubmitEquivocationRequest {
    pub entry_cbor_hex: String,
}

/// Success response for `POST /v2/pens` and `POST /v2/pens/{group_id}/entries`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommitResponse {
    pub group_id: String,
    pub seq: u64,
    pub owner_epoch: u64,
    pub recovery_epoch: u64,
    pub gmk_epoch: u64,
    pub entry_hash: String,
    pub plan_tier: PlanTier,
    pub pinned_relay_url: String,
    pub allowed_relay_urls: Vec<String>,
}

/// Query string parameters for `GET /v2/pens/{group_id}/watch`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct SinceSeqQuery {
    #[serde(default)]
    pub since_seq: Option<u64>,
}

/// Query string parameters for paginated `GET /v2/pens/{group_id}/entries`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct EntriesQuery {
    #[serde(default)]
    pub since_seq: Option<u64>,
    #[serde(default)]
    pub limit: Option<usize>,
}

/// Request body for `POST /v2/pens/{group_id}/invites`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisterInviteRequest {
    pub invite_id: String,
    pub submit_token_hash: String,
    pub ttl_secs: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fetch_token_hash_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enc_bundle_cbor_hex: Option<String>,
}

/// Request body for `POST /v2/invites/{invite_id}/bundle`.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct FetchInviteBundleRequest {
    pub fetch_token_hex: String,
}

impl fmt::Debug for FetchInviteBundleRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FetchInviteBundleRequest")
            .field("fetch_token_hex", &"<redacted>")
            .finish()
    }
}

/// Success response body for `POST /v2/invites/{invite_id}/bundle`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FetchInviteBundleResponse {
    pub enc_bundle_cbor_hex: String,
}

/// Optional JSON wrapper accepted on `PUT /v2/pens/{group_id}/revocation-ack`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct JsonRevocationAckBody {
    ack_cbor_hex: String,
}

/// Optional JSON wrapper accepted on `POST /v2/pens/{group_id}/invites/{invite_id}/submit`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct JsonInviteSubmitBody {
    submission_cbor_hex: String,
}
