//! Hardened direct `http://127.0.0.1:<ephemeral>/` Local Admin UI for Hogman V2.
//!
//! Security contracts implemented (V2 Blueprint Section 4.3.4):
//! - Binds directly to an ephemeral `127.0.0.1:0` loopback port (Windows `SO_EXCLUSIVEADDRUSE`
//!   via `socket2`), with zero `file://` trampoline and zero secrets in URL, `argv`, or temp files.
//! - Wraps every accepted `TcpStream` in [`crate::cookie_filter::CookieDiscardStream`] *before*
//!   `hyper`, defeating loopback `431` cookie-bomb DoS (`800 KiB` `Cookie:` succeeds with `200 OK`,
//!   `2 MiB` discard cap, `16 KiB` non-Cookie cap).
//! - Caps concurrent connections to `<= 32` (transferring `OwnedSemaphorePermit` into upgraded
//!   WebSocket tasks) and enforces a `5 s` header read timeout with `TokioTimer::new()`.
//! - Pins exact `Host == 127.0.0.1:<exact-ephemeral-port>` on every request (DNS-rebinding defense).
//! - Emits strict security headers on every HTTP response (`X-Frame-Options: DENY`, strict CSP with
//!   `frame-ancestors 'none'`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`,
//!   `X-Content-Type-Options: nosniff`) and NEVER sets cookies.
//! - Authenticates via single-use `>= 64`-bit (80-bit Base32) pairing code with 120 s TTL and
//!   **max 5 global failed attempts across all connections → immediate invalidation & forced
//!   regeneration**, constant-time compared (`subtle::ConstantTimeEq`).
//! - `POST /api/login` requires genuine `Sec-Fetch-Site: same-origin` + exact `Origin` and mints
//!   a 256-bit Bearer token stored strictly in browser `sessionStorage`.
//! - WebSocket `/api/ws` requires exact `Origin` + `Sec-Fetch-Site: same-origin`, rejects query
//!   parameters (no token in URL), and enforces first-frame Bearer auth.
//! - High-privilege Owner mutations (`RotateOwner`, `RotateRecoveryKey`, `RevokeDevice`,
//!   `GrantSubPenAdmin`) require explicit approval via [`OwnerConfirmGate`].

use std::collections::HashMap;
use std::convert::Infallible;
use std::fmt;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use aws_lc_rs::digest::{SHA1_FOR_LEGACY_USE_ONLY, digest};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use bytes::Bytes;
use data_encoding::{BASE32_NOPAD, BASE64};
use futures_util::{SinkExt, StreamExt};
use http::{HeaderName, HeaderValue, Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::server::conn::http1 as server_http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use thiserror::Error;
use tokio::sync::{OwnedSemaphorePermit, RwLock, Semaphore, watch};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tokio_websockets::{CloseCode, Limits, Message, ServerBuilder};
use tracing::debug;
use zeroize::{Zeroize, Zeroizing};

use crate::cookie_filter::CookieDiscardStream;
use crate::net_bind::bind_exclusive_loopback;
use crate::peer_uid::verify_loopback_tcp_peer_uid_async;

/// Hard maximum concurrent connections for the Local Admin UI (`<= 32`).
pub const MAX_ADMIN_CONNECTIONS: usize = 32;

/// Default header read timeout for HTTP/1.1 requests (5 s).
pub const ADMIN_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(5);

/// Default single-use pairing code TTL (120 s).
pub const DEFAULT_PAIRING_TTL: Duration = Duration::from_secs(120);

/// Maximum global failed pairing attempts across all connections before immediate invalidation.
pub const MAX_GLOBAL_PAIRING_FAILURES: u32 = 5;

/// First-frame Bearer auth timeout on WebSocket `/api/ws` (5 s).
pub const WS_FIRST_FRAME_AUTH_TIMEOUT: Duration = Duration::from_secs(5);

/// Default finite TTL for authenticated Admin UI Bearer sessions (30 minutes).
pub const DEFAULT_SESSION_TTL: Duration = Duration::from_secs(30 * 60);

/// Maximum JSON request body size accepted by Admin API endpoints (16 KiB).
const MAX_JSON_BODY_BYTES: usize = 16 * 1024;

/// Maximum active Bearer sessions kept in memory.
const MAX_ACTIVE_SESSIONS: usize = 64;

/// RFC 6455 §1.3 WebSocket GUID for `Sec-WebSocket-Accept`.
const WS_ACCEPT_GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// Non-standard `Sec-Fetch-Site` header name.
const HEADER_SEC_FETCH_SITE: HeaderName = HeaderName::from_static("sec-fetch-site");

/// Non-standard `X-Frame-Options` header name.
const HEADER_X_FRAME_OPTIONS: HeaderName = HeaderName::from_static("x-frame-options");

/// Non-standard `Content-Security-Policy` header name.
const HEADER_CSP: HeaderName = HeaderName::from_static("content-security-policy");

/// Errors produced by the Local Admin UI server.
#[derive(Debug, Error)]
pub enum AdminUiError {
    #[error("CSPRNG entropy generation failed")]
    Entropy,

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// High-privilege Owner mutation kinds requiring explicit CLI/tray confirmation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OwnerMutationKind {
    RotateOwner,
    RotateRecoveryKey,
    RevokeDevice,
    GrantSubPenAdmin,
}

/// Request payload for a high-privilege Owner mutation submitted via the Admin UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnerMutationRequest {
    pub kind: OwnerMutationKind,
    pub pen_slug: String,
    pub target: String,
    #[serde(default)]
    pub summary: String,
    /// Optional list of previously revoked devices that will be reactivated by a
    /// `RotateOwner(rollback_to_seq)` rollback (`#4322` Low).
    #[serde(default)]
    pub reactivated_devices: Vec<crate::state::ReactivatedDevice>,
}

/// Outcome of an [`OwnerConfirmGate`] confirmation check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OwnerConfirmDecision {
    Approved,
    Denied(String),
}

/// Boxed `Send` future alias for [`OwnerConfirmGate`].
pub type ConfirmFuture<'a> = Pin<Box<dyn Future<Output = OwnerConfirmDecision> + Send + 'a>>;

/// Explicit CLI or system-tray confirmation hook required before executing any
/// high-privilege Owner mutation (`RotateOwner`, `RotateRecoveryKey`, `RevokeDevice`,
/// `GrantSubPenAdmin`).
pub trait OwnerConfirmGate: fmt::Debug + Send + Sync + 'static {
    fn confirm(&self, request: &OwnerMutationRequest) -> ConfirmFuture<'_>;
}

/// Fail-closed default [`OwnerConfirmGate`] that denies all high-privilege Owner
/// mutations unless an interactive CLI/tray confirmation gate is explicitly wired.
#[derive(Debug, Default, Clone, Copy)]
pub struct DenyAllOwnerConfirmGate;

impl OwnerConfirmGate for DenyAllOwnerConfirmGate {
    fn confirm(&self, request: &OwnerMutationRequest) -> ConfirmFuture<'_> {
        let kind = request.kind;
        Box::pin(async move {
            OwnerConfirmDecision::Denied(format!(
                "CLI or tray confirmation required to approve {kind:?}"
            ))
        })
    }
}

/// Read-only dashboard snapshot displayed by the Local Admin UI.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminDashboardSnapshot {
    pub pens: Vec<AdminPenView>,
    pub applied_mutations: Vec<String>,
}

/// Pen summary shown in the Local Admin UI dashboard.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminPenView {
    pub pen_slug: String,
    pub pen_apex: String,
    pub pen_name: String,
    pub status: String,
    pub owner_epoch: u64,
    pub gmk_epoch: u64,
    pub head_seq: u64,
    pub proxy_port: Option<u16>,
    pub members: Vec<AdminMemberView>,
    pub subpens: Vec<AdminSubPenView>,
    pub shares: Vec<AdminShareView>,
}

/// Member summary shown in the Local Admin UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminMemberView {
    pub handle: String,
    pub device_name: String,
    pub device_pubkey_hex: String,
    pub is_host: bool,
}

/// Sub-Pen summary shown in the Local Admin UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminSubPenView {
    pub slug: String,
    pub name: String,
    pub member_count: usize,
}

/// Share summary shown in the Local Admin UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminShareView {
    pub share_slug: String,
    pub subpen_slug: Option<String>,
    pub fqdn: String,
    pub display_name: String,
}

/// Configuration for [`AdminUiServer`].
#[derive(Clone)]
pub struct AdminUiConfig {
    /// Maximum concurrent TCP/WebSocket connections (clamped to `1..=32`).
    pub max_connections: usize,
    /// HTTP/1.1 header read timeout.
    pub header_read_timeout: Duration,
    /// Single-use pairing code TTL (default `120 s`).
    pub pairing_ttl: Duration,
    /// Authenticated Bearer session TTL (default `30 min`).
    pub session_ttl: Duration,
    /// WebSocket first-frame auth timeout (default `5 s`).
    pub ws_auth_timeout: Duration,
    /// Explicit CLI/tray confirmation gate for high-privilege Owner mutations.
    pub owner_confirm_gate: Arc<dyn OwnerConfirmGate>,
    /// Initial pen/member/Sub-Pen/share snapshot rendered by the Admin UI.
    pub initial_snapshot: AdminDashboardSnapshot,
}

impl fmt::Debug for AdminUiConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AdminUiConfig")
            .field("max_connections", &self.max_connections)
            .field("header_read_timeout", &self.header_read_timeout)
            .field("pairing_ttl", &self.pairing_ttl)
            .field("session_ttl", &self.session_ttl)
            .field("ws_auth_timeout", &self.ws_auth_timeout)
            .field("owner_confirm_gate", &self.owner_confirm_gate)
            .finish()
    }
}

impl Default for AdminUiConfig {
    fn default() -> Self {
        Self {
            max_connections: MAX_ADMIN_CONNECTIONS,
            header_read_timeout: ADMIN_HEADER_READ_TIMEOUT,
            pairing_ttl: DEFAULT_PAIRING_TTL,
            session_ttl: DEFAULT_SESSION_TTL,
            ws_auth_timeout: WS_FIRST_FRAME_AUTH_TIMEOUT,
            owner_confirm_gate: Arc::new(DenyAllOwnerConfirmGate),
            initial_snapshot: AdminDashboardSnapshot::default(),
        }
    }
}

/// Pairing code status returned by [`PairingCodeManager::verify_and_consume`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PairingVerifyResult {
    Valid,
    Invalid { remaining_attempts: u32 },
    LockedOutInvalidated,
    ExpiredOrConsumed,
}

struct PairingInner {
    /// Canonical 16-char Base32 pairing code (80 bits of CSPRNG entropy >= 64 bits).
    active_code: Option<Zeroizing<String>>,
    issued_at: Instant,
    ttl: Duration,
    failed_attempts: u32,
    locked_out: bool,
    generation: u64,
}

/// Thread-safe global pairing-code manager enforcing:
/// - `>= 64`-bit CSPRNG entropy (80 bits formatted as `XXXX-XXXX-XXXX-XXXX`)
/// - single-use + 120 s TTL
/// - max 5 global failed attempts across all connections → immediate invalidation
/// - constant-time comparison (`subtle::ConstantTimeEq`)
struct PairingCodeManager {
    inner: Mutex<PairingInner>,
}

impl PairingCodeManager {
    fn new(ttl: Duration) -> Result<(Self, Zeroizing<String>), AdminUiError> {
        let code = generate_pairing_code_80bit()?;
        let display = format_pairing_code(&code);
        let mgr = Self {
            inner: Mutex::new(PairingInner {
                active_code: Some(code),
                issued_at: Instant::now(),
                ttl,
                failed_attempts: 0,
                locked_out: false,
                generation: 1,
            }),
        };
        Ok((mgr, display))
    }

    fn regenerate(&self) -> Result<Zeroizing<String>, AdminUiError> {
        let code = generate_pairing_code_80bit()?;
        let display = format_pairing_code(&code);
        let mut guard = self.inner.lock().expect("pairing lock poisoned");
        guard.active_code = Some(code);
        guard.issued_at = Instant::now();
        guard.failed_attempts = 0;
        guard.locked_out = false;
        guard.generation = guard.generation.saturating_add(1);
        Ok(display)
    }

    fn is_locked_out(&self) -> bool {
        self.inner.lock().expect("pairing lock poisoned").locked_out
    }

    fn has_active_code(&self) -> bool {
        let guard = self.inner.lock().expect("pairing lock poisoned");
        guard.active_code.is_some() && guard.issued_at.elapsed() <= guard.ttl && !guard.locked_out
    }

    fn verify_and_consume(&self, presented: &str) -> PairingVerifyResult {
        let normalized = normalize_pairing_code(presented);
        let mut guard = self.inner.lock().expect("pairing lock poisoned");

        if guard.locked_out {
            return PairingVerifyResult::LockedOutInvalidated;
        }

        let Some(active) = guard.active_code.as_ref() else {
            return PairingVerifyResult::ExpiredOrConsumed;
        };

        if guard.issued_at.elapsed() > guard.ttl {
            guard.active_code = None;
            return PairingVerifyResult::ExpiredOrConsumed;
        }

        let matched = normalized.len() == active.len()
            && bool::from(normalized.as_bytes().ct_eq(active.as_bytes()));

        if matched {
            // Single-use: consume immediately.
            guard.active_code = None;
            guard.failed_attempts = 0;
            PairingVerifyResult::Valid
        } else {
            guard.failed_attempts = guard.failed_attempts.saturating_add(1);
            if guard.failed_attempts >= MAX_GLOBAL_PAIRING_FAILURES {
                // Immediately invalidate active code & require forced regeneration.
                guard.active_code = None;
                guard.locked_out = true;
                PairingVerifyResult::LockedOutInvalidated
            } else {
                PairingVerifyResult::Invalid {
                    remaining_attempts: MAX_GLOBAL_PAIRING_FAILURES - guard.failed_attempts,
                }
            }
        }
    }
}

struct SessionEntry {
    created_at: Instant,
    expires_at: Instant,
}

/// Stores active 256-bit Bearer tokens (keyed by BLAKE3 hash of raw token bytes,
/// verified in constant time, bounded by a finite session TTL, and wired to a
/// revocation watch channel so active WebSockets terminate immediately on logout).
struct SessionStore {
    ttl: Duration,
    tokens: Mutex<HashMap<[u8; 32], SessionEntry>>,
    revocation_tx: watch::Sender<u64>,
}

impl SessionStore {
    fn new(ttl: Duration) -> Self {
        let (revocation_tx, _rx) = watch::channel(0u64);
        Self {
            ttl,
            tokens: Mutex::new(HashMap::new()),
            revocation_tx,
        }
    }

    fn subscribe_revocations(&self) -> watch::Receiver<u64> {
        self.revocation_tx.subscribe()
    }

    fn issue(&self) -> Result<Zeroizing<String>, AdminUiError> {
        let mut raw = [0u8; 32];
        SystemRandom::new()
            .fill(&mut raw)
            .map_err(|_| AdminUiError::Entropy)?;
        let token_hex = Zeroizing::new(hex::encode(raw));
        let digest_key = *blake3::hash(token_hex.as_bytes()).as_bytes();
        raw.zeroize();

        let now = Instant::now();
        let evicted = {
            let mut guard = self.tokens.lock().expect("session store lock poisoned");
            guard.retain(|_, entry| entry.expires_at > now);
            let mut evicted = false;
            if guard.len() >= MAX_ACTIVE_SESSIONS
                && let Some(oldest_key) = guard
                    .iter()
                    .min_by_key(|(_, entry)| entry.created_at)
                    .map(|(k, _)| *k)
            {
                guard.remove(&oldest_key);
                evicted = true;
            }
            guard.insert(
                digest_key,
                SessionEntry {
                    created_at: now,
                    expires_at: now + self.ttl,
                },
            );
            evicted
        };
        if evicted {
            self.revocation_tx.send_modify(|v| *v = v.wrapping_add(1));
        }
        Ok(token_hex)
    }

    fn prune_expired(&self) {
        let now = Instant::now();
        let mut guard = self.tokens.lock().expect("session store lock poisoned");
        guard.retain(|_, entry| entry.expires_at > now);
    }

    fn verify_hash_with_expiry(&self, presented_hash: &[u8; 32]) -> Option<Instant> {
        let now = Instant::now();
        let mut guard = self.tokens.lock().expect("session store lock poisoned");
        guard.retain(|_, entry| entry.expires_at > now);
        let mut found = subtle::Choice::from(0u8);
        let mut matched_expiry: Option<Instant> = None;
        for (stored_hash, entry) in guard.iter() {
            let eq = stored_hash.ct_eq(presented_hash);
            if bool::from(eq) {
                matched_expiry = Some(entry.expires_at);
            }
            found |= eq;
        }
        if bool::from(found) {
            matched_expiry
        } else {
            None
        }
    }

    fn verify_with_expiry(&self, presented_token: &str) -> Option<([u8; 32], Instant)> {
        if presented_token.len() != 64 {
            return None;
        }
        let presented_hash = *blake3::hash(presented_token.as_bytes()).as_bytes();
        self.verify_hash_with_expiry(&presented_hash)
            .map(|expires_at| (presented_hash, expires_at))
    }

    fn verify(&self, presented_token: &str) -> bool {
        self.verify_with_expiry(presented_token).is_some()
    }

    fn verify_hash(&self, presented_hash: &[u8; 32]) -> bool {
        self.verify_hash_with_expiry(presented_hash).is_some()
    }

    fn revoke(&self, presented_token: &str) {
        if presented_token.len() != 64 {
            return;
        }
        let presented_hash = *blake3::hash(presented_token.as_bytes()).as_bytes();
        let removed = {
            let mut guard = self.tokens.lock().expect("session store lock poisoned");
            guard.remove(&presented_hash).is_some()
        };
        if removed {
            self.revocation_tx.send_modify(|v| *v = v.wrapping_add(1));
        }
    }
}

struct AdminState {
    expected_host: String,
    expected_origin: String,
    csp_header: HeaderValue,
    pairing: PairingCodeManager,
    sessions: SessionStore,
    snapshot: RwLock<AdminDashboardSnapshot>,
    owner_confirm_gate: Arc<dyn OwnerConfirmGate>,
    ws_auth_timeout: Duration,
}

/// Running hardened Local Admin UI server bound to `http://127.0.0.1:<ephemeral>/`.
pub struct AdminUiServer {
    local_addr: SocketAddr,
    initial_pairing_code: Zeroizing<String>,
    state: Arc<AdminState>,
    cancel: CancellationToken,
    server_task: Option<JoinHandle<()>>,
}

impl fmt::Debug for AdminUiServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AdminUiServer")
            .field("local_addr", &self.local_addr)
            .field("url", &self.url())
            .field("pairing_code", &"<redacted>")
            .finish()
    }
}

impl AdminUiServer {
    /// Starts the Local Admin UI on an ephemeral `127.0.0.1:0` loopback port.
    pub async fn start(config: AdminUiConfig) -> Result<Self, AdminUiError> {
        let listener = bind_exclusive_loopback(0)?;
        let local_addr = listener.local_addr()?;
        let port = local_addr.port();

        let expected_host = format!("127.0.0.1:{port}");
        let expected_origin = format!("http://127.0.0.1:{port}");
        let csp = format!(
            "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; connect-src 'self' ws://127.0.0.1:{port}"
        );
        let csp_header = HeaderValue::from_str(&csp).expect("valid static CSP header");

        let (pairing, initial_pairing_code) = PairingCodeManager::new(config.pairing_ttl)?;
        let state = Arc::new(AdminState {
            expected_host,
            expected_origin,
            csp_header,
            pairing,
            sessions: SessionStore::new(config.session_ttl),
            snapshot: RwLock::new(config.initial_snapshot),
            owner_confirm_gate: config.owner_confirm_gate,
            ws_auth_timeout: config.ws_auth_timeout,
        });

        let max_conns = config.max_connections.clamp(1, MAX_ADMIN_CONNECTIONS);
        let permits = Arc::new(Semaphore::new(max_conns));
        let header_timeout = config.header_read_timeout;
        let cancel = CancellationToken::new();

        let accept_cancel = cancel.clone();
        let accept_state = state.clone();
        let server_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = accept_cancel.cancelled() => break,
                    accepted = listener.accept() => {
                        let (stream, peer) = match accepted {
                            Ok(pair) => pair,
                            Err(err) => {
                                debug!(%err, "admin UI accept error");
                                continue;
                            }
                        };
                        let Ok(permit) = permits.clone().try_acquire_owned() else {
                            debug!("admin UI reached <= 32 connection cap; dropping socket");
                            drop(stream);
                            continue;
                        };
                        let _ = stream.set_nodelay(true);

                        let conn_state = accept_state.clone();
                        let conn_cancel = accept_cancel.clone();
                        let conn_permit = Arc::new(Mutex::new(Some(permit)));
                        let conn_local_addr = local_addr;

                        tokio::spawn(async move {
                            // Verify local loopback TCP peer UID BEFORE reading any HTTP bytes (#4322 #6).
                            if let Err(err) =
                                verify_loopback_tcp_peer_uid_async(peer, conn_local_addr).await
                            {
                                debug!(%peer, %err, "admin UI rejected local TCP peer UID");
                                drop(stream);
                                drop(conn_permit);
                                return;
                            }
                            // Pre-hyper streaming O(1) RAM Cookie: discard filter.
                            let filtered = CookieDiscardStream::new(stream);
                            let io = TokioIo::new(filtered);
                            let svc_permit = conn_permit.clone();
                            let svc_cancel = conn_cancel.clone();
                            let svc = service_fn(move |req: Request<Incoming>| {
                                let st = conn_state.clone();
                                let p = svc_permit.clone();
                                let c = svc_cancel.clone();
                                async move {
                                    Ok::<_, Infallible>(
                                        handle_admin_request(req, st, p, c).await,
                                    )
                                }
                            });

                            let conn = server_http1::Builder::new()
                                .timer(TokioTimer::new())
                                .header_read_timeout(header_timeout)
                                .serve_connection(io, svc)
                                .with_upgrades();

                            tokio::select! {
                                _ = conn_cancel.cancelled() => {}
                                res = conn => {
                                    if let Err(err) = res {
                                        debug!(%err, "admin UI connection ended");
                                    }
                                }
                            }
                            drop(conn_permit);
                        });
                    }
                }
            }
        });

        Ok(Self {
            local_addr,
            initial_pairing_code,
            state,
            cancel,
            server_task: Some(server_task),
        })
    }

    /// Returns the bound `127.0.0.1:<ephemeral>` socket address.
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Returns the direct Admin UI URL (`http://127.0.0.1:<ephemeral>/` — zero secrets in URL).
    pub fn url(&self) -> String {
        format!("http://127.0.0.1:{}/", self.local_addr.port())
    }

    /// Returns the initial single-use `>= 64`-bit pairing code formatted for CLI/tray display.
    pub fn initial_pairing_code(&self) -> &str {
        &self.initial_pairing_code
    }

    /// Forces regeneration of a fresh single-use 80-bit pairing code and clears lockout state.
    pub fn regenerate_pairing_code(&self) -> Result<Zeroizing<String>, AdminUiError> {
        self.state.pairing.regenerate()
    }

    /// Returns `true` if the pairing code was invalidated by hitting the global 5-failure lockout.
    pub fn is_pairing_locked_out(&self) -> bool {
        self.state.pairing.is_locked_out()
    }

    /// Returns `true` if a non-expired, unconsumed pairing code is currently active.
    pub fn has_active_pairing_code(&self) -> bool {
        self.state.pairing.has_active_code()
    }

    /// Updates the live pen/member/Sub-Pen/share snapshot served by `/api/status` and `/api/ws`.
    pub async fn update_snapshot(&self, snapshot: AdminDashboardSnapshot) {
        *self.state.snapshot.write().await = snapshot;
    }

    /// Gracefully stops the Admin UI server and active WebSocket sessions.
    pub async fn shutdown(mut self) {
        self.cancel.cancel();
        if let Some(task) = self.server_task.take() {
            let _ = task.await;
        }
    }
}

impl Drop for AdminUiServer {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

fn generate_pairing_code_80bit() -> Result<Zeroizing<String>, AdminUiError> {
    let mut raw = [0u8; 10]; // 80 bits (>= 64 bits) -> exact 16 Base32 chars
    SystemRandom::new()
        .fill(&mut raw)
        .map_err(|_| AdminUiError::Entropy)?;
    let encoded = Zeroizing::new(BASE32_NOPAD.encode(&raw));
    raw.zeroize();
    Ok(encoded)
}

fn format_pairing_code(canonical: &str) -> Zeroizing<String> {
    let mut formatted = String::with_capacity(canonical.len() + 3);
    for (idx, ch) in canonical.chars().enumerate() {
        if idx > 0 && idx % 4 == 0 {
            formatted.push('-');
        }
        formatted.push(ch);
    }
    Zeroizing::new(formatted)
}

fn normalize_pairing_code(input: &str) -> Zeroizing<String> {
    let cleaned: String = input
        .chars()
        .filter(|c| !c.is_ascii_whitespace() && *c != '-')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    Zeroizing::new(cleaned)
}

fn with_security_headers(
    mut builder: http::response::Builder,
    state: &AdminState,
) -> http::response::Builder {
    builder = builder
        .header(HEADER_X_FRAME_OPTIONS, HeaderValue::from_static("DENY"))
        .header(HEADER_CSP, state.csp_header.clone())
        .header(
            header::REFERRER_POLICY,
            HeaderValue::from_static("no-referrer"),
        )
        .header(header::CACHE_CONTROL, HeaderValue::from_static("no-store"))
        .header(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        );
    builder
}

fn json_response<T: Serialize>(
    status: StatusCode,
    state: &AdminState,
    body: &T,
) -> Response<Full<Bytes>> {
    let payload = serde_json::to_vec(body).unwrap_or_else(|_| b"{}".to_vec());
    with_security_headers(Response::builder().status(status), state)
        .header(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json; charset=utf-8"),
        )
        .body(Full::new(Bytes::from(payload)))
        .expect("valid JSON response")
}

fn text_response(
    status: StatusCode,
    content_type: &'static str,
    state: &AdminState,
    body: &'static str,
) -> Response<Full<Bytes>> {
    with_security_headers(Response::builder().status(status), state)
        .header(header::CONTENT_TYPE, HeaderValue::from_static(content_type))
        .body(Full::new(Bytes::from_static(body.as_bytes())))
        .expect("valid static response")
}

fn verify_exact_host(req: &Request<Incoming>, expected_host: &str) -> bool {
    let mut hosts = req.headers().get_all(header::HOST).iter();
    let Some(first) = hosts.next() else {
        return false;
    };
    if hosts.next().is_some() {
        return false;
    }
    first.to_str().is_ok_and(|h| h == expected_host)
}

fn verify_same_origin_browser_headers(req: &Request<Incoming>, expected_origin: &str) -> bool {
    let sec_fetch_ok = req
        .headers()
        .get(&HEADER_SEC_FETCH_SITE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v == "same-origin");
    let origin_ok = req
        .headers()
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v == expected_origin);
    sec_fetch_ok && origin_ok
}

fn extract_bearer_token(req: &Request<Incoming>) -> Option<&str> {
    let val = req.headers().get(header::AUTHORIZATION)?.to_str().ok()?;
    let mut parts = val.split_ascii_whitespace();
    let scheme = parts.next()?;
    let token = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    Some(token)
}

fn compute_ws_accept_key(client_key: &str) -> String {
    let mut input = Vec::with_capacity(client_key.len() + WS_ACCEPT_GUID.len());
    input.extend_from_slice(client_key.as_bytes());
    input.extend_from_slice(WS_ACCEPT_GUID);
    let hash = digest(&SHA1_FOR_LEGACY_USE_ONLY, &input);
    BASE64.encode(hash.as_ref())
}

#[derive(Debug, Deserialize)]
struct LoginRequest {
    code: String,
}

#[derive(Debug, Serialize)]
struct LoginResponse {
    token: String,
    token_type: &'static str,
}

#[derive(Debug, Serialize)]
struct ErrorBody {
    error: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    remaining_attempts: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    regeneration_required: Option<bool>,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum WsClientFrame {
    Auth { token: String },
    GetStatus,
    Ping,
}

#[derive(Debug, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum WsServerFrame<'a> {
    AuthOk { snapshot: &'a AdminDashboardSnapshot },
    Status { snapshot: &'a AdminDashboardSnapshot },
    Pong,
    Error { message: &'a str },
}

async fn handle_admin_request(
    req: Request<Incoming>,
    state: Arc<AdminState>,
    conn_permit: Arc<Mutex<Option<OwnedSemaphorePermit>>>,
    cancel: CancellationToken,
) -> Response<Full<Bytes>> {
    // If the request targeted `/api/ws` or carried `Upgrade`, force `Connection: close`
    // on any non-101 response so the underlying TCP connection can never be reused after
    // a declined upgrade attempt.
    let force_close_on_non_upgrade =
        req.uri().path() == "/api/ws" || req.headers().contains_key(header::UPGRADE);
    let mut resp = handle_admin_request_inner(req, state, conn_permit, cancel).await;
    if force_close_on_non_upgrade && resp.status() != StatusCode::SWITCHING_PROTOCOLS {
        resp.headers_mut()
            .insert(header::CONNECTION, HeaderValue::from_static("close"));
    }
    resp
}

async fn handle_admin_request_inner(
    req: Request<Incoming>,
    state: Arc<AdminState>,
    conn_permit: Arc<Mutex<Option<OwnedSemaphorePermit>>>,
    cancel: CancellationToken,
) -> Response<Full<Bytes>> {
    // 1. Pin exact `Host == 127.0.0.1:<exact-ephemeral-port>` on EVERY request.
    if !verify_exact_host(&req, &state.expected_host) {
        return json_response(
            StatusCode::FORBIDDEN,
            &state,
            &ErrorBody {
                error: "Host header must exactly match bound loopback address".to_string(),
                remaining_attempts: None,
                regeneration_required: None,
            },
        );
    }

    let method = req.method().clone();
    let path = req.uri().path().to_string();

    match (method, path.as_str()) {
        (Method::GET, "/") => text_response(
            StatusCode::OK,
            "text/html; charset=utf-8",
            &state,
            ADMIN_INDEX_HTML,
        ),
        (Method::GET, "/app.js") => text_response(
            StatusCode::OK,
            "application/javascript; charset=utf-8",
            &state,
            ADMIN_APP_JS,
        ),
        (Method::GET, "/style.css") => text_response(
            StatusCode::OK,
            "text/css; charset=utf-8",
            &state,
            ADMIN_STYLE_CSS,
        ),
        (Method::POST, "/api/login") => handle_login(req, &state).await,
        (Method::POST, "/api/logout") => handle_logout(req, &state),
        (Method::GET, "/api/status") => handle_status(&req, &state).await,
        (Method::POST, "/api/owner/mutate") => handle_owner_mutate(req, &state).await,
        (Method::GET, "/api/ws") => handle_ws_upgrade(req, state, conn_permit, cancel),
        _ => json_response(
            StatusCode::NOT_FOUND,
            &state,
            &ErrorBody {
                error: "not found".to_string(),
                remaining_attempts: None,
                regeneration_required: None,
            },
        ),
    }
}

async fn handle_login(req: Request<Incoming>, state: &AdminState) -> Response<Full<Bytes>> {
    if !verify_same_origin_browser_headers(&req, &state.expected_origin) {
        return json_response(
            StatusCode::FORBIDDEN,
            state,
            &ErrorBody {
                error: "POST /api/login requires Sec-Fetch-Site: same-origin and exact Origin"
                    .to_string(),
                remaining_attempts: None,
                regeneration_required: None,
            },
        );
    }

    let body_bytes = match Limited::new(req.into_body(), MAX_JSON_BODY_BYTES).collect().await {
        Ok(collected) => collected.to_bytes(),
        Err(_) => {
            return json_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                state,
                &ErrorBody {
                    error: "login payload too large".to_string(),
                    remaining_attempts: None,
                    regeneration_required: None,
                },
            );
        }
    };

    let parsed: LoginRequest = match serde_json::from_slice(&body_bytes) {
        Ok(v) => v,
        Err(_) => {
            return json_response(
                StatusCode::BAD_REQUEST,
                state,
                &ErrorBody {
                    error: "expected JSON body {\"code\": \"...\"}".to_string(),
                    remaining_attempts: None,
                    regeneration_required: None,
                },
            );
        }
    };

    match state.pairing.verify_and_consume(&parsed.code) {
        PairingVerifyResult::Valid => match state.sessions.issue() {
            Ok(token) => json_response(
                StatusCode::OK,
                state,
                &LoginResponse {
                    token: token.to_string(),
                    token_type: "Bearer",
                },
            ),
            Err(_) => json_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                state,
                &ErrorBody {
                    error: "failed generating session token".to_string(),
                    remaining_attempts: None,
                    regeneration_required: None,
                },
            ),
        },
        PairingVerifyResult::Invalid { remaining_attempts } => json_response(
            StatusCode::UNAUTHORIZED,
            state,
            &ErrorBody {
                error: "invalid pairing code".to_string(),
                remaining_attempts: Some(remaining_attempts),
                regeneration_required: Some(false),
            },
        ),
        PairingVerifyResult::LockedOutInvalidated => json_response(
            StatusCode::TOO_MANY_REQUESTS,
            state,
            &ErrorBody {
                error: "pairing code invalidated after 5 failed attempts; regenerate via CLI or tray"
                    .to_string(),
                remaining_attempts: Some(0),
                regeneration_required: Some(true),
            },
        ),
        PairingVerifyResult::ExpiredOrConsumed => json_response(
            StatusCode::UNAUTHORIZED,
            state,
            &ErrorBody {
                error: "pairing code expired or already used; regenerate via CLI or tray"
                    .to_string(),
                remaining_attempts: None,
                regeneration_required: Some(true),
            },
        ),
    }
}

fn handle_logout(req: Request<Incoming>, state: &AdminState) -> Response<Full<Bytes>> {
    if !verify_same_origin_browser_headers(&req, &state.expected_origin) {
        return json_response(
            StatusCode::FORBIDDEN,
            state,
            &ErrorBody {
                error: "same-origin headers required".to_string(),
                remaining_attempts: None,
                regeneration_required: None,
            },
        );
    }
    let Some(token) = extract_bearer_token(&req) else {
        return json_response(
            StatusCode::UNAUTHORIZED,
            state,
            &ErrorBody {
                error: "missing Bearer token".to_string(),
                remaining_attempts: None,
                regeneration_required: None,
            },
        );
    };
    if !state.sessions.verify(token) {
        return json_response(
            StatusCode::UNAUTHORIZED,
            state,
            &ErrorBody {
                error: "invalid Bearer token".to_string(),
                remaining_attempts: None,
                regeneration_required: None,
            },
        );
    }
    state.sessions.revoke(token);
    json_response(
        StatusCode::OK,
        state,
        &serde_json::json!({ "ok": true }),
    )
}

async fn handle_status(req: &Request<Incoming>, state: &AdminState) -> Response<Full<Bytes>> {
    let Some(token) = extract_bearer_token(req) else {
        return json_response(
            StatusCode::UNAUTHORIZED,
            state,
            &ErrorBody {
                error: "Authorization: Bearer token required".to_string(),
                remaining_attempts: None,
                regeneration_required: None,
            },
        );
    };
    if !state.sessions.verify(token) {
        return json_response(
            StatusCode::UNAUTHORIZED,
            state,
            &ErrorBody {
                error: "invalid or expired Bearer token".to_string(),
                remaining_attempts: None,
                regeneration_required: None,
            },
        );
    }

    let snapshot = state.snapshot.read().await.clone();
    json_response(StatusCode::OK, state, &snapshot)
}

async fn handle_owner_mutate(req: Request<Incoming>, state: &AdminState) -> Response<Full<Bytes>> {
    if !verify_same_origin_browser_headers(&req, &state.expected_origin) {
        return json_response(
            StatusCode::FORBIDDEN,
            state,
            &ErrorBody {
                error: "Owner mutations require Sec-Fetch-Site: same-origin and exact Origin"
                    .to_string(),
                remaining_attempts: None,
                regeneration_required: None,
            },
        );
    }
    let Some(token_ref) = extract_bearer_token(&req) else {
        return json_response(
            StatusCode::UNAUTHORIZED,
            state,
            &ErrorBody {
                error: "Authorization: Bearer token required".to_string(),
                remaining_attempts: None,
                regeneration_required: None,
            },
        );
    };
    let token = Zeroizing::new(token_ref.to_owned());
    if !state.sessions.verify(&token) {
        return json_response(
            StatusCode::UNAUTHORIZED,
            state,
            &ErrorBody {
                error: "invalid Bearer token".to_string(),
                remaining_attempts: None,
                regeneration_required: None,
            },
        );
    }

    let body_bytes = match Limited::new(req.into_body(), MAX_JSON_BODY_BYTES).collect().await {
        Ok(collected) => collected.to_bytes(),
        Err(_) => {
            return json_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                state,
                &ErrorBody {
                    error: "mutation payload too large".to_string(),
                    remaining_attempts: None,
                    regeneration_required: None,
                },
            );
        }
    };

    let mutation: OwnerMutationRequest = match serde_json::from_slice(&body_bytes) {
        Ok(m) => m,
        Err(_) => {
            return json_response(
                StatusCode::BAD_REQUEST,
                state,
                &ErrorBody {
                    error: "invalid OwnerMutationRequest JSON".to_string(),
                    remaining_attempts: None,
                    regeneration_required: None,
                },
            );
        }
    };

    // High-privilege Owner mutations ALWAYS require explicit CLI/tray confirmation.
    let decision = state.owner_confirm_gate.confirm(&mutation).await;

    // Re-verify session AFTER the confirmation prompt in case the user logged out or
    // the session TTL expired while awaiting CLI/tray confirmation.
    if !state.sessions.verify(&token) {
        return json_response(
            StatusCode::UNAUTHORIZED,
            state,
            &ErrorBody {
                error: "session expired or revoked during owner confirmation".to_string(),
                remaining_attempts: None,
                regeneration_required: None,
            },
        );
    }

    match decision {
        OwnerConfirmDecision::Approved => {
            let record = format!(
                "{:?}:{}:{}",
                mutation.kind, mutation.pen_slug, mutation.target
            );
            state
                .snapshot
                .write()
                .await
                .applied_mutations
                .push(record.clone());
            let mut body = serde_json::json!({
                "ok": true,
                "approved": true,
                "mutation": record,
            });
            if mutation.kind == OwnerMutationKind::RotateOwner
                && !mutation.reactivated_devices.is_empty()
            {
                let rollback_seq = mutation.target.parse::<u64>().unwrap_or(0);
                let warning = crate::state::format_reactivated_devices_warning(
                    &mutation.reactivated_devices,
                    rollback_seq,
                );
                body["reactivated_devices"] =
                    serde_json::to_value(&mutation.reactivated_devices).unwrap_or_default();
                body["warning"] = serde_json::to_value(warning).unwrap_or_default();
            }
            json_response(StatusCode::OK, state, &body)
        }
        OwnerConfirmDecision::Denied(reason) => json_response(
            StatusCode::FORBIDDEN,
            state,
            &ErrorBody {
                error: format!("owner confirmation denied: {reason}"),
                remaining_attempts: None,
                regeneration_required: None,
            },
        ),
    }
}

fn handle_ws_upgrade(
    req: Request<Incoming>,
    state: Arc<AdminState>,
    conn_permit: Arc<Mutex<Option<OwnedSemaphorePermit>>>,
    cancel: CancellationToken,
) -> Response<Full<Bytes>> {
    // Never accept auth tokens in the WebSocket URL query string.
    if req.uri().query().is_some() {
        return json_response(
            StatusCode::BAD_REQUEST,
            &state,
            &ErrorBody {
                error: "WebSocket URL query parameters are forbidden; authenticate via first frame"
                    .to_string(),
                remaining_attempts: None,
                regeneration_required: None,
            },
        );
    }

    if !verify_same_origin_browser_headers(&req, &state.expected_origin) {
        return json_response(
            StatusCode::FORBIDDEN,
            &state,
            &ErrorBody {
                error: "WebSocket /api/ws requires Sec-Fetch-Site: same-origin and exact Origin"
                    .to_string(),
                remaining_attempts: None,
                regeneration_required: None,
            },
        );
    }

    let upgrade_ws = req
        .headers()
        .get(header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("websocket"));
    let conn_upgrade = req
        .headers()
        .get(header::CONNECTION)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| {
            v.split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("upgrade"))
        });
    let version_ok = req
        .headers()
        .get(header::SEC_WEBSOCKET_VERSION)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim() == "13");
    let Some(ws_key) = req
        .headers()
        .get(header::SEC_WEBSOCKET_KEY)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|k| !k.is_empty())
        .map(str::to_owned)
    else {
        return json_response(
            StatusCode::BAD_REQUEST,
            &state,
            &ErrorBody {
                error: "missing Sec-WebSocket-Key".to_string(),
                remaining_attempts: None,
                regeneration_required: None,
            },
        );
    };

    if !upgrade_ws || !conn_upgrade || !version_ok {
        return json_response(
            StatusCode::BAD_REQUEST,
            &state,
            &ErrorBody {
                error: "invalid WebSocket upgrade headers".to_string(),
                remaining_attempts: None,
                regeneration_required: None,
            },
        );
    }

    let accept_val = compute_ws_accept_key(&ws_key);
    let Ok(accept_header) = HeaderValue::from_str(&accept_val) else {
        return json_response(
            StatusCode::BAD_REQUEST,
            &state,
            &ErrorBody {
                error: "invalid Sec-WebSocket-Key".to_string(),
                remaining_attempts: None,
                regeneration_required: None,
            },
        );
    };

    // Transfer concurrency permit into the upgraded WebSocket task so the <= 32 cap holds
    // across the full lifetime of the WebSocket connection.
    let ws_permit = conn_permit.lock().expect("permit mutex poisoned").take();
    let ws_state = state.clone();
    tokio::spawn(async move {
        let _ws_permit = ws_permit;
        let upgraded = match hyper::upgrade::on(req).await {
            Ok(up) => up,
            Err(err) => {
                debug!(%err, "admin UI WebSocket upgrade failed");
                return;
            }
        };

        let mut ws = ServerBuilder::new()
            .limits(Limits::default().max_payload_len(Some(64 * 1024)))
            .serve(TokioIo::new(upgraded));

        // Enforce mandatory first-frame Bearer authentication before sending any data.
        let first_msg = tokio::select! {
            _ = cancel.cancelled() => return,
            res = tokio::time::timeout(ws_state.ws_auth_timeout, ws.next()) => {
                match res {
                    Ok(Some(Ok(msg))) => msg,
                    _ => {
                        let _ = ws.send(Message::close(Some(CloseCode::POLICY_VIOLATION), "auth timeout")).await;
                        return;
                    }
                }
            }
        };

        // Subscribe to revocations BEFORE verifying the first-frame token so a concurrent
        // `POST /api/logout` racing with authentication can never be missed.
        let mut revocation_rx = ws_state.sessions.subscribe_revocations();

        let authed_session = first_msg
            .as_text()
            .and_then(|txt| serde_json::from_str::<WsClientFrame>(txt).ok())
            .and_then(|frame| match frame {
                WsClientFrame::Auth { token } => ws_state.sessions.verify_with_expiry(&token),
                _ => None,
            });

        let Some((token_hash, expires_at)) = authed_session else {
            let err_json = serde_json::to_string(&WsServerFrame::Error {
                message: "first-frame Bearer auth required",
            })
            .unwrap_or_default();
            let _ = ws.send(Message::text(err_json)).await;
            let _ = ws
                .send(Message::close(
                    Some(CloseCode::POLICY_VIOLATION),
                    "unauthorized",
                ))
                .await;
            return;
        };

        let initial_snap = ws_state.snapshot.read().await.clone();
        if let Ok(ok_json) = serde_json::to_string(&WsServerFrame::AuthOk {
            snapshot: &initial_snap,
        }) && ws.send(Message::text(ok_json)).await.is_err()
        {
            return;
        }

        let expiry_sleep = tokio::time::sleep_until(tokio::time::Instant::from_std(expires_at));
        tokio::pin!(expiry_sleep);

        loop {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => {
                    let _ = ws.send(Message::close(Some(CloseCode::GOING_AWAY), "shutdown")).await;
                    break;
                }
                _ = &mut expiry_sleep => {
                    ws_state.sessions.prune_expired();
                    let _ = ws
                        .send(Message::close(
                            Some(CloseCode::POLICY_VIOLATION),
                            "session expired",
                        ))
                        .await;
                    break;
                }
                changed = revocation_rx.changed() => {
                    if changed.is_err() || !ws_state.sessions.verify_hash(&token_hash) {
                        let _ = ws
                            .send(Message::close(
                                Some(CloseCode::POLICY_VIOLATION),
                                "session revoked",
                            ))
                            .await;
                        break;
                    }
                }
                next_item = ws.next() => {
                    let Some(Ok(msg)) = next_item else {
                        break;
                    };
                    if msg.is_close() {
                        break;
                    }
                    if !ws_state.sessions.verify_hash(&token_hash) {
                        let _ = ws
                            .send(Message::close(
                                Some(CloseCode::POLICY_VIOLATION),
                                "session expired",
                            ))
                            .await;
                        break;
                    }
                    if let Some(txt) = msg.as_text() {
                        match serde_json::from_str::<WsClientFrame>(txt) {
                            Ok(WsClientFrame::GetStatus) => {
                                let snap = ws_state.snapshot.read().await.clone();
                                if let Ok(payload) = serde_json::to_string(&WsServerFrame::Status { snapshot: &snap })
                                    && ws.send(Message::text(payload)).await.is_err()
                                {
                                    break;
                                }
                            }
                            Ok(WsClientFrame::Ping) => {
                                if let Ok(payload) = serde_json::to_string(&WsServerFrame::Pong)
                                    && ws.send(Message::text(payload)).await.is_err()
                                {
                                    break;
                                }
                            }
                            _ => {
                                if let Ok(payload) = serde_json::to_string(&WsServerFrame::Error { message: "unknown command" }) {
                                    let _ = ws.send(Message::text(payload)).await;
                                }
                            }
                        }
                    }
                }
            }
        }
    });

    with_security_headers(
        Response::builder().status(StatusCode::SWITCHING_PROTOCOLS),
        &state,
    )
    .header(header::UPGRADE, HeaderValue::from_static("websocket"))
    .header(header::CONNECTION, HeaderValue::from_static("Upgrade"))
    .header(header::SEC_WEBSOCKET_ACCEPT, accept_header)
    .body(Full::new(Bytes::new()))
    .expect("valid 101 Switching Protocols response")
}

/// Minimal embedded HTML single-page Local Admin UI (zero inline script/style for strict CSP).
const ADMIN_INDEX_HTML: &str = r#"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Hogman Local Admin</title>
  <link rel="stylesheet" href="/style.css">
</head>
<body>
  <main class="shell">
    <header class="topbar">
      <h1>Hogman V2 Local Admin</h1>
      <button id="logout-btn" type="button" hidden>Sign out</button>
    </header>

    <section id="login-view" class="card">
      <h2>Enter Pairing Code</h2>
      <p class="muted">Enter the single-use pairing code displayed in your terminal or system tray. Tokens stay strictly in sessionStorage (zero cookies).</p>
      <form id="login-form">
        <label for="pairing-code">Pairing code</label>
        <input id="pairing-code" name="code" type="text" autocomplete="off" spellcheck="false" placeholder="XXXX-XXXX-XXXX-XXXX" required>
        <button type="submit">Authenticate</button>
      </form>
      <p id="login-error" class="error" role="alert" hidden></p>
    </section>

    <section id="dashboard-view" hidden>
      <div class="toolbar">
        <span id="ws-status" class="badge">Disconnected</span>
        <button id="refresh-btn" type="button">Refresh</button>
      </div>
      <div id="pens-root"></div>
    </section>
  </main>
  <script src="/app.js" defer></script>
</body>
</html>
"#;

const ADMIN_STYLE_CSS: &str = r#":root {
  color-scheme: light dark;
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", system-ui, sans-serif;
}
body { margin: 0; padding: 24px; background: #f8fafc; color: #0f172a; }
.shell { max-width: 820px; margin: 0 auto; }
.topbar { display: flex; justify-content: space-between; align-items: center; margin-bottom: 16px; }
.card { background: #fff; border: 1px solid #e2e8f0; border-radius: 8px; padding: 16px; margin-bottom: 16px; }
.muted { color: #64748b; font-size: 14px; }
.error { color: #b91c1c; font-weight: 600; }
.badge { display: inline-block; padding: 2px 8px; border-radius: 999px; background: #e2e8f0; font-size: 12px; }
.toolbar { display: flex; justify-content: space-between; align-items: center; margin-bottom: 12px; }
input[type="text"] { width: 100%; box-sizing: border-box; padding: 8px; margin: 8px 0 12px; font-family: ui-monospace, monospace; }
button { padding: 8px 14px; border-radius: 6px; border: 1px solid #cbd5e1; background: #0f172a; color: #fff; cursor: pointer; }
"#;

const ADMIN_APP_JS: &str = r#"(() => {
  const TOKEN_KEY = "hogman_admin_bearer_token";
  const loginView = document.getElementById("login-view");
  const dashView = document.getElementById("dashboard-view");
  const loginForm = document.getElementById("login-form");
  const codeInput = document.getElementById("pairing-code");
  const loginErr = document.getElementById("login-error");
  const logoutBtn = document.getElementById("logout-btn");
  const refreshBtn = document.getElementById("refresh-btn");
  const wsStatus = document.getElementById("ws-status");
  const pensRoot = document.getElementById("pens-root");
  let socket = null;

  function getToken() {
    return window.sessionStorage.getItem(TOKEN_KEY) || "";
  }

  function setToken(tok) {
    if (tok) window.sessionStorage.setItem(TOKEN_KEY, tok);
    else window.sessionStorage.removeItem(TOKEN_KEY);
  }

  function showLogin(msg) {
    if (socket) { socket.close(); socket = null; }
    dashView.hidden = true;
    logoutBtn.hidden = true;
    loginView.hidden = false;
    if (msg) {
      loginErr.textContent = msg;
      loginErr.hidden = false;
    } else {
      loginErr.hidden = true;
    }
  }

  function renderSnapshot(snap) {
    pensRoot.textContent = "";
    const pens = (snap && Array.isArray(snap.pens)) ? snap.pens : [];
    if (pens.length === 0) {
      const p = document.createElement("p");
      p.className = "muted";
      p.textContent = "No pens configured yet.";
      pensRoot.appendChild(p);
      return;
    }
    for (const pen of pens) {
      const card = document.createElement("section");
      card.className = "card";
      const h = document.createElement("h2");
      h.textContent = `${pen.pen_name || pen.pen_slug} (${pen.pen_slug}.${pen.pen_apex})`;
      card.appendChild(h);
      const meta = document.createElement("p");
      meta.className = "muted";
      meta.textContent = `Status: ${pen.status} | Owner epoch: ${pen.owner_epoch} | GMK epoch: ${pen.gmk_epoch} | Seq: ${pen.head_seq}`;
      card.appendChild(meta);
      const counts = document.createElement("p");
      counts.textContent = `Members: ${(pen.members || []).length} | Sub-Pens: ${(pen.subpens || []).length} | Shares: ${(pen.shares || []).length}`;
      card.appendChild(counts);
      pensRoot.appendChild(card);
    }
  }

  function connectWs(token) {
    if (socket) socket.close();
    const wsUrl = `ws://${window.location.host}/api/ws`;
    socket = new WebSocket(wsUrl);
    socket.addEventListener("open", () => {
      socket.send(JSON.stringify({ type: "auth", token }));
    });
    socket.addEventListener("message", (ev) => {
      try {
        const msg = JSON.parse(ev.data);
        if (msg.type === "auth_ok" || msg.type === "status") {
          wsStatus.textContent = "Live (WS authenticated)";
          renderSnapshot(msg.snapshot);
        }
      } catch (_) {}
    });
    socket.addEventListener("close", () => {
      wsStatus.textContent = "Disconnected";
    });
  }

  async function loadDashboard() {
    const token = getToken();
    if (!token) { showLogin(""); return; }
    const res = await fetch("/api/status", {
      headers: { Authorization: `Bearer ${token}` },
    });
    if (!res.ok) {
      setToken("");
      showLogin("Session expired. Enter a fresh pairing code.");
      return;
    }
    const snap = await res.json();
    loginView.hidden = true;
    dashView.hidden = false;
    logoutBtn.hidden = false;
    renderSnapshot(snap);
    connectWs(token);
  }

  loginForm.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    loginErr.hidden = true;
    const res = await fetch("/api/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ code: codeInput.value }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok || !data.token) {
      loginErr.textContent = data.error || "Authentication failed";
      loginErr.hidden = false;
      return;
    }
    codeInput.value = "";
    setToken(data.token);
    await loadDashboard();
  });

  logoutBtn.addEventListener("click", async () => {
    const token = getToken();
    if (token) {
      await fetch("/api/logout", {
        method: "POST",
        headers: { Authorization: `Bearer ${token}` },
      }).catch(() => {});
    }
    setToken("");
    showLogin("");
  });

  refreshBtn.addEventListener("click", () => { loadDashboard().catch(() => {}); });
  loadDashboard().catch(() => showLogin(""));
})();
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pairing_code_has_at_least_64_bits_entropy_and_5_failure_lockout() {
        let (mgr, code) = PairingCodeManager::new(DEFAULT_PAIRING_TTL).expect("create manager");
        let normalized = normalize_pairing_code(&code);
        assert_eq!(normalized.len(), 16); // 16 * 5 = 80 bits >= 64 bits

        // 4 failed attempts leave 1 remaining.
        for i in 1..=4 {
            assert_eq!(
                mgr.verify_and_consume("AAAA-AAAA-AAAA-AAAA"),
                PairingVerifyResult::Invalid {
                    remaining_attempts: 5 - i
                }
            );
            assert!(!mgr.is_locked_out());
        }

        // 5th failed attempt immediately invalidates the active code and locks out.
        assert_eq!(
            mgr.verify_and_consume("BBBB-BBBB-BBBB-BBBB"),
            PairingVerifyResult::LockedOutInvalidated
        );
        assert!(mgr.is_locked_out());
        assert!(!mgr.has_active_code());

        // Submitting the previously valid code MUST now fail!
        assert_eq!(
            mgr.verify_and_consume(&code),
            PairingVerifyResult::LockedOutInvalidated
        );

        // Forced regeneration restores a fresh code and clears lockout.
        let new_code = mgr.regenerate().expect("regenerate");
        assert_ne!(&*new_code, &*code);
        assert!(!mgr.is_locked_out());
        assert_eq!(mgr.verify_and_consume(&new_code), PairingVerifyResult::Valid);
        // Single-use: replaying the same code fails.
        assert_eq!(
            mgr.verify_and_consume(&new_code),
            PairingVerifyResult::ExpiredOrConsumed
        );
    }

    #[test]
    fn ws_accept_key_matches_rfc_6455_vector() {
        assert_eq!(
            compute_ws_accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    async fn http_exchange(addr: SocketAddr, req: &[u8]) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let mut stream = tokio::net::TcpStream::connect(addr).await.expect("connect");
        stream.write_all(req).await.expect("write");
        stream.flush().await.expect("flush");
        let mut resp = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            match tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buf)).await {
                Ok(Ok(0)) => break,
                Ok(Ok(n)) => {
                    resp.extend_from_slice(&buf[..n]);
                    if let Some(body_start) = resp.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head_str = String::from_utf8_lossy(&resp[..body_start]);
                        if let Some(cl_line) = head_str
                            .lines()
                            .find(|l| l.to_ascii_lowercase().starts_with("content-length:"))
                            && let Some(val) = cl_line.split_once(':').map(|(_, v)| v.trim())
                            && let Ok(cl) = val.parse::<usize>()
                            && resp.len() >= body_start + 4 + cl
                        {
                            break;
                        }
                    }
                }
                _ => break,
            }
        }
        String::from_utf8_lossy(&resp).into_owned()
    }

    async fn login_with_code(addr: SocketAddr, code: &str) -> String {
        let port = addr.port();
        let origin = format!("http://127.0.0.1:{port}");
        let body = format!("{{\"code\":\"{code}\"}}");
        let req = format!(
            "POST /api/login HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: {origin}\r\nSec-Fetch-Site: same-origin\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let resp = http_exchange(addr, req.as_bytes()).await;
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "login failed: {resp}");
        let (_, json_str) = resp.split_once("\r\n\r\n").unwrap();
        serde_json::from_str::<serde_json::Value>(json_str).unwrap()["token"]
            .as_str()
            .unwrap()
            .to_string()
    }

    async fn connect_authed_ws(
        addr: SocketAddr,
        token: &str,
    ) -> tokio_websockets::WebSocketStream<tokio_websockets::MaybeTlsStream<tokio::net::TcpStream>>
    {
        let port = addr.port();
        let origin = format!("http://127.0.0.1:{port}");
        let uri: http::Uri = format!("ws://127.0.0.1:{port}/api/ws").parse().unwrap();
        let (mut ws, resp) = tokio_websockets::ClientBuilder::from_uri(uri)
            .add_header(header::ORIGIN, HeaderValue::from_str(&origin).unwrap())
            .unwrap()
            .add_header(HEADER_SEC_FETCH_SITE, HeaderValue::from_static("same-origin"))
            .unwrap()
            .connect()
            .await
            .expect("ws connect");
        assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);
        ws.send(Message::text(format!(
            "{{\"type\":\"auth\",\"token\":\"{token}\"}}"
        )))
        .await
        .expect("send auth");
        let first = ws.next().await.expect("auth reply").expect("ws frame");
        assert!(
            first.as_text().unwrap_or("").contains("\"auth_ok\""),
            "expected auth_ok, got: {first:?}"
        );
        ws
    }

    #[tokio::test]
    async fn session_ttl_expiry_rejects_http_and_terminates_active_websocket() {
        let server = AdminUiServer::start(AdminUiConfig {
            session_ttl: Duration::from_millis(80),
            ..AdminUiConfig::default()
        })
        .await
        .expect("start admin ui");
        let addr = server.local_addr();
        let port = addr.port();

        let token = login_with_code(addr, server.initial_pairing_code()).await;
        let mut ws = connect_authed_ws(addr, &token).await;

        // Before expiry, `/api/status` succeeds.
        let status_req = format!(
            "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
        );
        let ok_resp = http_exchange(addr, status_req.as_bytes()).await;
        assert!(ok_resp.starts_with("HTTP/1.1 200 OK"), "got: {ok_resp}");

        // Active WebSocket must receive a close frame (or terminate) once session TTL expires.
        let closed_frame = tokio::time::timeout(Duration::from_secs(1), ws.next())
            .await
            .expect("WS did not terminate after session TTL expiry");
        match closed_frame {
            None => {}
            Some(Ok(msg)) => assert!(msg.is_close(), "expected Close frame, got: {msg:?}"),
            Some(Err(_)) => {}
        }

        // After expiry, HTTP `/api/status` returns 401 and expired token is pruned.
        tokio::time::sleep(Duration::from_millis(20)).await;
        let expired_resp = http_exchange(addr, status_req.as_bytes()).await;
        assert!(
            expired_resp.starts_with("HTTP/1.1 401"),
            "expected 401 after TTL expiry, got: {expired_resp}"
        );

        server.shutdown().await;
    }

    #[tokio::test]
    async fn post_logout_immediately_terminates_active_ws_for_revoked_session_only() {
        let server = AdminUiServer::start(AdminUiConfig::default())
            .await
            .expect("start admin ui");
        let addr = server.local_addr();
        let port = addr.port();
        let origin = format!("http://127.0.0.1:{port}");

        // Session 1
        let tok1 = login_with_code(addr, server.initial_pairing_code()).await;
        let mut ws1 = connect_authed_ws(addr, &tok1).await;

        // Session 2 (independent token)
        let code2 = server.regenerate_pairing_code().expect("regen");
        let tok2 = login_with_code(addr, &code2).await;
        let mut ws2 = connect_authed_ws(addr, &tok2).await;

        // Logout Session 1
        let logout_req = format!(
            "POST /api/logout HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: {origin}\r\nSec-Fetch-Site: same-origin\r\nAuthorization: Bearer {tok1}\r\nConnection: close\r\n\r\n"
        );
        let logout_resp = http_exchange(addr, logout_req.as_bytes()).await;
        assert!(logout_resp.starts_with("HTTP/1.1 200 OK"), "got: {logout_resp}");

        // WS 1 MUST immediately close!
        let ws1_next = tokio::time::timeout(Duration::from_secs(1), ws1.next())
            .await
            .expect("WS 1 did not close immediately on logout");
        match ws1_next {
            None => {}
            Some(Ok(msg)) => assert!(msg.is_close(), "expected Close frame on logout, got: {msg:?}"),
            Some(Err(_)) => {}
        }

        // WS 2 MUST remain open and responsive to Ping!
        ws2.send(Message::text(r#"{"type":"ping"}"#))
            .await
            .expect("ping ws2");
        let pong = tokio::time::timeout(Duration::from_secs(1), ws2.next())
            .await
            .expect("ws2 pong timeout")
            .expect("ws2 frame")
            .expect("ws2 ok");
        assert!(pong.as_text().unwrap_or("").contains("\"pong\""));

        server.shutdown().await;
    }

    #[derive(Debug)]
    struct BlockingApproveGate {
        entered: Arc<tokio::sync::Notify>,
        release: Arc<tokio::sync::Notify>,
    }

    impl OwnerConfirmGate for BlockingApproveGate {
        fn confirm(&self, _request: &OwnerMutationRequest) -> ConfirmFuture<'_> {
            let entered = self.entered.clone();
            let release = self.release.clone();
            Box::pin(async move {
                entered.notify_one();
                release.notified().await;
                OwnerConfirmDecision::Approved
            })
        }
    }

    #[tokio::test]
    async fn owner_mutate_rejects_with_401_if_logged_out_during_confirmation_prompt() {
        let entered = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let gate = Arc::new(BlockingApproveGate {
            entered: entered.clone(),
            release: release.clone(),
        });

        let server = AdminUiServer::start(AdminUiConfig {
            owner_confirm_gate: gate,
            ..AdminUiConfig::default()
        })
        .await
        .expect("start admin ui");
        let addr = server.local_addr();
        let port = addr.port();
        let origin = format!("http://127.0.0.1:{port}");

        let token = login_with_code(addr, server.initial_pairing_code()).await;
        let payload = serde_json::to_string(&OwnerMutationRequest {
            kind: OwnerMutationKind::RevokeDevice,
            pen_slug: "myfarm".to_string(),
            target: "deadbeef".to_string(),
            summary: "revoke device".to_string(),
            reactivated_devices: Vec::new(),
        })
        .unwrap();
        let mutate_req = format!(
            "POST /api/owner/mutate HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: {origin}\r\nSec-Fetch-Site: same-origin\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
            payload.len()
        );

        let mutate_task = tokio::spawn(async move { http_exchange(addr, mutate_req.as_bytes()).await });

        // Wait until the handler is blocked inside `owner_confirm_gate.confirm()`.
        tokio::time::timeout(Duration::from_secs(2), entered.notified())
            .await
            .expect("confirm gate not entered");

        // Log out the session while the confirmation prompt is pending.
        let logout_req = format!(
            "POST /api/logout HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: {origin}\r\nSec-Fetch-Site: same-origin\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
        );
        let logout_resp = http_exchange(addr, logout_req.as_bytes()).await;
        assert!(logout_resp.starts_with("HTTP/1.1 200 OK"));

        // Release confirmation prompt as Approved -> handler MUST re-check session and return 401!
        release.notify_one();
        let mutate_resp = mutate_task.await.expect("join mutate");
        assert!(
            mutate_resp.starts_with("HTTP/1.1 401"),
            "expected 401 after mid-prompt logout, got: {mutate_resp}"
        );

        // Verify zero mutations were applied to the snapshot.
        let fresh_code = server.regenerate_pairing_code().expect("regen");
        let fresh_tok = login_with_code(addr, &fresh_code).await;
        let status_req = format!(
            "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {fresh_tok}\r\nConnection: close\r\n\r\n"
        );
        let status_resp = http_exchange(addr, status_req.as_bytes()).await;
        assert!(status_resp.starts_with("HTTP/1.1 200 OK"));
        let (_, status_body) = status_resp.split_once("\r\n\r\n").unwrap();
        let snap: AdminDashboardSnapshot = serde_json::from_str(status_body).unwrap();
        assert!(
            snap.applied_mutations.is_empty(),
            "mutation must not be applied after mid-prompt logout: {:?}",
            snap.applied_mutations
        );

        server.shutdown().await;
    }
}
