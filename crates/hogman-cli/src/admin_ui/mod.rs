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

mod actions;
mod auth;
mod confirm;
mod handlers;
mod html;
mod ws;

#[cfg(test)]
mod session_tests;
#[cfg(test)]
mod tests;

pub use actions::{
    ActionFuture, AddShareActionRequest, AdminActionError, AdminActionExecutor,
    AdminActionPromptInput, ApproveInviteActionRequest, CreateInviteActionRequest,
    CreateInviteActionResponse, CreateSubpenActionRequest, IssueCertGrantActionRequest,
    PreparedAdminPrompt, RemoveShareActionRequest, SyncPenActionRequest,
    build_fallback_action_prompt,
};
pub use confirm::{DEFAULT_CONFIRM_TIMEOUT, TerminalOwnerConfirmGate};

use std::convert::Infallible;
use std::fmt;
use std::future::Future;
use std::io::Write as _;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use http::{HeaderValue, Request};
use hyper::body::Incoming;
use hyper::server::conn::http1 as server_http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::debug;
use zeroize::{Zeroize, Zeroizing};

use crate::cookie_filter::CookieDiscardStream;
use crate::net_bind::bind_exclusive_loopback;
use crate::peer_uid::verify_loopback_tcp_peer_uid_async;

use auth::{PairingCodeManager, SessionStore};
use handlers::handle_admin_request;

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

/// Default sliding idle TTL for authenticated Admin UI Bearer sessions (2 hours, `#4423`).
/// Extended ONLY by authenticated non-SSE, non-WebSocket HTTP API calls.
pub const DEFAULT_SESSION_IDLE_TTL: Duration = Duration::from_secs(2 * 60 * 60);

/// Default hard absolute lifetime cap for authenticated Admin UI Bearer sessions (12 hours, `#4423`).
/// NEVER extendable by activity.
pub const DEFAULT_SESSION_ABSOLUTE_TTL: Duration = Duration::from_secs(12 * 60 * 60);

/// Hard maximum concurrent authenticated Admin UI sessions (`#4423`); a new pairing evicts the oldest.
pub const MAX_CONCURRENT_SESSIONS: usize = 4;

/// Maximum lifetime of an ephemeral `0600` desktop auto-launch HTML file before forced deletion (10 s).
pub const DEFAULT_AUTO_LAUNCH_TTL: Duration = Duration::from_secs(10);

/// Errors produced by the Local Admin UI server.
#[derive(Debug, Error)]
pub enum AdminUiError {
    #[error("CSPRNG entropy generation failed")]
    Entropy,

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// High-privilege Owner mutation and action kinds requiring explicit CLI/tray confirmation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OwnerMutationKind {
    RotateOwner,
    RotateRecoveryKey,
    RevokeDevice,
    GrantSubPenAdmin,
    CreateInvite,
    ApproveDevice,
    AddShare,
    RemoveShare,
    IssueCertGrant,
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
    /// Server-derived flag set strictly by `prepare_action_prompt` when approving a
    /// `SERVER` (`is_host=true`) device, requiring the operator to type `SERVER`
    /// instead of `yes` in [`TerminalOwnerConfirmGate`]. Never accepted from browser JSON.
    #[serde(skip)]
    pub requires_server_confirm: bool,
    /// Server-derived expected 6-digit SAS verify code set strictly by `prepare_action_prompt`
    /// for [`OwnerMutationKind::ApproveDevice`]. Never serialized to/from browser JSON and
    /// NEVER displayed in terminal confirmation prompts; [`TerminalOwnerConfirmGate`] requires
    /// the operator to type this code out-of-band before confirming.
    #[serde(skip)]
    pub expected_verify_code: Option<u32>,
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
    /// Active host `CertGrant`s expiring within `<= 14d` (`#4416`).
    #[serde(default)]
    pub expiring_cert_grants: Vec<AdminExpiringGrantView>,
    /// Recent local automatic `CertGrant` renewal audit entries (`#4416`).
    #[serde(default)]
    pub auto_renew_audit: Vec<AdminAutoRenewAuditView>,
}

/// Soon-expiring (`<= 14d`) active host `CertGrant` surfaced in the Local Admin UI (`#4416`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminExpiringGrantView {
    pub grant_id_hex: String,
    pub host_pubkey_hex: String,
    pub scope: String,
    pub expires_at_unix: i64,
    pub remaining_secs: i64,
}

/// Recent automatic `CertGrant` renewal audit entry surfaced in the Local Admin UI (`#4416`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminAutoRenewAuditView {
    pub timestamp_unix: i64,
    pub old_grant_id_hex: String,
    pub new_grant_id_hex: String,
    pub host_pubkey_hex: String,
    pub scope: String,
    pub expires_at_unix: i64,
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
    /// Optional validated HTTPS certificate status read from `0600` `cert_status.json` (`#4441`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_status: Option<String>,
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
    /// Authenticated Bearer session sliding idle TTL (default `2 hours`, `#4423`).
    pub session_idle_ttl: Duration,
    /// Authenticated Bearer session hard absolute TTL cap (default `12 hours`, `#4423`).
    pub session_absolute_ttl: Duration,
    /// WebSocket first-frame auth timeout (default `5 s`).
    pub ws_auth_timeout: Duration,
    /// Optional local client state directory for cross-process `admin_logout_epoch` enforcement
    /// (`hogman admin --logout-all`, `#4423`).
    pub state_dir: Option<PathBuf>,
    /// Explicit CLI/tray confirmation gate for high-privilege Owner mutations.
    pub owner_confirm_gate: Arc<dyn OwnerConfirmGate>,
    /// Initial pen/member/Sub-Pen/share snapshot rendered by the Admin UI.
    pub initial_snapshot: AdminDashboardSnapshot,
    /// Optional action executor powering authenticated `POST /api/actions/*` and
    /// `POST /api/owner/mutate` operations (defaults to `None`).
    pub action_executor: Option<Arc<dyn AdminActionExecutor>>,
}

impl fmt::Debug for AdminUiConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AdminUiConfig")
            .field("max_connections", &self.max_connections)
            .field("header_read_timeout", &self.header_read_timeout)
            .field("pairing_ttl", &self.pairing_ttl)
            .field("session_idle_ttl", &self.session_idle_ttl)
            .field("session_absolute_ttl", &self.session_absolute_ttl)
            .field("ws_auth_timeout", &self.ws_auth_timeout)
            .field("has_state_dir", &self.state_dir.is_some())
            .field("owner_confirm_gate", &self.owner_confirm_gate)
            .field("has_action_executor", &self.action_executor.is_some())
            .finish()
    }
}

impl Default for AdminUiConfig {
    fn default() -> Self {
        Self {
            max_connections: MAX_ADMIN_CONNECTIONS,
            header_read_timeout: ADMIN_HEADER_READ_TIMEOUT,
            pairing_ttl: DEFAULT_PAIRING_TTL,
            session_idle_ttl: DEFAULT_SESSION_IDLE_TTL,
            session_absolute_ttl: DEFAULT_SESSION_ABSOLUTE_TTL,
            ws_auth_timeout: WS_FIRST_FRAME_AUTH_TIMEOUT,
            state_dir: None,
            owner_confirm_gate: Arc::new(DenyAllOwnerConfirmGate),
            initial_snapshot: AdminDashboardSnapshot::default(),
            action_executor: None,
        }
    }
}

struct AdminState {
    expected_host: String,
    expected_origin: String,
    csp_header: HeaderValue,
    pairing: PairingCodeManager,
    sessions: SessionStore,
    state_dir: Option<PathBuf>,
    in_process_logout_epoch: AtomicU64,
    snapshot_tx: watch::Sender<AdminDashboardSnapshot>,
    owner_confirm_gate: Arc<dyn OwnerConfirmGate>,
    action_executor: Option<Arc<dyn AdminActionExecutor>>,
    ws_auth_timeout: Duration,
    launch_file_path: Mutex<Option<PathBuf>>,
}

impl AdminState {
    /// Immediately deletes any registered ephemeral `0600` desktop auto-launch HTML file.
    pub(super) fn cleanup_launch_file(&self) {
        let path = self
            .launch_file_path
            .lock()
            .expect("launch_file_path lock poisoned")
            .take();
        if let Some(p) = path {
            let _ = std::fs::remove_file(&p);
        }
    }
    /// Reads the effective monotonic Admin UI logout epoch combining in-process invalidation and
    /// `<state_dir>/admin_logout_epoch` (`#4423`). Fails closed (`u64::MAX`) if the on-disk epoch
    /// file fails `0600`/`O_NOFOLLOW`/UID or parse validation.
    pub(super) fn current_logout_epoch(&self) -> u64 {
        let local = self.in_process_logout_epoch.load(Ordering::Acquire);
        let Some(ref dir) = self.state_dir else {
            return local;
        };
        match crate::state::read_admin_logout_epoch(dir) {
            Ok(disk_epoch) => local.max(disk_epoch),
            Err(_) => u64::MAX,
        }
    }

    pub(super) fn validate_token(&self, token: &str, touch_idle: bool) -> bool {
        let epoch = self.current_logout_epoch();
        if epoch == u64::MAX {
            self.sessions.invalidate_all();
            return false;
        }
        self.sessions
            .validate_session(token, epoch, touch_idle)
            .is_some()
    }

    pub(super) fn validate_token_with_expiry(
        &self,
        token: &str,
        touch_idle: bool,
    ) -> Option<([u8; 32], Instant)> {
        let epoch = self.current_logout_epoch();
        if epoch == u64::MAX {
            self.sessions.invalidate_all();
            return None;
        }
        self.sessions.validate_session(token, epoch, touch_idle)
    }

    pub(super) fn validate_hash_with_expiry(
        &self,
        hash: &[u8; 32],
        touch_idle: bool,
    ) -> Option<Instant> {
        let epoch = self.current_logout_epoch();
        if epoch == u64::MAX {
            self.sessions.invalidate_all();
            return None;
        }
        self.sessions.validate_hash(hash, epoch, touch_idle)
    }
}

/// Running hardened Local Admin UI server bound to `http://127.0.0.1:<ephemeral>/`.
pub struct AdminUiServer {
    local_addr: SocketAddr,
    initial_pairing_code: Zeroizing<String>,
    state: Arc<AdminState>,
    cancel: CancellationToken,
    server_task: Mutex<Option<JoinHandle<()>>>,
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
            "default-src 'self'; script-src 'self'; style-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; connect-src 'self' ws://127.0.0.1:{port}"
        );
        let csp_header = HeaderValue::from_str(&csp).expect("valid static CSP header");

        let (pairing, initial_pairing_code) = PairingCodeManager::new(config.pairing_ttl)?;
        let (snapshot_tx, _snapshot_rx) = watch::channel(config.initial_snapshot);
        let initial_logout_epoch = config
            .state_dir
            .as_deref()
            .and_then(|dir| crate::state::read_admin_logout_epoch(dir).ok())
            .unwrap_or(0);
        let state = Arc::new(AdminState {
            expected_host,
            expected_origin,
            csp_header,
            pairing,
            sessions: SessionStore::new(config.session_idle_ttl, config.session_absolute_ttl),
            state_dir: config.state_dir,
            in_process_logout_epoch: AtomicU64::new(initial_logout_epoch),
            snapshot_tx,
            owner_confirm_gate: config.owner_confirm_gate,
            action_executor: config.action_executor,
            ws_auth_timeout: config.ws_auth_timeout,
            launch_file_path: Mutex::new(None),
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
            server_task: Mutex::new(Some(server_task)),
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

    /// Writes a strictly owner-only (`0600`, `O_NOFOLLOW`) temporary HTML auto-POST launcher file
    /// under `state_dir` (`admin-launch-<rand>.html`) targeting `POST /pair` with the active
    /// initial pairing code.
    ///
    /// The file is guaranteed to be deleted immediately upon successful pairing (`POST /pair` or
    /// `POST /api/login`), after `auto_delete_after` (e.g. 10 s), and unconditionally on server
    /// shutdown or [`Drop`].
    pub fn create_auto_launch_file(
        &self,
        state_dir: &Path,
        auto_delete_after: Duration,
    ) -> Result<PathBuf, AdminUiError> {
        std::fs::create_dir_all(state_dir)?;
        let dir_meta = std::fs::symlink_metadata(state_dir)?;
        if dir_meta.file_type().is_symlink() || !dir_meta.file_type().is_dir() {
            return Err(AdminUiError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "state_dir must be a non-symlink directory",
            )));
        }

        let mut rand_bytes = [0u8; 16];
        SystemRandom::new()
            .fill(&mut rand_bytes)
            .map_err(|_| AdminUiError::Entropy)?;
        let file_name = format!("admin-launch-{}.html", hex::encode(rand_bytes));
        rand_bytes.zeroize();
        let launch_path = state_dir.join(file_name);

        let pair_url = format!("http://127.0.0.1:{}/pair", self.local_addr.port());
        let html = html::render_auto_launch_html(&pair_url, &self.initial_pairing_code);

        let write_res: std::io::Result<()> = (|| {
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600)
                    .custom_flags(crate::state::unix_o_nofollow());
            }
            let mut f = opts.open(&launch_path)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
            }
            f.write_all(html.as_bytes())?;
            f.sync_all()?;
            Ok(())
        })();
        if let Err(err) = write_res {
            let _ = std::fs::remove_file(&launch_path);
            return Err(AdminUiError::Io(err));
        }

        // Replace any previously registered launcher file and delete the old one immediately.
        let prev = {
            let mut guard = self
                .state
                .launch_file_path
                .lock()
                .expect("launch_file_path lock poisoned");
            guard.replace(launch_path.clone())
        };
        if let Some(old_path) = prev {
            let _ = std::fs::remove_file(old_path);
        }

        // Guarantee cleanup after `auto_delete_after` even if the browser never submits.
        let timer_state = Arc::clone(&self.state);
        let timer_cancel = self.cancel.clone();
        let expected_path = launch_path.clone();
        tokio::spawn(async move {
            tokio::select! {
                _ = timer_cancel.cancelled() => {}
                _ = tokio::time::sleep(auto_delete_after) => {}
            }
            let mut guard = timer_state
                .launch_file_path
                .lock()
                .expect("launch_file_path lock poisoned");
            if guard.as_ref() == Some(&expected_path) {
                guard.take();
            }
            drop(guard);
            let _ = std::fs::remove_file(&expected_path);
        });

        Ok(launch_path)
    }

    /// Immediately deletes any active ephemeral `0600` desktop auto-launch HTML file.
    pub fn cleanup_launch_file(&self) {
        self.state.cleanup_launch_file();
    }

    /// Forces regeneration of a fresh single-use 80-bit pairing code and clears lockout state.
    pub fn regenerate_pairing_code(&self) -> Result<Zeroizing<String>, AdminUiError> {
        self.state.pairing.regenerate()
    }

    /// Immediately invalidates ALL active Admin UI Bearer sessions (both in-process and,
    /// when `state_dir` is configured, cross-process via `<state_dir>/admin_logout_epoch`, `#4423`).
    pub fn invalidate_all_sessions(&self) -> Result<u64, AdminUiError> {
        let next = if let Some(ref dir) = self.state.state_dir {
            let bumped = crate::state::bump_admin_logout_epoch(dir)
                .map_err(|e| AdminUiError::Io(std::io::Error::other(e.to_string())))?;
            self.state
                .in_process_logout_epoch
                .fetch_max(bumped, Ordering::AcqRel);
            bumped
        } else {
            self.state
                .in_process_logout_epoch
                .fetch_add(1, Ordering::AcqRel)
                .saturating_add(1)
        };
        self.state.sessions.invalidate_all();
        Ok(next)
    }

    /// Returns `true` if the pairing code was invalidated by hitting the global 5-failure lockout.
    pub fn is_pairing_locked_out(&self) -> bool {
        self.state.pairing.is_locked_out()
    }

    /// Returns `true` if a non-expired, unconsumed pairing code is currently active.
    pub fn has_active_pairing_code(&self) -> bool {
        self.state.pairing.has_active_code()
    }

    /// Returns a clone of the current dashboard snapshot.
    pub fn current_snapshot(&self) -> AdminDashboardSnapshot {
        self.state.snapshot_tx.borrow().clone()
    }

    /// Updates the live pen/member/Sub-Pen/share snapshot served by `/api/status` and
    /// pushed live to all authenticated `/api/ws` sessions.
    pub async fn update_snapshot(&self, mut snapshot: AdminDashboardSnapshot) {
        self.state.snapshot_tx.send_modify(|cur| {
            if snapshot.applied_mutations.is_empty() && !cur.applied_mutations.is_empty() {
                snapshot.applied_mutations = cur.applied_mutations.clone();
            }
            *cur = snapshot;
        });
    }

    /// Gracefully stops the Admin UI server and active WebSocket sessions when held via `Arc`.
    pub async fn shutdown_ref(&self) {
        self.state.cleanup_launch_file();
        self.cancel.cancel();
        let task = self
            .server_task
            .lock()
            .expect("admin UI task mutex poisoned")
            .take();
        if let Some(task) = task {
            let _ = task.await;
        }
    }

    /// Gracefully stops the Admin UI server and active WebSocket sessions.
    pub async fn shutdown(self) {
        self.shutdown_ref().await;
    }
}

impl Drop for AdminUiServer {
    fn drop(&mut self) {
        self.state.cleanup_launch_file();
        self.cancel.cancel();
    }
}
