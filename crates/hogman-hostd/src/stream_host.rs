//! Generic direct-first `ALPN_STREAM` tunnel host for `hogman-hostd`.
//!
//! Security & transport invariants:
//! - Hosted directly inside [`crate::HostdServer`]'s single `accept()` dispatcher alongside
//!   `ALPN_WEB`, `ALPN_GAME`, and `ALPN_REVOCATION_PUSH`.
//! - Default-deny explicit per-service `allowed_peers` allowlist (`HashSet<Ed25519PublicKey>`),
//!   plus active Layer-0 pen membership & `is_host_active` verification via [`AclController`].
//! - Bounded `StreamBindPreamble` (`<= 8 KiB`, `5 s` timeout, `D-56` fail-closed) with
//!   automatic Layer-0 peer gossip ingestion and uniform [`StreamBindAck::denied`] responses.
//! - Direct-only by default (`allow_relay == false`): enforces `enforce_stream_direct_only`
//!   and arms `watch_direct_only` BEFORE sending `StreamBindAck::ok()` or dialing the target,
//!   and refuses pooling `direct_only` and `allow_relay` services onto the same QUIC connection.
//! - Dynamic connection receive-window adjustment via `spawn_stream_path_window_adjuster`
//!   (`256 KiB` relayed, `8 MiB` direct).
//! - Per-service (`32`) and per-peer (`8`) concurrent stream caps, idle timeout (`30m` default,
//!   resetting on read/write in either direction), and immediate teardown on `service_cancel`,
//!   `acl_cancel` (`hogman kick` / `ALPN_REVOCATION_PUSH`), or `direct_loss`.
//! - Re-verifies [`DialGuard`] (loopback self-ports & D-92 for TCP; system prefixes +
//!   `0700` owner-only parent + `SO_PEERCRED` exact UID for Unix sockets) immediately before
//!   dialing the local target on EVERY accepted stream.
//! - Opt-in strict HTTP/1.1 identity bridge (`http_identity = true`): when enabled, terminates
//!   a single HTTP/1.1 request per QUIC bi-stream, strips all hop-by-hop and untrusted ingress
//!   headers, drops inbound chunked trailers, enforces `D-56` `max_body_bytes`, and injects
//!   ONLY the 4 GMK-free verified headers (`X-Hogman-Peer-Id`, `X-Hogman-Group-Id`,
//!   `X-Hogman-Service`, `X-Hogman-Scope: root`).
//! - **Unix socket backend trust domain**: for `StreamTarget::UnixSocket`, the backend trust
//!   domain is the **daemon UID** — any local process running under the same UID can connect
//!   directly to that Unix socket. Co-located containers MUST use the dual-socket pattern and
//!   NEVER mount the identity-trusted socket directly into untrusted containers.
//! - **Loopback TCP identity fail-closed**: `http_identity = true` rejects `LoopbackTcp`
//!   targets unless `allow_loopback_identity_headers = true` is explicitly set (because any
//!   same-host process can connect directly to loopback and spoof identity headers).

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use dashmap::DashMap;
use hogman_dag::{ALPN_STREAM, Ed25519PublicKey};
use hogman_net::game::{DirectLossReason, is_direct_selected, watch_direct_only};
use hogman_net::stream::{
    DEFAULT_PREAMBLE_READ_TIMEOUT, STREAM_DIRECT_BARRIER_TIMEOUT, StreamBindAck,
    StreamBindPreamble, enforce_stream_direct_only, spawn_stream_path_window_adjuster,
    validate_stream_service_slug,
};
use hogman_net::target_validation::is_denied_game_port;
use hogman_net::transport::{IrohPeerConnection, NetRecvStream, NetSendStream, PeerConnection};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, watch};
use tokio::task::AbortHandle;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use crate::acl::{AclController, AclScope, HOSTD_CLOSE_CODE_REVOKED};
use crate::ssrf::{DialGuard, unmap_ip};
use crate::{HostdError, Result};

/// Default maximum concurrent streams permitted across one registered `ALPN_STREAM` service.
pub const DEFAULT_STREAM_MAX_CONCURRENT: usize = 32;

/// Hard upper bound on `max_concurrent_streams` for one `ALPN_STREAM` service (`256`).
pub const MAX_STREAM_MAX_CONCURRENT: usize = 256;

/// Default maximum concurrent streams permitted per remote peer on one `ALPN_STREAM` service.
pub const DEFAULT_STREAM_MAX_PER_PEER: usize = 8;

/// Hard upper bound on `max_streams_per_peer` for one `ALPN_STREAM` service (`64`, matching
/// `MAX_INFLIGHT_STREAMS_PER_CONNECTION`).
pub const MAX_STREAM_MAX_PER_PEER: usize = MAX_INFLIGHT_STREAMS_PER_CONNECTION;

/// Default D-56 per-request body byte cap for `http_identity = true` listeners (`64 MiB`).
pub const DEFAULT_STREAM_MAX_BODY_BYTES: u64 = 64 * 1024 * 1024;

/// Hard upper bound on D-56 `max_body_bytes` for `http_identity = true` listeners (`512 MiB`).
pub const MAX_STREAM_MAX_BODY_BYTES: u64 = 512 * 1024 * 1024;

/// Default bidirectional idle timeout for an active `ALPN_STREAM` tunnel (`30 minutes`).
pub const DEFAULT_STREAM_IDLE_TIMEOUT: Duration = Duration::from_secs(30 * 60);

/// Default timeout for dialing the local TCP or Unix socket upstream target (`5 seconds`).
pub const DEFAULT_STREAM_UPSTREAM_DIAL_TIMEOUT: Duration = Duration::from_secs(5);

/// Default timeout waiting for local HTTP/1.1 upstream response headers in seconds (`30 s`).
pub const DEFAULT_STREAM_UPSTREAM_RESPONSE_HEADER_TIMEOUT_SECS: u64 = 30;

/// Minimum allowed HTTP/1.1 upstream response-header timeout in seconds (`1 s`).
pub const MIN_STREAM_UPSTREAM_RESPONSE_HEADER_TIMEOUT_SECS: u64 = 1;

/// Maximum allowed HTTP/1.1 upstream response-header timeout in seconds (`600 s`).
pub const MAX_STREAM_UPSTREAM_RESPONSE_HEADER_TIMEOUT_SECS: u64 = 600;

/// Default timeout waiting for local HTTP/1.1 upstream response headers (`30 seconds`).
pub const DEFAULT_STREAM_UPSTREAM_RESPONSE_HEADER_TIMEOUT: Duration =
    Duration::from_secs(DEFAULT_STREAM_UPSTREAM_RESPONSE_HEADER_TIMEOUT_SECS);

/// Default Direct-Path Barrier timeout for `allow_relay == false` services (`5 seconds`).
pub const DEFAULT_STREAM_DIRECT_BARRIER_TIMEOUT: Duration = STREAM_DIRECT_BARRIER_TIMEOUT;

/// Maximum concurrent in-flight stream handlers per single inbound `ALPN_STREAM` connection
/// so one peer cannot spawn unbounded stalled preamble readers.
const MAX_INFLIGHT_STREAMS_PER_CONNECTION: usize = 64;

/// Copy buffer size per direction during raw bidirectional stream splicing (`64 KiB`, `PERF-006`).
const SPLICE_BUF_BYTES: usize = 64 * 1024;

pub(crate) struct AbortHandleOnDrop(pub(crate) AbortHandle);

impl Drop for AbortHandleOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Local forwarding target for a registered `ALPN_STREAM` service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamTarget {
    /// Local loopback TCP target (`127.0.0.1:<port>` or `[::1]:<port>`).
    ///
    /// When `http_identity` is enabled, `LoopbackTcp` fails closed unless
    /// `allow_loopback_identity_headers` is also explicitly enabled, because any local
    /// process on the same host can connect directly to loopback and spoof identity headers.
    LoopbackTcp(SocketAddr),
    /// Local owner-only Unix domain socket path inside a `0700` owner-only directory.
    ///
    /// **Trust domain (daemon UID):** with `http_identity = true`, the backend trust domain
    /// is the daemon's effective UID — any same-UID local process can connect directly to this
    /// socket. Co-located containers must use the dual-socket pattern and never mount the
    /// identity-trusted socket.
    UnixSocket(PathBuf),
}

/// Privacy-safe observability event emitted when `log_requests = true` on a registered
/// `ALPN_STREAM` service.
///
/// Strictly contains ONLY the 12-hex `peer_id` prefix, service slug, and outcome / HTTP status —
/// NEVER request headers, paths, query strings, or bodies.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct StreamRequestLogEvent {
    pub peer_prefix: String,
    pub service: String,
    pub outcome: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
}

/// Registration specification for one live `ALPN_STREAM` listener service.
#[derive(Debug, Clone)]
pub struct StreamServiceSpec {
    pub service: String,
    pub target: StreamTarget,
    pub allowed_peers: HashSet<Ed25519PublicKey>,
    pub allow_relay: bool,
    pub allow_sensitive_port: bool,
    pub max_concurrent_streams: usize,
    pub max_streams_per_peer: usize,
    pub idle_timeout: Duration,
    /// When `true`, bridges strictly one HTTP/1.1 request per QUIC bi-stream with inbound
    /// header sanitization and verified GMK-free `X-Hogman-*` identity header injection.
    /// When `false` (default), performs raw bidirectional byte splicing.
    pub http_identity: bool,
    /// Explicit opt-in required to combine `http_identity = true` with a
    /// [`StreamTarget::LoopbackTcp`] target (rejected fail-closed when `http_identity = false`).
    pub allow_loopback_identity_headers: bool,
    /// D-56 per-request body byte cap enforced in `http_identity = true` mode
    /// (`1..=512 MiB`, default `64 MiB`).
    pub max_body_bytes: u64,
    /// Bounded HTTP/1.1 upstream response-header timeout in seconds (`1..=600`, validated
    /// `<= idle_timeout`, default `30 s`) enforced in `http_identity = true` mode (`DX P0-2`).
    pub upstream_response_header_timeout_secs: u64,
    /// Opt-in concise request/stream observability logging (default `false`). When `true`,
    /// emits ONLY 12-hex `peer_id` prefix, service name, and outcome/HTTP status.
    pub log_requests: bool,
    /// Optional non-blocking observer channel receiving [`StreamRequestLogEvent`]s when
    /// `log_requests == true` (drops events if full; never blocks QUIC I/O).
    pub request_log_tx: Option<mpsc::Sender<StreamRequestLogEvent>>,
}

impl StreamServiceSpec {
    /// Builds a [`StreamServiceSpec`] with fail-closed defaults:
    /// `allow_relay = false`, `allow_sensitive_port = false`,
    /// `http_identity = false`, `allow_loopback_identity_headers = false`,
    /// `max_body_bytes = 64 MiB`, `max_concurrent_streams = 32`,
    /// `max_streams_per_peer = 8`, `idle_timeout = 30m`, `log_requests = false`.
    pub fn new(
        service: impl Into<String>,
        target: StreamTarget,
        allowed_peers: HashSet<Ed25519PublicKey>,
    ) -> Self {
        Self {
            service: service.into(),
            target,
            allowed_peers,
            allow_relay: false,
            allow_sensitive_port: false,
            max_concurrent_streams: DEFAULT_STREAM_MAX_CONCURRENT,
            max_streams_per_peer: DEFAULT_STREAM_MAX_PER_PEER,
            idle_timeout: DEFAULT_STREAM_IDLE_TIMEOUT,
            http_identity: false,
            allow_loopback_identity_headers: false,
            max_body_bytes: DEFAULT_STREAM_MAX_BODY_BYTES,
            upstream_response_header_timeout_secs:
                DEFAULT_STREAM_UPSTREAM_RESPONSE_HEADER_TIMEOUT_SECS,
            log_requests: false,
            request_log_tx: None,
        }
    }
}

/// Origin of a registered `ALPN_STREAM` service inside [`StreamHostRegistry`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StreamRegistrationSource {
    /// Ephemeral foreground listener (`hogman listen` tethered to an `ipc.sock` session).
    Ephemeral,
    /// Persistent daemon-managed listener reconciled from `<state_dir>/pens/<gid>/streams.json`.
    Persistent,
}

/// Summary returned by [`StreamHostRegistry::reconcile_persistent`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StreamReconcileOutcome {
    pub added: usize,
    pub updated: usize,
    pub removed: usize,
    pub unchanged: usize,
    pub total_persistent: usize,
}

/// Read-only snapshot metadata for a registered [`LiveStreamService`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamServiceInfo {
    pub service: String,
    pub target: StreamTarget,
    pub allowed_peers: Vec<Ed25519PublicKey>,
    pub allow_relay: bool,
    pub allow_sensitive_port: bool,
    pub active_streams: usize,
    pub max_concurrent_streams: usize,
    pub max_streams_per_peer: usize,
    pub idle_timeout: Duration,
    pub http_identity: bool,
    pub allow_loopback_identity_headers: bool,
    pub max_body_bytes: u64,
    pub upstream_response_header_timeout_secs: u64,
    pub log_requests: bool,
    pub persistent: bool,
}

/// Validates a [`StreamServiceSpec`] fail-closed against slug grammar, non-empty
/// allowlist, concurrency/timeout/body-size bounds, `http_identity` target trust policy,
/// loopback & D-92 port policy, [`DialGuard`], and owner-only `0700` Unix socket parent
/// directory requirements.
///
/// Returns `(validated_slug, canonical_target)`.
pub fn validate_stream_service_spec(
    spec: &StreamServiceSpec,
    dial_guard: &DialGuard,
) -> Result<(String, StreamTarget)> {
    let service = validate_stream_service_slug(&spec.service)
        .map_err(|err| HostdError::Config(format!("invalid stream service slug: {err}")))?;

    if spec.allowed_peers.is_empty() {
        return Err(HostdError::Config(
            "stream service requires at least one allowed peer (default-deny)".to_owned(),
        ));
    }
    if spec.max_concurrent_streams == 0 || spec.max_concurrent_streams > MAX_STREAM_MAX_CONCURRENT {
        return Err(HostdError::Config(format!(
            "stream service max_concurrent_streams must be in 1..={MAX_STREAM_MAX_CONCURRENT}, got {}",
            spec.max_concurrent_streams
        )));
    }
    if spec.max_streams_per_peer == 0 || spec.max_streams_per_peer > MAX_STREAM_MAX_PER_PEER {
        return Err(HostdError::Config(format!(
            "stream service max_streams_per_peer must be in 1..={MAX_STREAM_MAX_PER_PEER}, got {}",
            spec.max_streams_per_peer
        )));
    }
    if spec.max_streams_per_peer > spec.max_concurrent_streams {
        return Err(HostdError::Config(format!(
            "stream service max_streams_per_peer ({}) must not exceed max_concurrent_streams ({})",
            spec.max_streams_per_peer, spec.max_concurrent_streams
        )));
    }
    if spec.idle_timeout.is_zero() {
        return Err(HostdError::Config(
            "stream service idle_timeout must be > 0".to_owned(),
        ));
    }
    if spec.allow_loopback_identity_headers && !spec.http_identity {
        return Err(HostdError::Config(
            "allow_loopback_identity_headers requires http_identity = true".to_owned(),
        ));
    }
    if spec.max_body_bytes == 0 || spec.max_body_bytes > MAX_STREAM_MAX_BODY_BYTES {
        return Err(HostdError::Config(format!(
            "stream service max_body_bytes must be in 1..={MAX_STREAM_MAX_BODY_BYTES}, got {}",
            spec.max_body_bytes
        )));
    }
    if !(MIN_STREAM_UPSTREAM_RESPONSE_HEADER_TIMEOUT_SECS
        ..=MAX_STREAM_UPSTREAM_RESPONSE_HEADER_TIMEOUT_SECS)
        .contains(&spec.upstream_response_header_timeout_secs)
    {
        return Err(HostdError::Config(format!(
            "stream service upstream_response_header_timeout_secs must be in {MIN_STREAM_UPSTREAM_RESPONSE_HEADER_TIMEOUT_SECS}..={MAX_STREAM_UPSTREAM_RESPONSE_HEADER_TIMEOUT_SECS}, got {}",
            spec.upstream_response_header_timeout_secs
        )));
    }
    if spec.idle_timeout >= Duration::from_secs(MIN_STREAM_UPSTREAM_RESPONSE_HEADER_TIMEOUT_SECS)
        && Duration::from_secs(spec.upstream_response_header_timeout_secs) > spec.idle_timeout
    {
        return Err(HostdError::Config(format!(
            "stream service upstream_response_header_timeout_secs ({}) must not exceed idle_timeout ({}s)",
            spec.upstream_response_header_timeout_secs,
            spec.idle_timeout.as_secs()
        )));
    }

    let canonical_target = match &spec.target {
        StreamTarget::LoopbackTcp(addr) => {
            let validated =
                validate_stream_tcp_target(*addr, spec.allow_sensitive_port, dial_guard)?;
            if spec.http_identity && !spec.allow_loopback_identity_headers {
                return Err(HostdError::Config(
                    "http_identity over a loopback TCP target fails closed unless allow_loopback_identity_headers is explicitly set (same-host processes can spoof loopback identity headers; prefer a 0700 owner-only Unix socket target)".to_owned(),
                ));
            }
            StreamTarget::LoopbackTcp(validated)
        }
        StreamTarget::UnixSocket(path) => {
            let validated = validate_stream_unix_target(path, dial_guard)?;
            StreamTarget::UnixSocket(validated)
        }
    };

    Ok((service, canonical_target))
}

pub(crate) fn validate_stream_tcp_target(
    addr: SocketAddr,
    allow_sensitive_port: bool,
    dial_guard: &DialGuard,
) -> Result<SocketAddr> {
    let canonical_ip = unmap_ip(addr.ip());
    if !canonical_ip.is_loopback() {
        return Err(HostdError::Ssrf(format!(
            "stream TCP target {addr} must be a loopback address (127.0.0.0/8 or ::1)"
        )));
    }
    let port = addr.port();
    if port == 0 {
        return Err(HostdError::Config(
            "stream TCP target port must be in 1..=65535, got 0".to_owned(),
        ));
    }
    if dial_guard.is_forbidden_loopback_port(port) {
        return Err(HostdError::Ssrf(format!(
            "stream TCP target loopback port {port} is a forbidden local daemon/proxy port"
        )));
    }
    if !allow_sensitive_port && is_denied_game_port(port) {
        return Err(HostdError::Config(format!(
            "stream TCP target port {port} is a privileged or D-92 sensitive port; set allow_sensitive_port = true in hogman.toml to expose it"
        )));
    }
    Ok(SocketAddr::new(canonical_ip, port))
}

#[cfg(unix)]
fn validate_stream_unix_target(path: &std::path::Path, dial_guard: &DialGuard) -> Result<PathBuf> {
    use crate::sidecar::{
        UnixSocketAccessMode, validate_unix_socket_path, verify_unix_socket_nofollow,
        verify_unix_socket_parent_nofollow,
    };

    let raw = path
        .to_str()
        .ok_or_else(|| HostdError::Config("Unix socket path must be valid UTF-8".to_owned()))?;
    let validated = validate_unix_socket_path(raw)?;
    dial_guard.check_unix_socket_path(&validated)?;

    let parent = validated.parent().ok_or_else(|| {
        HostdError::Sidecar(format!(
            "Unix socket target {} has no parent directory",
            validated.display()
        ))
    })?;
    verify_unix_socket_parent_nofollow(parent, UnixSocketAccessMode::PrivateOwnerOnly)?;

    // If the target socket path already exists on disk, verify immediately that it is a real
    // non-symlink owner-only socket (never a symlink or regular file).
    match std::fs::symlink_metadata(&validated) {
        Ok(_) => {
            verify_unix_socket_nofollow(&validated, UnixSocketAccessMode::PrivateOwnerOnly)?;
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(HostdError::Sidecar(format!(
                "failed to stat Unix socket target {}: {err}",
                validated.display()
            )));
        }
    }

    Ok(validated)
}

#[cfg(not(unix))]
fn validate_stream_unix_target(
    _path: &std::path::Path,
    _dial_guard: &DialGuard,
) -> Result<PathBuf> {
    Err(HostdError::Config(
        "Unix domain socket stream targets are not supported on this platform".to_owned(),
    ))
}

/// RAII drop guard for a per-peer stream semaphore permit that automatically prunes idle
/// peer entries from [`LiveStreamService::peer_sems`] once all permits return.
struct ServicePeerPermit {
    peer: Ed25519PublicKey,
    sem: Option<Arc<Semaphore>>,
    permit: Option<OwnedSemaphorePermit>,
    map: Arc<DashMap<Ed25519PublicKey, Arc<Semaphore>>>,
    max_permits: usize,
}

impl Drop for ServicePeerPermit {
    fn drop(&mut self) {
        drop(self.permit.take());
        if let Some(sem) = self.sem.take() {
            let ptr = Arc::as_ptr(&sem);
            drop(sem);
            self.map.remove_if(&self.peer, |_, entry| {
                Arc::as_ptr(entry) == ptr
                    && entry.available_permits() == self.max_permits
                    && Arc::strong_count(entry) == 1
            });
        }
    }
}

/// Active live `ALPN_STREAM` service entry registered in [`StreamHostRegistry`].
pub struct LiveStreamService {
    registration_id: u64,
    source: StreamRegistrationSource,
    service: String,
    target: StreamTarget,
    allowed_peers: HashSet<Ed25519PublicKey>,
    allow_relay: bool,
    allow_sensitive_port: bool,
    max_concurrent_streams: usize,
    max_streams_per_peer: usize,
    idle_timeout: Duration,
    http_identity: bool,
    allow_loopback_identity_headers: bool,
    max_body_bytes: u64,
    upstream_response_header_timeout_secs: u64,
    log_requests: bool,
    request_log_tx: Option<mpsc::Sender<StreamRequestLogEvent>>,
    cancel: CancellationToken,
    total_sem: Arc<Semaphore>,
    peer_sems: Arc<DashMap<Ed25519PublicKey, Arc<Semaphore>>>,
}

impl fmt::Debug for LiveStreamService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LiveStreamService")
            .field("registration_id", &self.registration_id)
            .field("service", &self.service)
            .field("target", &self.target)
            .field("allowed_peers_count", &self.allowed_peers.len())
            .field("allow_relay", &self.allow_relay)
            .field("allow_sensitive_port", &self.allow_sensitive_port)
            .field("active_streams", &self.active_streams())
            .field("max_concurrent_streams", &self.max_concurrent_streams)
            .field("max_streams_per_peer", &self.max_streams_per_peer)
            .field("idle_timeout", &self.idle_timeout)
            .field("http_identity", &self.http_identity)
            .field(
                "allow_loopback_identity_headers",
                &self.allow_loopback_identity_headers,
            )
            .field("max_body_bytes", &self.max_body_bytes)
            .field(
                "upstream_response_header_timeout_secs",
                &self.upstream_response_header_timeout_secs,
            )
            .field("log_requests", &self.log_requests)
            .field("cancelled", &self.cancel.is_cancelled())
            .finish()
    }
}

impl LiveStreamService {
    pub fn service(&self) -> &str {
        &self.service
    }

    pub const fn source(&self) -> StreamRegistrationSource {
        self.source
    }

    pub const fn is_persistent(&self) -> bool {
        matches!(self.source, StreamRegistrationSource::Persistent)
    }

    fn matches_spec(&self, target: &StreamTarget, spec: &StreamServiceSpec) -> bool {
        self.target == *target
            && self.allowed_peers == spec.allowed_peers
            && self.allow_relay == spec.allow_relay
            && self.allow_sensitive_port == spec.allow_sensitive_port
            && self.max_concurrent_streams == spec.max_concurrent_streams
            && self.max_streams_per_peer == spec.max_streams_per_peer
            && self.idle_timeout == spec.idle_timeout
            && self.http_identity == spec.http_identity
            && self.allow_loopback_identity_headers == spec.allow_loopback_identity_headers
            && self.max_body_bytes == spec.max_body_bytes
            && self.upstream_response_header_timeout_secs
                == spec.upstream_response_header_timeout_secs
            && self.log_requests == spec.log_requests
    }

    pub fn target(&self) -> &StreamTarget {
        &self.target
    }

    pub fn allowed_peers(&self) -> &HashSet<Ed25519PublicKey> {
        &self.allowed_peers
    }

    pub const fn allow_relay(&self) -> bool {
        self.allow_relay
    }

    pub const fn allow_sensitive_port(&self) -> bool {
        self.allow_sensitive_port
    }

    pub fn active_streams(&self) -> usize {
        self.max_concurrent_streams
            .saturating_sub(self.total_sem.available_permits())
    }

    pub const fn max_concurrent_streams(&self) -> usize {
        self.max_concurrent_streams
    }

    pub const fn max_streams_per_peer(&self) -> usize {
        self.max_streams_per_peer
    }

    pub const fn idle_timeout(&self) -> Duration {
        self.idle_timeout
    }

    pub const fn http_identity(&self) -> bool {
        self.http_identity
    }

    pub const fn allow_loopback_identity_headers(&self) -> bool {
        self.allow_loopback_identity_headers
    }

    pub const fn max_body_bytes(&self) -> u64 {
        self.max_body_bytes
    }

    pub const fn upstream_response_header_timeout_secs(&self) -> u64 {
        self.upstream_response_header_timeout_secs
    }

    pub fn upstream_response_header_timeout(&self) -> Duration {
        Duration::from_secs(self.upstream_response_header_timeout_secs).min(self.idle_timeout)
    }

    pub const fn log_requests(&self) -> bool {
        self.log_requests
    }

    /// Emits a privacy-safe observability event when `log_requests == true`, containing ONLY
    /// the 12-hex `peer_id` prefix, service slug, and outcome/HTTP status (never headers,
    /// query strings, or bodies).
    pub(crate) fn emit_request_log(
        &self,
        peer: &Ed25519PublicKey,
        outcome: &str,
        status: Option<u16>,
    ) {
        if !self.log_requests {
            return;
        }
        let peer_prefix = hex::encode(&peer.as_bytes()[..6]);
        if let Some(code) = status {
            info!(
                target: "hogman::stream_request",
                peer = %peer_prefix,
                service = %self.service,
                outcome = %outcome,
                status = code,
                "ALPN_STREAM request"
            );
        } else {
            info!(
                target: "hogman::stream_request",
                peer = %peer_prefix,
                service = %self.service,
                outcome = %outcome,
                "ALPN_STREAM request"
            );
        }
        if let Some(ref tx) = self.request_log_tx {
            let _ = tx.try_send(StreamRequestLogEvent {
                peer_prefix,
                service: self.service.clone(),
                outcome: outcome.to_owned(),
                status,
            });
        }
    }

    pub fn cancel_token(&self) -> CancellationToken {
        self.cancel.clone()
    }

    pub fn info(&self) -> StreamServiceInfo {
        let mut peers: Vec<Ed25519PublicKey> = self.allowed_peers.iter().copied().collect();
        peers.sort_unstable_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
        StreamServiceInfo {
            service: self.service.clone(),
            target: self.target.clone(),
            allowed_peers: peers,
            allow_relay: self.allow_relay,
            allow_sensitive_port: self.allow_sensitive_port,
            active_streams: self.active_streams(),
            max_concurrent_streams: self.max_concurrent_streams,
            max_streams_per_peer: self.max_streams_per_peer,
            idle_timeout: self.idle_timeout,
            http_identity: self.http_identity,
            allow_loopback_identity_headers: self.allow_loopback_identity_headers,
            max_body_bytes: self.max_body_bytes,
            upstream_response_header_timeout_secs: self.upstream_response_header_timeout_secs,
            log_requests: self.log_requests,
            persistent: self.is_persistent(),
        }
    }

    fn acquire_peer_permit(&self, peer: Ed25519PublicKey) -> Option<ServicePeerPermit> {
        let max_permits = self.max_streams_per_peer;
        let sem = self
            .peer_sems
            .entry(peer)
            .or_insert_with(|| Arc::new(Semaphore::new(max_permits)))
            .clone();
        match Arc::clone(&sem).try_acquire_owned() {
            Ok(permit) => Some(ServicePeerPermit {
                peer,
                sem: Some(sem),
                permit: Some(permit),
                map: Arc::clone(&self.peer_sems),
                max_permits,
            }),
            Err(_) => {
                let ptr = Arc::as_ptr(&sem);
                drop(sem);
                self.peer_sems.remove_if(&peer, |_, entry| {
                    Arc::as_ptr(entry) == ptr
                        && entry.available_permits() == max_permits
                        && Arc::strong_count(entry) == 1
                });
                None
            }
        }
    }
}

/// RAII guard representing one live registered `ALPN_STREAM` service.
///
/// Dropping this guard automatically unregisters the exact service instance (by monotonic
/// registration ID), cancels all active streams on it, and notifies [`crate::HostdServer`]
/// to recompute endpoint ALPNs.
pub struct StreamServiceRegistration {
    registry: Arc<StreamHostRegistry>,
    service: String,
    registration_id: u64,
    cancel: CancellationToken,
    released: AtomicBool,
}

impl fmt::Debug for StreamServiceRegistration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StreamServiceRegistration")
            .field("service", &self.service)
            .field("registration_id", &self.registration_id)
            .field("released", &self.released.load(Ordering::Acquire))
            .finish()
    }
}

impl StreamServiceRegistration {
    /// Returns the registered service slug.
    pub fn service(&self) -> &str {
        &self.service
    }

    /// Returns the per-service [`CancellationToken`] cancelled when this listener is
    /// unregistered or when `HostdServer` tears down.
    pub fn cancel_token(&self) -> CancellationToken {
        self.cancel.clone()
    }

    /// Explicitly unregisters this service instance and cancels all active streams.
    pub fn unregister(&self) -> bool {
        if self.released.swap(true, Ordering::AcqRel) {
            return false;
        }
        self.registry
            .unregister_by_id(&self.service, self.registration_id)
    }
}

impl Drop for StreamServiceRegistration {
    fn drop(&mut self) {
        let _ = self.unregister();
    }
}

/// Thread-safe registry of live ephemeral `ALPN_STREAM` services hosted by one pen.
pub struct StreamHostRegistry {
    services: RwLock<HashMap<String, Arc<LiveStreamService>>>,
    next_reg_id: AtomicU64,
    change_tx: watch::Sender<u64>,
}

impl fmt::Debug for StreamHostRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StreamHostRegistry")
            .field("len", &self.len())
            .finish()
    }
}

impl Default for StreamHostRegistry {
    fn default() -> Self {
        let (change_tx, _) = watch::channel(0u64);
        Self {
            services: RwLock::new(HashMap::new()),
            next_reg_id: AtomicU64::new(1),
            change_tx,
        }
    }
}

impl StreamHostRegistry {
    /// Creates an empty [`StreamHostRegistry`].
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Validates `spec` against `dial_guard` and registers a live `ALPN_STREAM` service.
    ///
    /// Fails closed on duplicate `service` names (preventing local service hijacking) and
    /// notifies subscribers so `HostdServer` immediately recomputes endpoint ALPNs.
    pub fn register(
        self: &Arc<Self>,
        spec: StreamServiceSpec,
        dial_guard: &DialGuard,
    ) -> Result<StreamServiceRegistration> {
        let (service, target) = validate_stream_service_spec(&spec, dial_guard)?;
        let registration_id = self.next_reg_id.fetch_add(1, Ordering::Relaxed);
        let cancel = CancellationToken::new();

        let live = Arc::new(LiveStreamService {
            registration_id,
            source: StreamRegistrationSource::Ephemeral,
            service: service.clone(),
            target,
            allowed_peers: spec.allowed_peers,
            allow_relay: spec.allow_relay,
            allow_sensitive_port: spec.allow_sensitive_port,
            max_concurrent_streams: spec.max_concurrent_streams,
            max_streams_per_peer: spec.max_streams_per_peer,
            idle_timeout: spec.idle_timeout,
            http_identity: spec.http_identity,
            allow_loopback_identity_headers: spec.allow_loopback_identity_headers,
            max_body_bytes: spec.max_body_bytes,
            upstream_response_header_timeout_secs: spec.upstream_response_header_timeout_secs,
            log_requests: spec.log_requests,
            request_log_tx: spec.request_log_tx,
            cancel: cancel.clone(),
            total_sem: Arc::new(Semaphore::new(spec.max_concurrent_streams)),
            peer_sems: Arc::new(DashMap::new()),
        });

        {
            let mut guard = self.services.write().expect("poisoned");
            if let Some(existing) = guard.get(&service) {
                let kind = match existing.source {
                    StreamRegistrationSource::Persistent => "persistent",
                    StreamRegistrationSource::Ephemeral => "ephemeral",
                };
                return Err(HostdError::Config(format!(
                    "stream service {service:?} is already registered as a {kind} listener"
                )));
            }
            guard.insert(service.clone(), live);
        }

        self.notify_changed();

        Ok(StreamServiceRegistration {
            registry: Arc::clone(self),
            service,
            registration_id,
            cancel,
            released: AtomicBool::new(false),
        })
    }

    /// Atomically reconciles all [`StreamRegistrationSource::Persistent`] listeners in this
    /// registry against `desired`:
    /// - Validates every spec in `desired` against `dial_guard` and checks for duplicates
    ///   BEFORE mutating any live registration (invalid input leaves live listeners untouched).
    /// - Fails closed if any desired persistent slug collides with an active
    ///   [`StreamRegistrationSource::Ephemeral`] listener.
    /// - Leaves unchanged persistent listeners running without dropping active streams.
    /// - Cancels and replaces modified persistent listeners (immediately tearing down active
    ///   streams, e.g. from peers removed from `allowed_peers`).
    /// - Cancels and removes persistent listeners omitted from `desired` (never touching
    ///   ephemeral listeners).
    pub fn reconcile_persistent(
        &self,
        desired: Vec<StreamServiceSpec>,
        dial_guard: &DialGuard,
    ) -> Result<StreamReconcileOutcome> {
        use crate::config::MAX_PERSISTENT_STREAMS_PER_PEN;

        if desired.len() > MAX_PERSISTENT_STREAMS_PER_PEN {
            return Err(HostdError::Config(format!(
                "persistent stream count {} exceeds maximum ({MAX_PERSISTENT_STREAMS_PER_PEN}) per pen",
                desired.len()
            )));
        }

        let mut validated = Vec::with_capacity(desired.len());
        let mut seen = HashSet::with_capacity(desired.len());
        for spec in desired {
            let (service, target) = validate_stream_service_spec(&spec, dial_guard)?;
            if !seen.insert(service.clone()) {
                return Err(HostdError::Config(format!(
                    "duplicate persistent stream service {service:?}"
                )));
            }
            validated.push((service, target, spec));
        }

        let mut outcome = StreamReconcileOutcome {
            total_persistent: validated.len(),
            ..Default::default()
        };
        let mut to_cancel: Vec<Arc<LiveStreamService>> = Vec::new();

        {
            let mut guard = self.services.write().expect("poisoned");

            // Check ephemeral collisions BEFORE mutating any entry (fail-closed atomic reconcile).
            for (service, _, _) in &validated {
                if let Some(existing) = guard.get(service)
                    && existing.source == StreamRegistrationSource::Ephemeral
                {
                    return Err(HostdError::Config(format!(
                        "persistent stream service {service:?} collides with an active ephemeral listener"
                    )));
                }
            }

            let desired_names: HashSet<&str> =
                validated.iter().map(|(s, _, _)| s.as_str()).collect();
            let stale_persistent: Vec<String> = guard
                .iter()
                .filter(|(name, live)| {
                    live.source == StreamRegistrationSource::Persistent
                        && !desired_names.contains(name.as_str())
                })
                .map(|(name, _)| name.clone())
                .collect();
            for stale in stale_persistent {
                if let Some(old) = guard.remove(&stale) {
                    to_cancel.push(old);
                    outcome.removed += 1;
                }
            }

            for (service, target, spec) in validated {
                if let Some(existing) = guard.get(&service)
                    && existing.source == StreamRegistrationSource::Persistent
                    && existing.matches_spec(&target, &spec)
                {
                    outcome.unchanged += 1;
                    continue;
                }
                let registration_id = self.next_reg_id.fetch_add(1, Ordering::Relaxed);
                let live = Arc::new(LiveStreamService {
                    registration_id,
                    source: StreamRegistrationSource::Persistent,
                    service: service.clone(),
                    target,
                    allowed_peers: spec.allowed_peers,
                    allow_relay: spec.allow_relay,
                    allow_sensitive_port: spec.allow_sensitive_port,
                    max_concurrent_streams: spec.max_concurrent_streams,
                    max_streams_per_peer: spec.max_streams_per_peer,
                    idle_timeout: spec.idle_timeout,
                    http_identity: spec.http_identity,
                    allow_loopback_identity_headers: spec.allow_loopback_identity_headers,
                    max_body_bytes: spec.max_body_bytes,
                    upstream_response_header_timeout_secs: spec
                        .upstream_response_header_timeout_secs,
                    log_requests: spec.log_requests,
                    request_log_tx: spec.request_log_tx,
                    cancel: CancellationToken::new(),
                    total_sem: Arc::new(Semaphore::new(spec.max_concurrent_streams)),
                    peer_sems: Arc::new(DashMap::new()),
                });
                if let Some(old) = guard.insert(service, live) {
                    to_cancel.push(old);
                    outcome.updated += 1;
                } else {
                    outcome.added += 1;
                }
            }
        }

        for old in to_cancel {
            old.cancel.cancel();
        }
        if outcome.added > 0 || outcome.updated > 0 || outcome.removed > 0 {
            self.notify_changed();
        }
        Ok(outcome)
    }

    /// Returns `true` iff `service` is currently registered as an ephemeral listener.
    pub fn has_ephemeral_service(&self, service: &str) -> bool {
        self.services
            .read()
            .expect("poisoned")
            .get(service)
            .is_some_and(|s| s.source == StreamRegistrationSource::Ephemeral)
    }

    /// Unregisters `service` by name, immediately cancelling its [`CancellationToken`] and
    /// notifying endpoint ALPN watchers.
    pub fn unregister(&self, service: &str) -> bool {
        let removed = {
            let mut guard = self.services.write().expect("poisoned");
            guard.remove(service)
        };
        if let Some(live) = removed {
            live.cancel.cancel();
            self.notify_changed();
            true
        } else {
            false
        }
    }

    fn unregister_by_id(&self, service: &str, registration_id: u64) -> bool {
        let removed = {
            let mut guard = self.services.write().expect("poisoned");
            match guard.get(service) {
                Some(existing) if existing.registration_id == registration_id => {
                    guard.remove(service)
                }
                _ => None,
            }
        };
        if let Some(live) = removed {
            live.cancel.cancel();
            self.notify_changed();
            true
        } else {
            false
        }
    }

    /// Cancels and removes every registered stream service (invoked on host teardown / quarantine).
    pub fn cancel_all(&self) {
        let drained: Vec<Arc<LiveStreamService>> = {
            let mut guard = self.services.write().expect("poisoned");
            if guard.is_empty() {
                return;
            }
            guard.drain().map(|(_, v)| v).collect()
        };
        for live in drained {
            live.cancel.cancel();
        }
        self.notify_changed();
    }

    /// Looks up a live service by slug.
    pub fn get(&self, service: &str) -> Option<Arc<LiveStreamService>> {
        self.services
            .read()
            .expect("poisoned")
            .get(service)
            .cloned()
    }

    /// Returns a deterministic sorted snapshot of all registered stream services.
    pub fn list_services(&self) -> Vec<StreamServiceInfo> {
        let mut items: Vec<StreamServiceInfo> = self
            .services
            .read()
            .expect("poisoned")
            .values()
            .map(|live| live.info())
            .collect();
        items.sort_by(|a, b| a.service.cmp(&b.service));
        items
    }

    /// Returns `true` iff zero stream services are currently registered.
    pub fn is_empty(&self) -> bool {
        self.services.read().expect("poisoned").is_empty()
    }

    /// Returns the number of currently registered stream services.
    pub fn len(&self) -> usize {
        self.services.read().expect("poisoned").len()
    }

    /// Returns `true` iff at least one currently registered `ALPN_STREAM` service permits
    /// relay fallback (`allow_relay == true`).
    pub fn any_allow_relay(&self) -> bool {
        self.services
            .read()
            .expect("poisoned")
            .values()
            .any(|live| live.allow_relay)
    }

    /// Subscribes to monotonic change notifications emitted on every register/unregister.
    pub fn subscribe_changes(&self) -> watch::Receiver<u64> {
        self.change_tx.subscribe()
    }

    fn notify_changed(&self) {
        self.change_tx.send_modify(|rev| *rev = rev.wrapping_add(1));
    }
}

/// Per-connection direct-only policy tracker preventing pooling a `direct_only` service
/// and an `allow_relay` service onto the same QUIC connection.
struct ConnectionPolicyState {
    bound_allow_relay: tokio::sync::Mutex<Option<bool>>,
    direct_loss_cancel: CancellationToken,
    direct_watch_abort: std::sync::Mutex<Option<AbortHandle>>,
}

impl ConnectionPolicyState {
    fn new() -> Self {
        Self {
            bound_allow_relay: tokio::sync::Mutex::new(None),
            direct_loss_cancel: CancellationToken::new(),
            direct_watch_abort: std::sync::Mutex::new(None),
        }
    }
}

impl Drop for ConnectionPolicyState {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.direct_watch_abort.lock()
            && let Some(abort) = guard.take()
        {
            abort.abort();
        }
    }
}

/// Server handling inbound `ALPN_STREAM` connections dispatched by [`crate::HostdServer`].
pub struct StreamHostServer {
    acl: Arc<AclController>,
    registry: Arc<StreamHostRegistry>,
    dial_guard: DialGuard,
    direct_barrier_timeout: Duration,
    preamble_read_timeout: Duration,
    upstream_dial_timeout: Duration,
    upstream_response_header_timeout: Duration,
}

impl fmt::Debug for StreamHostServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StreamHostServer")
            .field("registry", &self.registry)
            .field("dial_guard", &self.dial_guard)
            .field("direct_barrier_timeout", &self.direct_barrier_timeout)
            .field("preamble_read_timeout", &self.preamble_read_timeout)
            .field("upstream_dial_timeout", &self.upstream_dial_timeout)
            .field(
                "upstream_response_header_timeout",
                &self.upstream_response_header_timeout,
            )
            .finish()
    }
}

impl StreamHostServer {
    /// Creates a new [`StreamHostServer`] with standard production timeouts.
    pub fn new(
        acl: Arc<AclController>,
        registry: Arc<StreamHostRegistry>,
        dial_guard: DialGuard,
    ) -> Arc<Self> {
        Self::with_timeouts(
            acl,
            registry,
            dial_guard,
            DEFAULT_STREAM_DIRECT_BARRIER_TIMEOUT,
            DEFAULT_PREAMBLE_READ_TIMEOUT,
            DEFAULT_STREAM_UPSTREAM_DIAL_TIMEOUT,
        )
    }

    /// Creates a [`StreamHostServer`] with explicit timeout overrides (useful for tests).
    pub fn with_timeouts(
        acl: Arc<AclController>,
        registry: Arc<StreamHostRegistry>,
        dial_guard: DialGuard,
        direct_barrier_timeout: Duration,
        preamble_read_timeout: Duration,
        upstream_dial_timeout: Duration,
    ) -> Arc<Self> {
        Arc::new(Self {
            acl,
            registry,
            dial_guard,
            direct_barrier_timeout,
            preamble_read_timeout,
            upstream_dial_timeout,
            upstream_response_header_timeout: DEFAULT_STREAM_UPSTREAM_RESPONSE_HEADER_TIMEOUT,
        })
    }

    /// Returns the shared [`StreamHostRegistry`].
    pub fn registry(&self) -> &Arc<StreamHostRegistry> {
        &self.registry
    }

    /// Returns the live [`DialGuard`] enforced before every upstream dial.
    pub fn dial_guard(&self) -> &DialGuard {
        &self.dial_guard
    }

    /// Handles one inbound `ALPN_STREAM` QUIC connection dispatched by `HostdServer`.
    pub async fn handle_connection(
        self: &Arc<Self>,
        conn: IrohPeerConnection,
        host_cancel: CancellationToken,
    ) -> Result<()> {
        if conn.alpn() != ALPN_STREAM {
            conn.close(HOSTD_CLOSE_CODE_REVOKED, b"expected ALPN_STREAM");
            return Err(HostdError::Protocol(format!(
                "expected ALPN_STREAM, got {:?}",
                String::from_utf8_lossy(conn.alpn())
            )));
        }

        let peer = Ed25519PublicKey(conn.remote_peer_id());

        // Pre-ACL Root-Pen + is_host_active authorization and instant-kick connection guard.
        let _conn_guard = self
            .acl
            .register_and_authorize_connection(peer, Arc::new(conn.clone()))
            .await?;

        // Dynamically adjust connection receive window: 256 KiB when Relay, 8 MiB when DirectIp.
        let _window_guard =
            AbortHandleOnDrop(spawn_stream_path_window_adjuster(conn.inner().clone()));

        let policy_state = Arc::new(ConnectionPolicyState::new());
        let conn_cancel = host_cancel.child_token();
        let inflight_sem = Arc::new(Semaphore::new(MAX_INFLIGHT_STREAMS_PER_CONNECTION));

        loop {
            let accepted = tokio::select! {
                biased;
                _ = conn_cancel.cancelled() => {
                    conn.close(HOSTD_CLOSE_CODE_REVOKED, b"host stopped");
                    break;
                }
                _ = policy_state.direct_loss_cancel.cancelled() => {
                    break;
                }
                res = conn.accept_bi() => res,
            };

            let (mut send, mut recv) = match accepted {
                Ok(pair) => pair,
                Err(err) => {
                    debug!(%err, "ALPN_STREAM connection accept_bi ended");
                    break;
                }
            };

            let Ok(inflight_permit) = Arc::clone(&inflight_sem).try_acquire_owned() else {
                let _ = StreamBindAck::denied().write_to(&mut send).await;
                let _ = send.finish();
                let _ = recv.stop(HOSTD_CLOSE_CODE_REVOKED);
                continue;
            };

            let server = Arc::clone(self);
            let stream_conn = conn.clone();
            let stream_policy = Arc::clone(&policy_state);
            let stream_host_cancel = conn_cancel.child_token();
            tokio::spawn(async move {
                let _inflight_permit = inflight_permit;
                server
                    .handle_bi_stream(
                        stream_conn,
                        peer,
                        send,
                        recv,
                        stream_policy,
                        stream_host_cancel,
                    )
                    .await;
            });
        }

        conn_cancel.cancel();
        Ok(())
    }

    async fn handle_bi_stream(
        self: &Arc<Self>,
        conn: IrohPeerConnection,
        peer: Ed25519PublicKey,
        mut send: NetSendStream,
        mut recv: NetRecvStream,
        policy_state: Arc<ConnectionPolicyState>,
        host_cancel: CancellationToken,
    ) {
        // 1. Read & strictly validate StreamBindPreamble (<= 8 KiB, 5 s timeout, D-56).
        let preamble_res = tokio::select! {
            biased;
            _ = host_cancel.cancelled() => {
                send_denied_and_close(&mut send, &mut recv).await;
                return;
            }
            res = StreamBindPreamble::read_from_with_timeout(&mut recv, self.preamble_read_timeout) => res,
        };
        let preamble = match preamble_res {
            Ok(p) => p,
            Err(err) => {
                debug!(%err, "ALPN_STREAM preamble rejected fail-closed");
                send_denied_and_close(&mut send, &mut recv).await;
                return;
            }
        };

        // 2. Local-first automatic Layer-0 peer gossip ingestion BEFORE ACL check (parity with ALPN_WEB).
        if !preamble.gossip_entries_cbor.is_empty()
            && let Err(err) = self
                .acl
                .ingest_peer_gossip_cbor(&preamble.gossip_entries_cbor)
                .await
        {
            debug!(%err, "ignored invalid peer gossip entry on ALPN_STREAM preamble");
        }

        // 3. Pre-ACL per-(peer, RootPen) session registration BEFORE service lookup / ack so
        //    any kick (from gossip or concurrent ALPN_REVOCATION_PUSH) cancels immediately.
        let session_guard = match self
            .acl
            .register_and_authorize(peer, AclScope::RootPen)
            .await
        {
            Ok(g) => g,
            Err(err) => {
                debug!(%err, "ALPN_STREAM peer denied by AclController");
                send_denied_and_close(&mut send, &mut recv).await;
                return;
            }
        };
        let acl_cancel = session_guard.token();

        // 4. Service lookup + explicit allowed_peers default-deny check.
        let Some(service) = self.registry.get(&preamble.service) else {
            send_denied_and_close(&mut send, &mut recv).await;
            return;
        };
        let service_cancel = service.cancel_token();
        if service_cancel.is_cancelled() {
            send_denied_and_close(&mut send, &mut recv).await;
            return;
        }
        if !service.allowed_peers().contains(&peer) {
            service.emit_request_log(&peer, "denied_allowlist", None);
            send_denied_and_close(&mut send, &mut recv).await;
            return;
        }

        // 5. Enforce single relay policy per QUIC connection and direct-only gate BEFORE ack!
        if !self
            .enforce_connection_relay_policy(
                &conn,
                service.allow_relay(),
                &policy_state,
                &host_cancel,
                &service_cancel,
                &acl_cancel,
            )
            .await
        {
            send_denied_and_close(&mut send, &mut recv).await;
            return;
        }

        // 6. Enforce per-peer (default 8) and per-service (default 32) concurrent stream caps.
        let Some(_peer_permit) = service.acquire_peer_permit(peer) else {
            debug!(
                service = %service.service(),
                limit = service.max_streams_per_peer(),
                "ALPN_STREAM per-peer concurrent stream cap reached"
            );
            send_denied_and_close(&mut send, &mut recv).await;
            return;
        };
        let Ok(_service_permit) = Arc::clone(&service.total_sem).try_acquire_owned() else {
            debug!(
                service = %service.service(),
                limit = service.max_concurrent_streams(),
                "ALPN_STREAM per-service concurrent stream cap reached"
            );
            send_denied_and_close(&mut send, &mut recv).await;
            return;
        };

        // 7. Step 7 diverges cleanly by mode:
        //    - `http_identity == true`: validate DialGuard ONLY (do NOT pre-dial upstream before
        //      writing StreamBindAck::ok()), then bridge strictly one HTTP/1.1 request in Step 8.
        //    - `http_identity == false` (default): preserve 100% byte-identical raw byte splicing.
        let direct_loss_cancel = policy_state.direct_loss_cancel.clone();
        if service.http_identity() {
            match service.target() {
                StreamTarget::LoopbackTcp(addr) => {
                    if !service.allow_loopback_identity_headers() {
                        send_denied_and_close(&mut send, &mut recv).await;
                        return;
                    }
                    if let Err(err) = validate_stream_tcp_target(
                        *addr,
                        service.allow_sensitive_port(),
                        &self.dial_guard,
                    ) {
                        warn!(%err, service = %service.service(), target = %addr, "ALPN_STREAM HTTP identity TCP target rejected by live DialGuard");
                        send_denied_and_close(&mut send, &mut recv).await;
                        return;
                    }
                }
                StreamTarget::UnixSocket(path) => {
                    #[cfg(unix)]
                    {
                        if let Err(err) = self.dial_guard.check_unix_socket_path(path) {
                            warn!(%err, service = %service.service(), "ALPN_STREAM HTTP identity Unix socket rejected by live DialGuard");
                            send_denied_and_close(&mut send, &mut recv).await;
                            return;
                        }
                    }
                    #[cfg(not(unix))]
                    {
                        let _ = path;
                        send_denied_and_close(&mut send, &mut recv).await;
                        return;
                    }
                }
            }

            if host_cancel.is_cancelled()
                || service_cancel.is_cancelled()
                || acl_cancel.is_cancelled()
                || direct_loss_cancel.is_cancelled()
            {
                send_denied_and_close(&mut send, &mut recv).await;
                return;
            }

            if let Err(err) = StreamBindAck::ok().write_to(&mut send).await {
                debug!(%err, service = %service.service(), "failed writing ALPN_STREAM ok ack");
                let _ = send.reset(HOSTD_CLOSE_CODE_REVOKED);
                let _ = recv.stop(HOSTD_CLOSE_CODE_REVOKED);
                return;
            }

            // 8. Strict single-request HTTP/1.1 identity bridge over CancellableIrohBiStream.
            crate::stream_host_http::serve_http_identity_stream(
                send,
                recv,
                peer,
                self.acl.group_id(),
                Arc::clone(&service),
                self.dial_guard.clone(),
                self.upstream_dial_timeout,
                service.upstream_response_header_timeout(),
                host_cancel,
                service_cancel,
                acl_cancel,
                direct_loss_cancel,
            )
            .await;
            return;
        }

        // Raw byte-splicing mode (`http_identity == false`): re-verify DialGuard and pre-dial
        // local target IMMEDIATELY before sending StreamBindAck::ok().
        match service.target().clone() {
            StreamTarget::LoopbackTcp(addr) => {
                if let Err(err) = validate_stream_tcp_target(
                    addr,
                    service.allow_sensitive_port(),
                    &self.dial_guard,
                ) {
                    warn!(%err, service = %service.service(), target = %addr, "ALPN_STREAM TCP target rejected by live DialGuard");
                    send_denied_and_close(&mut send, &mut recv).await;
                    return;
                }

                let dial_res = tokio::select! {
                    biased;
                    _ = host_cancel.cancelled() => Err(HostdError::Forbidden("host stopped".to_owned())),
                    _ = service_cancel.cancelled() => Err(HostdError::Forbidden("service stopped".to_owned())),
                    _ = acl_cancel.cancelled() => Err(HostdError::Forbidden("peer revoked".to_owned())),
                    _ = direct_loss_cancel.cancelled() => Err(HostdError::Net(hogman_net::NetError::DirectPathRequired)),
                    res = tokio::time::timeout(self.upstream_dial_timeout, TcpStream::connect(addr)) => {
                        match res {
                            Ok(Ok(stream)) => {
                                let _ = stream.set_nodelay(true);
                                Ok(stream)
                            }
                            Ok(Err(err)) => Err(HostdError::Upstream(format!("TCP connect to {addr} failed: {err}"))),
                            Err(_) => Err(HostdError::Upstream(format!("TCP connect to {addr} timed out"))),
                        }
                    }
                };
                let local_tcp = match dial_res {
                    Ok(s) => s,
                    Err(err) => {
                        debug!(%err, service = %service.service(), "ALPN_STREAM TCP upstream dial failed");
                        send_denied_and_close(&mut send, &mut recv).await;
                        return;
                    }
                };

                if host_cancel.is_cancelled()
                    || service_cancel.is_cancelled()
                    || acl_cancel.is_cancelled()
                    || direct_loss_cancel.is_cancelled()
                {
                    send_denied_and_close(&mut send, &mut recv).await;
                    return;
                }

                // 8. Send StreamBindAck::ok() before switching to raw bidirectional byte splice.
                if let Err(err) = StreamBindAck::ok().write_to(&mut send).await {
                    debug!(%err, service = %service.service(), "failed writing ALPN_STREAM ok ack");
                    let _ = send.reset(HOSTD_CLOSE_CODE_REVOKED);
                    let _ = recv.stop(HOSTD_CLOSE_CODE_REVOKED);
                    return;
                }
                service.emit_request_log(&peer, "accepted", None);

                // 9. Bidirectional raw byte splice with idle timeout and instant cancel.
                splice_bidirectional_with_idle_timeout(
                    send,
                    recv,
                    local_tcp,
                    service.idle_timeout(),
                    host_cancel,
                    service_cancel,
                    acl_cancel,
                    direct_loss_cancel,
                )
                .await;
            }
            StreamTarget::UnixSocket(path) => {
                #[cfg(unix)]
                {
                    use crate::sidecar::{
                        UnixPeerCredPolicy, UnixSocketAccessMode, connect_verified_unix_socket,
                    };

                    if let Err(err) = self.dial_guard.check_unix_socket_path(&path) {
                        warn!(%err, service = %service.service(), "ALPN_STREAM Unix socket rejected by live DialGuard");
                        send_denied_and_close(&mut send, &mut recv).await;
                        return;
                    }
                    let uid = match crate::config::current_effective_uid() {
                        Ok(uid) => uid,
                        Err(err) => {
                            warn!(%err, "failed determining effective UID for Unix socket stream dial");
                            send_denied_and_close(&mut send, &mut recv).await;
                            return;
                        }
                    };
                    let cred_policy = UnixPeerCredPolicy::exact_uid(uid);

                    let dial_res = tokio::select! {
                        biased;
                        _ = host_cancel.cancelled() => Err(HostdError::Forbidden("host stopped".to_owned())),
                        _ = service_cancel.cancelled() => Err(HostdError::Forbidden("service stopped".to_owned())),
                        _ = acl_cancel.cancelled() => Err(HostdError::Forbidden("peer revoked".to_owned())),
                        _ = direct_loss_cancel.cancelled() => Err(HostdError::Net(hogman_net::NetError::DirectPathRequired)),
                        res = tokio::time::timeout(
                            self.upstream_dial_timeout,
                            connect_verified_unix_socket(&path, UnixSocketAccessMode::PrivateOwnerOnly, &cred_policy),
                        ) => {
                            match res {
                                Ok(Ok(stream)) => Ok(stream),
                                Ok(Err(err)) => Err(err),
                                Err(_) => Err(HostdError::Upstream(format!("Unix socket connect to {} timed out", path.display()))),
                            }
                        }
                    };
                    let local_unix = match dial_res {
                        Ok(s) => s,
                        Err(err) => {
                            debug!(%err, service = %service.service(), "ALPN_STREAM Unix socket dial failed");
                            send_denied_and_close(&mut send, &mut recv).await;
                            return;
                        }
                    };

                    if host_cancel.is_cancelled()
                        || service_cancel.is_cancelled()
                        || acl_cancel.is_cancelled()
                        || direct_loss_cancel.is_cancelled()
                    {
                        send_denied_and_close(&mut send, &mut recv).await;
                        return;
                    }

                    if let Err(err) = StreamBindAck::ok().write_to(&mut send).await {
                        debug!(%err, service = %service.service(), "failed writing ALPN_STREAM ok ack");
                        let _ = send.reset(HOSTD_CLOSE_CODE_REVOKED);
                        let _ = recv.stop(HOSTD_CLOSE_CODE_REVOKED);
                        return;
                    }
                    service.emit_request_log(&peer, "accepted", None);

                    splice_bidirectional_with_idle_timeout(
                        send,
                        recv,
                        local_unix,
                        service.idle_timeout(),
                        host_cancel,
                        service_cancel,
                        acl_cancel,
                        direct_loss_cancel,
                    )
                    .await;
                }
                #[cfg(not(unix))]
                {
                    let _ = path;
                    send_denied_and_close(&mut send, &mut recv).await;
                }
            }
        }
    }

    async fn enforce_connection_relay_policy(
        &self,
        conn: &IrohPeerConnection,
        service_allow_relay: bool,
        policy_state: &Arc<ConnectionPolicyState>,
        host_cancel: &CancellationToken,
        service_cancel: &CancellationToken,
        acl_cancel: &CancellationToken,
    ) -> bool {
        let mut bound_guard = policy_state.bound_allow_relay.lock().await;
        if let Some(existing_allow_relay) = *bound_guard {
            if existing_allow_relay != service_allow_relay {
                warn!(
                    existing_allow_relay,
                    service_allow_relay,
                    "rejecting attempt to pool direct_only and allow_relay services on the same ALPN_STREAM connection"
                );
                return false;
            }
            if !service_allow_relay
                && (policy_state.direct_loss_cancel.is_cancelled()
                    || !is_direct_selected(conn.inner()))
            {
                return false;
            }
            return true;
        }

        if !service_allow_relay {
            let direct_res = tokio::select! {
                biased;
                _ = host_cancel.cancelled() => return false,
                _ = service_cancel.cancelled() => return false,
                _ = acl_cancel.cancelled() => return false,
                res = enforce_stream_direct_only(conn.inner(), self.direct_barrier_timeout) => res,
            };
            if let Err(err) = direct_res {
                debug!(%err, "ALPN_STREAM direct-only barrier rejected relayed/non-direct connection");
                return false;
            }

            let direct_guard = watch_direct_only(conn.inner().clone());
            let (loss_rx, watch_abort) = direct_guard.into_parts();
            let loss_cancel = policy_state.direct_loss_cancel.clone();
            let relay_watch_task = tokio::spawn(async move {
                let _inner_abort = AbortHandleOnDrop(watch_abort);
                if let Ok(
                    DirectLossReason::DirectPathClosed
                    | DirectLossReason::SelectedRelay
                    | DirectLossReason::ConnectionClosed,
                ) = loss_rx.await
                {
                    loss_cancel.cancel();
                } else {
                    loss_cancel.cancel();
                }
            });
            *policy_state.direct_watch_abort.lock().expect("poisoned") =
                Some(relay_watch_task.abort_handle());

            if policy_state.direct_loss_cancel.is_cancelled() || !is_direct_selected(conn.inner()) {
                return false;
            }
        }

        *bound_guard = Some(service_allow_relay);
        true
    }
}

async fn send_denied_and_close(send: &mut NetSendStream, recv: &mut NetRecvStream) {
    let _ = StreamBindAck::denied().write_to(send).await;
    let _ = send.finish();
    let _ = recv.stop(HOSTD_CLOSE_CODE_REVOKED);
}

struct ResetSendOnAbort {
    send: NetSendStream,
    abort_flag: Arc<AtomicBool>,
    reset_code: u32,
}

impl Drop for ResetSendOnAbort {
    fn drop(&mut self) {
        if self.abort_flag.load(Ordering::Acquire) {
            let _ = self.send.reset(self.reset_code);
        }
    }
}

struct StopRecvOnAbort {
    recv: NetRecvStream,
    abort_flag: Arc<AtomicBool>,
    stop_code: u32,
}

impl Drop for StopRecvOnAbort {
    fn drop(&mut self) {
        if self.abort_flag.load(Ordering::Acquire) {
            let _ = self.recv.stop(self.stop_code);
        }
    }
}

#[inline]
pub(crate) fn record_activity(started: tokio::time::Instant, last_activity_ms: &AtomicU64) {
    let elapsed_ms = started.elapsed().as_millis().min(u64::MAX as u128) as u64;
    last_activity_ms.store(elapsed_ms, Ordering::Release);
}

pub(crate) async fn wait_for_idle_timeout(
    started: tokio::time::Instant,
    last_activity_ms: Arc<AtomicU64>,
    idle_timeout: Duration,
) {
    let mut deadline = started + idle_timeout;
    loop {
        tokio::time::sleep_until(deadline).await;
        let last_ms = last_activity_ms.load(Ordering::Acquire);
        let next_deadline = started + Duration::from_millis(last_ms) + idle_timeout;
        if tokio::time::Instant::now() >= next_deadline {
            return;
        }
        deadline = next_deadline;
    }
}

#[allow(clippy::too_many_arguments)]
async fn splice_bidirectional_with_idle_timeout<S>(
    send: NetSendStream,
    recv: NetRecvStream,
    local_stream: S,
    idle_timeout: Duration,
    host_cancel: CancellationToken,
    service_cancel: CancellationToken,
    acl_cancel: CancellationToken,
    direct_loss_cancel: CancellationToken,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let started = tokio::time::Instant::now();
    let last_activity_ms = Arc::new(AtomicU64::new(0));
    let abort_flag = Arc::new(AtomicBool::new(false));
    let io_err_cancel = CancellationToken::new();

    let mut send_guard = ResetSendOnAbort {
        send,
        abort_flag: Arc::clone(&abort_flag),
        reset_code: HOSTD_CLOSE_CODE_REVOKED,
    };
    let mut recv_guard = StopRecvOnAbort {
        recv,
        abort_flag: Arc::clone(&abort_flag),
        stop_code: HOSTD_CLOSE_CODE_REVOKED,
    };

    let (mut local_read, mut local_write) = tokio::io::split(local_stream);

    let activity_a = Arc::clone(&last_activity_ms);
    let io_err_a = io_err_cancel.clone();
    let quic_to_local = async move {
        let mut buf = vec![0u8; SPLICE_BUF_BYTES];
        loop {
            let read_res = tokio::select! {
                biased;
                _ = io_err_a.cancelled() => return,
                res = recv_guard.recv.read(&mut buf) => res,
            };
            match read_res {
                Ok(0) => {
                    let _ = local_write.shutdown().await;
                    return;
                }
                Ok(n) => {
                    record_activity(started, &activity_a);
                    if let Err(err) = local_write.write_all(&buf[..n]).await {
                        if matches!(
                            err.kind(),
                            std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::ConnectionReset
                        ) {
                            // Local backend closed its read side early (e.g. wrote an early HTTP
                            // 413/400/401 error response and closed). Tell the QUIC peer to stop
                            // sending WITHOUT cancelling `local_to_quic` so the response flushes!
                            let _ = recv_guard.recv.stop(0);
                            return;
                        }
                        io_err_a.cancel();
                        return;
                    }
                    record_activity(started, &activity_a);
                }
                Err(_) => {
                    io_err_a.cancel();
                    return;
                }
            }
        }
    };

    let activity_b = Arc::clone(&last_activity_ms);
    let io_err_b = io_err_cancel.clone();
    let local_to_quic = async move {
        let mut buf = vec![0u8; SPLICE_BUF_BYTES];
        loop {
            let read_res = tokio::select! {
                biased;
                _ = io_err_b.cancelled() => return,
                res = local_read.read(&mut buf) => res,
            };
            match read_res {
                Ok(0) => {
                    let _ = send_guard.send.finish();
                    return;
                }
                Ok(n) => {
                    record_activity(started, &activity_b);
                    if send_guard.send.write_all(&buf[..n]).await.is_err() {
                        io_err_b.cancel();
                        return;
                    }
                    record_activity(started, &activity_b);
                }
                Err(_) => {
                    io_err_b.cancel();
                    return;
                }
            }
        }
    };

    {
        let copy_both = async move {
            tokio::join!(quic_to_local, local_to_quic);
        };
        tokio::pin!(copy_both);

        let completed_cleanly = tokio::select! {
            biased;
            _ = host_cancel.cancelled() => false,
            _ = service_cancel.cancelled() => false,
            _ = acl_cancel.cancelled() => false,
            _ = direct_loss_cancel.cancelled() => false,
            _ = wait_for_idle_timeout(started, Arc::clone(&last_activity_ms), idle_timeout) => false,
            _ = &mut copy_both => !io_err_cancel.is_cancelled(),
        };

        if !completed_cleanly {
            abort_flag.store(true, Ordering::Release);
        }
        // `copy_both` drops at end of block, running ResetSendOnAbort / StopRecvOnAbort
        // deterministically if `abort_flag` is set.
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hogman_dag::Ed25519SecretKey;

    fn sample_peer() -> Ed25519PublicKey {
        Ed25519SecretKey::generate().unwrap().public_key()
    }

    fn tcp_spec(service: &str, port: u16, peers: &[Ed25519PublicKey]) -> StreamServiceSpec {
        StreamServiceSpec::new(
            service,
            StreamTarget::LoopbackTcp(SocketAddr::from(([127, 0, 0, 1], port))),
            peers.iter().copied().collect(),
        )
    }

    #[test]
    fn reconcile_persistent_preserves_unchanged_cancels_modified_and_blocks_ephemeral_collisions() {
        let dg = DialGuard::new();
        let reg = StreamHostRegistry::new();
        let peer_a = sample_peer();
        let peer_b = sample_peer();

        // Register an ephemeral listener first.
        let eph_guard = reg
            .register(tcp_spec("eph-svc", 18080, &[peer_a]), &dg)
            .expect("register ephemeral");
        let eph_cancel = eph_guard.cancel_token();

        // Persistent reconcile colliding with live ephemeral fails closed without mutating anything.
        let collide = reg.reconcile_persistent(
            vec![
                tcp_spec("pers-a", 18081, &[peer_a]),
                tcp_spec("eph-svc", 18082, &[peer_a]),
            ],
            &dg,
        );
        assert!(collide.is_err());
        assert!(reg.get("pers-a").is_none());
        assert!(!eph_cancel.is_cancelled());

        // Reconcile two valid persistent listeners.
        let out1 = reg
            .reconcile_persistent(
                vec![
                    tcp_spec("pers-a", 18081, &[peer_a, peer_b]),
                    tcp_spec("pers-b", 18082, &[peer_a]),
                ],
                &dg,
            )
            .expect("reconcile persistent");
        assert_eq!(out1.added, 2);
        assert_eq!(out1.updated, 0);
        assert_eq!(out1.removed, 0);
        assert_eq!(out1.unchanged, 0);
        assert_eq!(out1.total_persistent, 2);

        let a_cancel_1 = reg.get("pers-a").unwrap().cancel_token();
        let b_cancel_1 = reg.get("pers-b").unwrap().cancel_token();
        assert!(reg.get("pers-a").unwrap().is_persistent());
        assert!(!reg.get("eph-svc").unwrap().is_persistent());

        // Ephemeral register colliding with persistent fails closed!
        let eph_collide = reg.register(tcp_spec("pers-a", 18090, &[peer_a]), &dg);
        assert!(eph_collide.is_err());
        assert!(!a_cancel_1.is_cancelled());

        // Reconcile with pers-a modified (peer_b removed!), pers-b unchanged, pers-c added:
        // - pers-a old cancel token fires immediately (tearing down peer_b streams!)
        // - pers-b keeps exact same live registration & cancel token (zero dropped streams!)
        // - eph-svc stays completely untouched!
        let out2 = reg
            .reconcile_persistent(
                vec![
                    tcp_spec("pers-a", 18081, &[peer_a]),
                    tcp_spec("pers-b", 18082, &[peer_a]),
                    tcp_spec("pers-c", 18083, &[peer_b]),
                ],
                &dg,
            )
            .expect("reconcile update");
        assert_eq!(out2.added, 1);
        assert_eq!(out2.updated, 1);
        assert_eq!(out2.removed, 0);
        assert_eq!(out2.unchanged, 1);
        assert!(a_cancel_1.is_cancelled(), "modified persistent service must cancel old token");
        assert!(!b_cancel_1.is_cancelled(), "unchanged persistent service must stay alive");
        assert!(!eph_cancel.is_cancelled(), "ephemeral service must stay untouched");

        let a_live_2 = reg.get("pers-a").unwrap();
        assert!(!a_live_2.cancel_token().is_cancelled());
        assert!(a_live_2.allowed_peers().contains(&peer_a));
        assert!(!a_live_2.allowed_peers().contains(&peer_b));

        // Verify list_services exposes persistent flag accurately.
        let list = reg.list_services();
        assert_eq!(list.len(), 4);
        assert!(!list.iter().find(|s| s.service == "eph-svc").unwrap().persistent);
        assert!(list.iter().find(|s| s.service == "pers-a").unwrap().persistent);
        assert!(list.iter().find(|s| s.service == "pers-b").unwrap().persistent);
        assert!(list.iter().find(|s| s.service == "pers-c").unwrap().persistent);

        // Invalid batch (empty allowlist) fails closed without dropping existing persistent listeners.
        let bad = reg.reconcile_persistent(vec![tcp_spec("pers-d", 18084, &[])], &dg);
        assert!(bad.is_err());
        assert!(!b_cancel_1.is_cancelled());
        assert_eq!(reg.len(), 4);

        // Reconcile to empty clears all persistent listeners while leaving eph-svc alive.
        let out3 = reg.reconcile_persistent(Vec::new(), &dg).expect("clear persistent");
        assert_eq!(out3.removed, 3);
        assert_eq!(out3.total_persistent, 0);
        assert!(b_cancel_1.is_cancelled());
        assert!(!eph_cancel.is_cancelled());
        assert_eq!(reg.len(), 1);
        drop(eph_guard);
        assert!(reg.is_empty());
    }
}
