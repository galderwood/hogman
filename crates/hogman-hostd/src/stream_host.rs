//! Generic direct-first TCP and framed-UDP `ALPN_STREAM` tunnel host for `hogman-hostd`.
//!
//! Security & transport invariants:
//! - Hosted directly inside [`crate::HostdServer`]'s single `accept()` dispatcher alongside
//!   `ALPN_WEB` and `ALPN_REVOCATION_PUSH`.
//! - Per-service `AllowedPeers` (`AllPenMembers | Explicit(HashSet<Ed25519PublicKey>)`),
//!   plus active Layer-0 pen membership & `is_host_active` verification via [`AclController`],
//!   and race-free `(service, peer)` active session tokens for live ACL revocation (`RT-1`).
//!   `AllowedPeers::AllPenMembers` is unconditionally forbidden on `< 1024` / D-92 sensitive
//!   ports and whenever `http_identity == true`.
//! - Bounded `StreamBindPreamble` (`<= 8 KiB`, `5 s` timeout, `D-56` fail-closed) supporting
//!   both [`StreamBindMode::TcpStream`] and [`StreamBindMode::UdpDatagram`] with automatic
//!   Layer-0 peer gossip ingestion and uniform [`StreamBindAck::denied`] responses.
//! - Direct-only by default (`direct_only == true`, mandatory for `Udp` and `TcpUdp`):
//!   enforces `enforce_stream_direct_only` and arms `watch_direct_only` BEFORE sending
//!   `StreamBindAck::ok()` or dialing the target, refuses pooling `direct_only` and relayed
//!   services onto the same QUIC connection, allows at most 1 UDP bridge per connection, and
//!   forbids cross-service mixing with a UDP-bound connection.
//! - Delayed connection receive-window promotion: starts at fail-closed `256 KiB` and only
//!   arms `spawn_stream_path_window_adjuster` (`256 KiB` relayed, `16 MiB` direct) after the
//!   first authorized `TcpStream` bind for a `StreamProto::Tcp` service (`Udp`/`TcpUdp` stay
//!   clamped at `256 KiB`).
//! - Fixed internal per-service (`32`) and per-peer (`8`) concurrent stream/UDP caps, `64 MiB`
//!   HTTP/1.1 request body cap, `30 s` response-header timeout, and `30 m` activity-resetting
//!   idle timeout, with immediate teardown (`conn.close` on UDP cancellation) on
//!   `peer_session_cancel`, `service_cancel`, `acl_cancel`, or `direct_loss`.
//! - Re-verifies [`DialGuard`] (loopback self-ports & sensitive-port policy for TCP/UDP; system
//!   prefixes + `0700` owner-only parent + `SO_PEERCRED` exact UID for Unix sockets)
//!   immediately before dialing the local target on EVERY accepted stream / UDP session.
//! - Opt-in strict HTTP/1.1 identity bridge (`http_identity = true`, TCP-only): terminates a
//!   single HTTP/1.1 request per QUIC bi-stream, strips all hop-by-hop and untrusted ingress
//!   headers, drops inbound chunked trailers, enforces `D-56` `max_body_bytes` (`64 MiB`), and
//!   injects ONLY the 4 GMK-free verified headers (`X-Hogman-Peer-Id`, `X-Hogman-Group-Id`,
//!   `X-Hogman-Service`, `X-Hogman-Scope: root`).

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use dashmap::DashMap;
use futures_util::FutureExt;
use hogman_dag::{ALPN_STREAM, Ed25519PublicKey, StreamProto};
use hogman_net::UDP_FRAME_MAX_PAYLOAD;
use hogman_net::direct::{
    DIRECT_CLOSE_CODE_RELAY_FALLBACK, DirectLossReason, is_direct_selected, watch_direct_only,
};
use hogman_net::stream::{
    DEFAULT_PREAMBLE_READ_TIMEOUT, REASSEMBLER_EXPIRY, STREAM_DIRECT_BARRIER_TIMEOUT,
    StreamBindAck, StreamBindMode, StreamBindPreamble, StreamBindTarget, UdpFragmenter,
    UdpReassembler, enforce_stream_direct_only, spawn_stream_path_window_adjuster,
    validate_stream_service_slug,
};
use hogman_net::target_validation::is_denied_game_port;
use hogman_net::transport::{IrohPeerConnection, NetRecvStream, NetSendStream};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio::task::AbortHandle;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

use crate::acl::{
    AclController, AllowedPeers, HOSTD_CLOSE_CODE_FROZEN, HOSTD_CLOSE_CODE_PENDING_DELETE,
    HOSTD_CLOSE_CODE_REVOKED,
};
use crate::config::MAX_STREAM_ALLOWED_PEERS;
pub use crate::peer_identity_preamble::{
    MAX_PEER_IDENTITY_PREAMBLE_PAYLOAD_LEN, PEER_IDENTITY_KEY_LEN, PEER_IDENTITY_PREAMBLE_HEADER,
    PEER_IDENTITY_PREAMBLE_VERSION, PEER_IDENTITY_PREAMBLE_WRITE_TIMEOUT, PEER_IDENTITY_TAG_LEN,
};
use crate::peer_identity_preamble::validate_peer_identity_key_path_config;
use crate::ssrf::{DialGuard, unmap_ip};
use crate::{HostdError, Result};

/// Fixed per-service concurrent stream limit for `ALPN_STREAM` listeners (`32`).
pub const DEFAULT_STREAM_MAX_CONCURRENT: usize = 32;

/// Fixed per-peer concurrent stream limit for `ALPN_STREAM` listeners (`8`).
pub const DEFAULT_STREAM_MAX_PER_PEER: usize = 8;

/// Fixed D-56 per-request body byte cap for `http_identity = true` listeners (`64 MiB`).
pub const DEFAULT_STREAM_MAX_BODY_BYTES: u64 = 64 * 1024 * 1024;

/// Fixed bidirectional idle timeout for an active `ALPN_STREAM` tunnel (`30 minutes`).
pub const DEFAULT_STREAM_IDLE_TIMEOUT: Duration = Duration::from_secs(30 * 60);

/// Default timeout for dialing the local TCP or Unix socket upstream target (`5 seconds`).
pub const DEFAULT_STREAM_UPSTREAM_DIAL_TIMEOUT: Duration = Duration::from_secs(5);

/// Fixed timeout waiting for local HTTP/1.1 upstream response headers in seconds (`30 s`).
pub const DEFAULT_STREAM_UPSTREAM_RESPONSE_HEADER_TIMEOUT_SECS: u64 = 30;

/// Fixed timeout waiting for local HTTP/1.1 upstream response headers (`30 seconds`).
pub const DEFAULT_STREAM_UPSTREAM_RESPONSE_HEADER_TIMEOUT: Duration =
    Duration::from_secs(DEFAULT_STREAM_UPSTREAM_RESPONSE_HEADER_TIMEOUT_SECS);

/// Default Direct-Path Barrier timeout for `direct_only == true` services (`5 seconds`).
pub const DEFAULT_STREAM_DIRECT_BARRIER_TIMEOUT: Duration = STREAM_DIRECT_BARRIER_TIMEOUT;

/// Maximum concurrent in-flight stream handlers per single inbound `ALPN_STREAM` connection
/// so one peer cannot spawn unbounded stalled preamble readers.
const MAX_INFLIGHT_STREAMS_PER_CONNECTION: usize = 64;

/// Maximum pre-ack queued QUIC datagrams drained non-blockingly before writing
/// `StreamBindAck::ok()` for a `UdpDatagram` session (anti pre-bind smuggling bound).
const MAX_PRE_ACK_DATAGRAM_DRAIN: usize = 512;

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
    /// Local loopback TCP/UDP target (`127.0.0.1:<port>` or `[::1]:<port>`).
    LoopbackAddr(SocketAddr),
    /// Local owner-only Unix domain socket path inside a `0700` owner-only directory (TCP only).
    ///
    /// **Trust domain (daemon UID):** with `http_identity = true`, the backend trust domain
    /// is the daemon's effective UID — any same-UID local process can connect directly to this
    /// socket. Co-located containers must use the dual-socket pattern and never mount the
    /// identity-trusted socket.
    UnixSocket(PathBuf),
}

/// Registration specification for one live `ALPN_STREAM` listener service (TCP, UDP, or TCP+UDP).
#[derive(Debug, Clone)]
pub struct StreamServiceSpec {
    pub service: String,
    pub target: StreamTarget,
    pub proto: StreamProto,
    pub allowed_peers: AllowedPeers,
    /// Require direct peer-to-peer path (`true`, default; mandatory for `Udp` / `TcpUdp`)
    /// or allow relay fallback (`false`, TCP-only).
    pub direct_only: bool,
    /// When `true` (TCP-only), bridges strictly one HTTP/1.1 request per QUIC bi-stream with
    /// inbound header sanitization and verified GMK-free `X-Hogman-*` identity header injection.
    /// Unconditionally forbidden when `allowed_peers` is [`AllowedPeers::AllPenMembers`] or
    /// when `proto` allows UDP.
    pub http_identity: bool,
    /// Optional raw absolute path to a 32-byte `0600` HMAC-SHA256 key file for prepending a
    /// signed `HGPI\x01` peer-identity preamble on every accepted Unix-socket stream before
    /// splicing (`D-130` / `T-47`; TCP Unix-socket listeners only; forbidden alongside
    /// `http_identity = true` or loopback TCP/UDP targets).
    pub peer_identity_key: Option<PathBuf>,
    max_concurrent_streams: usize,
    max_streams_per_peer: usize,
    idle_timeout: Duration,
    max_body_bytes: u64,
    upstream_response_header_timeout: Duration,
}

impl StreamServiceSpec {
    /// Builds a [`StreamServiceSpec`] with opinionated fail-closed defaults:
    /// `proto = StreamProto::Tcp`, `direct_only = true`, `http_identity = false`, and fixed
    /// internal bounds (`32` concurrent, `8` per peer, `64 MiB` body, `30 s` response header
    /// timeout, `30 m` idle).
    pub fn new(
        service: impl Into<String>,
        target: StreamTarget,
        allowed_peers: AllowedPeers,
    ) -> Self {
        Self {
            service: service.into(),
            target,
            proto: StreamProto::Tcp,
            allowed_peers,
            direct_only: true,
            http_identity: false,
            peer_identity_key: None,
            max_concurrent_streams: DEFAULT_STREAM_MAX_CONCURRENT,
            max_streams_per_peer: DEFAULT_STREAM_MAX_PER_PEER,
            idle_timeout: DEFAULT_STREAM_IDLE_TIMEOUT,
            max_body_bytes: DEFAULT_STREAM_MAX_BODY_BYTES,
            upstream_response_header_timeout: DEFAULT_STREAM_UPSTREAM_RESPONSE_HEADER_TIMEOUT,
        }
    }

    /// Sets the transport protocol (`Tcp`, `Udp`, or `TcpUdp`) on this spec.
    pub const fn with_proto(mut self, proto: StreamProto) -> Self {
        self.proto = proto;
        self
    }

    /// Sets `peer_identity_key` on this spec (Unix-socket TCP listeners with `http_identity = false` only).
    pub fn with_peer_identity_key(mut self, path: impl Into<PathBuf>) -> Self {
        self.peer_identity_key = Some(path.into());
        self
    }

    /// Returns `true` iff relay fallback is enabled (`!self.direct_only`).
    #[inline]
    pub const fn allow_relay(&self) -> bool {
        !self.direct_only
    }

    /// Test-only helper overriding concurrency limits for fast integration tests.
    #[doc(hidden)]
    pub fn with_concurrency_for_test(
        mut self,
        max_concurrent_streams: usize,
        max_streams_per_peer: usize,
    ) -> Self {
        self.max_concurrent_streams = max_concurrent_streams;
        self.max_streams_per_peer = max_streams_per_peer;
        self
    }

    /// Test-only helper overriding idle timeout for fast integration tests.
    #[doc(hidden)]
    pub fn with_idle_timeout_for_test(mut self, idle_timeout: Duration) -> Self {
        self.idle_timeout = idle_timeout;
        if self.upstream_response_header_timeout > idle_timeout {
            self.upstream_response_header_timeout = idle_timeout;
        }
        self
    }

    /// Test-only helper overriding HTTP/1.1 max body bytes for fast integration tests.
    #[doc(hidden)]
    pub fn with_max_body_bytes_for_test(mut self, max_body_bytes: u64) -> Self {
        self.max_body_bytes = max_body_bytes;
        self
    }

    /// Test-only helper overriding HTTP/1.1 response header timeout for fast integration tests.
    #[doc(hidden)]
    pub fn with_response_header_timeout_for_test(mut self, timeout: Duration) -> Self {
        self.upstream_response_header_timeout = timeout;
        self
    }
}

/// Origin of a registered `ALPN_STREAM` service inside [`StreamHostRegistry`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StreamRegistrationSource {
    /// Ephemeral foreground listener (`hogman listen --temp` tethered to an IPC session).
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
    pub proto: StreamProto,
    pub allowed_peers: AllowedPeers,
    pub direct_only: bool,
    pub http_identity: bool,
    pub peer_identity_key: Option<PathBuf>,
    pub active_streams: usize,
    pub persistent: bool,
}

/// Validates a [`StreamServiceSpec`] fail-closed against slug grammar, protocol constraints
/// (UDP/TCP+UDP strictly direct-only, no `http_identity`, no Unix socket), allowlist policy
/// (unconditionally forbidding `allow = "all"` on `< 1024`/D-92 sensitive ports and with
/// `http_identity = true`), fixed internal bounds, loopback policy, [`DialGuard`], and
/// owner-only `0700` Unix socket parent directory requirements.
///
/// Returns `(validated_slug, canonical_target)`.
pub fn validate_stream_service_spec(
    spec: &StreamServiceSpec,
    dial_guard: &DialGuard,
) -> Result<(String, StreamTarget)> {
    let service = validate_stream_service_slug(&spec.service)
        .map_err(|err| HostdError::Config(format!("invalid stream service slug: {err}")))?;

    if spec.proto.allows_udp() {
        if !spec.direct_only {
            return Err(HostdError::Config(format!(
                "listener '{service}': proto {} is strictly direct-only (allow_relay / direct_only = false is forbidden)",
                spec.proto.as_str()
            )));
        }
        if spec.http_identity {
            return Err(HostdError::Config(format!(
                "listener '{service}': proto {} cannot enable http_identity (TCP-only)",
                spec.proto.as_str()
            )));
        }
        if matches!(spec.target, StreamTarget::UnixSocket(_)) {
            return Err(HostdError::Config(format!(
                "listener '{service}': proto {} does not support Unix socket targets (TCP-only)",
                spec.proto.as_str()
            )));
        }
    }

    match &spec.allowed_peers {
        AllowedPeers::AllPenMembers => {}
        AllowedPeers::Explicit(peers) => {
            if peers.is_empty() {
                return Err(HostdError::Config(format!(
                    "listener '{service}': requires at least one allowed peer (default-deny)"
                )));
            }
            if peers.len() > MAX_STREAM_ALLOWED_PEERS {
                return Err(HostdError::Config(format!(
                    "listener '{service}': allowed_peers count {} exceeds maximum ({MAX_STREAM_ALLOWED_PEERS})",
                    peers.len()
                )));
            }
        }
    }

    if spec.http_identity && spec.allowed_peers.is_all() {
        return Err(HostdError::Config(format!(
            "listener '{service}': allow = \"all\" cannot be combined with http_identity = true; list explicit @handle/device peers in allow"
        )));
    }

    if let Some(ref key_path) = spec.peer_identity_key {
        if spec.proto != StreamProto::Tcp {
            return Err(HostdError::Config(format!(
                "listener '{service}': peer_identity_key is supported only on TCP Unix-socket listeners (got proto {})",
                spec.proto.as_str()
            )));
        }
        if spec.http_identity {
            return Err(HostdError::Config(format!(
                "listener '{service}': peer_identity_key cannot be combined with http_identity = true"
            )));
        }
        if !matches!(spec.target, StreamTarget::UnixSocket(_)) {
            return Err(HostdError::Config(format!(
                "listener '{service}': peer_identity_key requires a Unix socket target (forbidden on TCP/UDP loopback targets)"
            )));
        }
        let _ = validate_peer_identity_key_path_config(key_path, dial_guard)?;
    }

    if spec.max_concurrent_streams == 0
        || spec.max_streams_per_peer == 0
        || spec.max_streams_per_peer > spec.max_concurrent_streams
        || spec.idle_timeout.is_zero()
        || spec.max_body_bytes == 0
        || spec.upstream_response_header_timeout.is_zero()
        || spec.upstream_response_header_timeout > spec.idle_timeout
    {
        return Err(HostdError::Config(format!(
            "listener '{service}': invalid internal stream bounds"
        )));
    }

    let canonical_target = match &spec.target {
        StreamTarget::LoopbackAddr(addr) => {
            let validated =
                validate_stream_loopback_target(&service, *addr, &spec.allowed_peers, dial_guard)?;
            StreamTarget::LoopbackAddr(validated)
        }
        StreamTarget::UnixSocket(path) => {
            let validated = validate_stream_unix_target(path, dial_guard)?;
            StreamTarget::UnixSocket(validated)
        }
    };

    Ok((service, canonical_target))
}

pub(crate) fn validate_stream_loopback_target(
    service: &str,
    addr: SocketAddr,
    allowed_peers: &AllowedPeers,
    dial_guard: &DialGuard,
) -> Result<SocketAddr> {
    let canonical_ip = unmap_ip(addr.ip());
    if !canonical_ip.is_loopback() {
        return Err(HostdError::Ssrf(format!(
            "stream target {addr} must be a loopback address (127.0.0.0/8 or ::1)"
        )));
    }
    let port = addr.port();
    if port == 0 {
        return Err(HostdError::Config(
            "stream target port must be in 1..=65535, got 0".to_owned(),
        ));
    }
    if dial_guard.is_forbidden_loopback_port(port) {
        return Err(HostdError::Ssrf(format!(
            "stream target loopback port {port} is a forbidden local daemon/proxy port"
        )));
    }
    if allowed_peers.is_all() && is_denied_game_port(port) {
        return Err(HostdError::Config(format!(
            "listener '{service}': allow = \"all\" is forbidden on sensitive port {port}; list explicit @handle/device peers in allow"
        )));
    }
    Ok(SocketAddr::new(canonical_ip, port))
}

#[cfg(unix)]
fn validate_stream_unix_target(path: &std::path::Path, dial_guard: &DialGuard) -> Result<PathBuf> {
    use crate::unix_sock::{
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
    proto: StreamProto,
    allowed_peers: AllowedPeers,
    direct_only: bool,
    http_identity: bool,
    peer_identity_key: Option<PathBuf>,
    max_concurrent_streams: usize,
    max_streams_per_peer: usize,
    idle_timeout: Duration,
    max_body_bytes: u64,
    upstream_response_header_timeout: Duration,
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
            .field("proto", &self.proto)
            .field("allowed_peers_all", &self.allowed_peers.is_all())
            .field(
                "allowed_peers_count",
                &self.allowed_peers.explicit_peers().map(HashSet::len),
            )
            .field("direct_only", &self.direct_only)
            .field("http_identity", &self.http_identity)
            .field("has_peer_identity_key", &self.peer_identity_key.is_some())
            .field("active_streams", &self.active_streams())
            .field("max_concurrent_streams", &self.max_concurrent_streams)
            .field("max_streams_per_peer", &self.max_streams_per_peer)
            .field("idle_timeout", &self.idle_timeout)
            .field("max_body_bytes", &self.max_body_bytes)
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
        self.backend_unchanged(target, spec) && self.allowed_peers == spec.allowed_peers
    }

    fn backend_unchanged(&self, target: &StreamTarget, spec: &StreamServiceSpec) -> bool {
        self.target == *target
            && self.proto == spec.proto
            && self.direct_only == spec.direct_only
            && self.http_identity == spec.http_identity
            && self.peer_identity_key == spec.peer_identity_key
            && self.max_concurrent_streams == spec.max_concurrent_streams
            && self.max_streams_per_peer == spec.max_streams_per_peer
            && self.idle_timeout == spec.idle_timeout
            && self.max_body_bytes == spec.max_body_bytes
            && self.upstream_response_header_timeout == spec.upstream_response_header_timeout
    }

    fn backend_unchanged_from(&self, other: &LiveStreamService) -> bool {
        self.target == other.target
            && self.proto == other.proto
            && self.direct_only == other.direct_only
            && self.http_identity == other.http_identity
            && self.peer_identity_key == other.peer_identity_key
            && self.max_concurrent_streams == other.max_concurrent_streams
            && self.max_streams_per_peer == other.max_streams_per_peer
            && self.idle_timeout == other.idle_timeout
            && self.max_body_bytes == other.max_body_bytes
            && self.upstream_response_header_timeout == other.upstream_response_header_timeout
    }

    pub fn target(&self) -> &StreamTarget {
        &self.target
    }

    pub const fn proto(&self) -> StreamProto {
        self.proto
    }

    pub fn allowed_peers(&self) -> &AllowedPeers {
        &self.allowed_peers
    }

    pub const fn direct_only(&self) -> bool {
        self.direct_only
    }

    pub const fn allow_relay(&self) -> bool {
        !self.direct_only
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

    pub fn peer_identity_key(&self) -> Option<&std::path::Path> {
        self.peer_identity_key.as_deref()
    }

    pub const fn max_body_bytes(&self) -> u64 {
        self.max_body_bytes
    }

    pub fn upstream_response_header_timeout(&self) -> Duration {
        self.upstream_response_header_timeout.min(self.idle_timeout)
    }

    pub fn cancel_token(&self) -> CancellationToken {
        self.cancel.clone()
    }

    pub fn info(&self) -> StreamServiceInfo {
        StreamServiceInfo {
            service: self.service.clone(),
            target: self.target.clone(),
            proto: self.proto,
            allowed_peers: self.allowed_peers.clone(),
            direct_only: self.direct_only,
            http_identity: self.http_identity,
            peer_identity_key: self.peer_identity_key.clone(),
            active_streams: self.active_streams(),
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

type ActiveStreamSessionsMap = DashMap<(String, Ed25519PublicKey), Vec<(u64, CancellationToken)>>;

/// RAII guard removing one active `(service, peer)` session token from
/// [`StreamHostRegistry::active_sessions`] when the stream or UDP bridge exits.
struct ActiveStreamSessionGuard {
    active_sessions: Arc<ActiveStreamSessionsMap>,
    key: (String, Ed25519PublicKey),
    session_id: u64,
    cancel: CancellationToken,
}

impl ActiveStreamSessionGuard {
    fn token(&self) -> CancellationToken {
        self.cancel.clone()
    }
}

impl Drop for ActiveStreamSessionGuard {
    fn drop(&mut self) {
        let session_id = self.session_id;
        let remove_key = if let Some(mut entry) = self.active_sessions.get_mut(&self.key) {
            entry.retain(|(id, _)| *id != session_id);
            entry.is_empty()
        } else {
            false
        };
        if remove_key {
            self.active_sessions
                .remove_if(&self.key, |_, v| v.is_empty());
        }
    }
}

/// Thread-safe registry of live ephemeral and persistent `ALPN_STREAM` services hosted by one pen,
/// with race-free `(service, peer)` active session tracking for instant `RT-1` live revocation.
pub struct StreamHostRegistry {
    services: RwLock<HashMap<String, Arc<LiveStreamService>>>,
    active_sessions: Arc<ActiveStreamSessionsMap>,
    next_reg_id: AtomicU64,
    next_session_id: AtomicU64,
    change_tx: watch::Sender<u64>,
}

impl fmt::Debug for StreamHostRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StreamHostRegistry")
            .field("len", &self.len())
            .field("active_session_keys", &self.active_sessions.len())
            .finish()
    }
}

impl Default for StreamHostRegistry {
    fn default() -> Self {
        let (change_tx, _) = watch::channel(0u64);
        Self {
            services: RwLock::new(HashMap::new()),
            active_sessions: Arc::new(DashMap::new()),
            next_reg_id: AtomicU64::new(1),
            next_session_id: AtomicU64::new(1),
            change_tx,
        }
    }
}

impl StreamHostRegistry {
    /// Creates an empty [`StreamHostRegistry`].
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Registers an active `(service, peer)` session token derived from `service_cancel` BEFORE
    /// re-checking the live service table (`RT-1` race-free revocation pattern).
    fn register_active_session(
        &self,
        service: String,
        peer: Ed25519PublicKey,
        service_cancel: &CancellationToken,
    ) -> ActiveStreamSessionGuard {
        let session_id = self.next_session_id.fetch_add(1, Ordering::Relaxed);
        let cancel = service_cancel.child_token();
        self.active_sessions
            .entry((service.clone(), peer))
            .or_default()
            .push((session_id, cancel.clone()));
        ActiveStreamSessionGuard {
            active_sessions: Arc::clone(&self.active_sessions),
            key: (service, peer),
            session_id,
            cancel,
        }
    }

    /// Cancels every active `(service, peer)` session whose service was removed, whose backend
    /// parameters changed, or whose `peer` is no longer permitted by the updated `allowed_peers`.
    fn cancel_invalidated_sessions(
        &self,
        prev_services: &HashMap<String, Arc<LiveStreamService>>,
        next_services: &HashMap<String, Arc<LiveStreamService>>,
    ) {
        let mut to_cancel: Vec<CancellationToken> = Vec::new();
        for entry in self.active_sessions.iter() {
            let (service, peer) = entry.key();
            let keep = match (prev_services.get(service), next_services.get(service)) {
                (Some(prev), Some(next)) => {
                    prev.backend_unchanged_from(next) && next.allowed_peers.permits(peer)
                }
                (None, Some(next)) => next.allowed_peers.permits(peer),
                (_, None) => false,
            };
            if !keep {
                for (_, tok) in entry.value() {
                    to_cancel.push(tok.clone());
                }
            }
        }
        for tok in to_cancel {
            tok.cancel();
        }
    }

    fn cancel_sessions_for_service(&self, service: &str) {
        let mut to_cancel: Vec<CancellationToken> = Vec::new();
        for entry in self.active_sessions.iter() {
            if entry.key().0 == service {
                for (_, tok) in entry.value() {
                    to_cancel.push(tok.clone());
                }
            }
        }
        for tok in to_cancel {
            tok.cancel();
        }
    }

    fn cancel_all_sessions(&self) {
        let mut to_cancel: Vec<CancellationToken> = Vec::new();
        for entry in self.active_sessions.iter() {
            for (_, tok) in entry.value() {
                to_cancel.push(tok.clone());
            }
        }
        for tok in to_cancel {
            tok.cancel();
        }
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
            proto: spec.proto,
            allowed_peers: spec.allowed_peers,
            direct_only: spec.direct_only,
            http_identity: spec.http_identity,
            peer_identity_key: spec.peer_identity_key,
            max_concurrent_streams: spec.max_concurrent_streams,
            max_streams_per_peer: spec.max_streams_per_peer,
            idle_timeout: spec.idle_timeout,
            max_body_bytes: spec.max_body_bytes,
            upstream_response_header_timeout: spec.upstream_response_header_timeout,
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
    /// - When only `allowed_peers` changes (`backend_unchanged`), cancels ONLY peers removed
    ///   from `allowed_peers` immediately (`RT-1`) while keeping still-allowed peers live.
    /// - When backend parameters (`target`, `proto`, `direct_only`, `http_identity`, bounds)
    ///   change, or when a persistent listener is removed, cancels all active sessions on it.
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
        let (prev_snapshot, next_snapshot) = {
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

            let prev_snapshot = guard.clone();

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
                {
                    if existing.matches_spec(&target, &spec) {
                        outcome.unchanged += 1;
                        continue;
                    }
                    let registration_id = self.next_reg_id.fetch_add(1, Ordering::Relaxed);
                    if existing.backend_unchanged(&target, &spec) {
                        // Only `allowed_peers` changed: preserve `cancel` & semaphores so
                        // still-allowed peers stay live while `cancel_invalidated_sessions`
                        // disconnects removed peers immediately (`RT-1`).
                        let live = Arc::new(LiveStreamService {
                            registration_id,
                            source: StreamRegistrationSource::Persistent,
                            service: service.clone(),
                            target,
                            proto: spec.proto,
                            allowed_peers: spec.allowed_peers,
                            direct_only: spec.direct_only,
                            http_identity: spec.http_identity,
                            peer_identity_key: spec.peer_identity_key,
                            max_concurrent_streams: spec.max_concurrent_streams,
                            max_streams_per_peer: spec.max_streams_per_peer,
                            idle_timeout: spec.idle_timeout,
                            max_body_bytes: spec.max_body_bytes,
                            upstream_response_header_timeout: spec.upstream_response_header_timeout,
                            cancel: existing.cancel.clone(),
                            total_sem: Arc::clone(&existing.total_sem),
                            peer_sems: Arc::clone(&existing.peer_sems),
                        });
                        guard.insert(service, live);
                        outcome.updated += 1;
                        continue;
                    }
                }
                let registration_id = self.next_reg_id.fetch_add(1, Ordering::Relaxed);
                let live = Arc::new(LiveStreamService {
                    registration_id,
                    source: StreamRegistrationSource::Persistent,
                    service: service.clone(),
                    target,
                    proto: spec.proto,
                    allowed_peers: spec.allowed_peers,
                    direct_only: spec.direct_only,
                    http_identity: spec.http_identity,
                    peer_identity_key: spec.peer_identity_key,
                    max_concurrent_streams: spec.max_concurrent_streams,
                    max_streams_per_peer: spec.max_streams_per_peer,
                    idle_timeout: spec.idle_timeout,
                    max_body_bytes: spec.max_body_bytes,
                    upstream_response_header_timeout: spec.upstream_response_header_timeout,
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

            let next_snapshot = guard.clone();
            (prev_snapshot, next_snapshot)
        };

        for old in to_cancel {
            old.cancel.cancel();
        }
        self.cancel_invalidated_sessions(&prev_snapshot, &next_snapshot);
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

    /// Unregisters `service` by name, immediately cancelling its [`CancellationToken`],
    /// cancelling all active `(service, peer)` sessions, and notifying endpoint ALPN watchers.
    pub fn unregister(&self, service: &str) -> bool {
        let removed = {
            let mut guard = self.services.write().expect("poisoned");
            guard.remove(service)
        };
        if let Some(live) = removed {
            live.cancel.cancel();
            self.cancel_sessions_for_service(service);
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
            self.cancel_sessions_for_service(service);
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
        self.cancel_all_sessions();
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
    /// relay fallback (`direct_only == false`).
    pub fn any_allow_relay(&self) -> bool {
        self.services
            .read()
            .expect("poisoned")
            .values()
            .any(|live| !live.direct_only)
    }

    /// Returns `true` iff at least one currently registered `ALPN_STREAM` service allows
    /// framed UDP datagrams (`StreamProto::Udp | StreamProto::TcpUdp`).
    pub fn any_allows_udp(&self) -> bool {
        self.services
            .read()
            .expect("poisoned")
            .values()
            .any(|live| live.proto.allows_udp())
    }

    /// Subscribes to monotonic change notifications emitted on every register/unregister.
    pub fn subscribe_changes(&self) -> watch::Receiver<u64> {
        self.change_tx.subscribe()
    }

    fn notify_changed(&self) {
        self.change_tx.send_modify(|rev| *rev = rev.wrapping_add(1));
    }
}

struct ConnPolicyInner {
    bound_allow_relay: Option<bool>,
    udp_bound_service: Option<String>,
    tcp_bound_services: HashSet<String>,
    tcp_window_promoted: bool,
}

/// Per-connection direct-only, UDP single-bridge, cross-service isolation, and delayed TCP
/// receive-window promotion tracker.
struct ConnectionPolicyState {
    inner: tokio::sync::Mutex<ConnPolicyInner>,
    direct_loss_cancel: CancellationToken,
    direct_watch_abort: std::sync::Mutex<Option<AbortHandle>>,
    tcp_window_adjuster_abort: std::sync::Mutex<Option<AbortHandle>>,
}

impl ConnectionPolicyState {
    fn new() -> Self {
        Self {
            inner: tokio::sync::Mutex::new(ConnPolicyInner {
                bound_allow_relay: None,
                udp_bound_service: None,
                tcp_bound_services: HashSet::new(),
                tcp_window_promoted: false,
            }),
            direct_loss_cancel: CancellationToken::new(),
            direct_watch_abort: std::sync::Mutex::new(None),
            tcp_window_adjuster_abort: std::sync::Mutex::new(None),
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
        if let Ok(mut guard) = self.tcp_window_adjuster_abort.lock()
            && let Some(abort) = guard.take()
        {
            abort.abort();
        }
    }
}

/// Server handling inbound `ALPN_STREAM` connections dispatched by [`crate::HostdServer`].
pub struct StreamHostServer {
    acl: Arc<AclController>,
    pen_slug: String,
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
            .field("pen_slug", &self.pen_slug)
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
        pen_slug: impl Into<String>,
    ) -> Arc<Self> {
        Self::with_timeouts(
            acl,
            registry,
            dial_guard,
            pen_slug,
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
        pen_slug: impl Into<String>,
        direct_barrier_timeout: Duration,
        preamble_read_timeout: Duration,
        upstream_dial_timeout: Duration,
    ) -> Arc<Self> {
        Arc::new(Self {
            acl,
            pen_slug: pen_slug.into(),
            registry,
            dial_guard,
            direct_barrier_timeout,
            preamble_read_timeout,
            upstream_dial_timeout,
            upstream_response_header_timeout: DEFAULT_STREAM_UPSTREAM_RESPONSE_HEADER_TIMEOUT,
        })
    }

    /// Returns the pen slug associated with this stream host server.
    pub fn pen_slug(&self) -> &str {
        &self.pen_slug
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
        self.handle_connection_inner(conn, None, host_cancel).await
    }

    /// Handles one inbound `ALPN_STREAM` QUIC connection whose first bi-stream and
    /// [`StreamBindPreamble`] were already peeked by an external inbound router
    /// (`PenInboundRouter`).
    ///
    /// Rejects any [`StreamBindTarget::Ephemeral`] preamble (first or subsequent bi-stream)
    /// fail-closed with uniform [`StreamBindAck::denied`].
    pub async fn handle_connection_with_first_preamble(
        self: &Arc<Self>,
        conn: IrohPeerConnection,
        mut first_send: NetSendStream,
        mut first_recv: NetRecvStream,
        first_preamble: StreamBindPreamble,
        host_cancel: CancellationToken,
    ) -> Result<()> {
        if matches!(first_preamble.target, StreamBindTarget::Ephemeral(_)) {
            send_denied_and_close(&mut first_send, &mut first_recv).await;
            conn.close(HOSTD_CLOSE_CODE_REVOKED, b"ephemeral target rejected");
            return Ok(());
        }
        self.handle_connection_inner(
            conn,
            Some((first_send, first_recv, first_preamble)),
            host_cancel,
        )
        .await
    }

    async fn handle_connection_inner(
        self: &Arc<Self>,
        conn: IrohPeerConnection,
        first_stream: Option<(NetSendStream, NetRecvStream, StreamBindPreamble)>,
        host_cancel: CancellationToken,
    ) -> Result<()> {
        if conn.alpn() != ALPN_STREAM {
            if let Some((mut s, mut r, _)) = first_stream {
                send_denied_and_close(&mut s, &mut r).await;
            }
            conn.close(HOSTD_CLOSE_CODE_REVOKED, b"expected ALPN_STREAM");
            return Err(HostdError::Protocol(format!(
                "expected ALPN_STREAM, got {:?}",
                String::from_utf8_lossy(conn.alpn())
            )));
        }

        let peer = Ed25519PublicKey(conn.remote_peer_id());

        // Pre-ACL Root-Pen + is_host_active authorization and instant-kick connection guard.
        let _conn_guard = match self
            .acl
            .register_and_authorize_connection(peer, Arc::new(conn.clone()))
            .await
        {
            Ok(g) => g,
            Err(err) => {
                if let Some((mut s, mut r, _)) = first_stream {
                    send_denied_and_close(&mut s, &mut r).await;
                }
                return Err(err);
            }
        };

        // Connection starts fail-closed at `256 KiB` receive_window; `16 MiB` DirectIp promotion
        // is armed strictly on the FIRST authorized `TcpStream` bind for a `StreamProto::Tcp`
        // service (`Udp`/`TcpUdp` stay clamped at `256 KiB`).
        let policy_state = Arc::new(ConnectionPolicyState::new());
        let conn_cancel = host_cancel.child_token();
        let inflight_sem = Arc::new(Semaphore::new(MAX_INFLIGHT_STREAMS_PER_CONNECTION));

        if let Some((first_send, first_recv, first_preamble)) = first_stream {
            let Ok(inflight_permit) = Arc::clone(&inflight_sem).try_acquire_owned() else {
                let mut s = first_send;
                let mut r = first_recv;
                send_denied_and_close(&mut s, &mut r).await;
                conn_cancel.cancel();
                return Ok(());
            };
            let server = Arc::clone(self);
            let stream_conn = conn.clone();
            let stream_policy = Arc::clone(&policy_state);
            let stream_host_cancel = conn_cancel.child_token();
            tokio::spawn(async move {
                let _inflight_permit = inflight_permit;
                server
                    .handle_parsed_bi_stream(
                        stream_conn,
                        peer,
                        first_send,
                        first_recv,
                        first_preamble,
                        stream_policy,
                        stream_host_cancel,
                    )
                    .await;
            });
        }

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

        self.handle_parsed_bi_stream(
            conn,
            peer,
            send,
            recv,
            preamble,
            policy_state,
            host_cancel,
        )
        .await;
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_parsed_bi_stream(
        self: &Arc<Self>,
        conn: IrohPeerConnection,
        peer: Ed25519PublicKey,
        mut send: NetSendStream,
        mut recv: NetRecvStream,
        preamble: StreamBindPreamble,
        policy_state: Arc<ConnectionPolicyState>,
        host_cancel: CancellationToken,
    ) {
        // 1b. HostdServer handles named services ONLY; reject any Ephemeral target on any
        //     bi-stream with uniform StreamBindAck::denied() (zero oracle).
        let service_name = match preamble.target {
            StreamBindTarget::Named(name) => name,
            StreamBindTarget::Ephemeral(_) => {
                debug!("ALPN_STREAM hostd rejected ephemeral target on named-host connection");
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
            .register_and_authorize(peer)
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

        // 4. Service lookup + explicit allowed_peers default-deny + race-free `(service, peer)`
        //    active session registration (`RT-1`).
        let Some(service) = self.registry.get(&service_name) else {
            send_denied_and_close(&mut send, &mut recv).await;
            return;
        };
        let service_cancel = service.cancel_token();
        if service_cancel.is_cancelled() {
            send_denied_and_close(&mut send, &mut recv).await;
            return;
        }
        if !service.allowed_peers().permits(&peer) {
            send_denied_and_close(&mut send, &mut recv).await;
            return;
        }
        let peer_session_guard = self.registry.register_active_session(
            service.service().to_owned(),
            peer,
            &service_cancel,
        );
        let peer_session_cancel = peer_session_guard.token();
        // Re-verify live route AFTER inserting into `active_sessions` so a concurrent
        // `reconcile_persistent` / `unregister` cannot race past session registration.
        let still_authorized = self
            .registry
            .get(&service_name)
            .is_some_and(|live| {
                live.backend_unchanged_from(&service) && live.allowed_peers().permits(&peer)
            });
        if !still_authorized || peer_session_cancel.is_cancelled() {
            send_denied_and_close(&mut send, &mut recv).await;
            return;
        }

        match preamble.mode {
            StreamBindMode::UdpDatagram => {
                self.handle_udp_datagram_bind(
                    conn,
                    peer,
                    service,
                    send,
                    recv,
                    policy_state,
                    host_cancel,
                    peer_session_cancel,
                    acl_cancel,
                )
                .await;
                return;
            }
            StreamBindMode::TcpStream => {
                if !service.proto().allows_tcp() {
                    send_denied_and_close(&mut send, &mut recv).await;
                    return;
                }
            }
        }

        // 5. Enforce per-connection relay policy, UDP cross-service isolation, direct-only gate,
        //    and delayed `16 MiB` TCP-only window promotion BEFORE ack!
        if !self
            .enforce_connection_policy_for_tcp(
                &conn,
                &service,
                &policy_state,
                &host_cancel,
                &peer_session_cancel,
                &acl_cancel,
            )
            .await
        {
            send_denied_and_close(&mut send, &mut recv).await;
            return;
        }

        // 5b. For `direct_only` services, pin `send` strictly to the selected direct IP path
        //     (`StreamAffinity::Sticky(direct_path_id)`) BEFORE writing `StreamBindAck::ok()` or
        //     any payload across all 3 branches (`http_identity`, `LoopbackAddr`, `UnixSocket`).
        //     On error, reset/stop immediately without writing a denied ack over a relay path.
        if service.direct_only()
            && let Err(err) = pin_stream_host_send_to_direct_path(&conn, &send)
        {
            debug!(
                %err,
                service = %service.service(),
                "ALPN_STREAM direct-only send stream pin failed; resetting without relay fallback"
            );
            let _ = send.reset(DIRECT_CLOSE_CODE_RELAY_FALLBACK);
            let _ = recv.stop(DIRECT_CLOSE_CODE_RELAY_FALLBACK);
            return;
        }

        // 6. Enforce per-peer (8) and per-service (32) concurrent stream caps.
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
            if service.allowed_peers().is_all() || service.proto().allows_udp() {
                send_denied_and_close(&mut send, &mut recv).await;
                return;
            }
            match service.target() {
                StreamTarget::LoopbackAddr(addr) => {
                    if let Err(err) = validate_stream_loopback_target(
                        service.service(),
                        *addr,
                        service.allowed_peers(),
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
                || peer_session_cancel.is_cancelled()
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
                peer_session_cancel,
                acl_cancel,
                direct_loss_cancel,
            )
            .await;
            return;
        }

        // Raw byte-splicing mode (`http_identity == false`): re-verify DialGuard and pre-dial
        // local target IMMEDIATELY before sending StreamBindAck::ok().
        match service.target().clone() {
            StreamTarget::LoopbackAddr(addr) => {
                if let Err(err) = validate_stream_loopback_target(
                    service.service(),
                    addr,
                    service.allowed_peers(),
                    &self.dial_guard,
                ) {
                    warn!(%err, service = %service.service(), target = %addr, "ALPN_STREAM TCP target rejected by live DialGuard");
                    send_denied_and_close(&mut send, &mut recv).await;
                    return;
                }

                let dial_res = tokio::select! {
                    biased;
                    _ = host_cancel.cancelled() => Err(HostdError::Forbidden("host stopped".to_owned())),
                    _ = peer_session_cancel.cancelled() => Err(HostdError::Forbidden("service stopped".to_owned())),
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
                    || peer_session_cancel.is_cancelled()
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

                // 9. Bidirectional raw byte splice with idle timeout and instant cancel.
                splice_bidirectional_with_idle_timeout(
                    send,
                    recv,
                    LocalSpliceStream::Tcp(local_tcp),
                    service.idle_timeout(),
                    host_cancel,
                    peer_session_cancel,
                    acl_cancel,
                    direct_loss_cancel,
                )
                .await;
            }
            StreamTarget::UnixSocket(path) => {
                #[cfg(unix)]
                {
                    use crate::unix_sock::{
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

                    // Per-dial fail-closed `peer_identity_key` load (zero caching): validate and
                    // read the 32-byte 0600 key BEFORE dialing the UDS so an absent, symlinked,
                    // over-permissive, or wrong-length key never even opens the Unix socket or
                    // forwards a single byte without a signed `HGPI\x01` preamble.
                    let peer_identity_hmac_key = if let Some(key_path) = service.peer_identity_key()
                    {
                        let key_path_owned = key_path.to_path_buf();
                        let dg_clone = self.dial_guard.clone();
                        let key_res = tokio::select! {
                            biased;
                            _ = host_cancel.cancelled() => Err(HostdError::Forbidden("host stopped".to_owned())),
                            _ = peer_session_cancel.cancelled() => Err(HostdError::Forbidden("service stopped".to_owned())),
                            _ = acl_cancel.cancelled() => Err(HostdError::Forbidden("peer revoked".to_owned())),
                            _ = direct_loss_cancel.cancelled() => Err(HostdError::Net(hogman_net::NetError::DirectPathRequired)),
                            res = tokio::time::timeout(
                                self.upstream_dial_timeout,
                                tokio::task::spawn_blocking(move || {
                                    crate::peer_identity_preamble::load_peer_identity_hmac_key_nofollow(
                                        &key_path_owned,
                                        &dg_clone,
                                    )
                                }),
                            ) => {
                                match res {
                                    Ok(Ok(Ok(key))) => Ok(key),
                                    Ok(Ok(Err(err))) => Err(err),
                                    Ok(Err(err)) => Err(HostdError::Sidecar(format!(
                                        "peer_identity_key loader task panicked: {err}"
                                    ))),
                                    Err(_) => Err(HostdError::Sidecar(
                                        "peer_identity_key load timed out".to_owned(),
                                    )),
                                }
                            }
                        };
                        match key_res {
                            Ok(key) => Some(key),
                            Err(err) => {
                                warn!(
                                    %err,
                                    service = %service.service(),
                                    "ALPN_STREAM Unix socket dial refused fail-closed: invalid or missing peer_identity_key"
                                );
                                send_denied_and_close(&mut send, &mut recv).await;
                                return;
                            }
                        }
                    } else {
                        None
                    };

                    let dial_res = tokio::select! {
                        biased;
                        _ = host_cancel.cancelled() => Err(HostdError::Forbidden("host stopped".to_owned())),
                        _ = peer_session_cancel.cancelled() => Err(HostdError::Forbidden("service stopped".to_owned())),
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
                    let mut local_unix = match dial_res {
                        Ok(s) => s,
                        Err(err) => {
                            debug!(%err, service = %service.service(), "ALPN_STREAM Unix socket dial failed");
                            send_denied_and_close(&mut send, &mut recv).await;
                            return;
                        }
                    };

                    if host_cancel.is_cancelled()
                        || peer_session_cancel.is_cancelled()
                        || acl_cancel.is_cancelled()
                        || direct_loss_cancel.is_cancelled()
                    {
                        send_denied_and_close(&mut send, &mut recv).await;
                        return;
                    }

                    // Write & flush signed `HGPI\x01` preamble to the UDS BEFORE acknowledging
                    // the QUIC stream or splicing a single peer byte.
                    if let Some(hmac_key) = peer_identity_hmac_key {
                        let ts = match crate::peer_identity_preamble::current_unix_timestamp_secs()
                        {
                            Ok(ts) => ts,
                            Err(err) => {
                                warn!(%err, service = %service.service(), "failed obtaining Unix timestamp for HGPI preamble");
                                send_denied_and_close(&mut send, &mut recv).await;
                                return;
                            }
                        };
                        let peer_ident = self.acl.peer_identity(&peer);
                        let preamble = match crate::peer_identity_preamble::build_peer_identity_preamble(
                            &hmac_key,
                            &self.acl.group_id(),
                            &self.pen_slug,
                            service.service(),
                            &peer,
                            peer_ident.as_ref(),
                            ts,
                        ) {
                            Ok(bytes) => bytes,
                            Err(err) => {
                                warn!(%err, service = %service.service(), "failed building HGPI peer-identity preamble");
                                send_denied_and_close(&mut send, &mut recv).await;
                                return;
                            }
                        };
                        let write_cancel = CancellationToken::new();
                        let write_res = tokio::select! {
                            biased;
                            _ = host_cancel.cancelled() => Err(HostdError::Forbidden("host stopped".to_owned())),
                            _ = peer_session_cancel.cancelled() => Err(HostdError::Forbidden("service stopped".to_owned())),
                            _ = acl_cancel.cancelled() => Err(HostdError::Forbidden("peer revoked".to_owned())),
                            _ = direct_loss_cancel.cancelled() => Err(HostdError::Net(hogman_net::NetError::DirectPathRequired)),
                            res = crate::peer_identity_preamble::write_peer_identity_preamble(
                                &mut local_unix,
                                &preamble,
                                PEER_IDENTITY_PREAMBLE_WRITE_TIMEOUT,
                                &write_cancel,
                            ) => res,
                        };
                        if let Err(err) = write_res {
                            warn!(
                                %err,
                                service = %service.service(),
                                "ALPN_STREAM Unix socket HGPI peer-identity preamble write failed; aborting stream"
                            );
                            send_denied_and_close(&mut send, &mut recv).await;
                            return;
                        }
                    }

                    if let Err(err) = StreamBindAck::ok().write_to(&mut send).await {
                        debug!(%err, service = %service.service(), "failed writing ALPN_STREAM ok ack");
                        let _ = send.reset(HOSTD_CLOSE_CODE_REVOKED);
                        let _ = recv.stop(HOSTD_CLOSE_CODE_REVOKED);
                        return;
                    }

                    splice_bidirectional_with_idle_timeout(
                        send,
                        recv,
                        LocalSpliceStream::Unix(local_unix),
                        service.idle_timeout(),
                        host_cancel,
                        peer_session_cancel,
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

    #[allow(clippy::too_many_arguments)]
    async fn handle_udp_datagram_bind(
        self: &Arc<Self>,
        conn: IrohPeerConnection,
        peer: Ed25519PublicKey,
        service: Arc<LiveStreamService>,
        mut send: NetSendStream,
        mut recv: NetRecvStream,
        policy_state: Arc<ConnectionPolicyState>,
        host_cancel: CancellationToken,
        peer_session_cancel: CancellationToken,
        acl_cancel: CancellationToken,
    ) {
        // Step 3 defense-in-depth invariants: UDP requires allows_udp, direct_only,
        // !http_identity, and a LoopbackAddr target.
        let target_addr = match service.target() {
            StreamTarget::LoopbackAddr(addr)
                if service.proto().allows_udp()
                    && service.direct_only()
                    && !service.http_identity() =>
            {
                *addr
            }
            _ => {
                send_denied_and_close(&mut send, &mut recv).await;
                return;
            }
        };

        // Step 5: Lock ConnectionPolicyState (reject relayed, reject 2nd UDP bridge, reject
        // cross-service mix, enforce direct-only barrier + watch_direct_only, assert datagrams).
        if !self
            .enforce_connection_policy_for_udp(
                &conn,
                &service,
                &policy_state,
                &host_cancel,
                &peer_session_cancel,
                &acl_cancel,
            )
            .await
        {
            send_denied_and_close(&mut send, &mut recv).await;
            return;
        }

        // Step 6: Acquire per-peer (8) AND per-service (32) permits held for full UDP lifetime.
        let Some(_peer_permit) = service.acquire_peer_permit(peer) else {
            debug!(
                service = %service.service(),
                limit = service.max_streams_per_peer(),
                "ALPN_STREAM UDP per-peer concurrent cap reached"
            );
            send_denied_and_close(&mut send, &mut recv).await;
            return;
        };
        let Ok(_service_permit) = Arc::clone(&service.total_sem).try_acquire_owned() else {
            debug!(
                service = %service.service(),
                limit = service.max_concurrent_streams(),
                "ALPN_STREAM UDP per-service concurrent cap reached"
            );
            send_denied_and_close(&mut send, &mut recv).await;
            return;
        };

        // Step 7: Re-check DialGuard, bind + connect loopback UdpSocket, and drain pre-ack datagrams.
        let validated_target = match validate_stream_loopback_target(
            service.service(),
            target_addr,
            service.allowed_peers(),
            &self.dial_guard,
        ) {
            Ok(addr) => addr,
            Err(err) => {
                warn!(%err, service = %service.service(), target = %target_addr, "ALPN_STREAM UDP target rejected by live DialGuard");
                send_denied_and_close(&mut send, &mut recv).await;
                return;
            }
        };

        let bind_addr = match validated_target.ip() {
            IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0),
        };
        let udp = match UdpSocket::bind(bind_addr).await {
            Ok(sock) => sock,
            Err(err) => {
                debug!(%err, service = %service.service(), "ALPN_STREAM loopback UDP bind failed");
                send_denied_and_close(&mut send, &mut recv).await;
                return;
            }
        };
        if let Err(err) = udp.connect(validated_target).await {
            debug!(%err, service = %service.service(), target = %validated_target, "ALPN_STREAM loopback UDP connect failed");
            send_denied_and_close(&mut send, &mut recv).await;
            return;
        }

        // Bounded non-blocking drain of any pre-ack queued QUIC datagrams (<= 512 frames).
        for _ in 0..MAX_PRE_ACK_DATAGRAM_DRAIN {
            match conn.read_datagram().now_or_never() {
                Some(Ok(_)) => {}
                Some(Err(_)) | None => break,
            }
        }

        let direct_loss_cancel = policy_state.direct_loss_cancel.clone();
        if host_cancel.is_cancelled()
            || peer_session_cancel.is_cancelled()
            || acl_cancel.is_cancelled()
            || direct_loss_cancel.is_cancelled()
            || !is_direct_selected(conn.inner())
        {
            let _ = send.reset(DIRECT_CLOSE_CODE_RELAY_FALLBACK);
            let _ = recv.stop(DIRECT_CLOSE_CODE_RELAY_FALLBACK);
            return;
        }

        // Pin UDP control bi-stream send half strictly to the selected direct IP path
        // BEFORE writing `StreamBindAck::ok()`.
        if let Err(err) = pin_stream_host_send_to_direct_path(&conn, &send) {
            debug!(
                %err,
                service = %service.service(),
                "ALPN_STREAM UDP control send stream direct-path pin failed; resetting"
            );
            let _ = send.reset(DIRECT_CLOSE_CODE_RELAY_FALLBACK);
            let _ = recv.stop(DIRECT_CLOSE_CODE_RELAY_FALLBACK);
            return;
        }

        // Step 8: Write StreamBindAck::ok(), finish control bi-stream, and run framed UDP bridge.
        if let Err(err) = StreamBindAck::ok().write_to(&mut send).await {
            debug!(%err, service = %service.service(), "failed writing ALPN_STREAM UDP ok ack");
            let _ = send.reset(HOSTD_CLOSE_CODE_REVOKED);
            let _ = recv.stop(HOSTD_CLOSE_CODE_REVOKED);
            return;
        }
        let _ = send.finish();

        debug!(
            peer = %hex::encode(peer.as_bytes()),
            service = %service.service(),
            proto = %service.proto(),
            target = %validated_target,
            "ALPN_STREAM direct-only UDP datagram session authorized"
        );

        self.bridge_udp_datagrams(
            conn,
            udp,
            validated_target,
            service.idle_timeout(),
            host_cancel,
            peer_session_cancel,
            acl_cancel,
            direct_loss_cancel,
        )
        .await;
    }

    #[allow(clippy::too_many_arguments)]
    async fn bridge_udp_datagrams(
        &self,
        conn: IrohPeerConnection,
        udp: UdpSocket,
        target_addr: SocketAddr,
        idle_timeout: Duration,
        host_cancel: CancellationToken,
        peer_session_cancel: CancellationToken,
        acl_cancel: CancellationToken,
        direct_loss_cancel: CancellationToken,
    ) {
        let started = tokio::time::Instant::now();
        let last_activity_ms = Arc::new(AtomicU64::new(0));
        let mut reassembler = UdpReassembler::new();
        let mut fragmenter = UdpFragmenter::new();
        let mut local_buf = vec![0u8; UDP_FRAME_MAX_PAYLOAD + 64];
        let mut reap_interval = tokio::time::interval(REASSEMBLER_EXPIRY);
        reap_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        let idle_fut = wait_for_idle_timeout(started, Arc::clone(&last_activity_ms), idle_timeout);
        tokio::pin!(idle_fut);

        loop {
            tokio::select! {
                biased;
                _ = peer_session_cancel.cancelled() => {
                    conn.close(HOSTD_CLOSE_CODE_REVOKED, b"listener updated or peer removed");
                    return;
                }
                _ = acl_cancel.cancelled() => {
                    let (close_code, reason): (u32, &[u8]) = if self.acl.is_stopped() {
                        (HOSTD_CLOSE_CODE_REVOKED, b"host stopped")
                    } else if self.acl.is_unverified_fail_closed() {
                        (HOSTD_CLOSE_CODE_REVOKED, b"unverified authority state")
                    } else if self.acl.is_self_revoked() {
                        (HOSTD_CLOSE_CODE_REVOKED, b"stream session revoked")
                    } else if self.acl.is_frozen().await {
                        (HOSTD_CLOSE_CODE_FROZEN, b"pen frozen due to equivocation")
                    } else if self.acl.is_pending_delete().await {
                        (HOSTD_CLOSE_CODE_PENDING_DELETE, b"pen pending deletion")
                    } else {
                        (HOSTD_CLOSE_CODE_REVOKED, b"stream session revoked")
                    };
                    conn.close(close_code, reason);
                    return;
                }
                _ = direct_loss_cancel.cancelled() => {
                    conn.close(DIRECT_CLOSE_CODE_RELAY_FALLBACK, b"direct path lost");
                    return;
                }
                _ = host_cancel.cancelled() => {
                    conn.close(HOSTD_CLOSE_CODE_REVOKED, b"host stopped");
                    return;
                }
                _ = &mut idle_fut => {
                    conn.close(HOSTD_CLOSE_CODE_REVOKED, b"udp stream idle timeout");
                    return;
                }
                _ = reap_interval.tick() => {
                    reassembler.reap_expired(Instant::now());
                }
                dgram_res = conn.read_datagram() => {
                    let frame = match dgram_res {
                        Ok(b) => b,
                        Err(err) => {
                            debug!(%err, "ALPN_STREAM read_datagram ended");
                            return;
                        }
                    };
                    record_activity(started, &last_activity_ms);
                    match reassembler.push_now(frame) {
                        Ok(Some(payload)) => {
                            if self.dial_guard.is_forbidden_loopback_port(target_addr.port()) {
                                warn!(
                                    target = %target_addr,
                                    "stopping ALPN_STREAM UDP bridge: target port entered forbidden local daemon/proxy set"
                                );
                                conn.close(HOSTD_CLOSE_CODE_REVOKED, b"upstream blocked by SSRF policy");
                                return;
                            }
                            if let Err(err) = udp.send(&payload).await {
                                debug!(%err, target = %target_addr, "local ALPN_STREAM UDP send failed");
                            }
                        }
                        Ok(None) => {}
                        Err(err) => {
                            warn!(%err, "dropped malformed 6-byte UDP fragment");
                        }
                    }
                }
                recv_res = udp.recv(&mut local_buf) => {
                    let n = match recv_res {
                        Ok(n) => n,
                        Err(err) => {
                            debug!(%err, "local ALPN_STREAM UDP recv error");
                            continue;
                        }
                    };
                    record_activity(started, &last_activity_ms);
                    if n > UDP_FRAME_MAX_PAYLOAD {
                        warn!(bytes = n, max = UDP_FRAME_MAX_PAYLOAD, "dropping oversized local ALPN_STREAM UDP datagram");
                        continue;
                    }
                    let Some(mds) = conn.max_datagram_size() else {
                        warn!("ALPN_STREAM UDP connection reports no QUIC datagram support");
                        conn.close(HOSTD_CLOSE_CODE_REVOKED, b"datagrams unavailable");
                        return;
                    };
                    match fragmenter.fragment(&local_buf[..n], mds) {
                        Ok(frames) => {
                            for frame in frames {
                                if let Err(err) = conn.send_datagram(frame) {
                                    debug!(%err, "ALPN_STREAM send_datagram failed");
                                    break;
                                }
                            }
                        }
                        Err(err) => {
                            warn!(%err, mds, bytes = n, "failed to fragment local ALPN_STREAM UDP datagram");
                        }
                    }
                }
            }
        }
    }

    async fn arm_direct_only_if_needed(
        &self,
        conn: &IrohPeerConnection,
        policy_state: &Arc<ConnectionPolicyState>,
        host_cancel: &CancellationToken,
        service_cancel: &CancellationToken,
        acl_cancel: &CancellationToken,
    ) -> bool {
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

        !policy_state.direct_loss_cancel.is_cancelled() && is_direct_selected(conn.inner())
    }

    async fn enforce_connection_policy_for_tcp(
        &self,
        conn: &IrohPeerConnection,
        service: &LiveStreamService,
        policy_state: &Arc<ConnectionPolicyState>,
        host_cancel: &CancellationToken,
        service_cancel: &CancellationToken,
        acl_cancel: &CancellationToken,
    ) -> bool {
        let service_allow_relay = service.allow_relay();
        let mut inner = policy_state.inner.lock().await;

        if let Some(ref udp_svc) = inner.udp_bound_service
            && udp_svc != service.service()
        {
            warn!(
                udp_service = %udp_svc,
                tcp_service = %service.service(),
                "rejecting cross-service TCP bind on a UDP-bound ALPN_STREAM connection"
            );
            return false;
        }

        if let Some(existing_allow_relay) = inner.bound_allow_relay {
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
        } else {
            if !service_allow_relay
                && !self
                    .arm_direct_only_if_needed(
                        conn,
                        policy_state,
                        host_cancel,
                        service_cancel,
                        acl_cancel,
                    )
                    .await
            {
                return false;
            }
            inner.bound_allow_relay = Some(service_allow_relay);
        }

        inner.tcp_bound_services.insert(service.service().to_owned());

        // Delay `16 MiB` DirectIp receive-window promotion strictly until the FIRST authorized
        // `TcpStream` bind for a TCP-only service (`proto == StreamProto::Tcp`). `Udp` / `TcpUdp`
        // connections stay clamped at `256 KiB` (`RUN-023` C5).
        if service.proto() == StreamProto::Tcp
            && !inner.tcp_window_promoted
            && inner.udp_bound_service.is_none()
        {
            let adjuster = spawn_stream_path_window_adjuster(conn.inner().clone());
            *policy_state
                .tcp_window_adjuster_abort
                .lock()
                .expect("poisoned") = Some(adjuster);
            inner.tcp_window_promoted = true;
        }

        true
    }

    async fn enforce_connection_policy_for_udp(
        &self,
        conn: &IrohPeerConnection,
        service: &LiveStreamService,
        policy_state: &Arc<ConnectionPolicyState>,
        host_cancel: &CancellationToken,
        service_cancel: &CancellationToken,
        acl_cancel: &CancellationToken,
    ) -> bool {
        let mut inner = policy_state.inner.lock().await;

        if inner.bound_allow_relay == Some(true) {
            warn!(
                service = %service.service(),
                "rejecting UDP bind on a relay-permitted ALPN_STREAM connection"
            );
            return false;
        }
        if inner.udp_bound_service.is_some() {
            warn!(
                service = %service.service(),
                "rejecting second UDP bind on an ALPN_STREAM connection (max 1 UDP bridge per connection)"
            );
            return false;
        }
        if inner
            .tcp_bound_services
            .iter()
            .any(|bound| bound != service.service())
        {
            warn!(
                service = %service.service(),
                "rejecting UDP bind on ALPN_STREAM connection already bound to another TCP service"
            );
            return false;
        }
        if inner.tcp_window_promoted {
            warn!(
                service = %service.service(),
                "rejecting UDP bind on a 16 MiB TCP-promoted ALPN_STREAM connection"
            );
            return false;
        }

        if inner.bound_allow_relay.is_none() {
            if !self
                .arm_direct_only_if_needed(
                    conn,
                    policy_state,
                    host_cancel,
                    service_cancel,
                    acl_cancel,
                )
                .await
            {
                return false;
            }
        } else if policy_state.direct_loss_cancel.is_cancelled() || !is_direct_selected(conn.inner())
        {
            return false;
        }

        if conn.max_datagram_size().is_none() {
            warn!(
                service = %service.service(),
                "rejecting UDP bind on ALPN_STREAM connection without negotiated QUIC datagrams"
            );
            return false;
        }

        inner.bound_allow_relay = Some(false);
        inner.udp_bound_service = Some(service.service().to_owned());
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

enum LocalSpliceStream {
    Tcp(TcpStream),
    #[cfg(unix)]
    Unix(tokio::net::UnixStream),
}

enum LocalSpliceReadHalf {
    Tcp(tokio::net::tcp::OwnedReadHalf),
    #[cfg(unix)]
    Unix(tokio::net::unix::OwnedReadHalf),
}

enum LocalSpliceWriteHalf {
    Tcp(tokio::net::tcp::OwnedWriteHalf),
    #[cfg(unix)]
    Unix(tokio::net::unix::OwnedWriteHalf),
}

impl LocalSpliceStream {
    fn into_split(self) -> (LocalSpliceReadHalf, LocalSpliceWriteHalf) {
        match self {
            Self::Tcp(stream) => {
                let (read, write) = stream.into_split();
                (
                    LocalSpliceReadHalf::Tcp(read),
                    LocalSpliceWriteHalf::Tcp(write),
                )
            }
            #[cfg(unix)]
            Self::Unix(stream) => {
                let (read, write) = stream.into_split();
                (
                    LocalSpliceReadHalf::Unix(read),
                    LocalSpliceWriteHalf::Unix(write),
                )
            }
        }
    }
}

impl LocalSpliceReadHalf {
    async fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Self::Tcp(read) => read.read(buf).await,
            #[cfg(unix)]
            Self::Unix(read) => read.read(buf).await,
        }
    }

    async fn ready(&self, interest: tokio::io::Interest) -> std::io::Result<tokio::io::Ready> {
        match self {
            Self::Tcp(read) => read.as_ref().ready(interest).await,
            #[cfg(unix)]
            Self::Unix(read) => read.as_ref().ready(interest).await,
        }
    }
}

impl LocalSpliceWriteHalf {
    async fn write_all(&mut self, src: &[u8]) -> std::io::Result<()> {
        match self {
            Self::Tcp(write) => write.write_all(src).await,
            #[cfg(unix)]
            Self::Unix(write) => write.write_all(src).await,
        }
    }

    async fn shutdown(&mut self) -> std::io::Result<()> {
        match self {
            Self::Tcp(write) => write.shutdown().await,
            #[cfg(unix)]
            Self::Unix(write) => write.shutdown().await,
        }
    }
}

struct CancelOnDrop(CancellationToken);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

/// Waits after `local_read` hits `Ok(0)` to distinguish a full backend `close()` from a
/// write-only half-close (`shutdown(SHUT_WR)` on an upload-only backend).
///
/// Returns `true` iff the backend closed its read side too (`is_write_closed()` or readiness
/// error — immediate on Unix `close()` and on TCP `RST`), so `quic_to_local` emits
/// `STOP_SENDING(0)` and frees the hostd concurrency slot immediately instead of idling for
/// the full 30-minute idle timeout.
async fn wait_for_write_closed(
    local_read: &LocalSpliceReadHalf,
    quic_done: &CancellationToken,
    io_err_cancel: &CancellationToken,
) -> bool {
    loop {
        let ready_res = tokio::select! {
            biased;
            _ = quic_done.cancelled() => return false,
            _ = io_err_cancel.cancelled() => return false,
            res = local_read.ready(tokio::io::Interest::WRITABLE) => res,
        };
        match ready_res {
            Ok(ready) if ready.is_write_closed() => return true,
            Ok(_) => {
                tokio::select! {
                    biased;
                    _ = quic_done.cancelled() => return false,
                    _ = io_err_cancel.cancelled() => return false,
                    _ = tokio::time::sleep(Duration::from_millis(50)) => {}
                }
            }
            Err(_) => return true,
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn splice_bidirectional_with_idle_timeout(
    send: NetSendStream,
    recv: NetRecvStream,
    local_stream: LocalSpliceStream,
    idle_timeout: Duration,
    host_cancel: CancellationToken,
    service_cancel: CancellationToken,
    acl_cancel: CancellationToken,
    direct_loss_cancel: CancellationToken,
) {
    let started = tokio::time::Instant::now();
    let last_activity_ms = Arc::new(AtomicU64::new(0));
    let abort_flag = Arc::new(AtomicBool::new(false));
    let io_err_cancel = CancellationToken::new();
    let quic_done = CancellationToken::new();
    let backend_write_closed = CancellationToken::new();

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

    let (mut local_read, mut local_write) = local_stream.into_split();

    let activity_a = Arc::clone(&last_activity_ms);
    let io_err_a = io_err_cancel.clone();
    let quic_done_tx = quic_done.clone();
    let backend_closed_rx = backend_write_closed.clone();
    let quic_to_local = async move {
        let _quic_done_guard = CancelOnDrop(quic_done_tx);
        let mut buf = vec![0u8; SPLICE_BUF_BYTES];
        loop {
            let read_res = tokio::select! {
                biased;
                _ = io_err_a.cancelled() => return,
                _ = backend_closed_rx.cancelled() => {
                    let _ = recv_guard.recv.stop(0);
                    return;
                }
                res = recv_guard.recv.read(&mut buf) => res,
            };
            match read_res {
                Ok(0) => {
                    let _ = local_write.shutdown().await;
                    return;
                }
                Ok(n) => {
                    record_activity(started, &activity_a);
                    let write_res = tokio::select! {
                        biased;
                        _ = io_err_a.cancelled() => return,
                        res = local_write.write_all(&buf[..n]) => res,
                    };
                    if let Err(err) = write_res {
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
    let quic_done_rx = quic_done.clone();
    let backend_closed_tx = backend_write_closed.clone();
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
                    if wait_for_write_closed(&local_read, &quic_done_rx, &io_err_b).await {
                        backend_closed_tx.cancel();
                    }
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
                Err(err) if err.kind() == std::io::ErrorKind::ConnectionReset => {
                    // Backend closed its socket with unread bytes remaining in its receive queue
                    // (e.g. UDS `close()` after preamble rejection while client already pipelined
                    // bytes, or TCP `RST` after an early 413 response). Finish `send` cleanly so
                    // any buffered backend banner/response flushes to the client and signal
                    // `quic_to_local` to emit `STOP_SENDING(0)`.
                    let _ = send_guard.send.finish();
                    backend_closed_tx.cancel();
                    return;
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

#[inline]
fn pin_stream_host_send_to_direct_path(
    conn: &IrohPeerConnection,
    send: &NetSendStream,
) -> hogman_net::Result<hogman_net::direct::PathId> {
    #[cfg(test)]
    if direct_pin_test_hooks::is_forced_non_direct(conn.inner().stable_id(), conn.remote_peer_id())
    {
        let _ = send.block_sending();
        return Err(hogman_net::NetError::DirectPathRequired);
    }
    let path_id = send.pin_to_direct_path(conn)?;
    #[cfg(test)]
    direct_pin_test_hooks::record_pin(
        conn.inner().stable_id(),
        conn.remote_peer_id(),
        send.stream_id(),
        path_id,
    );
    Ok(path_id)
}

#[cfg(test)]
mod direct_pin_test_hooks {
    use std::collections::{HashMap, HashSet};
    use std::sync::{Mutex, OnceLock};

    use hogman_net::direct::PathId;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(super) struct RecordedDirectPin {
        pub(super) conn_stable_id: usize,
        pub(super) remote_peer_id: [u8; 32],
        pub(super) stream_id: u64,
        pub(super) path_id: PathId,
    }

    #[derive(Default)]
    struct HookState {
        pins_by_conn: HashMap<(usize, [u8; 32]), Vec<RecordedDirectPin>>,
        forced_non_direct_conns: HashSet<(usize, [u8; 32])>,
    }

    fn state() -> &'static Mutex<HookState> {
        static STATE: OnceLock<Mutex<HookState>> = OnceLock::new();
        STATE.get_or_init(|| Mutex::new(HookState::default()))
    }

    pub(super) fn is_forced_non_direct(conn_stable_id: usize, remote_peer_id: [u8; 32]) -> bool {
        state()
            .lock()
            .expect("direct_pin_test_hooks lock poisoned")
            .forced_non_direct_conns
            .contains(&(conn_stable_id, remote_peer_id))
    }

    pub(super) fn record_pin(
        conn_stable_id: usize,
        remote_peer_id: [u8; 32],
        stream_id: u64,
        path_id: PathId,
    ) {
        state()
            .lock()
            .expect("direct_pin_test_hooks lock poisoned")
            .pins_by_conn
            .entry((conn_stable_id, remote_peer_id))
            .or_default()
            .push(RecordedDirectPin {
                conn_stable_id,
                remote_peer_id,
                stream_id,
                path_id,
            });
    }

    pub(super) fn pins_for_conn(
        conn_stable_id: usize,
        remote_peer_id: [u8; 32],
    ) -> Vec<RecordedDirectPin> {
        state()
            .lock()
            .expect("direct_pin_test_hooks lock poisoned")
            .pins_by_conn
            .get(&(conn_stable_id, remote_peer_id))
            .cloned()
            .unwrap_or_default()
    }

    pub(super) struct ForcePinFailGuard {
        key: (usize, [u8; 32]),
    }

    impl ForcePinFailGuard {
        pub(super) fn for_conn(conn_stable_id: usize, remote_peer_id: [u8; 32]) -> Self {
            let key = (conn_stable_id, remote_peer_id);
            state()
                .lock()
                .expect("direct_pin_test_hooks lock poisoned")
                .forced_non_direct_conns
                .insert(key);
            Self { key }
        }
    }

    impl Drop for ForcePinFailGuard {
        fn drop(&mut self) {
            if let Ok(mut guard) = state().lock() {
                guard.forced_non_direct_conns.remove(&self.key);
            }
        }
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
            StreamTarget::LoopbackAddr(SocketAddr::from(([127, 0, 0, 1], port))),
            AllowedPeers::Explicit(peers.iter().copied().collect()),
        )
    }

    fn udp_spec(
        service: &str,
        proto: StreamProto,
        port: u16,
        allowed: AllowedPeers,
    ) -> StreamServiceSpec {
        StreamServiceSpec::new(
            service,
            StreamTarget::LoopbackAddr(SocketAddr::from(([127, 0, 0, 1], port))),
            allowed,
        )
        .with_proto(proto)
    }

    #[test]
    fn register_udp_and_tcp_udp_enforces_d92_ports_loopback_direct_only_and_no_http_identity() {
        let dg = DialGuard::new();
        let reg = StreamHostRegistry::new();
        let peer_a = sample_peer();

        // Privileged ports (< 1024) MUST fail closed with AllowedPeers::AllPenMembers.
        for port in [0u16, 22, 80, 443, 1023] {
            let spec = udp_spec("mcsrv", StreamProto::TcpUdp, port, AllowedPeers::AllPenMembers);
            assert!(
                reg.register(spec, &dg).is_err(),
                "privileged port {port} with allow=all must be rejected by StreamHostRegistry"
            );
        }

        // D-92 denylisted administrative/database ports MUST fail closed with AllowedPeers::AllPenMembers.
        for port in [2375u16, 2376, 3306, 5432, 6379, 6443, 27017] {
            let spec = udp_spec("mcsrv", StreamProto::TcpUdp, port, AllowedPeers::AllPenMembers);
            let err = reg
                .register(spec, &dg)
                .expect_err("D-92 port with allow=all must fail");
            assert!(
                err.to_string().contains("allow = \"all\" is forbidden"),
                "expected actionable allow=all error, got: {err}"
            );
        }

        // Port 0 ALWAYS fails even with explicit peers.
        assert!(
            reg.register(
                udp_spec(
                    "zero",
                    StreamProto::Udp,
                    0,
                    AllowedPeers::Explicit(HashSet::from([peer_a])),
                ),
                &dg,
            )
            .is_err()
        );

        // Explicit peers on a sensitive port succeed at hostd layer (elevation enforced by hogman apply E1).
        let dns_guard = reg
            .register(
                udp_spec(
                    "dns-priv",
                    StreamProto::Udp,
                    53,
                    AllowedPeers::Explicit(HashSet::from([peer_a])),
                ),
                &dg,
            )
            .expect("explicit peers on sensitive port allowed at hostd layer");
        assert!(reg.any_allows_udp());
        drop(dns_guard);
        assert!(!reg.any_allows_udp());

        // Non-loopback LAN target rejected fail-closed!
        let lan_spec = StreamServiceSpec::new(
            "lan-udp",
            StreamTarget::LoopbackAddr(SocketAddr::from(([192, 168, 1, 42], 25565))),
            AllowedPeers::AllPenMembers,
        )
        .with_proto(StreamProto::TcpUdp);
        assert!(
            reg.register(lan_spec, &dg).is_err(),
            "non-loopback target must be rejected by StreamHostRegistry"
        );

        // UDP / TcpUdp forbids direct_only=false, http_identity=true, and UnixSocket!
        for proto in [StreamProto::Udp, StreamProto::TcpUdp] {
            let mut relayed = udp_spec("rel", proto, 25565, AllowedPeers::AllPenMembers);
            relayed.direct_only = false;
            assert!(reg.register(relayed, &dg).is_err());

            let mut http_id = udp_spec(
                "hid",
                proto,
                25565,
                AllowedPeers::Explicit(HashSet::from([peer_a])),
            );
            http_id.http_identity = true;
            assert!(reg.register(http_id, &dg).is_err());

            let unix_udp = StreamServiceSpec::new(
                "uds",
                StreamTarget::UnixSocket(PathBuf::from("/tmp/udp.sock")),
                AllowedPeers::Explicit(HashSet::from([peer_a])),
            )
            .with_proto(proto);
            assert!(reg.register(unix_udp, &dg).is_err());
        }

        // Legitimate loopback unprivileged game port registers cleanly.
        let ok_guard = reg
            .register(
                udp_spec("mcsrv", StreamProto::TcpUdp, 25565, AllowedPeers::AllPenMembers),
                &dg,
            )
            .expect("valid loopback TcpUdp port must register cleanly");
        assert_eq!(reg.len(), 1);
        assert!(reg.any_allows_udp());
        drop(ok_guard);
        assert!(reg.is_empty());
        assert!(!reg.any_allows_udp());
    }

    #[test]
    fn reconcile_persistent_preserves_unchanged_cancels_removed_peers_only_and_blocks_ephemeral_collisions() {
        let dg = DialGuard::new();
        let reg = StreamHostRegistry::new();
        let peer_a = sample_peer();
        let peer_b = sample_peer();

        // Register an ephemeral listener first (UDP).
        let eph_guard = reg
            .register(
                udp_spec(
                    "eph-svc",
                    StreamProto::Udp,
                    18080,
                    AllowedPeers::Explicit(HashSet::from([peer_a])),
                ),
                &dg,
            )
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

        // Reconcile two valid persistent listeners (1 TCP + 1 UDP).
        let out1 = reg
            .reconcile_persistent(
                vec![
                    tcp_spec("pers-a", 18081, &[peer_a, peer_b]),
                    udp_spec(
                        "pers-b",
                        StreamProto::Udp,
                        18082,
                        AllowedPeers::Explicit(HashSet::from([peer_a, peer_b])),
                    ),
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

        // Simulate active `(service, peer)` sessions for peer_a and peer_b on BOTH pers-a and pers-b!
        let sess_a_tcp = reg.register_active_session("pers-a".to_owned(), peer_a, &a_cancel_1);
        let sess_b_tcp = reg.register_active_session("pers-a".to_owned(), peer_b, &a_cancel_1);
        let sess_a_udp = reg.register_active_session("pers-b".to_owned(), peer_a, &b_cancel_1);
        let sess_b_udp = reg.register_active_session("pers-b".to_owned(), peer_b, &b_cancel_1);
        let tok_a_tcp = sess_a_tcp.token();
        let tok_b_tcp = sess_b_tcp.token();
        let tok_a_udp = sess_a_udp.token();
        let tok_b_udp = sess_b_udp.token();

        // Ephemeral register colliding with persistent fails closed!
        let eph_collide = reg.register(tcp_spec("pers-a", 18090, &[peer_a]), &dg);
        assert!(eph_collide.is_err());
        assert!(!a_cancel_1.is_cancelled());

        // Reconcile removing peer_b from BOTH pers-a (TCP) and pers-b (UDP) while keeping backend
        // unchanged, and adding pers-c:
        // - peer_b's active sessions MUST cancel immediately (`RT-1`)!
        // - peer_a's active sessions MUST stay alive!
        // - eph-svc stays completely untouched!
        let out2 = reg
            .reconcile_persistent(
                vec![
                    tcp_spec("pers-a", 18081, &[peer_a]),
                    udp_spec(
                        "pers-b",
                        StreamProto::Udp,
                        18082,
                        AllowedPeers::Explicit(HashSet::from([peer_a])),
                    ),
                    tcp_spec("pers-c", 18083, &[peer_b]),
                ],
                &dg,
            )
            .expect("reconcile update");
        assert_eq!(out2.added, 1);
        assert_eq!(out2.updated, 2);
        assert_eq!(out2.removed, 0);
        assert_eq!(out2.unchanged, 0);
        assert!(tok_b_tcp.is_cancelled(), "removed peer_b TCP session must cancel immediately");
        assert!(tok_b_udp.is_cancelled(), "removed peer_b UDP session must cancel immediately");
        assert!(!tok_a_tcp.is_cancelled(), "still-allowed peer_a TCP session must stay alive");
        assert!(!tok_a_udp.is_cancelled(), "still-allowed peer_a UDP session must stay alive");
        assert!(!eph_cancel.is_cancelled(), "ephemeral service must stay untouched");

        let a_live_2 = reg.get("pers-a").unwrap();
        assert!(!a_live_2.cancel_token().is_cancelled());
        assert!(a_live_2.allowed_peers().permits(&peer_a));
        assert!(!a_live_2.allowed_peers().permits(&peer_b));

        // Changing target port on pers-a cancels even peer_a AND old service cancel token!
        let out2b = reg
            .reconcile_persistent(
                vec![
                    tcp_spec("pers-a", 18099, &[peer_a]),
                    udp_spec(
                        "pers-b",
                        StreamProto::Udp,
                        18082,
                        AllowedPeers::Explicit(HashSet::from([peer_a])),
                    ),
                    tcp_spec("pers-c", 18083, &[peer_b]),
                ],
                &dg,
            )
            .expect("reconcile retarget");
        assert_eq!(out2b.updated, 1);
        assert_eq!(out2b.unchanged, 2);
        assert!(a_cancel_1.is_cancelled(), "retargeted persistent service must cancel old token");
        assert!(tok_a_tcp.is_cancelled(), "retargeted route must cancel peer_a session");
        assert!(!b_cancel_1.is_cancelled(), "unchanged persistent service must stay alive");
        assert!(!tok_a_udp.is_cancelled(), "unchanged UDP service keeps peer_a alive");

        // Verify list_services exposes persistent & proto flags accurately.
        let list = reg.list_services();
        assert_eq!(list.len(), 4);
        assert!(!list.iter().find(|s| s.service == "eph-svc").unwrap().persistent);
        assert_eq!(
            list.iter().find(|s| s.service == "eph-svc").unwrap().proto,
            StreamProto::Udp
        );
        assert!(list.iter().find(|s| s.service == "pers-a").unwrap().persistent);
        assert!(list.iter().find(|s| s.service == "pers-b").unwrap().persistent);
        assert_eq!(
            list.iter().find(|s| s.service == "pers-b").unwrap().proto,
            StreamProto::Udp
        );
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
        assert!(tok_a_udp.is_cancelled());
        assert!(!eph_cancel.is_cancelled());
        assert_eq!(reg.len(), 1);
        drop(sess_a_tcp);
        drop(sess_b_tcp);
        drop(sess_a_udp);
        drop(sess_b_udp);
        drop(eph_guard);
        assert!(reg.is_empty());
    }

    #[tokio::test]
    async fn t51_stream_host_n7_direct_only_pins_host_send_half_and_fails_closed_while_relayed_unpinned()
    {
        use hogman_dag::test_support::DagFixture;
        use hogman_net::direct::selected_direct_path_id;
        use hogman_net::endpoint::{CaRootMode, ManagedPenEndpoint, PenEndpointConfig};
        use hogman_net::stream::exchange_stream_bind;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        hogman_net::ensure_crypto_provider();
        let mut fx = DagFixture::new_pen_with_options("t51n7pen", true, false);
        let client_dev = fx.add_device(false);
        let client_sk = client_dev.sk;

        // Loopback TCP echo backend.
        let echo_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            while let Ok((mut sock, _)) = echo_listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    while let Ok(n) = sock.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        if sock.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        let mut host_ep_cfg = PenEndpointConfig::new(
            *fx.group_id.as_bytes(),
            *fx.initial_device_sk.as_bytes(),
            Vec::new(),
        );
        host_ep_cfg.allow_relay_disabled = true;
        host_ep_cfg.ca_mode = CaRootMode::Embedded {
            extra_roots: Vec::new(),
        };
        host_ep_cfg.alpns = vec![ALPN_STREAM.to_vec()];
        host_ep_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
        let host_ep = ManagedPenEndpoint::bind(host_ep_cfg).await.unwrap();

        let mut cli_ep_cfg = PenEndpointConfig::new(
            *fx.group_id.as_bytes(),
            *client_sk.as_bytes(),
            Vec::new(),
        );
        cli_ep_cfg.allow_relay_disabled = true;
        cli_ep_cfg.ca_mode = CaRootMode::Embedded {
            extra_roots: Vec::new(),
        };
        cli_ep_cfg.alpns = Vec::new();
        cli_ep_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
        let cli_ep = ManagedPenEndpoint::bind(cli_ep_cfg).await.unwrap();

        let acl = AclController::new(
            fx.state.clone(),
            fx.initial_device_sk.public_key(),
            Some(Ed25519SecretKey::from_bytes(
                *fx.initial_device_sk.as_bytes(),
            )),
        )
        .unwrap();
        let dial_guard = DialGuard::new();
        let registry = StreamHostRegistry::new();
        let allowed = AllowedPeers::Explicit(HashSet::from([client_sk.public_key()]));

        let _direct_reg = registry
            .register(
                StreamServiceSpec::new(
                    "direct-echo",
                    StreamTarget::LoopbackAddr(echo_addr),
                    allowed.clone(),
                ),
                &dial_guard,
            )
            .unwrap();
        let mut relayed_spec = StreamServiceSpec::new(
            "relayed-echo",
            StreamTarget::LoopbackAddr(echo_addr),
            allowed,
        );
        relayed_spec.direct_only = false;
        let _relayed_reg = registry.register(relayed_spec, &dial_guard).unwrap();

        let stream_host = StreamHostServer::new(acl, Arc::clone(&registry), dial_guard, "t51n7pen");
        let host_cancel = CancellationToken::new();
        let (conn_info_tx, mut conn_info_rx) =
            tokio::sync::mpsc::unbounded_channel::<(usize, hogman_net::direct::PathId)>();

        let accept_ep = Arc::clone(&host_ep);
        let accept_host = Arc::clone(&stream_host);
        let accept_cancel = host_cancel.clone();
        let host_accept_task = tokio::spawn(async move {
            loop {
                let incoming = tokio::select! {
                    biased;
                    _ = accept_cancel.cancelled() => break,
                    inc = accept_ep.endpoint().accept() => match inc {
                        Some(inc) => inc,
                        None => break,
                    }
                };
                let conn = incoming.await.unwrap();
                let stable_id = conn.stable_id();
                let direct_path_id = selected_direct_path_id(&conn).expect("loopback direct path");
                let _ = conn_info_tx.send((stable_id, direct_path_id));
                let srv = Arc::clone(&accept_host);
                let c = accept_cancel.child_token();
                tokio::spawn(async move {
                    let _ = srv
                        .handle_connection(IrohPeerConnection::new(conn), c)
                        .await;
                });
            }
        });

        let host_addr = host_ep.endpoint().addr();

        // 1. Direct-only service (`direct_only = true`): records a host send-half pin on happy path.
        let cli_direct = cli_ep
            .endpoint()
            .connect(host_addr.clone(), ALPN_STREAM)
            .await
            .unwrap();
        let (direct_host_conn_id, direct_host_path_id) =
            tokio::time::timeout(Duration::from_secs(5), conn_info_rx.recv())
                .await
                .expect("host accepted direct conn")
                .expect("conn info present");

        let (mut send1, mut recv1) = cli_direct.open_bi().await.unwrap();
        let send1_id = u64::from(send1.id());
        let ack1 = exchange_stream_bind(
            &mut send1,
            &mut recv1,
            &StreamBindPreamble::new("direct-echo").unwrap(),
        )
        .await
        .expect("direct-only happy bind must succeed");
        assert!(ack1.is_ok());
        send1.write_all(b"n7-direct-ok").await.unwrap();
        send1.finish().unwrap();
        let echo1 = recv1.read_to_end(1024).await.unwrap();
        assert_eq!(echo1, b"n7-direct-ok");

        let client_peer_id = client_sk.public_key().0;
        let direct_pins =
            direct_pin_test_hooks::pins_for_conn(direct_host_conn_id, client_peer_id);
        assert_eq!(
            direct_pins.len(),
            1,
            "N7: direct_only service must record exactly 1 host send-half pin, got {direct_pins:?}"
        );
        assert_eq!(direct_pins[0].conn_stable_id, direct_host_conn_id);
        assert_eq!(direct_pins[0].remote_peer_id, client_peer_id);
        assert_eq!(direct_pins[0].stream_id, send1_id);
        assert_eq!(direct_pins[0].path_id, direct_host_path_id);

        // 2. Direct-only service fail-closed when host send-half pinning fails:
        //    host MUST reset/stop the stream with DIRECT_CLOSE_CODE_RELAY_FALLBACK without ack.
        {
            let _fail_guard = direct_pin_test_hooks::ForcePinFailGuard::for_conn(
                direct_host_conn_id,
                client_peer_id,
            );
            let (mut send2, mut recv2) = cli_direct.open_bi().await.unwrap();
            let err = exchange_stream_bind(
                &mut send2,
                &mut recv2,
                &StreamBindPreamble::new("direct-echo").unwrap(),
            )
            .await
            .expect_err("N7: forced direct-pin failure must reset stream fail-closed without ack");
            assert!(
                !err.to_string().is_empty(),
                "expected reset/stream error on forced pin failure"
            );
            let stopped_code = tokio::time::timeout(Duration::from_secs(2), send2.stopped())
                .await
                .expect("host must stop/reset failed direct-only stream promptly")
                .expect("stopped query");
            assert_eq!(
                stopped_code,
                Some(iroh::endpoint::VarInt::from_u32(
                    DIRECT_CLOSE_CODE_RELAY_FALLBACK
                )),
                "N7: host must stop client send half with DIRECT_CLOSE_CODE_RELAY_FALLBACK"
            );
        }
        assert_eq!(
            direct_pin_test_hooks::pins_for_conn(direct_host_conn_id, client_peer_id).len(),
            1,
            "N7: failed pin attempt must not record a successful pin"
        );
        cli_direct.close(0u32.into(), b"done");

        // 3. Sibling `direct_only = false` service: records 0 host send-half pins and still
        //    succeeds even when ForcePinFailGuard is armed on its host connection.
        let cli_relayed = cli_ep
            .endpoint()
            .connect(host_addr, ALPN_STREAM)
            .await
            .unwrap();
        let (relayed_host_conn_id, _) =
            tokio::time::timeout(Duration::from_secs(5), conn_info_rx.recv())
                .await
                .expect("host accepted relayed conn")
                .expect("conn info present");

        let _relayed_guard = direct_pin_test_hooks::ForcePinFailGuard::for_conn(
            relayed_host_conn_id,
            client_peer_id,
        );
        let (mut send_r, mut recv_r) = cli_relayed.open_bi().await.unwrap();
        let ack_r = exchange_stream_bind(
            &mut send_r,
            &mut recv_r,
            &StreamBindPreamble::new("relayed-echo").unwrap(),
        )
        .await
        .expect("direct_only=false service must succeed without pinning");
        assert!(ack_r.is_ok());
        send_r.write_all(b"n7-relayed-ok").await.unwrap();
        send_r.finish().unwrap();
        let echo_r = recv_r.read_to_end(1024).await.unwrap();
        assert_eq!(echo_r, b"n7-relayed-ok");
        assert!(
            direct_pin_test_hooks::pins_for_conn(relayed_host_conn_id, client_peer_id).is_empty(),
            "N7: direct_only=false service must record 0 host send-half pins"
        );

        cli_relayed.close(0u32.into(), b"done");
        host_cancel.cancel();
        let _ = host_accept_task.await;
        echo_task.abort();
        cli_ep.shutdown().await;
        host_ep.shutdown().await;
    }
}
