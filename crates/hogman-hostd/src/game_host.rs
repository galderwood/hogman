//! Direct-Only `ALPN_GAME` UDP & TCP+UDP listener host for `hogman-hostd`.
//!
//! Security & transport contracts (V2 Blueprint Section 4.2.2, `v0.2.15` `RT-1`):
//! - Invoked strictly **post-`incoming.await`** on the per-pen `iroh::Endpoint` once
//!   `conn.alpn() == ALPN_GAME` is confirmed.
//! - Enforces `hogman_net::game::enforce_server_direct_only` (authoritative 5 s
//!   Direct-Path Barrier; fails closed with zero bytes relayed if direct path
//!   cannot be established).
//! - Immediately spawns `hogman_net::game::watch_direct_only` so any direct-path
//!   loss or relay fallback immediately closes the `ALPN_GAME` connection.
//! - Registers pre-ACL per-`(peer, scope)` `CancellationToken` AND connection handle
//!   with [`AclController`], AND enforces per-listener [`AllowedPeers`] (`AllPenMembers`
//!   or default-deny `Explicit(HashSet<Ed25519PublicKey>)`) BEFORE sending bind-ack `[0x00]`.
//! - Tracks active `(fqdn, peer)` sessions with race-free registration and RAII cleanup so
//!   live reload (`reconcile_persistent` / `commit_prepared_shares` / `remove_share` /
//!   ephemeral unregister) immediately disconnects peers removed from `allowed_peers` or
//!   routes whose target/protocol changed.
//! - Unconditionally forbids [`AllowedPeers::AllPenMembers`] on `< 1024` or D-92 sensitive
//!   ports.
//! - Bridges TCP bi-streams and 6-byte framed UDP datagrams (`UdpFragmenter` /
//!   `UdpReassembler`) strictly to locally configured targets validated by `ssrf`.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use dashmap::DashMap;
use hogman_dag::{ALPN_GAME, Ed25519PublicKey};
use hogman_net::UDP_FRAME_MAX_PAYLOAD;
use hogman_net::game::{
    DirectLossReason, GAME_CLOSE_CODE_RELAY_FALLBACK, REASSEMBLER_EXPIRY, UdpFragmenter,
    UdpReassembler, enforce_server_direct_only, watch_direct_only,
};
use hogman_net::stream::validate_stream_service_slug;
use hogman_net::transport::{IrohPeerConnection, PeerConnection};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{Semaphore, watch};
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

use crate::acl::{
    AclController, AclScope, AllowedPeers, HOSTD_CLOSE_CODE_FROZEN,
    HOSTD_CLOSE_CODE_PENDING_DELETE, HOSTD_CLOSE_CODE_REVOKED,
};
use crate::config::{
    GameProtocol, MAX_PERSISTENT_STREAMS_PER_PEN, MAX_STREAM_ALLOWED_PEERS, is_denied_game_port,
};
use crate::http_proxy::CancellableIrohBiStream;
use crate::ssrf::{DialGuard, UpstreamPolicy, unmap_ip, validate_upstream_ip};
use crate::{HostdError, Result};

pub use hogman_net::preamble::{GAME_BIND_MAGIC, GameBindPreamble, GameBindStatus};

/// Maximum concurrent TCP game streams forwarded per `ALPN_GAME` connection.
pub const DEFAULT_MAX_GAME_TCP_STREAMS: usize = 64;

/// Timeout waiting for the initial `ALPN_GAME` share-binding preamble.
const GAME_BIND_TIMEOUT: Duration = Duration::from_secs(5);

struct CancelOnDrop(CancellationToken);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct AbortHandleOnDrop(tokio::task::AbortHandle);

impl Drop for AbortHandleOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Origin of a registered `ALPN_GAME` listener route.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GameRegistrationSource {
    /// Ephemeral foreground listener (`hogman listen --temp --proto udp|tcp_udp`).
    Ephemeral,
    /// Persistent daemon-managed listener reconciled from `<state_dir>/pens/<gid>/streams.json`.
    Persistent,
}

/// Registration specification for one live `ALPN_GAME` UDP or TCP+UDP listener.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GameListenerSpec {
    pub service: String,
    pub fqdn: String,
    pub protocol: GameProtocol,
    pub target: SocketAddr,
    pub allowed_peers: AllowedPeers,
}

impl GameListenerSpec {
    /// Creates a new [`GameListenerSpec`].
    pub fn new(
        service: impl Into<String>,
        fqdn: impl Into<String>,
        protocol: GameProtocol,
        target: SocketAddr,
        allowed_peers: AllowedPeers,
    ) -> Self {
        Self {
            service: service.into(),
            fqdn: fqdn.into(),
            protocol,
            target,
            allowed_peers,
        }
    }
}

/// Summary returned by [`GameHostRegistry::reconcile_persistent`] /
/// [`GameHostServer::reconcile_persistent`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GameReconcileOutcome {
    pub added: usize,
    pub updated: usize,
    pub removed: usize,
    pub unchanged: usize,
    pub total_persistent: usize,
}

/// Read-only snapshot metadata for a registered `ALPN_GAME` listener.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GameListenerInfo {
    pub service: String,
    pub fqdn: String,
    pub protocol: GameProtocol,
    pub target: SocketAddr,
    pub allowed_peers: AllowedPeers,
    pub persistent: bool,
    pub active_sessions: usize,
}

/// Local configuration for one Direct-Only `ALPN_GAME` listener route.
#[derive(Debug, Clone)]
pub struct GameShareRoute {
    pub service: String,
    pub fqdn: String,
    pub scope: AclScope,
    pub protocol: GameProtocol,
    pub target: SocketAddr,
    pub allowed_peers: AllowedPeers,
    pub source: GameRegistrationSource,
    pub upstream_policy: UpstreamPolicy,
    registration_id: u64,
    cancel: CancellationToken,
}

impl GameShareRoute {
    fn matches_persistent(&self, other: &GameShareRoute) -> bool {
        self.service == other.service
            && self.fqdn == other.fqdn
            && self.scope == other.scope
            && self.protocol == other.protocol
            && self.target == other.target
            && self.allowed_peers == other.allowed_peers
            && self.upstream_policy == other.upstream_policy
    }

    fn backend_unchanged(&self, other: &GameShareRoute) -> bool {
        self.protocol == other.protocol
            && self.target == other.target
            && self.upstream_policy == other.upstream_policy
            && self.scope == other.scope
    }
}

/// Pre-validated Direct-Only `ALPN_GAME` routing table ready to be swapped atomically
/// into [`GameHostRegistry`] / [`GameHostServer`] via `commit_prepared_shares`.
#[derive(Debug)]
pub struct PreparedGameShareTable {
    shares: HashMap<String, Arc<GameShareRoute>>,
}

/// RAII guard representing one live ephemeral `ALPN_GAME` listener.
///
/// Dropping this guard automatically unregisters the exact listener instance (by monotonic
/// registration ID), cancels all active sessions on it, and notifies subscribers so
/// `HostdServer` immediately recomputes endpoint ALPNs.
pub struct GameListenerRegistration {
    registry: Arc<GameHostRegistry>,
    fqdn: String,
    service: String,
    registration_id: u64,
    cancel: CancellationToken,
    released: AtomicBool,
}

impl fmt::Debug for GameListenerRegistration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GameListenerRegistration")
            .field("service", &self.service)
            .field("fqdn", &self.fqdn)
            .field("registration_id", &self.registration_id)
            .field("released", &self.released.load(Ordering::Acquire))
            .finish()
    }
}

impl GameListenerRegistration {
    /// Returns the registered service slug.
    pub fn service(&self) -> &str {
        &self.service
    }

    /// Returns the normalized bind FQDN (`<service>--<pen>.<apex>`).
    pub fn fqdn(&self) -> &str {
        &self.fqdn
    }

    /// Returns a [`CancellationToken`] cancelled when this listener is unregistered or when the
    /// host cancels all active listeners (e.g. host demotion/revocation).
    pub fn cancel_token(&self) -> CancellationToken {
        self.cancel.clone()
    }

    /// Explicitly unregisters this ephemeral listener and cancels all active sessions on it.
    pub fn unregister(&self) -> bool {
        if self.released.swap(true, Ordering::AcqRel) {
            return false;
        }
        self.cancel.cancel();
        self.registry
            .unregister_ephemeral_by_id(&self.fqdn, self.registration_id)
    }
}

impl Drop for GameListenerRegistration {
    fn drop(&mut self) {
        let _ = self.unregister();
    }
}

type ActiveGameSessionsMap = DashMap<(String, Ed25519PublicKey), Vec<(u64, CancellationToken)>>;

/// RAII guard removing one active `(fqdn, peer)` session token from
/// [`GameHostRegistry::active_sessions`] when the session exits.
struct ActiveGameSessionGuard {
    active_sessions: Arc<ActiveGameSessionsMap>,
    key: (String, Ed25519PublicKey),
    session_id: u64,
    cancel: CancellationToken,
}

impl ActiveGameSessionGuard {
    fn token(&self) -> CancellationToken {
        self.cancel.clone()
    }
}

impl Drop for ActiveGameSessionGuard {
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

/// Validates one [`GameListenerSpec`] fail-closed against slug/FQDN grammar, allowlist rules
/// (unconditionally forbidding `AllowedPeers::AllPenMembers` on `< 1024`/D-92 sensitive ports),
/// [`UpstreamPolicy`], and [`DialGuard`].
pub fn validate_game_listener_spec(
    spec: &GameListenerSpec,
    upstream_policy: UpstreamPolicy,
    dial_guard: &DialGuard,
    source: GameRegistrationSource,
    registration_id: u64,
) -> Result<(String, Arc<GameShareRoute>)> {
    let service = validate_stream_service_slug(&spec.service)
        .map_err(|err| HostdError::Config(format!("invalid UDP/game listener slug: {err}")))?;
    let fqdn = spec.fqdn.trim().to_ascii_lowercase();
    if fqdn.is_empty() || fqdn.len() > 253 {
        return Err(HostdError::Config(format!(
            "listener '{service}': invalid bind FQDN {:?}",
            spec.fqdn
        )));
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

    let port = spec.target.port();
    if port == 0 {
        return Err(HostdError::Config(format!(
            "listener '{service}': target port must be in 1..=65535, got 0"
        )));
    }
    if spec.allowed_peers.is_all() && is_denied_game_port(port) {
        return Err(HostdError::Config(format!(
            "listener '{service}': allow = \"all\" is forbidden on sensitive port {port}; list explicit @handle/device peers in allow"
        )));
    }

    let canonical_ip = validate_upstream_ip(spec.target.ip(), &upstream_policy)?;
    if unmap_ip(canonical_ip).is_loopback() && dial_guard.is_forbidden_loopback_port(port) {
        return Err(HostdError::Ssrf(format!(
            "listener '{service}': loopback port {port} is a forbidden local daemon/proxy port"
        )));
    }

    let route = Arc::new(GameShareRoute {
        service,
        fqdn: fqdn.clone(),
        scope: AclScope::RootPen,
        protocol: spec.protocol,
        target: SocketAddr::new(canonical_ip, port),
        allowed_peers: spec.allowed_peers.clone(),
        source,
        upstream_policy,
        registration_id,
        cancel: CancellationToken::new(),
    });
    Ok((fqdn, route))
}

/// Thread-safe registry of live Direct-Only `ALPN_GAME` (UDP / TCP+UDP) listeners and
/// their active `(fqdn, peer)` session cancellation tokens.
///
/// Can be created ahead of [`crate::HostdServer::start_embedded`] and shared with the unified
/// `hogman daemon` (mirroring [`crate::stream_host::StreamHostRegistry`]) so UDP-only hosts
/// start `HostdServer` on demand and immediately reconcile persistent/ephemeral listeners.
pub struct GameHostRegistry {
    shares: ArcSwap<HashMap<String, Arc<GameShareRoute>>>,
    routes_write_lock: Mutex<()>,
    active_sessions: Arc<ActiveGameSessionsMap>,
    next_reg_id: AtomicU64,
    next_session_id: AtomicU64,
    change_tx: watch::Sender<u64>,
}

impl fmt::Debug for GameHostRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GameHostRegistry")
            .field("len", &self.len())
            .field("active_session_keys", &self.active_sessions.len())
            .finish()
    }
}

impl Default for GameHostRegistry {
    fn default() -> Self {
        let (change_tx, _) = watch::channel(0u64);
        Self {
            shares: ArcSwap::from_pointee(HashMap::new()),
            routes_write_lock: Mutex::new(()),
            active_sessions: Arc::new(DashMap::new()),
            next_reg_id: AtomicU64::new(1),
            next_session_id: AtomicU64::new(1),
            change_tx,
        }
    }
}

impl GameHostRegistry {
    /// Creates an empty [`GameHostRegistry`].
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    fn notify_changed(&self) {
        self.change_tx.send_modify(|rev| *rev = rev.wrapping_add(1));
    }

    /// Subscribes to monotonic change notifications emitted on every register/unregister/reconcile.
    pub fn subscribe_changes(&self) -> watch::Receiver<u64> {
        self.change_tx.subscribe()
    }

    /// Registers an active `(fqdn, peer)` session token BEFORE re-checking the live route table
    /// (race-free cancellation pattern matching [`AclController`]).
    fn register_active_session(
        &self,
        fqdn: String,
        peer: Ed25519PublicKey,
    ) -> ActiveGameSessionGuard {
        let session_id = self.next_session_id.fetch_add(1, Ordering::Relaxed);
        let cancel = CancellationToken::new();
        self.active_sessions
            .entry((fqdn.clone(), peer))
            .or_default()
            .push((session_id, cancel.clone()));
        ActiveGameSessionGuard {
            active_sessions: Arc::clone(&self.active_sessions),
            key: (fqdn, peer),
            session_id,
            cancel,
        }
    }

    /// Cancels every active `(fqdn, peer)` session whose route was removed, whose backend
    /// `(protocol, target, upstream_policy, scope)` changed, or whose `peer` is no longer
    /// permitted by the new route's `allowed_peers`.
    fn cancel_invalidated_sessions(
        &self,
        prev_routes: &HashMap<String, Arc<GameShareRoute>>,
        next_routes: &HashMap<String, Arc<GameShareRoute>>,
    ) {
        let mut to_cancel: Vec<CancellationToken> = Vec::new();
        for entry in self.active_sessions.iter() {
            let (fqdn, peer) = entry.key();
            let keep = match (prev_routes.get(fqdn), next_routes.get(fqdn)) {
                (Some(prev_route), Some(next_route)) => {
                    prev_route.backend_unchanged(next_route)
                        && next_route.allowed_peers.permits(peer)
                }
                (None, Some(next_route)) => next_route.allowed_peers.permits(peer),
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

    /// Registers a live ephemeral `ALPN_GAME` listener, returning an RAII
    /// [`GameListenerRegistration`] guard that unregisters it and cancels active sessions on drop.
    ///
    /// Fails closed on any collision (by `fqdn` OR `service`) with an existing persistent or
    /// ephemeral listener.
    pub fn register_ephemeral(
        self: &Arc<Self>,
        spec: GameListenerSpec,
        upstream_policy: UpstreamPolicy,
        dial_guard: &DialGuard,
    ) -> Result<GameListenerRegistration> {
        let registration_id = self.next_reg_id.fetch_add(1, Ordering::Relaxed);
        let (fqdn, route) = validate_game_listener_spec(
            &spec,
            upstream_policy,
            dial_guard,
            GameRegistrationSource::Ephemeral,
            registration_id,
        )?;
        let service = route.service.clone();
        let reg_cancel = route.cancel.clone();

        {
            let _guard = self
                .routes_write_lock
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let prev = self.shares.load_full();
            if let Some(existing) = prev.get(&fqdn) {
                let kind = match existing.source {
                    GameRegistrationSource::Persistent => "persistent",
                    GameRegistrationSource::Ephemeral => "ephemeral",
                };
                return Err(HostdError::Config(format!(
                    "UDP/game listener {:?} ({fqdn}) is already registered as a {kind} listener",
                    service
                )));
            }
            if let Some(existing) = prev.values().find(|r| r.service == service) {
                let kind = match existing.source {
                    GameRegistrationSource::Persistent => "persistent",
                    GameRegistrationSource::Ephemeral => "ephemeral",
                };
                return Err(HostdError::Config(format!(
                    "UDP/game listener {:?} is already registered as a {kind} listener",
                    service
                )));
            }
            let mut next = (*prev).clone();
            next.insert(fqdn.clone(), route);
            self.shares.store(Arc::new(next));
        }

        self.notify_changed();

        Ok(GameListenerRegistration {
            registry: Arc::clone(self),
            fqdn,
            service,
            registration_id,
            cancel: reg_cancel,
            released: AtomicBool::new(false),
        })
    }

    fn unregister_ephemeral_by_id(&self, fqdn: &str, registration_id: u64) -> bool {
        let (prev, next_opt) = {
            let _guard = self
                .routes_write_lock
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let prev = self.shares.load_full();
            let matches = prev.get(fqdn).is_some_and(|r| {
                r.source == GameRegistrationSource::Ephemeral
                    && r.registration_id == registration_id
            });
            if !matches {
                return false;
            }
            let mut next = (*prev).clone();
            next.remove(fqdn);
            let next_arc = Arc::new(next);
            self.shares.store(Arc::clone(&next_arc));
            (prev, Some(next_arc))
        };
        if let Some(next_arc) = next_opt {
            self.cancel_invalidated_sessions(&prev, &next_arc);
            self.notify_changed();
            true
        } else {
            false
        }
    }

    /// Atomically reconciles all [`GameRegistrationSource::Persistent`] listeners in this
    /// registry against `desired`:
    /// - Validates every spec up front (checking `MAX_PERSISTENT_STREAMS_PER_PEN`, unique
    ///   `fqdn` and `service`, `AllowedPeers::AllPenMembers` sensitive-port ban, `UpstreamPolicy`,
    ///   and `DialGuard`) BEFORE mutating any live route.
    /// - Fails closed if any desired persistent listener collides (by `fqdn` or `service`)
    ///   with an active [`GameRegistrationSource::Ephemeral`] listener.
    /// - Preserves unchanged persistent routes without interrupting active sessions.
    /// - Immediately cancels every active `(fqdn, peer)` session whose route was removed,
    ///   whose backend changed, or whose `peer` was removed from `allowed_peers`.
    pub fn reconcile_persistent(
        &self,
        desired: Vec<GameListenerSpec>,
        upstream_policy: UpstreamPolicy,
        dial_guard: &DialGuard,
    ) -> Result<GameReconcileOutcome> {
        if desired.len() > MAX_PERSISTENT_STREAMS_PER_PEN {
            return Err(HostdError::Config(format!(
                "persistent UDP/game listener count {} exceeds maximum ({MAX_PERSISTENT_STREAMS_PER_PEN}) per pen",
                desired.len()
            )));
        }

        let mut validated = Vec::with_capacity(desired.len());
        let mut seen_fqdns = HashSet::with_capacity(desired.len());
        let mut seen_services = HashSet::with_capacity(desired.len());
        for spec in desired {
            let reg_id = self.next_reg_id.fetch_add(1, Ordering::Relaxed);
            let (fqdn, route) = validate_game_listener_spec(
                &spec,
                upstream_policy,
                dial_guard,
                GameRegistrationSource::Persistent,
                reg_id,
            )?;
            if !seen_fqdns.insert(fqdn.clone()) {
                return Err(HostdError::Config(format!(
                    "duplicate persistent UDP/game listener FQDN {fqdn:?}"
                )));
            }
            if !seen_services.insert(route.service.clone()) {
                return Err(HostdError::Config(format!(
                    "duplicate persistent UDP/game listener service {:?}",
                    route.service
                )));
            }
            validated.push((fqdn, route));
        }

        let mut outcome = GameReconcileOutcome {
            total_persistent: validated.len(),
            ..Default::default()
        };

        let (prev, next_arc) = {
            let _guard = self
                .routes_write_lock
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let prev = self.shares.load_full();

            // Check ephemeral collisions BEFORE mutating any route (fail-closed atomic reconcile).
            for (fqdn, route) in &validated {
                if let Some(existing) = prev.get(fqdn)
                    && existing.source == GameRegistrationSource::Ephemeral
                {
                    return Err(HostdError::Config(format!(
                        "persistent UDP/game listener {:?} collides with an active ephemeral listener",
                        route.service
                    )));
                }
                if prev.values().any(|existing| {
                    existing.source == GameRegistrationSource::Ephemeral
                        && existing.service == route.service
                }) {
                    return Err(HostdError::Config(format!(
                        "persistent UDP/game listener {:?} collides with an active ephemeral listener",
                        route.service
                    )));
                }
            }

            let mut next = HashMap::with_capacity(prev.len().max(validated.len()));
            // Preserve all live ephemeral routes untouched.
            for (fqdn, existing) in prev.iter() {
                if existing.source == GameRegistrationSource::Ephemeral {
                    next.insert(fqdn.clone(), Arc::clone(existing));
                }
            }

            let desired_fqdns: HashSet<&str> =
                validated.iter().map(|(fqdn, _)| fqdn.as_str()).collect();
            for (fqdn, existing) in prev.iter() {
                if existing.source == GameRegistrationSource::Persistent
                    && !desired_fqdns.contains(fqdn.as_str())
                {
                    outcome.removed += 1;
                }
            }

            for (fqdn, candidate) in validated {
                if let Some(existing) = prev.get(&fqdn)
                    && existing.source == GameRegistrationSource::Persistent
                {
                    if existing.matches_persistent(&candidate) {
                        next.insert(fqdn, Arc::clone(existing));
                        outcome.unchanged += 1;
                    } else {
                        next.insert(fqdn, candidate);
                        outcome.updated += 1;
                    }
                } else {
                    next.insert(fqdn, candidate);
                    outcome.added += 1;
                }
            }

            let next_arc = Arc::new(next);
            self.shares.store(Arc::clone(&next_arc));
            (prev, next_arc)
        };

        // Immediately cancel every active (fqdn, peer) session whose route was removed/changed
        // or whose peer is no longer permitted!
        self.cancel_invalidated_sessions(&prev, &next_arc);

        if outcome.added > 0 || outcome.updated > 0 || outcome.removed > 0 {
            self.notify_changed();
        }
        Ok(outcome)
    }

    /// Prepares a replacement routing table from `specs` without mutating live routes.
    pub fn prepare_listeners(
        &self,
        specs: &[(GameListenerSpec, UpstreamPolicy)],
        dial_guard: &DialGuard,
    ) -> Result<PreparedGameShareTable> {
        let mut next = HashMap::with_capacity(specs.len());
        for (spec, policy) in specs {
            let reg_id = self.next_reg_id.fetch_add(1, Ordering::Relaxed);
            let (fqdn, route) = validate_game_listener_spec(
                spec,
                *policy,
                dial_guard,
                GameRegistrationSource::Persistent,
                reg_id,
            )?;
            next.insert(fqdn, route);
        }
        Ok(PreparedGameShareTable { shares: next })
    }

    /// Atomically swaps `prepared` into the live routing table and immediately cancels every
    /// active `(fqdn, peer)` session invalidated by the swap.
    pub fn commit_prepared_shares(&self, prepared: PreparedGameShareTable) {
        let (prev, next_arc) = {
            let _guard = self
                .routes_write_lock
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let prev = self.shares.load_full();
            let next_arc = Arc::new(prepared.shares);
            self.shares.store(Arc::clone(&next_arc));
            (prev, next_arc)
        };
        self.cancel_invalidated_sessions(&prev, &next_arc);
        self.notify_changed();
    }

    /// Removes a listener route by FQDN and immediately cancels all active sessions on it.
    pub fn remove_share(&self, fqdn: &str) {
        let key = fqdn.trim().to_ascii_lowercase();
        let (prev, next_opt) = {
            let _guard = self
                .routes_write_lock
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let prev = self.shares.load_full();
            if !prev.contains_key(&key) {
                return;
            }
            let mut next = (*prev).clone();
            next.remove(&key);
            let next_arc = Arc::new(next);
            self.shares.store(Arc::clone(&next_arc));
            (prev, Some(next_arc))
        };
        if let Some(next_arc) = next_opt {
            self.cancel_invalidated_sessions(&prev, &next_arc);
            self.notify_changed();
        }
    }

    /// Cancels and removes every registered `ALPN_GAME` listener and active session.
    pub fn cancel_all(&self) {
        let (prev, next_arc) = {
            let _guard = self
                .routes_write_lock
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let prev = self.shares.load_full();
            let next_arc = Arc::new(HashMap::new());
            self.shares.store(Arc::clone(&next_arc));
            (prev, next_arc)
        };
        for route in prev.values() {
            route.cancel.cancel();
        }
        self.cancel_invalidated_sessions(&prev, &next_arc);
        if !prev.is_empty() {
            self.notify_changed();
        }
    }

    /// Returns `true` if a listener route is currently loaded for `fqdn`.
    pub fn has_share(&self, fqdn: &str) -> bool {
        self.shares
            .load()
            .contains_key(&fqdn.trim().to_ascii_lowercase())
    }

    /// Returns `true` iff `service` is currently registered as an ephemeral listener.
    pub fn has_ephemeral_service(&self, service: &str) -> bool {
        self.shares.load().values().any(|r| {
            r.source == GameRegistrationSource::Ephemeral && r.service == service
        })
    }

    /// Returns the number of registered `ALPN_GAME` listeners.
    pub fn len(&self) -> usize {
        self.shares.load().len()
    }

    /// Returns `true` iff zero `ALPN_GAME` listeners are currently registered.
    pub fn is_empty(&self) -> bool {
        self.shares.load().is_empty()
    }

    /// Returns a deterministic sorted snapshot of all registered `ALPN_GAME` listeners.
    pub fn list_listeners(&self) -> Vec<GameListenerInfo> {
        let routes = self.shares.load();
        let mut counts: HashMap<String, usize> = HashMap::new();
        for entry in self.active_sessions.iter() {
            *counts.entry(entry.key().0.clone()).or_insert(0) += entry.value().len();
        }
        let mut out: Vec<GameListenerInfo> = routes
            .values()
            .map(|r| GameListenerInfo {
                service: r.service.clone(),
                fqdn: r.fqdn.clone(),
                protocol: r.protocol,
                target: r.target,
                allowed_peers: r.allowed_peers.clone(),
                persistent: r.source == GameRegistrationSource::Persistent,
                active_sessions: counts.get(&r.fqdn).copied().unwrap_or(0),
            })
            .collect();
        out.sort_by(|a, b| a.service.cmp(&b.service).then_with(|| a.fqdn.cmp(&b.fqdn)));
        out
    }

    fn get_route(&self, fqdn: &str) -> Option<Arc<GameShareRoute>> {
        self.shares.load().get(fqdn).cloned()
    }
}

/// Direct-Only `ALPN_GAME` host managing locally configured UDP / TCP+UDP listeners.
pub struct GameHostServer {
    acl: Arc<AclController>,
    registry: Arc<GameHostRegistry>,
    upstream_policy: UpstreamPolicy,
    dial_guard: DialGuard,
    max_tcp_streams_per_conn: usize,
}

impl fmt::Debug for GameHostServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GameHostServer")
            .field("registry", &self.registry)
            .field("upstream_policy", &self.upstream_policy)
            .field("dial_guard", &self.dial_guard)
            .finish()
    }
}

impl GameHostServer {
    /// Creates a new [`GameHostServer`] backed by `acl` and `upstream_policy`.
    pub fn new(acl: Arc<AclController>, upstream_policy: UpstreamPolicy) -> Arc<Self> {
        Self::new_with_dial_guard(acl, upstream_policy, DialGuard::default())
    }

    /// Creates a new [`GameHostServer`] wired with a live [`DialGuard`] enforced at
    /// listener registration and immediately before every TCP/UDP bridge dial.
    pub fn new_with_dial_guard(
        acl: Arc<AclController>,
        upstream_policy: UpstreamPolicy,
        dial_guard: DialGuard,
    ) -> Arc<Self> {
        Self::new_with_registry(
            acl,
            GameHostRegistry::new(),
            upstream_policy,
            dial_guard,
        )
    }

    /// Creates a new [`GameHostServer`] sharing a caller-owned [`GameHostRegistry`].
    pub fn new_with_registry(
        acl: Arc<AclController>,
        registry: Arc<GameHostRegistry>,
        upstream_policy: UpstreamPolicy,
        dial_guard: DialGuard,
    ) -> Arc<Self> {
        Arc::new(Self {
            acl,
            registry,
            upstream_policy,
            dial_guard,
            max_tcp_streams_per_conn: DEFAULT_MAX_GAME_TCP_STREAMS,
        })
    }

    /// Returns the shared [`GameHostRegistry`].
    pub fn registry(&self) -> &Arc<GameHostRegistry> {
        &self.registry
    }

    /// Returns the live [`DialGuard`] enforced by this game host.
    pub fn dial_guard(&self) -> &DialGuard {
        &self.dial_guard
    }

    /// Subscribes to live listener add/update/remove change notifications.
    pub fn subscribe_changes(&self) -> watch::Receiver<u64> {
        self.registry.subscribe_changes()
    }

    /// Registers an ephemeral `ALPN_GAME` listener, returning an RAII guard.
    pub fn register_ephemeral(&self, spec: GameListenerSpec) -> Result<GameListenerRegistration> {
        self.registry
            .register_ephemeral(spec, self.upstream_policy, &self.dial_guard)
    }

    /// Atomically reconciles all persistent `ALPN_GAME` listeners and cancels any
    /// active sessions invalidated by route removal, backend change, or `allowed_peers` removal.
    pub fn reconcile_persistent(
        &self,
        specs: Vec<GameListenerSpec>,
    ) -> Result<GameReconcileOutcome> {
        self.registry
            .reconcile_persistent(specs, self.upstream_policy, &self.dial_guard)
    }

    /// Prepares a complete replacement routing table without mutating live routes.
    pub fn prepare_listeners(
        &self,
        specs: &[(GameListenerSpec, UpstreamPolicy)],
    ) -> Result<PreparedGameShareTable> {
        self.registry.prepare_listeners(specs, &self.dial_guard)
    }

    /// Atomically swaps `prepared` into the live routing table and cancels invalidated sessions.
    pub fn commit_prepared_shares(&self, prepared: PreparedGameShareTable) {
        self.registry.commit_prepared_shares(prepared);
    }

    /// Registers or replaces a single persistent `ALPN_GAME` listener route.
    pub fn register_listener(&self, spec: GameListenerSpec) -> Result<()> {
        let reg_id = self.registry.next_reg_id.fetch_add(1, Ordering::Relaxed);
        let (fqdn, route) = validate_game_listener_spec(
            &spec,
            self.upstream_policy,
            &self.dial_guard,
            GameRegistrationSource::Persistent,
            reg_id,
        )?;
        let (prev, next_arc) = {
            let _guard = self
                .registry
                .routes_write_lock
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let prev = self.registry.shares.load_full();
            let mut next = (*prev).clone();
            next.insert(fqdn, route);
            let next_arc = Arc::new(next);
            self.registry.shares.store(Arc::clone(&next_arc));
            (prev, next_arc)
        };
        self.registry.cancel_invalidated_sessions(&prev, &next_arc);
        self.registry.notify_changed();
        Ok(())
    }

    /// Removes a listener route by FQDN and cancels all active sessions on it.
    pub fn remove_share(&self, fqdn: &str) {
        self.registry.remove_share(fqdn);
    }

    /// Cancels and removes all registered `ALPN_GAME` listeners and active sessions.
    pub fn cancel_all(&self) {
        self.registry.cancel_all();
    }

    /// Returns `true` if a listener route is currently loaded for `fqdn`.
    pub fn has_share(&self, fqdn: &str) -> bool {
        self.registry.has_share(fqdn)
    }

    /// Returns the number of registered `ALPN_GAME` listeners.
    pub fn share_count(&self) -> usize {
        self.registry.len()
    }

    /// Returns the number of registered `ALPN_GAME` listeners.
    pub fn len(&self) -> usize {
        self.registry.len()
    }

    /// Returns `true` iff zero `ALPN_GAME` listeners are currently registered.
    pub fn is_empty(&self) -> bool {
        self.registry.is_empty()
    }

    /// Returns a deterministic sorted snapshot of all registered `ALPN_GAME` listeners.
    pub fn list_listeners(&self) -> Vec<GameListenerInfo> {
        self.registry.list_listeners()
    }

    /// Handles an accepted `ALPN_GAME` connection post-`incoming.await`.
    ///
    /// Enforces:
    /// 1. `conn.alpn() == ALPN_GAME`
    /// 2. Pre-ACL Root-Pen connection registration
    /// 3. Authoritative 5 s Direct-Path Barrier (`enforce_server_direct_only`)
    /// 4. Continuous `watch_direct_only` path guard
    /// 5. Explicit `GameBindPreamble` control stream selecting the target listener FQDN
    /// 6. Pre-ACL per-`(peer, route.scope)` cancellation registration
    /// 7. Per-listener `route.allowed_peers.permits(&peer)` enforcement + race-free active
    ///    session registration BEFORE acknowledging bind `[0x00]` (`RT-1`)
    /// 8. TCP + 6-byte framed UDP bridging strictly to `route.target`
    pub async fn handle_connection(self: &Arc<Self>, conn: IrohPeerConnection) -> Result<()> {
        if conn.alpn() != ALPN_GAME {
            conn.close(HOSTD_CLOSE_CODE_REVOKED, b"expected ALPN_GAME");
            return Err(HostdError::Protocol(format!(
                "expected ALPN_GAME, got {:?}",
                String::from_utf8_lossy(conn.alpn())
            )));
        }

        let peer = Ed25519PublicKey(conn.remote_peer_id());

        // Step 1: Register connection BEFORE Root-Pen ACL check!
        let _conn_guard = self
            .acl
            .register_and_authorize_connection(peer, Arc::new(conn.clone()))
            .await?;

        // Step 2: Authoritative 5 s Direct-Path Barrier (zero game bytes relayed!).
        enforce_server_direct_only(conn.inner()).await?;

        // Step 3: Start continuous direct-path monitor (closes conn immediately if direct path drops).
        let direct_guard = watch_direct_only(conn.clone().into_inner());
        let (mut direct_loss_rx, direct_abort) = direct_guard.into_parts();
        let _direct_abort_guard = AbortHandleOnDrop(direct_abort);

        // Step 4: Read explicit target share FQDN from the initial control bi-stream.
        let bind_res = tokio::select! {
            biased;
            _ = &mut direct_loss_rx => {
                return Err(HostdError::Net(hogman_net::NetError::DirectPathRequired));
            }
            res = tokio::time::timeout(GAME_BIND_TIMEOUT, read_game_bind_control(&conn)) => res,
        };

        let (share_fqdn, mut ack_send) = match bind_res {
            Ok(Ok(pair)) => pair,
            Ok(Err(err)) => {
                conn.close(HOSTD_CLOSE_CODE_REVOKED, b"invalid game bind");
                return Err(err);
            }
            Err(_) => {
                conn.close(HOSTD_CLOSE_CODE_REVOKED, b"game bind timeout");
                return Err(HostdError::Protocol("game share bind timed out".to_owned()));
            }
        };

        let Some(route) = self.registry.get_route(&share_fqdn) else {
            let _ = ack_send.write_all(&[0x01]).await;
            let _ = ack_send.finish();
            conn.close(HOSTD_CLOSE_CODE_REVOKED, b"unknown game share");
            return Err(HostdError::Config(format!(
                "unknown game share {share_fqdn:?}"
            )));
        };

        // Step 5: Pre-ACL per-(peer, route.scope) registration BEFORE acknowledging bind!
        let session_guard = match self.acl.register_and_authorize(peer, route.scope).await {
            Ok(g) => g,
            Err(err) => {
                let _ = ack_send.write_all(&[0x02]).await;
                let _ = ack_send.finish();
                conn.close(HOSTD_CLOSE_CODE_REVOKED, b"game scope forbidden");
                return Err(err);
            }
        };

        // Step 5a (`RT-1`): Per-listener `allowed_peers` enforcement + race-free active session
        // registration BEFORE acknowledging bind (`[0x00]`)!
        if !route.allowed_peers.permits(&peer) {
            let _ = ack_send.write_all(&[0x02]).await;
            let _ = ack_send.finish();
            conn.close(HOSTD_CLOSE_CODE_REVOKED, b"peer not allowed for listener");
            return Err(HostdError::Forbidden(format!(
                "peer {} is not in allowed_peers for game/udp listener {:?}",
                peer.to_hex(),
                route.fqdn
            )));
        }
        let route_session_guard = self.registry.register_active_session(route.fqdn.clone(), peer);
        // Re-verify live route AFTER inserting into `active_sessions` so a concurrent
        // `reconcile_persistent` / `remove_share` cannot race past session registration.
        let still_authorized = self
            .registry
            .get_route(&route.fqdn)
            .is_some_and(|live| live.backend_unchanged(&route) && live.allowed_peers.permits(&peer));
        if !still_authorized || route_session_guard.token().is_cancelled() {
            let _ = ack_send.write_all(&[0x02]).await;
            let _ = ack_send.finish();
            conn.close(HOSTD_CLOSE_CODE_REVOKED, b"peer not allowed for listener");
            return Err(HostdError::Forbidden(format!(
                "peer {} authorization revoked during listener bind for {:?}",
                peer.to_hex(),
                route.fqdn
            )));
        }

        // Step 5b: Re-check live DialGuard BEFORE acknowledging bind!
        if unmap_ip(route.target.ip()).is_loopback()
            && self
                .dial_guard
                .is_forbidden_loopback_port(route.target.port())
        {
            let _ = ack_send.write_all(&[0x02]).await;
            let _ = ack_send.finish();
            conn.close(HOSTD_CLOSE_CODE_REVOKED, b"upstream blocked by SSRF policy");
            return Err(HostdError::Ssrf(format!(
                "game target loopback port {} is a forbidden local daemon/proxy port",
                route.target.port()
            )));
        }

        // Acknowledge bind OK (`0x00`).
        ack_send.write_all(&[0x00]).await?;
        let _ = ack_send.finish();

        debug!(
            peer = %hex::encode(peer.as_bytes()),
            share = %route.fqdn,
            protocol = ?route.protocol,
            target = %route.target,
            "ALPN_GAME direct-only session authorized"
        );

        self.run_game_bridge(
            conn,
            route,
            session_guard.token(),
            route_session_guard.token(),
            direct_loss_rx,
        )
        .await
    }

    /// Direct single-share entrypoint enforcing the exact same post-`incoming.await`
    /// Direct-Path Barrier, `watch_direct_only`, Pre-ACL scope guard, and per-listener
    /// `allowed_peers` enforcement without requiring a separate bind control stream.
    pub async fn serve_connection_for_share(
        self: &Arc<Self>,
        conn: IrohPeerConnection,
        share_fqdn: &str,
    ) -> Result<()> {
        if conn.alpn() != ALPN_GAME {
            conn.close(HOSTD_CLOSE_CODE_REVOKED, b"expected ALPN_GAME");
            return Err(HostdError::Protocol(format!(
                "expected ALPN_GAME, got {:?}",
                String::from_utf8_lossy(conn.alpn())
            )));
        }

        let peer = Ed25519PublicKey(conn.remote_peer_id());
        let _conn_guard = self
            .acl
            .register_and_authorize_connection(peer, Arc::new(conn.clone()))
            .await?;

        let key = share_fqdn.trim().to_ascii_lowercase();
        let Some(route) = self.registry.get_route(&key) else {
            conn.close(HOSTD_CLOSE_CODE_REVOKED, b"unknown game share");
            return Err(HostdError::Config(format!("unknown game share {key:?}")));
        };

        // Pre-ACL registration for route.scope!
        let session_guard = self.acl.register_and_authorize(peer, route.scope).await?;

        // Per-listener `allowed_peers` enforcement + race-free active session registration (`RT-1`).
        if !route.allowed_peers.permits(&peer) {
            conn.close(HOSTD_CLOSE_CODE_REVOKED, b"peer not allowed for listener");
            return Err(HostdError::Forbidden(format!(
                "peer {} is not in allowed_peers for game/udp listener {:?}",
                peer.to_hex(),
                route.fqdn
            )));
        }
        let route_session_guard = self.registry.register_active_session(route.fqdn.clone(), peer);
        let still_authorized = self
            .registry
            .get_route(&route.fqdn)
            .is_some_and(|live| live.backend_unchanged(&route) && live.allowed_peers.permits(&peer));
        if !still_authorized || route_session_guard.token().is_cancelled() {
            conn.close(HOSTD_CLOSE_CODE_REVOKED, b"peer not allowed for listener");
            return Err(HostdError::Forbidden(format!(
                "peer {} authorization revoked for game/udp listener {:?}",
                peer.to_hex(),
                route.fqdn
            )));
        }

        // Authoritative 5 s Direct-Path Barrier post-incoming.await!
        enforce_server_direct_only(conn.inner()).await?;

        // Start continuous direct-path watcher!
        let direct_guard = watch_direct_only(conn.clone().into_inner());
        let (direct_loss_rx, direct_abort) = direct_guard.into_parts();
        let _direct_abort_guard = AbortHandleOnDrop(direct_abort);

        self.run_game_bridge(
            conn,
            route,
            session_guard.token(),
            route_session_guard.token(),
            direct_loss_rx,
        )
        .await
    }

    async fn run_game_bridge(
        &self,
        conn: IrohPeerConnection,
        route: Arc<GameShareRoute>,
        session_cancel: CancellationToken,
        route_session_cancel: CancellationToken,
        mut direct_loss_rx: tokio::sync::oneshot::Receiver<DirectLossReason>,
    ) -> Result<()> {
        // Re-verify target IP against route SSRF policy AND live DialGuard before
        // starting any bridge tasks.
        let validated_ip = validate_upstream_ip(route.target.ip(), &route.upstream_policy)?;
        let target_addr = SocketAddr::new(validated_ip, route.target.port());
        if unmap_ip(target_addr.ip()).is_loopback()
            && self
                .dial_guard
                .is_forbidden_loopback_port(target_addr.port())
        {
            warn!(
                target = %target_addr,
                "refusing ALPN_GAME bridge to forbidden local daemon/proxy loopback port"
            );
            conn.close(HOSTD_CLOSE_CODE_REVOKED, b"upstream blocked by SSRF policy");
            return Err(HostdError::Ssrf(format!(
                "game target loopback port {} is a forbidden local daemon/proxy port",
                target_addr.port()
            )));
        }

        let bridge_cancel = session_cancel.child_token();
        let _bridge_cancel_guard = CancelOnDrop(bridge_cancel.clone());

        let _tcp_handle = if route.protocol.allows_tcp() {
            let conn_tcp = conn.clone();
            let cancel_tcp = bridge_cancel.clone();
            let max_streams = self.max_tcp_streams_per_conn;
            let dial_guard_tcp = self.dial_guard.clone();
            Some(AbortOnDrop(tokio::spawn(async move {
                bridge_tcp_streams(
                    conn_tcp,
                    target_addr,
                    max_streams,
                    dial_guard_tcp,
                    cancel_tcp,
                )
                .await;
            })))
        } else {
            None
        };

        let _udp_handle = if route.protocol.allows_udp() {
            let conn_udp = conn.clone();
            let cancel_udp = bridge_cancel.clone();
            let dial_guard_udp = self.dial_guard.clone();
            Some(AbortOnDrop(tokio::spawn(async move {
                if let Err(err) =
                    bridge_udp_datagrams(conn_udp, target_addr, dial_guard_udp, cancel_udp).await
                {
                    debug!(%err, target = %target_addr, "ALPN_GAME UDP bridge stopped");
                }
            })))
        } else {
            None
        };

        tokio::select! {
            biased;
            _ = route_session_cancel.cancelled() => {
                bridge_cancel.cancel();
                conn.close(HOSTD_CLOSE_CODE_REVOKED, b"listener updated or peer removed");
                Ok(())
            }
            _ = session_cancel.cancelled() => {
                bridge_cancel.cancel();
                let (close_code, reason): (u32, &[u8]) = if self.acl.is_stopped() {
                    (HOSTD_CLOSE_CODE_REVOKED, b"host stopped")
                } else if self.acl.is_unverified_fail_closed() {
                    (HOSTD_CLOSE_CODE_REVOKED, b"unverified authority state")
                } else if self.acl.is_self_revoked() {
                    (HOSTD_CLOSE_CODE_REVOKED, b"game session revoked")
                } else if self.acl.is_frozen().await {
                    (HOSTD_CLOSE_CODE_FROZEN, b"pen frozen due to equivocation")
                } else if self.acl.is_pending_delete().await {
                    (HOSTD_CLOSE_CODE_PENDING_DELETE, b"pen pending deletion")
                } else {
                    (HOSTD_CLOSE_CODE_REVOKED, b"game session revoked")
                };
                conn.close(close_code, reason);
                Ok(())
            }
            loss = &mut direct_loss_rx => {
                bridge_cancel.cancel();
                match loss {
                    Ok(DirectLossReason::ConnectionClosed) | Err(_) => Ok(()),
                    Ok(DirectLossReason::DirectPathClosed | DirectLossReason::SelectedRelay) => {
                        conn.close(GAME_CLOSE_CODE_RELAY_FALLBACK, b"direct path lost");
                        Err(HostdError::Net(hogman_net::NetError::DirectPathRequired))
                    }
                }
            }
        }
    }
}

async fn read_game_bind_control(
    conn: &IrohPeerConnection,
) -> Result<(String, hogman_net::transport::NetSendStream)> {
    let (send, mut recv) = conn.accept_bi().await?;
    let preamble = GameBindPreamble::read_from(&mut recv).await?;
    Ok((preamble.share_fqdn, send))
}

/// Client helper that opens the initial `ALPN_GAME` bind control bi-stream and awaits
/// the host's 1-byte authorization status (`0x00` = authorized), bounded by
/// [`hogman_net::preamble::DEFAULT_PREAMBLE_READ_TIMEOUT`].
pub async fn send_game_bind_control(conn: &IrohPeerConnection, share_fqdn: &str) -> Result<()> {
    let preamble = GameBindPreamble::new(share_fqdn);
    tokio::time::timeout(hogman_net::preamble::DEFAULT_PREAMBLE_READ_TIMEOUT, async {
        let (mut send, mut recv) = conn.open_bi().await?;
        preamble.write_to(&mut send).await?;
        send.finish()?;

        let mut status = [0u8; 1];
        recv.read_exact(&mut status).await?;
        match GameBindStatus::from_byte(status[0]) {
            Some(GameBindStatus::Authorized) => Ok(()),
            Some(GameBindStatus::UnknownShare) => Err(HostdError::Config(format!(
                "remote host does not serve game share {share_fqdn:?}"
            ))),
            Some(GameBindStatus::Forbidden) => Err(HostdError::Forbidden(format!(
                "access denied to game share {share_fqdn:?}"
            ))),
            None => Err(HostdError::Protocol(format!(
                "unexpected game bind response code {}",
                status[0]
            ))),
        }
    })
    .await
    .map_err(|_| HostdError::Protocol("game share bind control timed out".to_owned()))?
}

async fn bridge_tcp_streams(
    conn: IrohPeerConnection,
    target_addr: SocketAddr,
    max_streams: usize,
    dial_guard: DialGuard,
    cancel: CancellationToken,
) {
    let sem = Arc::new(Semaphore::new(max_streams.max(1)));
    loop {
        let accepted = tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            res = conn.accept_bi() => res,
        };
        let (send, recv) = match accepted {
            Ok(pair) => pair,
            Err(err) => {
                debug!(%err, "ALPN_GAME TCP accept_bi loop ended");
                break;
            }
        };

        let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
            let mut s = send;
            let mut r = recv;
            let _ = s.reset(HOSTD_CLOSE_CODE_REVOKED);
            let _ = r.stop(HOSTD_CLOSE_CODE_REVOKED);
            continue;
        };

        let stream_cancel = cancel.child_token();
        let stream_dial_guard = dial_guard.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let mut quic_stream = CancellableIrohBiStream::new(
                send,
                recv,
                stream_cancel.clone(),
                HOSTD_CLOSE_CODE_REVOKED,
            );
            if unmap_ip(target_addr.ip()).is_loopback()
                && stream_dial_guard.is_forbidden_loopback_port(target_addr.port())
            {
                warn!(
                    target = %target_addr,
                    "refusing ALPN_GAME TCP stream to forbidden local daemon/proxy loopback port"
                );
                stream_cancel.cancel();
                return;
            }
            let dial = tokio::select! {
                biased;
                _ = stream_cancel.cancelled() => return,
                res = tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(target_addr)) => res,
            };
            let mut tcp = match dial {
                Ok(Ok(s)) => {
                    let _ = s.set_nodelay(true);
                    s
                }
                _ => {
                    stream_cancel.cancel();
                    return;
                }
            };

            tokio::select! {
                biased;
                _ = stream_cancel.cancelled() => {}
                _ = tokio::io::copy_bidirectional_with_sizes(&mut quic_stream, &mut tcp, 64 * 1024, 64 * 1024) => {}
            }
        });
    }
}

async fn bridge_udp_datagrams(
    conn: IrohPeerConnection,
    target_addr: SocketAddr,
    dial_guard: DialGuard,
    cancel: CancellationToken,
) -> Result<()> {
    if unmap_ip(target_addr.ip()).is_loopback()
        && dial_guard.is_forbidden_loopback_port(target_addr.port())
    {
        warn!(
            target = %target_addr,
            "refusing ALPN_GAME UDP bridge to forbidden local daemon/proxy loopback port"
        );
        return Err(HostdError::Ssrf(format!(
            "game UDP target loopback port {} is a forbidden local daemon/proxy port",
            target_addr.port()
        )));
    }
    let bind_addr = match target_addr.ip() {
        IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    };
    let udp = UdpSocket::bind(bind_addr).await?;
    udp.connect(target_addr).await?;

    let mut reassembler = UdpReassembler::new();
    let mut fragmenter = UdpFragmenter::new();
    let mut local_buf = vec![0u8; UDP_FRAME_MAX_PAYLOAD + 64];
    let mut reap_interval = tokio::time::interval(REASSEMBLER_EXPIRY);
    reap_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                return Ok(());
            }
            _ = reap_interval.tick() => {
                reassembler.reap_expired(Instant::now());
            }
            dgram_res = conn.read_datagram() => {
                let frame = match dgram_res {
                    Ok(b) => b,
                    Err(err) => {
                        debug!(%err, "ALPN_GAME read_datagram ended");
                        return Ok(());
                    }
                };
                match reassembler.push_now(frame) {
                    Ok(Some(payload)) => {
                        if unmap_ip(target_addr.ip()).is_loopback()
                            && dial_guard.is_forbidden_loopback_port(target_addr.port())
                        {
                            warn!(
                                target = %target_addr,
                                "stopping ALPN_GAME UDP bridge: target port entered forbidden local daemon/proxy set"
                            );
                            return Err(HostdError::Ssrf(format!(
                                "game UDP target loopback port {} is a forbidden local daemon/proxy port",
                                target_addr.port()
                            )));
                        }
                        if let Err(err) = udp.send(&payload).await {
                            debug!(%err, target = %target_addr, "local game UDP send failed");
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
                        debug!(%err, "local game UDP recv error");
                        continue;
                    }
                };
                if n > UDP_FRAME_MAX_PAYLOAD {
                    warn!(bytes = n, max = UDP_FRAME_MAX_PAYLOAD, "dropping oversized local game UDP datagram");
                    continue;
                }
                let Some(mds) = conn.max_datagram_size() else {
                    warn!("ALPN_GAME connection reports no QUIC datagram support");
                    continue;
                };
                match fragmenter.fragment(&local_buf[..n], mds) {
                    Ok(frames) => {
                        for frame in frames {
                            if let Err(err) = conn.send_datagram(frame) {
                                debug!(%err, "ALPN_GAME send_datagram failed");
                                break;
                            }
                        }
                    }
                    Err(err) => {
                        warn!(%err, mds, bytes = n, "failed to fragment local game UDP datagram");
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hogman_dag::{
        AuthorityState, DirectorySnapshot, Ed25519SecretKey, EntryHash, GeneratedRecoveryBundle,
        GenesisOp, Gmk, HybridKemKeyPair, LogOp, PROTOCOL_VERSION, SigAlg, UnsignedLogEntry,
        WrapAlg, compute_key_commit, encrypt_directory, sign_device_pop, wrap_gmk,
    };

    fn test_acl() -> Arc<AclController> {
        let owner_sk = Ed25519SecretKey::generate().unwrap();
        let (group_id, rec) = GeneratedRecoveryBundle::generate_for_genesis(
            &owner_sk.public_key(),
            WrapAlg::X25519MlKem768,
        )
        .unwrap();
        let host_sk = Ed25519SecretKey::generate().unwrap();
        let host_pk = host_sk.public_key();
        let host_kem = HybridKemKeyPair::generate_with_alg(WrapAlg::X25519MlKem768).unwrap();
        let host_ek = host_kem.public_key().unwrap();
        let host_pop = sign_device_pop(&host_sk, &group_id, &host_ek).unwrap();
        let gmk = Gmk::generate().unwrap();
        let genesis = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id,
            seq: 1,
            prev_hash: EntryHash::ZERO,
            owner_epoch: 1,
            recovery_epoch: 1,
            author: owner_sk.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::Genesis(Box::new(GenesisOp {
                pk_owner: owner_sk.public_key(),
                owner_key_alg: SigAlg::Ed25519,
                pk_recovery: rec.pk_recovery,
                recovery_key_alg: SigAlg::Ed25519,
                ek_recovery: rec.ek_recovery.clone(),
                enc_dk_recovery: rec.enc_dk_recovery.clone(),
                initial_device_pubkey: host_pk,
                initial_device_key_alg: SigAlg::Ed25519,
                initial_device_ek: host_ek.clone(),
                initial_device_pop: host_pop,
                initial_device_is_host: true,
                initial_device_wrap: wrap_gmk(&gmk, &host_ek, &group_id, 1, 1, &host_pk).unwrap(),
                recovery_wrap: wrap_gmk(&gmk, &rec.ek_recovery, &group_id, 1, 1, &rec.pk_recovery)
                    .unwrap(),
                key_commit: compute_key_commit(&group_id, 1, 1, &gmk),
                directory: encrypt_directory(
                    &gmk,
                    &group_id,
                    1,
                    1,
                    1,
                    &owner_sk.public_key(),
                    &DirectorySnapshot::default(),
                )
                .unwrap(),
                min_sig_alg: SigAlg::Ed25519,
                min_wrap_alg: WrapAlg::X25519MlKem768,
                freshness_attestation: hogman_dag::sign_genesis_freshness_attestation(
                    &rec.sk_recovery,
                    group_id,
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap()
                        .as_secs() as i64
                        - 60,
                )
                .unwrap(),
                owner_ek_hash: None,
            })),
        }
        .sign(&owner_sk)
        .unwrap();
        let state = AuthorityState::from_genesis(genesis).unwrap();
        AclController::new(state, host_pk, Some(host_sk)).unwrap()
    }

    fn game_listener_all(addr: SocketAddr) -> GameListenerSpec {
        GameListenerSpec::new(
            "mcsrv",
            "mcsrv--mypen.pens.example",
            GameProtocol::TcpUdp,
            addr,
            AllowedPeers::AllPenMembers,
        )
    }

    #[test]
    fn register_share_enforces_d92_game_ports_and_loopback_policy_directly() {
        let acl = test_acl();
        let server = GameHostServer::new(Arc::clone(&acl), UpstreamPolicy::default());
        let peer_a = Ed25519SecretKey::generate().unwrap().public_key();

        // Privileged ports (< 1024) MUST fail closed with AllowedPeers::AllPenMembers.
        for port in [0u16, 22, 80, 443, 1023] {
            let spec = game_listener_all(SocketAddr::from(([127, 0, 0, 1], port)));
            assert!(
                server.register_listener(spec).is_err(),
                "privileged port {port} with allow=all must be rejected by GameHostServer"
            );
        }

        // D-92 denylisted administrative/database ports MUST fail closed with AllowedPeers::AllPenMembers.
        for port in [2375u16, 2376, 3306, 5432, 6379, 6443, 27017] {
            let spec = game_listener_all(SocketAddr::from(([127, 0, 0, 1], port)));
            let err = server
                .register_listener(spec)
                .expect_err("D-92 port with allow=all must fail");
            assert!(
                err.to_string().contains("allow = \"all\" is forbidden"),
                "expected actionable allow=all error, got: {err}"
            );
        }

        // Port 0 ALWAYS fails even with explicit peers.
        assert!(
            server
                .register_listener(GameListenerSpec::new(
                    "zero",
                    "zero--mypen.pens.example",
                    GameProtocol::Udp,
                    SocketAddr::from(([127, 0, 0, 1], 0)),
                    AllowedPeers::Explicit(HashSet::from([peer_a])),
                ))
                .is_err()
        );

        // Explicit peers on a sensitive port succeed (elevation enforced by hogman apply E1).
        server
            .register_listener(GameListenerSpec::new(
                "dns-priv",
                "dns-priv--mypen.pens.example",
                GameProtocol::Udp,
                SocketAddr::from(([127, 0, 0, 1], 53)),
                AllowedPeers::Explicit(HashSet::from([peer_a])),
            ))
            .expect("explicit peers on sensitive port allowed at hostd layer");
        server.remove_share("dns-priv--mypen.pens.example");

        // LAN target rejected when allow_lan_upstreams = false (default).
        let lan_spec = game_listener_all(SocketAddr::from(([192, 168, 1, 42], 25565)));
        assert!(
            server.register_listener(lan_spec.clone()).is_err(),
            "LAN game target must be rejected when allow_lan_upstreams = false"
        );
        assert_eq!(server.share_count(), 0);

        // Legitimate loopback unprivileged game port succeeds.
        let ok_spec = game_listener_all(SocketAddr::from(([127, 0, 0, 1], 25565)));
        server
            .register_listener(ok_spec)
            .expect("valid loopback game port must register cleanly");
        assert_eq!(server.share_count(), 1);

        // LAN target succeeds when allow_lan_upstreams = true (still rejecting D-92 with allow=all!).
        let lan_server = GameHostServer::new(
            acl,
            UpstreamPolicy {
                allow_lan_upstreams: true,
                allow_public_upstreams: false,
            },
        );
        assert!(lan_server.register_listener(lan_spec).is_ok());
        assert!(
            lan_server
                .register_listener(game_listener_all(SocketAddr::from(([192, 168, 1, 42], 5432))))
                .is_err(),
            "D-92 port with allow=all must still be rejected even with allow_lan_upstreams = true"
        );
    }

    #[test]
    fn reconcile_persistent_cancels_removed_peers_immediately_and_blocks_ephemeral_collisions() {
        let acl = test_acl();
        let server = GameHostServer::new(acl, UpstreamPolicy::default());
        let peer_a = Ed25519SecretKey::generate().unwrap().public_key();
        let peer_b = Ed25519SecretKey::generate().unwrap().public_key();

        let eph = server
            .register_ephemeral(GameListenerSpec::new(
                "eph-udp",
                "eph-udp--mypen.pens.example",
                GameProtocol::Udp,
                SocketAddr::from(([127, 0, 0, 1], 2456)),
                AllowedPeers::Explicit(HashSet::from([peer_a])),
            ))
            .expect("ephemeral register");

        // Persistent colliding with ephemeral fails closed without mutating live routes.
        assert!(
            server
                .reconcile_persistent(vec![GameListenerSpec::new(
                    "eph-udp",
                    "eph-udp--mypen.pens.example",
                    GameProtocol::Udp,
                    SocketAddr::from(([127, 0, 0, 1], 2457)),
                    AllowedPeers::Explicit(HashSet::from([peer_a])),
                )])
                .is_err()
        );

        let out1 = server
            .reconcile_persistent(vec![GameListenerSpec::new(
                "valheim",
                "valheim--mypen.pens.example",
                GameProtocol::Udp,
                SocketAddr::from(([127, 0, 0, 1], 2458)),
                AllowedPeers::Explicit(HashSet::from([peer_a, peer_b])),
            )])
            .expect("reconcile persistent");
        assert_eq!(out1.added, 1);
        assert_eq!(server.len(), 2);

        // Simulate active sessions for peer_a and peer_b on valheim.
        let sess_a = server
            .registry()
            .register_active_session("valheim--mypen.pens.example".to_owned(), peer_a);
        let sess_b = server
            .registry()
            .register_active_session("valheim--mypen.pens.example".to_owned(), peer_b);
        let tok_a = sess_a.token();
        let tok_b = sess_b.token();

        // Remove peer_b from allowed_peers -> peer_b's active session MUST cancel immediately,
        // while peer_a's active session MUST remain alive!
        let out2 = server
            .reconcile_persistent(vec![GameListenerSpec::new(
                "valheim",
                "valheim--mypen.pens.example",
                GameProtocol::Udp,
                SocketAddr::from(([127, 0, 0, 1], 2458)),
                AllowedPeers::Explicit(HashSet::from([peer_a])),
            )])
            .expect("reconcile shrink allowlist");
        assert_eq!(out2.updated, 1);
        assert!(!tok_a.is_cancelled(), "still-allowed peer_a must stay connected");
        assert!(tok_b.is_cancelled(), "removed peer_b must be cancelled immediately");

        // Changing target port cancels even peer_a!
        let out3 = server
            .reconcile_persistent(vec![GameListenerSpec::new(
                "valheim",
                "valheim--mypen.pens.example",
                GameProtocol::Udp,
                SocketAddr::from(([127, 0, 0, 1], 2459)),
                AllowedPeers::Explicit(HashSet::from([peer_a])),
            )])
            .expect("reconcile retarget");
        assert_eq!(out3.updated, 1);
        assert!(tok_a.is_cancelled(), "retargeted route must cancel existing sessions");

        drop(sess_a);
        drop(sess_b);
        drop(eph);
        assert_eq!(server.len(), 1);
        server.reconcile_persistent(Vec::new()).unwrap();
        assert!(server.is_empty());
    }
}
