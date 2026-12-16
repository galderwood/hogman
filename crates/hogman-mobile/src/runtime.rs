//! Hogman V2.0 strictly VPN-free mobile runtime (`hogman-mobile`).
//!
//! Architecture (Hogman V2 Blueprint Section 3, 4.1.3, 4.2.1, 4.3.4, 5):
//! - Capped Tokio multi-thread runtime (`2..=4` worker threads, 1 MiB stacks)
//!   matching Gate 1's `6.84 MiB` mobile memory profile, installing
//!   `rustls::crypto::aws_lc_rs::default_provider()`.
//! - Manages active pen and Sub-Pen scopes `(pen_slug, subpen_slug_opt)` over
//!   lazy per-active-pen `hogman-net` `ManagedPenEndpoint`s (`tls-aws-lc-rs`,
//!   V3 relay pinning, zero public `n0` leakage, `portmapper` disabled).
//! - Allocates one loopback blind `CONNECT` SNI-pinning proxy listener
//!   (`127.0.0.1:<port>`) per `(pen_id, subpen_id)` scope for iOS 17+
//!   `WKWebsiteDataStore(forIdentifier:)` and Android `MULTI_PROFILE` isolation.
//! - Same-port foreground resume (`on_foreground`): re-binds each active scope
//!   on its exact previous loopback port first (`rebound_same_port = true`),
//!   falling back to a fresh ephemeral port (`requires_webview_recreate = true`)
//!   if unclaimable, and triggers `iroh` `network_change()` across all active pens.
//! - Android serialized pen-switch helper (`switch_active_pen`): closes Pen A's
//!   loopback port and awaits full teardown before exposing Pen B's port.
//! - Quarantined remote-kick / Sub-Pen-kick transition (`on_revoked`): tears
//!   down affected loopback listener(s), explicitly zeroizes in-memory `GMK`,
//!   and fires the registered kick callback so Swift/Kotlin destroys live
//!   WebViews and purges `WKWebsiteDataStore` / `Profile` caches while
//!   preserving the pen identity keypair and `pk_recovery` pin until explicit
//!   user deletion.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex as StdMutex, RwLock as StdRwLock};
use std::task::{Context, Poll};
use std::time::Duration;

use hogman_dag::{
    ALPN_WEB, Ed25519PublicKey, Ed25519SecretKey, Gmk, GroupId, ShareLabel, SubPenId,
    validate_pen_apex, validate_pen_slug, validate_share_slug, validate_subpen_slug,
};
use hogman_net::endpoint::{
    CaRootMode, PenEndpointConfig, PenEndpointManager, RevocationAction, RevocationVerifier,
};
use hogman_net::transport::{
    BoxFuture, IrohPeerConnection, NetRecvStream, NetSendStream, PeerConnection, PeerEndpointAddr,
    PeerId, PenId, PenTransport, peer_id_to_endpoint_id,
};
use hogman_net::{NetError, ensure_crypto_provider};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::runtime::{Builder as TokioRuntimeBuilder, Runtime as TokioRuntime};
use tokio::sync::Mutex as AsyncMutex;
use tracing::{info, warn};
use url::Url;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::proxy::{
    BlindConnectProxy, BoxedUpstreamStream, ScopeProxyPolicy, ScopeUpstreamDialer,
};
use crate::{MobileError, Result};

/// Minimum Tokio worker threads permitted for the mobile runtime.
pub const MIN_WORKER_THREADS: usize = 2;

/// Maximum Tokio worker threads permitted for the mobile runtime.
pub const MAX_WORKER_THREADS: usize = 4;

/// Default Tokio worker thread count matching Gate 1's `6.84 MiB` iOS footprint.
pub const DEFAULT_WORKER_THREADS: usize = 2;

/// Default QAD UDP port used by V2 relays.
pub const DEFAULT_RELAY_QUIC_PORT: u16 = 7842;

/// Maximum length of an explicit caller-supplied `scope_id`.
pub const MAX_SCOPE_ID_LEN: usize = 128;

fn default_worker_threads() -> usize {
    DEFAULT_WORKER_THREADS
}

fn default_relay_quic_port() -> Option<u16> {
    Some(DEFAULT_RELAY_QUIC_PORT)
}

/// Configuration for initializing [`MobileRuntime`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileRuntimeConfig {
    /// Capped Tokio worker thread count (`2..=4`, defaults to `2`).
    #[serde(default = "default_worker_threads")]
    pub worker_threads: usize,
}

impl Default for MobileRuntimeConfig {
    fn default() -> Self {
        Self {
            worker_threads: DEFAULT_WORKER_THREADS,
        }
    }
}

impl MobileRuntimeConfig {
    /// Validates runtime configuration bounds.
    pub fn validate(&self) -> Result<()> {
        if !(MIN_WORKER_THREADS..=MAX_WORKER_THREADS).contains(&self.worker_threads) {
            return Err(MobileError::InvalidArgument(format!(
                "worker_threads must be in {MIN_WORKER_THREADS}..={MAX_WORKER_THREADS}, got {}",
                self.worker_threads
            )));
        }
        Ok(())
    }
}

/// Share-to-host routing entry inside [`ScopeStartConfig`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShareRouteConfig {
    /// Validated V2 share slug (`3..=20` chars, lowercase RFC 1123, not reserved).
    pub share_slug: String,
    /// 32-byte remote `hostd` Ed25519 peer public key (64-char hex).
    pub host_peer_id_hex: String,
    /// Optional relay URL hints for reaching this host.
    #[serde(default)]
    pub relay_urls: Vec<String>,
    /// Optional direct LAN socket address hints for this host.
    #[serde(default)]
    pub direct_addrs: Vec<SocketAddr>,
}

/// JSON-deserializable configuration for starting a mobile `(pen_id, subpen_id)` scope.
///
/// Secrets (`transport_secret_key_hex`, `gmk_hex`) are zeroized on drop and
/// redacted from `Debug` output.
#[derive(Clone, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct ScopeStartConfig {
    /// Optional explicit scope identifier (e.g., iOS `WKWebsiteDataStore` UUID).
    /// Defaults to `<pen_slug>` for root pen or `<pen_slug>/<subpen_slug>` for Sub-Pen.
    #[zeroize(skip)]
    #[serde(default)]
    pub scope_id: Option<String>,
    /// 32-byte pen `GroupID` (64-char hex).
    #[zeroize(skip)]
    pub pen_id: GroupId,
    /// Validated pen slug (`3..=20` chars, lowercase RFC 1123, no `--`).
    #[zeroize(skip)]
    pub pen_slug: String,
    /// Optional 16-byte opaque Sub-Pen identifier (32-char hex).
    #[zeroize(skip)]
    #[serde(default)]
    pub subpen_id: Option<SubPenId>,
    /// Optional validated Sub-Pen slug (`1..=19` chars, lowercase RFC 1123, no `--`).
    #[zeroize(skip)]
    #[serde(default)]
    pub subpen_slug: Option<String>,
    /// Dedicated pen apex domain (e.g. `pens.example`).
    #[zeroize(skip)]
    pub pen_apex: String,
    /// 32-byte per-pen HKDF Ed25519 transport secret seed (64-char hex).
    pub transport_secret_key_hex: String,
    /// 32-byte pinned recovery Ed25519 public key (`pk_recovery`, 64-char hex).
    /// Preserved across quarantine until explicit user deletion.
    #[zeroize(skip)]
    pub pk_recovery: Ed25519PublicKey,
    /// Optional 32-byte in-memory Group Metadata Key (`GMK`, 64-char hex).
    /// Immediately zeroized on `on_revoked` / `quarantine_scope`.
    #[serde(default)]
    pub gmk_hex: Option<String>,
    /// Authoritative allowed relay URLs (V3 pinned, zero public `n0` fallback).
    #[zeroize(skip)]
    #[serde(default)]
    pub allowed_relay_urls: Vec<String>,
    /// Optional relay QAD UDP port (defaults to `7842`).
    #[zeroize(skip)]
    #[serde(default = "default_relay_quic_port")]
    pub relay_quic_port: Option<u16>,
    /// Optional preferred loopback TCP port (`0` allocates an ephemeral OS port).
    #[zeroize(skip)]
    #[serde(default)]
    pub preferred_port: u16,
    /// Share routing entries mapping `share_slug` -> remote `hostd` peer address.
    #[zeroize(skip)]
    #[serde(default)]
    pub share_routes: Vec<ShareRouteConfig>,
    /// Permits binding with zero relays (strictly for direct LAN / offline tests; default `false`).
    #[zeroize(skip)]
    #[serde(default)]
    pub allow_relay_disabled: bool,
}

impl fmt::Debug for ScopeStartConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScopeStartConfig")
            .field("scope_id", &self.scope_id)
            .field("pen_id", &self.pen_id)
            .field("pen_slug", &self.pen_slug)
            .field("subpen_id", &self.subpen_id)
            .field("subpen_slug", &self.subpen_slug)
            .field("pen_apex", &self.pen_apex)
            .field("transport_secret_key_hex", &"<redacted>")
            .field("pk_recovery", &self.pk_recovery)
            .field("gmk_present", &self.gmk_hex.is_some())
            .field("allowed_relay_urls_count", &self.allowed_relay_urls.len())
            .field("relay_quic_port", &self.relay_quic_port)
            .field("preferred_port", &self.preferred_port)
            .field("share_routes_count", &self.share_routes.len())
            .field("allow_relay_disabled", &self.allow_relay_disabled)
            .finish()
    }
}

/// Validated, decoded internal representation of [`ScopeStartConfig`].
struct ValidatedScopeConfig {
    scope_id: String,
    pen_id: GroupId,
    pen_slug: String,
    subpen_id: Option<SubPenId>,
    subpen_slug: Option<String>,
    pen_apex: String,
    transport_secret_key: Ed25519SecretKey,
    pk_recovery: Ed25519PublicKey,
    gmk: Option<Gmk>,
    allowed_relay_urls: Vec<Url>,
    relay_quic_port: Option<u16>,
    preferred_port: u16,
    routes: HashMap<String, PeerEndpointAddr>,
    allow_relay_disabled: bool,
    policy: ScopeProxyPolicy,
}

impl ScopeStartConfig {
    fn validate_and_decode(&self) -> Result<ValidatedScopeConfig> {
        validate_pen_slug(&self.pen_slug)?;
        if let Some(ref sp) = self.subpen_slug {
            validate_subpen_slug(sp)?;
        } else if self.subpen_id.is_some() {
            return Err(MobileError::InvalidArgument(
                "subpen_id requires subpen_slug to enforce Sub-Pen SNI scope".into(),
            ));
        }
        validate_pen_apex(&self.pen_apex)?;

        let scope_id = match &self.scope_id {
            Some(explicit) => {
                validate_scope_id(explicit)?;
                explicit.clone()
            }
            None => match &self.subpen_slug {
                Some(sp) => format!("{}/{sp}", self.pen_slug),
                None => self.pen_slug.clone(),
            },
        };

        // Validate recovery public key pin (rejects weak/small-order Ed25519 points).
        self.pk_recovery.validate()?;

        let transport_secret_key = decode_ed25519_secret_hex(&self.transport_secret_key_hex)?;
        let gmk = match &self.gmk_hex {
            Some(h) => Some(decode_gmk_hex(h)?),
            None => None,
        };

        let mut allowed_relay_urls = Vec::with_capacity(self.allowed_relay_urls.len());
        for raw_url in &self.allowed_relay_urls {
            let parsed = Url::parse(raw_url).map_err(|err| {
                MobileError::InvalidArgument(format!("invalid relay URL {raw_url:?}: {err}"))
            })?;
            allowed_relay_urls.push(parsed);
        }
        if allowed_relay_urls.is_empty() && !self.allow_relay_disabled {
            return Err(MobileError::InvalidArgument(
                "allowed_relay_urls must not be empty (zero public n0 relay leakage)".into(),
            ));
        }

        let mut routes = HashMap::with_capacity(self.share_routes.len());
        for route in &self.share_routes {
            validate_share_slug(&route.share_slug)?;
            let peer_id = decode_fixed_hex::<32>(&route.host_peer_id_hex, "host_peer_id_hex")?;
            let _ = peer_id_to_endpoint_id(&peer_id)?;
            let mut addr = PeerEndpointAddr::new(peer_id);
            for r in &route.relay_urls {
                let parsed = Url::parse(r).map_err(|err| {
                    MobileError::InvalidArgument(format!("invalid route relay URL {r:?}: {err}"))
                })?;
                addr = addr.with_relay_url(parsed);
            }
            for sock in &route.direct_addrs {
                addr = addr.with_direct_addr(*sock);
            }
            routes.insert(route.share_slug.clone(), addr);
        }

        let policy = ScopeProxyPolicy::new(
            self.pen_slug.clone(),
            self.subpen_slug.clone(),
            self.pen_apex.clone(),
        )?;

        Ok(ValidatedScopeConfig {
            scope_id,
            pen_id: self.pen_id,
            pen_slug: self.pen_slug.clone(),
            subpen_id: self.subpen_id,
            subpen_slug: self.subpen_slug.clone(),
            pen_apex: self.pen_apex.clone(),
            transport_secret_key,
            pk_recovery: self.pk_recovery,
            gmk,
            allowed_relay_urls,
            relay_quic_port: self.relay_quic_port,
            preferred_port: self.preferred_port,
            routes,
            allow_relay_disabled: self.allow_relay_disabled,
            policy,
        })
    }
}

fn validate_scope_id(scope_id: &str) -> Result<()> {
    if scope_id.is_empty() || scope_id.len() > MAX_SCOPE_ID_LEN {
        return Err(MobileError::InvalidArgument(format!(
            "scope_id must be 1..={MAX_SCOPE_ID_LEN} bytes"
        )));
    }
    if scope_id.bytes().any(|b| !(0x21..0x7f).contains(&b)) {
        return Err(MobileError::InvalidArgument(
            "scope_id must contain visible non-whitespace ASCII only".into(),
        ));
    }
    Ok(())
}

fn decode_fixed_hex<const N: usize>(input: &str, field: &'static str) -> Result<[u8; N]> {
    let mut raw = hex::decode(input)
        .map_err(|err| MobileError::InvalidArgument(format!("invalid hex for {field}: {err}")))?;
    if raw.len() != N {
        raw.zeroize();
        return Err(MobileError::InvalidArgument(format!(
            "{field} must be {N} bytes ({} hex chars), got {} bytes",
            N * 2,
            raw.len()
        )));
    }
    let mut arr = [0u8; N];
    arr.copy_from_slice(&raw);
    raw.zeroize();
    Ok(arr)
}

fn decode_ed25519_secret_hex(input: &str) -> Result<Ed25519SecretKey> {
    let mut raw = decode_fixed_hex::<32>(input, "transport_secret_key_hex")?;
    let sk = Ed25519SecretKey::from_bytes(raw);
    raw.zeroize();
    Ok(sk)
}

fn decode_gmk_hex(input: &str) -> Result<Gmk> {
    let mut raw = decode_fixed_hex::<32>(input, "gmk_hex")?;
    let gmk = Gmk::from_bytes(raw);
    raw.zeroize();
    Ok(gmk)
}

/// Preserved pen cryptographic identity and recovery pin retained across
/// quarantine until explicit user deletion (supports `RotateOwner` recovery).
pub struct PreservedPenIdentity {
    pub pen_id: GroupId,
    pub pen_slug: String,
    pub pen_apex: String,
    transport_secret_key: Ed25519SecretKey,
    pub pk_recovery: Ed25519PublicKey,
}

impl fmt::Debug for PreservedPenIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreservedPenIdentity")
            .field("pen_id", &self.pen_id)
            .field("pen_slug", &self.pen_slug)
            .field("pen_apex", &self.pen_apex)
            .field("device_public_key", &self.transport_secret_key.public_key())
            .field("pk_recovery", &self.pk_recovery)
            .finish()
    }
}

impl PreservedPenIdentity {
    /// Returns the public Ed25519 identity derived from the preserved transport keypair.
    pub fn device_public_key(&self) -> Ed25519PublicKey {
        self.transport_secret_key.public_key()
    }
}

/// Per-scope status reported by [`MobileRuntime::on_foreground`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeForegroundStatus {
    pub scope_id: String,
    pub previous_port: u16,
    pub current_port: u16,
    pub rebound_same_port: bool,
    pub requires_webview_recreate: bool,
}

/// Aggregate result of [`MobileRuntime::on_foreground`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForegroundResumeReport {
    pub scopes: Vec<ScopeForegroundStatus>,
    pub any_webview_recreate_required: bool,
    pub network_change_notified_pens: usize,
}

/// Result of an Android serialized pen switch via [`MobileRuntime::switch_active_pen`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PenSwitchResult {
    pub stopped_scopes: Vec<(String, u16)>,
    pub active_scope_id: String,
    pub active_port: u16,
}

/// Outcome of a quarantine transition triggered by [`MobileRuntime::on_revoked`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineReport {
    pub pen_id: GroupId,
    pub quarantined_scopes: Vec<String>,
    pub gmk_zeroized: bool,
    pub identity_preserved: bool,
    pub pk_recovery: Ed25519PublicKey,
    pub reason: String,
}

/// Snapshot metadata for one scope (safe to serialize over C-ABI JSON; zero secrets).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeSnapshot {
    pub scope_id: String,
    pub pen_id: GroupId,
    pub pen_slug: String,
    pub subpen_id: Option<SubPenId>,
    pub subpen_slug: Option<String>,
    pub pen_apex: String,
    pub bound_port: u16,
    pub listener_running: bool,
    pub quarantined: bool,
    pub quarantine_reason: Option<String>,
    pub has_gmk_in_memory: bool,
}

/// Snapshot metadata for one preserved pen identity (public keys only; zero secrets).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PenIdentitySnapshot {
    pub pen_id: GroupId,
    pub pen_slug: String,
    pub device_public_key: Ed25519PublicKey,
    pub pk_recovery: Ed25519PublicKey,
    pub pen_quarantined: bool,
    pub has_gmk_in_memory: bool,
    pub endpoint_active: bool,
}

/// Full runtime state snapshot suitable for mobile diagnostics and Swift/Kotlin UI sync.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeSnapshot {
    pub worker_threads: usize,
    pub scopes: Vec<ScopeSnapshot>,
    pub pen_identities: Vec<PenIdentitySnapshot>,
}

/// Lifecycle and security events emitted to the registered native callback.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum MobileEvent {
    ScopeStarted {
        scope_id: String,
        pen_id: GroupId,
        subpen_id: Option<SubPenId>,
        port: u16,
    },
    ScopeStopped {
        scope_id: String,
        pen_id: GroupId,
        port: u16,
    },
    ForegroundResumed {
        any_webview_recreate_required: bool,
        network_change_notified_pens: usize,
        scopes: Vec<ScopeForegroundStatus>,
    },
    ScopePortChanged {
        scope_id: String,
        previous_port: u16,
        current_port: u16,
        requires_webview_recreate: bool,
    },
    ScopeQuarantined {
        scope_id: String,
        pen_id: GroupId,
        subpen_id: Option<SubPenId>,
        scope_kind: String,
        purge_webview_data: bool,
        identity_preserved: bool,
        reason: String,
    },
    PenSwitched {
        stopped_scopes: Vec<(String, u16)>,
        active_scope_id: String,
        active_port: u16,
    },
}

impl MobileEvent {
    /// Returns the primary `scope_id` associated with this event (empty for runtime-wide events).
    pub fn scope_id(&self) -> &str {
        match self {
            Self::ScopeStarted { scope_id, .. }
            | Self::ScopeStopped { scope_id, .. }
            | Self::ScopePortChanged { scope_id, .. }
            | Self::ScopeQuarantined { scope_id, .. } => scope_id,
            Self::PenSwitched {
                active_scope_id, ..
            } => active_scope_id,
            Self::ForegroundResumed { .. } => "",
        }
    }
}

/// Listener notified of mobile runtime lifecycle and quarantine events.
pub trait MobileEventListener: fmt::Debug + Send + Sync + 'static {
    fn on_event(&self, event: &MobileEvent);
}

struct PenState {
    gmk: Option<Gmk>,
    quarantined: bool,
    quarantine_reason: Option<String>,
    active_scopes: HashSet<String>,
}

struct ScopeState {
    scope_id: String,
    pen_id: GroupId,
    pen_slug: String,
    subpen_id: Option<SubPenId>,
    subpen_slug: Option<String>,
    pen_apex: String,
    policy: ScopeProxyPolicy,
    dialer: Arc<dyn ScopeUpstreamDialer>,
    gmk: Option<Gmk>,
    bound_port: u16,
    proxy: Option<BlindConnectProxy>,
    quarantined: bool,
    quarantine_reason: Option<String>,
}

#[derive(Default)]
struct RuntimeState {
    pens: HashMap<GroupId, PenState>,
    identities: HashMap<GroupId, PreservedPenIdentity>,
    scopes: HashMap<String, ScopeState>,
}

struct RuntimeInner {
    worker_threads: usize,
    endpoints: Arc<PenEndpointManager>,
    state: StdMutex<RuntimeState>,
    switch_lock: AsyncMutex<()>,
    event_listener: StdRwLock<Option<Arc<dyn MobileEventListener>>>,
}

impl fmt::Debug for RuntimeInner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RuntimeInner")
            .field("worker_threads", &self.worker_threads)
            .field("endpoints", &self.endpoints)
            .finish()
    }
}

impl RuntimeInner {
    fn emit(&self, event: MobileEvent) {
        let listener = {
            let guard = self
                .event_listener
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.clone()
        };
        if let Some(cb) = listener {
            cb.on_event(&event);
        }
    }

    fn set_event_listener(&self, listener: Option<Arc<dyn MobileEventListener>>) {
        let mut guard = self
            .event_listener
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = listener;
    }

    fn cancel_all_proxies_sync(&self) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for scope in guard.scopes.values_mut() {
            // Dropping BlindConnectProxy immediately cancels its CancellationToken
            // and aborts the accept task.
            let _ = scope.proxy.take();
        }
    }

    async fn shutdown_all(&self) {
        let proxies: Vec<BlindConnectProxy> = {
            let mut guard = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard
                .scopes
                .values_mut()
                .filter_map(|s| s.proxy.take())
                .collect()
        };
        for proxy in proxies {
            proxy.shutdown().await;
        }
        self.endpoints.shutdown_all().await;
    }

    async fn start_scope(
        self: &Arc<Self>,
        config: ScopeStartConfig,
        custom_dialer: Option<Arc<dyn ScopeUpstreamDialer>>,
    ) -> Result<(String, u16)> {
        let decoded = config.validate_and_decode()?;
        let scope_id = decoded.scope_id.clone();
        let pen_id = decoded.pen_id;
        let subpen_id = decoded.subpen_id;

        // Fail closed if this pen or scope is currently quarantined, or if scope_id is already active.
        {
            let guard = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(pen) = guard.pens.get(&pen_id)
                && pen.quarantined
            {
                return Err(MobileError::Quarantined(format!(
                    "pen {pen_id} is quarantined"
                )));
            }
            if let Some(existing) = guard.scopes.get(&scope_id) {
                if existing.quarantined {
                    return Err(MobileError::Quarantined(format!(
                        "scope {scope_id:?} is quarantined"
                    )));
                }
                return Err(MobileError::ScopeAlreadyExists(scope_id));
            }
        }

        // Activate lazy per-active-pen `iroh::Endpoint` (shared across root pen & all Sub-Pens of the same pen).
        let verifier: Arc<dyn RevocationVerifier> = Arc::new(MobileRevocationVerifier {
            runtime: Arc::downgrade(self),
        });
        let mut ep_cfg = PenEndpointConfig::new(
            *pen_id.as_bytes(),
            *decoded.transport_secret_key.as_bytes(),
            decoded.allowed_relay_urls.clone(),
        );
        ep_cfg.allow_relay_disabled = decoded.allow_relay_disabled;
        ep_cfg.alpns = vec![ALPN_WEB.to_vec()];
        ep_cfg.ca_mode = CaRootMode::System {
            extra_roots: Vec::new(),
            load_ssl_cert_file: false,
        };
        ep_cfg.relay_quic_port = decoded.relay_quic_port;
        ep_cfg.enable_portmapper = false;
        ep_cfg.revocation_verifier = Some(verifier);

        let _managed_ep = self.endpoints.activate_pen(ep_cfg).await?;

        let dialer: Arc<dyn ScopeUpstreamDialer> = match custom_dialer {
            Some(d) => d,
            None => Arc::new(IrohScopeDialer::new(
                *pen_id.as_bytes(),
                Arc::clone(&self.endpoints),
                decoded.routes,
            )),
        };

        let proxy = match BlindConnectProxy::bind(
            decoded.preferred_port,
            decoded.policy.clone(),
            Arc::clone(&dialer),
        ) {
            Ok(p) => p,
            Err(err) => {
                // If no other scopes use this pen, cleanly deactivate the newly opened endpoint.
                let should_deactivate = {
                    let guard = self
                        .state
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    guard
                        .pens
                        .get(&pen_id)
                        .map(|p| p.active_scopes.is_empty())
                        .unwrap_or(true)
                };
                if should_deactivate {
                    let _ = self.endpoints.deactivate_pen(pen_id.as_bytes()).await;
                }
                return Err(err);
            }
        };
        let bound_port = proxy.port();
        let mut pending_proxy = Some(proxy);

        // Commit runtime state atomically under lock.
        let insert_res: Result<()> = {
            let mut guard = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(pen) = guard.pens.get(&pen_id)
                && pen.quarantined
            {
                Err(MobileError::Quarantined(format!(
                    "pen {pen_id} was quarantined concurrently"
                )))
            } else if guard.scopes.contains_key(&scope_id) {
                Err(MobileError::ScopeAlreadyExists(scope_id.clone()))
            } else {
                guard.identities.insert(
                    pen_id,
                    PreservedPenIdentity {
                        pen_id,
                        pen_slug: decoded.pen_slug.clone(),
                        pen_apex: decoded.pen_apex.clone(),
                        transport_secret_key: decoded.transport_secret_key,
                        pk_recovery: decoded.pk_recovery,
                    },
                );
                let pen_entry = guard.pens.entry(pen_id).or_insert_with(|| PenState {
                    gmk: None,
                    quarantined: false,
                    quarantine_reason: None,
                    active_scopes: HashSet::new(),
                });
                if let Some(ref gmk) = decoded.gmk {
                    pen_entry.gmk = Some(gmk.clone());
                }
                pen_entry.active_scopes.insert(scope_id.clone());

                guard.scopes.insert(
                    scope_id.clone(),
                    ScopeState {
                        scope_id: scope_id.clone(),
                        pen_id,
                        pen_slug: decoded.pen_slug,
                        subpen_id,
                        subpen_slug: decoded.subpen_slug,
                        pen_apex: decoded.pen_apex,
                        policy: decoded.policy,
                        dialer,
                        gmk: decoded.gmk,
                        bound_port,
                        proxy: pending_proxy.take(),
                        quarantined: false,
                        quarantine_reason: None,
                    },
                );
                Ok(())
            }
        };

        if let Err(err) = insert_res {
            if let Some(p) = pending_proxy.take() {
                p.shutdown().await;
            }
            return Err(err);
        }

        info!(scope_id = %scope_id, port = bound_port, "mobile scope started");
        self.emit(MobileEvent::ScopeStarted {
            scope_id: scope_id.clone(),
            pen_id,
            subpen_id,
            port: bound_port,
        });

        Ok((scope_id, bound_port))
    }

    async fn stop_scope(&self, scope_id: &str) -> Result<u16> {
        let (pen_id, port, proxy, deactivate_pen) = {
            let mut guard = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let Some(mut scope) = guard.scopes.remove(scope_id) else {
                return Err(MobileError::ScopeNotFound(scope_id.to_owned()));
            };
            if let Some(ref mut gmk) = scope.gmk {
                gmk.zeroize();
            }
            let port = scope.bound_port;
            let pen_id = scope.pen_id;
            let proxy = scope.proxy.take();

            let mut deactivate_pen = false;
            if let Some(pen) = guard.pens.get_mut(&pen_id) {
                pen.active_scopes.remove(scope_id);
                if pen.active_scopes.is_empty() {
                    deactivate_pen = true;
                }
            }
            (pen_id, port, proxy, deactivate_pen)
        };

        // Ensure the loopback socket is fully closed and all connections drained before returning.
        if let Some(p) = proxy {
            p.shutdown().await;
        }
        if deactivate_pen {
            let _ = self.endpoints.deactivate_pen(pen_id.as_bytes()).await;
        }

        info!(scope_id = %scope_id, port, "mobile scope stopped");
        self.emit(MobileEvent::ScopeStopped {
            scope_id: scope_id.to_owned(),
            pen_id,
            port,
        });
        Ok(port)
    }

    /// Gracefully suspends all active loopback proxy listeners (e.g. on
    /// `sceneDidEnterBackground`), preserving each scope's last bound port so
    /// [`on_foreground`] can reclaim the exact same port upon resume.
    async fn on_background(&self) -> usize {
        let proxies: Vec<BlindConnectProxy> = {
            let mut guard = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard
                .scopes
                .values_mut()
                .filter(|s| !s.quarantined)
                .filter_map(|s| s.proxy.take())
                .collect()
        };
        let count = proxies.len();
        for proxy in proxies {
            proxy.shutdown().await;
        }
        count
    }

    /// Re-binds all active scopes' loopback proxies (trying their exact previous
    /// port first, falling back to an ephemeral port with `requires_webview_recreate = true`
    /// if another process claimed the port) and triggers `iroh` `network_change()`
    /// across all active pen endpoints.
    async fn on_foreground(&self) -> Result<ForegroundResumeReport> {
        struct PendingRebind {
            scope_id: String,
            previous_port: u16,
            policy: ScopeProxyPolicy,
            dialer: Arc<dyn ScopeUpstreamDialer>,
            old_proxy: Option<BlindConnectProxy>,
        }

        let pending: Vec<PendingRebind> = {
            let mut guard = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard
                .scopes
                .values_mut()
                .filter(|s| !s.quarantined)
                .map(|s| PendingRebind {
                    scope_id: s.scope_id.clone(),
                    previous_port: s.bound_port,
                    policy: s.policy.clone(),
                    dialer: Arc::clone(&s.dialer),
                    old_proxy: s.proxy.take(),
                })
                .collect()
        };

        let mut statuses = Vec::with_capacity(pending.len());
        let mut port_changed_events = Vec::new();

        for item in pending {
            // Release old socket completely before attempting exact same-port re-bind.
            if let Some(old_proxy) = item.old_proxy {
                old_proxy.shutdown().await;
            }

            let (new_proxy, rebound_same_port) = match BlindConnectProxy::bind(
                item.previous_port,
                item.policy.clone(),
                Arc::clone(&item.dialer),
            ) {
                Ok(p) => (p, true),
                Err(err) => {
                    warn!(
                        scope_id = %item.scope_id,
                        previous_port = item.previous_port,
                        error = %err,
                        "same-port foreground re-bind unavailable; allocating new ephemeral port"
                    );
                    let fallback = BlindConnectProxy::bind(0, item.policy, item.dialer)?;
                    (fallback, false)
                }
            };

            let current_port = new_proxy.port();
            let requires_webview_recreate = !rebound_same_port;

            // Re-attach proxy only if scope is still active and non-quarantined.
            let mut discarded_proxy = None;
            {
                let mut guard = self
                    .state
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                match guard.scopes.get_mut(&item.scope_id) {
                    Some(scope) if !scope.quarantined => {
                        scope.bound_port = current_port;
                        scope.proxy = Some(new_proxy);
                    }
                    _ => {
                        discarded_proxy = Some(new_proxy);
                    }
                }
            }
            if let Some(p) = discarded_proxy {
                p.shutdown().await;
                continue;
            }

            let status = ScopeForegroundStatus {
                scope_id: item.scope_id.clone(),
                previous_port: item.previous_port,
                current_port,
                rebound_same_port,
                requires_webview_recreate,
            };
            if requires_webview_recreate {
                port_changed_events.push(MobileEvent::ScopePortChanged {
                    scope_id: item.scope_id,
                    previous_port: item.previous_port,
                    current_port,
                    requires_webview_recreate: true,
                });
            }
            statuses.push(status);
        }

        // Trigger iroh `network_change()` across all active pen endpoints.
        let active_pens = self.endpoints.active_pen_ids().len();
        self.endpoints.notify_network_change_all().await;

        let any_webview_recreate_required =
            statuses.iter().any(|s| s.requires_webview_recreate);

        for ev in port_changed_events {
            self.emit(ev);
        }
        let report = ForegroundResumeReport {
            scopes: statuses.clone(),
            any_webview_recreate_required,
            network_change_notified_pens: active_pens,
        };
        self.emit(MobileEvent::ForegroundResumed {
            any_webview_recreate_required,
            network_change_notified_pens: active_pens,
            scopes: statuses,
        });

        Ok(report)
    }

    /// Serialized Android pen switch helper: tears down Pen A's loopback port
    /// (and awaits full socket/endpoint closure) strictly BEFORE exposing Pen B's
    /// loopback port.
    async fn switch_active_pen(
        self: &Arc<Self>,
        from_scope_id: Option<&str>,
        to_config: ScopeStartConfig,
        custom_dialer: Option<Arc<dyn ScopeUpstreamDialer>>,
    ) -> Result<PenSwitchResult> {
        let _switch_guard = self.switch_lock.lock().await;

        // Pre-validate `to_config` before tearing down Pen A so invalid JSON/config
        // does not unnecessarily kill the active pen.
        let preview = to_config.validate_and_decode()?;
        let target_scope_id = preview.scope_id.clone();

        let scopes_to_stop: Vec<String> = match from_scope_id {
            Some(from_id) => {
                let exists = {
                    let guard = self
                        .state
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    guard.scopes.contains_key(from_id)
                };
                if !exists {
                    return Err(MobileError::ScopeNotFound(from_id.to_owned()));
                }
                vec![from_id.to_owned()]
            }
            None => {
                let guard = self
                    .state
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                guard
                    .scopes
                    .iter()
                    .filter(|(id, s)| *id != &target_scope_id && !s.quarantined)
                    .map(|(id, _)| id.clone())
                    .collect()
            }
        };

        let mut stopped_scopes = Vec::with_capacity(scopes_to_stop.len());
        for id in scopes_to_stop {
            let port = self.stop_scope(&id).await?;
            stopped_scopes.push((id, port));
        }

        // Only after Pen A's loopback port(s) and endpoint have fully closed do we
        // bind and expose Pen B's loopback port.
        let (active_scope_id, active_port) = self.start_scope(to_config, custom_dialer).await?;

        self.emit(MobileEvent::PenSwitched {
            stopped_scopes: stopped_scopes.clone(),
            active_scope_id: active_scope_id.clone(),
            active_port,
        });

        Ok(PenSwitchResult {
            stopped_scopes,
            active_scope_id,
            active_port,
        })
    }

    /// Quarantines a scope on remote-kick (`RevokeDevice(self)`) or Sub-Pen kick
    /// (`SubPenRemoveMember`).
    ///
    /// - If `scope_id` is a Root-Pen scope (`subpen_slug == None`), quarantines the
    ///   entire pen and all child Sub-Pen scopes belonging to that pen.
    /// - If `scope_id` is a Sub-Pen scope (`subpen_slug == Some(_)`), quarantines
    ///   that Sub-Pen scope (and also deactivates the pen endpoint & zeros pen `GMK`
    ///   if no other active scopes remain for the pen).
    /// - Always preserves the pen's identity keypair and `pk_recovery` pin until
    ///   explicit user deletion via [`delete_pen_identity`].
    async fn on_revoked(&self, scope_id: &str, reason: String) -> Result<QuarantineReport> {
        let (pen_id, is_root_pen_scope) = {
            let guard = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let Some(scope) = guard.scopes.get(scope_id) else {
                return Err(MobileError::ScopeNotFound(scope_id.to_owned()));
            };
            (scope.pen_id, scope.subpen_slug.is_none())
        };

        if is_root_pen_scope {
            self.on_revoked_pen(pen_id, reason).await
        } else {
            self.on_revoked_subpen(scope_id, reason).await
        }
    }

    /// Quarantines an entire pen (root scope + all Sub-Pen scopes), tearing down
    /// all loopback proxies and the `iroh` endpoint, explicitly zeroizing `GMK`,
    /// preserving the pen identity keypair & `pk_recovery` pin, and emitting
    /// quarantine events for every affected scope.
    async fn on_revoked_pen(&self, pen_id: GroupId, reason: String) -> Result<QuarantineReport> {
        struct AffectedScope {
            scope_id: String,
            subpen_id: Option<SubPenId>,
            scope_kind: String,
            proxy: Option<BlindConnectProxy>,
        }

        let (affected, pk_recovery, gmk_zeroized) = {
            let mut guard = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let Some(identity) = guard.identities.get(&pen_id) else {
                return Err(MobileError::PenNotFound(pen_id));
            };
            let pk_recovery = identity.pk_recovery;

            let mut gmk_zeroized = false;
            if let Some(pen) = guard.pens.get_mut(&pen_id) {
                if let Some(mut gmk) = pen.gmk.take() {
                    gmk.zeroize();
                    gmk_zeroized = true;
                }
                pen.quarantined = true;
                pen.quarantine_reason = Some(reason.clone());
                pen.active_scopes.clear();
            }

            let mut affected = Vec::new();
            for scope in guard.scopes.values_mut().filter(|s| s.pen_id == pen_id) {
                if let Some(mut gmk) = scope.gmk.take() {
                    gmk.zeroize();
                    gmk_zeroized = true;
                }
                scope.quarantined = true;
                scope.quarantine_reason = Some(reason.clone());
                affected.push(AffectedScope {
                    scope_id: scope.scope_id.clone(),
                    subpen_id: scope.subpen_id,
                    scope_kind: if scope.subpen_slug.is_some() {
                        "subpen".to_owned()
                    } else {
                        "pen".to_owned()
                    },
                    proxy: scope.proxy.take(),
                });
            }

            (affected, pk_recovery, gmk_zeroized)
        };

        // Tear down every affected loopback listener and the pen's iroh Endpoint
        // strictly BEFORE invoking the native kick callback.
        let mut affected = affected;
        affected.sort_by(|a, b| a.scope_id.cmp(&b.scope_id));

        let mut quarantined_scopes = Vec::with_capacity(affected.len());
        let mut events = Vec::with_capacity(affected.len());
        for item in affected {
            if let Some(proxy) = item.proxy {
                proxy.shutdown().await;
            }
            quarantined_scopes.push(item.scope_id.clone());
            events.push(MobileEvent::ScopeQuarantined {
                scope_id: item.scope_id,
                pen_id,
                subpen_id: item.subpen_id,
                scope_kind: item.scope_kind,
                purge_webview_data: true,
                identity_preserved: true,
                reason: reason.clone(),
            });
        }
        let _ = self.endpoints.deactivate_pen(pen_id.as_bytes()).await;

        for ev in events {
            self.emit(ev);
        }

        info!(
            %pen_id,
            scopes = ?quarantined_scopes,
            "pen quarantined; GMK zeroized and identity + pk_recovery preserved"
        );

        Ok(QuarantineReport {
            pen_id,
            quarantined_scopes,
            gmk_zeroized,
            identity_preserved: true,
            pk_recovery,
            reason,
        })
    }

    async fn on_revoked_subpen(
        &self,
        scope_id: &str,
        reason: String,
    ) -> Result<QuarantineReport> {
        let (pen_id, subpen_id, proxy, pk_recovery, gmk_zeroized, deactivate_pen) = {
            let mut guard = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let Some(scope) = guard.scopes.get_mut(scope_id) else {
                return Err(MobileError::ScopeNotFound(scope_id.to_owned()));
            };
            let pen_id = scope.pen_id;
            let subpen_id = scope.subpen_id;
            let mut gmk_zeroized = false;
            if let Some(mut gmk) = scope.gmk.take() {
                gmk.zeroize();
                gmk_zeroized = true;
            }
            scope.quarantined = true;
            scope.quarantine_reason = Some(reason.clone());
            let proxy = scope.proxy.take();

            let mut deactivate_pen = false;
            if let Some(pen) = guard.pens.get_mut(&pen_id) {
                pen.active_scopes.remove(scope_id);
                if pen.active_scopes.is_empty() {
                    if let Some(mut gmk) = pen.gmk.take() {
                        gmk.zeroize();
                        gmk_zeroized = true;
                    }
                    deactivate_pen = true;
                }
            }

            let pk_recovery = guard
                .identities
                .get(&pen_id)
                .ok_or(MobileError::PenNotFound(pen_id))?
                .pk_recovery;

            (
                pen_id,
                subpen_id,
                proxy,
                pk_recovery,
                gmk_zeroized,
                deactivate_pen,
            )
        };

        if let Some(p) = proxy {
            p.shutdown().await;
        }
        if deactivate_pen {
            let _ = self.endpoints.deactivate_pen(pen_id.as_bytes()).await;
        }

        self.emit(MobileEvent::ScopeQuarantined {
            scope_id: scope_id.to_owned(),
            pen_id,
            subpen_id,
            scope_kind: "subpen".to_owned(),
            purge_webview_data: true,
            identity_preserved: true,
            reason: reason.clone(),
        });

        info!(
            scope_id = %scope_id,
            %pen_id,
            "sub-pen scope quarantined; loopback closed and identity + pk_recovery preserved"
        );

        Ok(QuarantineReport {
            pen_id,
            quarantined_scopes: vec![scope_id.to_owned()],
            gmk_zeroized,
            identity_preserved: true,
            pk_recovery,
            reason,
        })
    }

    /// Explicitly deletes a pen's preserved identity keypair and `pk_recovery` pin
    /// (called ONLY upon explicit user deletion, never automatically on remote kick).
    async fn delete_pen_identity(&self, pen_id: GroupId) -> bool {
        let (proxies, removed_identity) = {
            let mut guard = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let mut proxies = Vec::new();
            let scope_ids: Vec<String> = guard
                .scopes
                .iter()
                .filter(|(_, s)| s.pen_id == pen_id)
                .map(|(id, _)| id.clone())
                .collect();
            for id in scope_ids {
                if let Some(mut s) = guard.scopes.remove(&id) {
                    if let Some(mut gmk) = s.gmk.take() {
                        gmk.zeroize();
                    }
                    if let Some(p) = s.proxy.take() {
                        proxies.push(p);
                    }
                }
            }
            if let Some(mut pen) = guard.pens.remove(&pen_id)
                && let Some(mut gmk) = pen.gmk.take()
            {
                gmk.zeroize();
            }
            let removed_identity = guard.identities.remove(&pen_id).is_some();
            (proxies, removed_identity)
        };

        for p in proxies {
            p.shutdown().await;
        }
        let _ = self.endpoints.deactivate_pen(pen_id.as_bytes()).await;
        removed_identity
    }

    fn get_scope_port(&self, scope_id: &str) -> Result<u16> {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(scope) = guard.scopes.get(scope_id) else {
            return Err(MobileError::ScopeNotFound(scope_id.to_owned()));
        };
        if scope.quarantined {
            return Err(MobileError::Quarantined(format!(
                "scope {scope_id:?} is quarantined"
            )));
        }
        Ok(scope.bound_port)
    }

    fn preserved_identity_snapshot(&self, pen_id: &GroupId) -> Option<PenIdentitySnapshot> {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let identity = guard.identities.get(pen_id)?;
        let pen = guard.pens.get(pen_id);
        Some(PenIdentitySnapshot {
            pen_id: identity.pen_id,
            pen_slug: identity.pen_slug.clone(),
            device_public_key: identity.device_public_key(),
            pk_recovery: identity.pk_recovery,
            pen_quarantined: pen.map(|p| p.quarantined).unwrap_or(false),
            has_gmk_in_memory: pen.and_then(|p| p.gmk.as_ref()).is_some(),
            endpoint_active: self.endpoints.get_active(pen_id.as_bytes()).is_some(),
        })
    }

    fn snapshot(&self) -> RuntimeSnapshot {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut scopes: Vec<ScopeSnapshot> = guard
            .scopes
            .values()
            .map(|s| ScopeSnapshot {
                scope_id: s.scope_id.clone(),
                pen_id: s.pen_id,
                pen_slug: s.pen_slug.clone(),
                subpen_id: s.subpen_id,
                subpen_slug: s.subpen_slug.clone(),
                pen_apex: s.pen_apex.clone(),
                bound_port: s.bound_port,
                listener_running: s.proxy.is_some(),
                quarantined: s.quarantined,
                quarantine_reason: s.quarantine_reason.clone(),
                has_gmk_in_memory: s.gmk.is_some(),
            })
            .collect();
        scopes.sort_by(|a, b| a.scope_id.cmp(&b.scope_id));

        let mut pen_identities: Vec<PenIdentitySnapshot> = guard
            .identities
            .values()
            .map(|id| {
                let pen = guard.pens.get(&id.pen_id);
                PenIdentitySnapshot {
                    pen_id: id.pen_id,
                    pen_slug: id.pen_slug.clone(),
                    device_public_key: id.device_public_key(),
                    pk_recovery: id.pk_recovery,
                    pen_quarantined: pen.map(|p| p.quarantined).unwrap_or(false),
                    has_gmk_in_memory: pen.and_then(|p| p.gmk.as_ref()).is_some(),
                    endpoint_active: self.endpoints.get_active(id.pen_id.as_bytes()).is_some(),
                }
            })
            .collect();
        pen_identities.sort_by_key(|a| a.pen_id);

        RuntimeSnapshot {
            worker_threads: self.worker_threads,
            scopes,
            pen_identities,
        }
    }
}

/// Revocation verifier wired into `hogman-net`'s `ManagedPenEndpoint` monitor.
/// When the home relay denies auth (`auth_denied_reason()`), this transitions
/// the pen into the Quarantined state immediately without deleting the pen
/// identity keypair or `pk_recovery` pin.
struct MobileRevocationVerifier {
    runtime: std::sync::Weak<RuntimeInner>,
}

impl fmt::Debug for MobileRevocationVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MobileRevocationVerifier")
            .finish_non_exhaustive()
    }
}

impl RevocationVerifier for MobileRevocationVerifier {
    fn verify_revocation(
        &self,
        pen_id: PenId,
        _relay_url: Url,
        reason: String,
    ) -> BoxFuture<'_, RevocationAction> {
        Box::pin(async move {
            if let Some(rt) = self.runtime.upgrade() {
                let _ = rt.on_revoked_pen(GroupId::from_bytes(pen_id), reason).await;
            }
            RevocationAction::ShutdownEndpoint
        })
    }
}

/// Bidirectional `iroh` `ALPN_WEB` stream wrapper implementing `AsyncRead + AsyncWrite`.
struct IrohBiStream {
    send: NetSendStream,
    recv: NetRecvStream,
}

impl AsyncRead for IrohBiStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for IrohBiStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.send).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.send).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.send).poll_shutdown(cx)
    }
}

/// Default production upstream dialer that opens `ALPN_WEB` bi-streams over the
/// pen's lazy `ManagedPenEndpoint`.
struct IrohScopeDialer {
    pen_id: PenId,
    endpoints: Arc<PenEndpointManager>,
    routes: StdRwLock<HashMap<String, PeerEndpointAddr>>,
    conns: AsyncMutex<HashMap<PeerId, IrohPeerConnection>>,
}

impl fmt::Debug for IrohScopeDialer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IrohScopeDialer")
            .field("pen_id", &GroupId::from_bytes(self.pen_id))
            .finish_non_exhaustive()
    }
}

impl IrohScopeDialer {
    fn new(
        pen_id: PenId,
        endpoints: Arc<PenEndpointManager>,
        routes: HashMap<String, PeerEndpointAddr>,
    ) -> Self {
        Self {
            pen_id,
            endpoints,
            routes: StdRwLock::new(routes),
            conns: AsyncMutex::new(HashMap::new()),
        }
    }
}

impl ScopeUpstreamDialer for IrohScopeDialer {
    fn dial_share<'a>(
        &'a self,
        _fqdn: &'a str,
        label: &'a ShareLabel,
    ) -> BoxFuture<'a, Result<BoxedUpstreamStream>> {
        Box::pin(async move {
            let target_addr = {
                let guard = self
                    .routes
                    .read()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                guard
                    .get(label.share())
                    .cloned()
                    .ok_or_else(|| MobileError::NoRouteForShare(label.share().to_owned()))?
            };

            let Some(ep) = self.endpoints.get_active(&self.pen_id) else {
                return Err(MobileError::Net(NetError::Closed));
            };

            // Reuse an existing open QUIC connection to this host peer when available.
            let conn = {
                let mut pool = self.conns.lock().await;
                if let Some(existing) = pool.get(&target_addr.peer_id)
                    && !existing.is_closed()
                {
                    existing.clone()
                } else {
                    let fresh = ep.connect(target_addr.clone(), ALPN_WEB).await?;
                    pool.insert(target_addr.peer_id, fresh.clone());
                    fresh
                }
            };

            let (send, recv) = conn.open_bi().await?;
            Ok(Box::new(IrohBiStream { send, recv }) as BoxedUpstreamStream)
        })
    }
}

/// Top-level VPN-free Hogman V2 mobile runtime owning a capped Tokio thread pool,
/// lazy per-active-pen `iroh` endpoints, and per-`(pen_id, subpen_id)` loopback
/// blind `CONNECT` SNI-pinning proxies.
pub struct MobileRuntime {
    rt: Option<TokioRuntime>,
    inner: Arc<RuntimeInner>,
}

impl fmt::Debug for MobileRuntime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MobileRuntime")
            .field("worker_threads", &self.inner.worker_threads)
            .field("active_pens", &self.inner.endpoints.active_pen_ids().len())
            .finish()
    }
}

impl Drop for MobileRuntime {
    fn drop(&mut self) {
        if let Some(rt) = self.rt.take() {
            if tokio::runtime::Handle::try_current().is_ok() {
                self.inner.cancel_all_proxies_sync();
                rt.shutdown_background();
            } else {
                let inner = Arc::clone(&self.inner);
                rt.block_on(async move {
                    let _ = tokio::time::timeout(Duration::from_secs(5), inner.shutdown_all()).await;
                });
                rt.shutdown_timeout(Duration::from_secs(2));
            }
        }
    }
}

impl MobileRuntime {
    /// Creates a new capped-thread mobile runtime and installs the `aws-lc-rs`
    /// `rustls` crypto provider.
    pub fn new(config: MobileRuntimeConfig) -> Result<Self> {
        config.validate()?;
        ensure_crypto_provider();

        let rt = TokioRuntimeBuilder::new_multi_thread()
            .worker_threads(config.worker_threads)
            .max_blocking_threads(4)
            .thread_stack_size(1024 * 1024)
            .thread_name("hogman-mobile")
            .enable_all()
            .build()
            .map_err(|err| MobileError::Runtime(format!("failed to build Tokio runtime: {err}")))?;

        let inner = Arc::new(RuntimeInner {
            worker_threads: config.worker_threads,
            endpoints: Arc::new(PenEndpointManager::new()),
            state: StdMutex::new(RuntimeState::default()),
            switch_lock: AsyncMutex::new(()),
            event_listener: StdRwLock::new(None),
        });

        Ok(Self {
            rt: Some(rt),
            inner,
        })
    }

    fn runtime_handle(&self) -> Result<&tokio::runtime::Handle> {
        self.rt
            .as_ref()
            .map(TokioRuntime::handle)
            .ok_or_else(|| MobileError::Runtime("mobile runtime already shut down".into()))
    }

    /// Registers (or clears when `None`) the lifecycle and quarantine event listener.
    pub fn register_event_listener(&self, listener: Option<Arc<dyn MobileEventListener>>) {
        self.inner.set_event_listener(listener);
    }

    /// Synchronously starts a scope on the mobile runtime, returning `(scope_id, loopback_port)`.
    pub fn start_scope(&self, config: ScopeStartConfig) -> Result<(String, u16)> {
        let rt = self
            .rt
            .as_ref()
            .ok_or_else(|| MobileError::Runtime("mobile runtime already shut down".into()))?;
        let inner = Arc::clone(&self.inner);
        rt.block_on(async move { inner.start_scope(config, None).await })
    }

    /// Asynchronously starts a scope on the mobile runtime's capped Tokio pool.
    pub async fn start_scope_async(&self, config: ScopeStartConfig) -> Result<(String, u16)> {
        let handle = self.runtime_handle()?.clone();
        let inner = Arc::clone(&self.inner);
        handle
            .spawn(async move { inner.start_scope(config, None).await })
            .await
            .map_err(|err| MobileError::Runtime(format!("start_scope task failed: {err}")))?
    }

    /// Starts a scope using a caller-provided [`ScopeUpstreamDialer`] (used for
    /// loopback TLS integration tests and custom transport wiring).
    pub async fn start_scope_with_dialer_async(
        &self,
        config: ScopeStartConfig,
        dialer: Arc<dyn ScopeUpstreamDialer>,
    ) -> Result<(String, u16)> {
        let handle = self.runtime_handle()?.clone();
        let inner = Arc::clone(&self.inner);
        handle
            .spawn(async move { inner.start_scope(config, Some(dialer)).await })
            .await
            .map_err(|err| MobileError::Runtime(format!("start_scope task failed: {err}")))?
    }

    /// Synchronously stops a scope and waits for its loopback listener to close.
    pub fn stop_scope(&self, scope_id: &str) -> Result<u16> {
        let rt = self
            .rt
            .as_ref()
            .ok_or_else(|| MobileError::Runtime("mobile runtime already shut down".into()))?;
        let inner = Arc::clone(&self.inner);
        let id = scope_id.to_owned();
        rt.block_on(async move { inner.stop_scope(&id).await })
    }

    /// Asynchronously stops a scope on the mobile runtime's capped Tokio pool.
    pub async fn stop_scope_async(&self, scope_id: &str) -> Result<u16> {
        let handle = self.runtime_handle()?.clone();
        let inner = Arc::clone(&self.inner);
        let id = scope_id.to_owned();
        handle
            .spawn(async move { inner.stop_scope(&id).await })
            .await
            .map_err(|err| MobileError::Runtime(format!("stop_scope task failed: {err}")))?
    }

    /// Synchronously releases active loopback listeners when entering background
    /// while preserving bound port numbers for same-port foreground re-bind.
    pub fn on_background(&self) -> Result<usize> {
        let rt = self
            .rt
            .as_ref()
            .ok_or_else(|| MobileError::Runtime("mobile runtime already shut down".into()))?;
        let inner = Arc::clone(&self.inner);
        Ok(rt.block_on(async move { inner.on_background().await }))
    }

    /// Asynchronously releases active loopback listeners when entering background.
    pub async fn on_background_async(&self) -> Result<usize> {
        let handle = self.runtime_handle()?.clone();
        let inner = Arc::clone(&self.inner);
        handle
            .spawn(async move { inner.on_background().await })
            .await
            .map_err(|err| MobileError::Runtime(format!("on_background task failed: {err}")))
    }

    /// Synchronously handles foreground resume (`sceneWillEnterForeground`):
    /// attempts same-port re-bind for every active scope and triggers `iroh`
    /// `network_change()` on all active pen endpoints.
    pub fn on_foreground(&self) -> Result<ForegroundResumeReport> {
        let rt = self
            .rt
            .as_ref()
            .ok_or_else(|| MobileError::Runtime("mobile runtime already shut down".into()))?;
        let inner = Arc::clone(&self.inner);
        rt.block_on(async move { inner.on_foreground().await })
    }

    /// Asynchronously handles foreground resume on the mobile runtime's Tokio pool.
    pub async fn on_foreground_async(&self) -> Result<ForegroundResumeReport> {
        let handle = self.runtime_handle()?.clone();
        let inner = Arc::clone(&self.inner);
        handle
            .spawn(async move { inner.on_foreground().await })
            .await
            .map_err(|err| MobileError::Runtime(format!("on_foreground task failed: {err}")))?
    }

    /// Synchronously performs Android's serialized pen switch: stops Pen A's
    /// loopback port and awaits teardown before binding and exposing Pen B's port.
    pub fn switch_active_pen(
        &self,
        from_scope_id: Option<&str>,
        to_config: ScopeStartConfig,
    ) -> Result<PenSwitchResult> {
        let rt = self
            .rt
            .as_ref()
            .ok_or_else(|| MobileError::Runtime("mobile runtime already shut down".into()))?;
        let inner = Arc::clone(&self.inner);
        let from_owned = from_scope_id.map(str::to_owned);
        rt.block_on(async move {
            inner
                .switch_active_pen(from_owned.as_deref(), to_config, None)
                .await
        })
    }

    /// Asynchronously performs Android's serialized pen switch with an optional custom dialer.
    pub async fn switch_active_pen_with_dialer_async(
        &self,
        from_scope_id: Option<&str>,
        to_config: ScopeStartConfig,
        dialer: Option<Arc<dyn ScopeUpstreamDialer>>,
    ) -> Result<PenSwitchResult> {
        let handle = self.runtime_handle()?.clone();
        let inner = Arc::clone(&self.inner);
        let from_owned = from_scope_id.map(str::to_owned);
        handle
            .spawn(async move {
                inner
                    .switch_active_pen(from_owned.as_deref(), to_config, dialer)
                    .await
            })
            .await
            .map_err(|err| MobileError::Runtime(format!("switch_active_pen task failed: {err}")))?
    }

    /// Synchronously transitions a scope (or entire pen for a root-pen scope) into
    /// Quarantined state on remote kick / Sub-Pen kick: immediately tears down
    /// loopback listeners, zeroizes in-memory `GMK`, fires the kick callback, and
    /// preserves the pen identity keypair + `pk_recovery` pin.
    pub fn on_revoked(&self, scope_id: &str, reason: impl Into<String>) -> Result<QuarantineReport> {
        let rt = self
            .rt
            .as_ref()
            .ok_or_else(|| MobileError::Runtime("mobile runtime already shut down".into()))?;
        let inner = Arc::clone(&self.inner);
        let id = scope_id.to_owned();
        let reason = reason.into();
        rt.block_on(async move { inner.on_revoked(&id, reason).await })
    }

    /// Asynchronously transitions a scope into Quarantined state.
    pub async fn on_revoked_async(
        &self,
        scope_id: &str,
        reason: impl Into<String>,
    ) -> Result<QuarantineReport> {
        let handle = self.runtime_handle()?.clone();
        let inner = Arc::clone(&self.inner);
        let id = scope_id.to_owned();
        let reason = reason.into();
        handle
            .spawn(async move { inner.on_revoked(&id, reason).await })
            .await
            .map_err(|err| MobileError::Runtime(format!("on_revoked task failed: {err}")))?
    }

    /// Explicitly deletes a pen's preserved identity keypair and `pk_recovery` pin.
    pub fn delete_pen_identity(&self, pen_id: GroupId) -> Result<bool> {
        let rt = self
            .rt
            .as_ref()
            .ok_or_else(|| MobileError::Runtime("mobile runtime already shut down".into()))?;
        let inner = Arc::clone(&self.inner);
        Ok(rt.block_on(async move { inner.delete_pen_identity(pen_id).await }))
    }

    /// Asynchronously deletes a pen's preserved identity keypair and `pk_recovery` pin.
    pub async fn delete_pen_identity_async(&self, pen_id: GroupId) -> Result<bool> {
        let handle = self.runtime_handle()?.clone();
        let inner = Arc::clone(&self.inner);
        handle
            .spawn(async move { inner.delete_pen_identity(pen_id).await })
            .await
            .map_err(|err| MobileError::Runtime(format!("delete_pen_identity task failed: {err}")))
    }

    /// Returns the currently bound loopback port for an active non-quarantined scope.
    pub fn get_scope_port(&self, scope_id: &str) -> Result<u16> {
        self.inner.get_scope_port(scope_id)
    }

    /// Returns the preserved identity metadata (public keys only) for `pen_id`, if present.
    pub fn preserved_identity(&self, pen_id: &GroupId) -> Option<PenIdentitySnapshot> {
        self.inner.preserved_identity_snapshot(pen_id)
    }

    /// Returns a complete non-secret snapshot of active/quarantined scopes and preserved identities.
    pub fn snapshot(&self) -> RuntimeSnapshot {
        self.inner.snapshot()
    }

    /// Returns the active `PenEndpointManager` handle (for local-LAN / integration inspection).
    pub fn endpoint_manager(&self) -> &Arc<PenEndpointManager> {
        &self.inner.endpoints
    }

    /// Cleanly shuts down all active loopback listeners and pen endpoints asynchronously.
    pub async fn shutdown_async(&self) -> Result<()> {
        let handle = self.runtime_handle()?.clone();
        let inner = Arc::clone(&self.inner);
        handle
            .spawn(async move { inner.shutdown_all().await })
            .await
            .map_err(|err| MobileError::Runtime(format!("shutdown task failed: {err}")))
    }
}
