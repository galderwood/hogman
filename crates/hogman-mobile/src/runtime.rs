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
use std::sync::mpsc;
use std::sync::{Arc, Condvar, Mutex as StdMutex, RwLock as StdRwLock};
use std::task::{Context, Poll};
use std::thread::{self, JoinHandle as StdJoinHandle, ThreadId};
use std::time::Duration;

use hogman_dag::{
    ALPN_WEB, AuthorityState, CheckpointBlob, DagError, Ed25519PublicKey, Ed25519SecretKey,
    EntryHash, EquivocationOutcome, Gmk, GroupId, LogOp, ShareLabel, SignedLogEntry, SubPenId,
    validate_pen_apex, validate_pen_slug, validate_share_slug, validate_subpen_slug,
};
use hogman_net::endpoint::{
    CaRootMode, PenEndpointConfig, PenEndpointManager, RevocationAction, RevocationVerifier,
};
use hogman_net::preamble::WebStreamPreamble;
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

/// Timeout applied to individual `iroh::Endpoint::connect` handshakes in [`IrohScopeDialer`].
const IROH_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

fn default_worker_threads() -> usize {
    DEFAULT_WORKER_THREADS
}

fn default_relay_quic_port() -> Option<u16> {
    Some(DEFAULT_RELAY_QUIC_PORT)
}

fn default_min_owner_epoch() -> u64 {
    1
}

/// Cryptographic Genesis pin for a pen's Layer-0 authority log (`#4322 #1`).
///
/// Enforced whenever a pen's Layer-0 [`AuthorityState`] is loaded, replaced, or
/// synced so a compromised registry or relay cannot substitute a fake pen under
/// the same `GroupId` or roll back `owner_epoch` to a superseded epoch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PenGenesisPin {
    /// Pinned non-zero BLAKE3 hash of the pen's `seq = 1` `Genesis` entry.
    pub genesis_hash: EntryHash,
    /// Pinned `pk_owner` Ed25519 public key (Genesis or active owner key).
    pub pk_owner: Ed25519PublicKey,
    /// Monotonic minimum `owner_epoch` floor (`>= 1`).
    #[serde(default = "default_min_owner_epoch")]
    pub min_owner_epoch: u64,
}

impl PenGenesisPin {
    /// Constructs and validates a [`PenGenesisPin`].
    pub fn new(
        genesis_hash: EntryHash,
        pk_owner: Ed25519PublicKey,
        min_owner_epoch: u64,
    ) -> Result<Self> {
        let pin = Self {
            genesis_hash,
            pk_owner,
            min_owner_epoch,
        };
        pin.validate()?;
        Ok(pin)
    }

    /// Derives a Genesis pin from an already-verified [`AuthorityState`].
    pub fn from_authority_state(state: &AuthorityState) -> Self {
        Self {
            genesis_hash: state.genesis_hash(),
            pk_owner: state.genesis_pk_owner(),
            min_owner_epoch: state.owner_epoch(),
        }
    }

    /// Validates pin invariants (non-zero `genesis_hash`, valid Ed25519
    /// `pk_owner`, and `min_owner_epoch >= 1`).
    pub fn validate(&self) -> Result<()> {
        if self.genesis_hash == EntryHash::ZERO {
            return Err(MobileError::Dag(DagError::Unauthorized(
                "expected genesis_hash pin must be non-zero".to_owned(),
            )));
        }
        self.pk_owner.validate()?;
        if self.min_owner_epoch < 1 {
            return Err(MobileError::InvalidArgument(
                "min_owner_epoch must be >= 1".to_owned(),
            ));
        }
        Ok(())
    }

    /// Verifies that `state` belongs to `expected_pen_id`, matches this Genesis
    /// pin (`genesis_hash`, `pk_owner`), and satisfies `owner_epoch >= min_owner_epoch`
    /// via [`AuthorityState::verify_genesis_and_epoch_pin`].
    pub fn verify_state(&self, expected_pen_id: GroupId, state: &AuthorityState) -> Result<()> {
        self.validate()?;
        if state.group_id() != expected_pen_id {
            return Err(MobileError::Dag(DagError::InvalidLog(
                "authority state group_id does not match pen_id".to_owned(),
            )));
        }
        state.verify_genesis_and_epoch_pin(&self.genesis_hash, &self.pk_owner, self.min_owner_epoch)?;
        Ok(())
    }
}

/// Layer-0 authority update batch returned by an optional [`AuthorityLogSyncer`]
/// or fed directly into [`MobileRuntime::apply_pen_authority_batch`].
#[derive(Debug, Clone)]
pub enum AuthoritySyncBatch {
    /// Ordered signed Layer-0 log entries (plus optional [`CheckpointBlob`] for
    /// `EmitCheckpoint` entries).
    Entries(Vec<(SignedLogEntry, Option<CheckpointBlob>)>),

    /// Compacted cold-start spine + checkpoint bundle verified via
    /// [`AuthorityState::from_spine_and_checkpoint_with_pin`] /
    /// [`AuthorityState::from_spine_and_checkpoint_strict`].
    ColdStartSpine {
        genesis: Box<SignedLogEntry>,
        spine_entries: Vec<SignedLogEntry>,
        latest_checkpoint_entry: Box<SignedLogEntry>,
        latest_checkpoint_blob: Box<CheckpointBlob>,
        tail_entries: Vec<(SignedLogEntry, Option<CheckpointBlob>)>,
    },
}

/// Optional async Layer-0 authority log fetcher wired into [`MobileRuntime`].
///
/// Invoked by `MobileRevocationVerifier` after a relay `Access::Deny` hint so
/// the runtime can fetch and cryptographically verify fresh Layer-0 entries
/// before deciding whether this device is actually revoked or the pen is
/// frozen. If no syncer is wired, or if fetching/verifying fails (e.g. device
/// offline), the runtime relies strictly on its locally verified Layer-0
/// [`AuthorityState`] and NEVER trusts a bare relay `Access::Deny`.
pub trait AuthorityLogSyncer: fmt::Debug + Send + Sync + 'static {
    /// Fetches Layer-0 authority updates for `pen_id` after `known_head_seq`
    /// (`0` if no local [`AuthorityState`] is loaded yet).
    fn fetch_authority_updates(
        &self,
        pen_id: GroupId,
        known_head_seq: u64,
        relay_url: Url,
    ) -> BoxFuture<'_, Result<AuthoritySyncBatch>>;
}

/// Summary of a verified Layer-0 authority state update for a pen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorityUpdateOutcome {
    pub pen_id: GroupId,
    pub head_seq: u64,
    pub owner_epoch: u64,
    pub is_frozen: bool,
    pub self_revoked: bool,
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
    authority_state: Option<AuthorityState>,
    genesis_pin: Option<PenGenesisPin>,
}

impl PenState {
    fn new() -> Self {
        Self {
            gmk: None,
            quarantined: false,
            quarantine_reason: None,
            active_scopes: HashSet::new(),
            authority_state: None,
            genesis_pin: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Layer0RevocationVerdict {
    /// Device remains an active, eligible member (or active owner) and pen is not frozen.
    StillActive,
    /// Verified Layer-0 `AuthorityState` confirms this device is revoked or pen is frozen.
    ConfirmedRevoked(String),
}

fn evaluate_layer0_revocation(
    state: &AuthorityState,
    device_pubkey: &Ed25519PublicKey,
) -> Layer0RevocationVerdict {
    if state.is_frozen() {
        return Layer0RevocationVerdict::ConfirmedRevoked(
            "pen is frozen in Layer-0 authority log due to active-epoch equivocation".to_owned(),
        );
    }
    if state.revoked_pubkeys().contains(device_pubkey) {
        return Layer0RevocationVerdict::ConfirmedRevoked(
            "device revoked in Layer-0 authority log".to_owned(),
        );
    }
    if let Some(record) = state.active_devices().get(device_pubkey) {
        if record.key_alg < state.min_sig_alg() {
            return Layer0RevocationVerdict::ConfirmedRevoked(
                "device key algorithm is below Layer-0 min_sig_alg floor".to_owned(),
            );
        }
        return Layer0RevocationVerdict::StillActive;
    }
    if *device_pubkey == state.pk_owner() && state.owner_key_alg() >= state.min_sig_alg() {
        return Layer0RevocationVerdict::StillActive;
    }
    Layer0RevocationVerdict::ConfirmedRevoked(
        "device is no longer an active member in Layer-0 authority log".to_owned(),
    )
}

fn verify_monotonic_replacement(
    existing: &AuthorityState,
    candidate: &AuthorityState,
) -> Result<()> {
    if candidate.group_id() != existing.group_id() {
        return Err(MobileError::Dag(DagError::InvalidLog(
            "authority state group_id mismatch".to_owned(),
        )));
    }
    if candidate.genesis_hash() != existing.genesis_hash() {
        return Err(MobileError::Dag(DagError::Unauthorized(
            "Genesis entry hash mismatch against existing pen authority state".to_owned(),
        )));
    }
    if candidate.owner_epoch() < existing.owner_epoch() {
        return Err(MobileError::Dag(DagError::RollbackRejected(format!(
            "cannot roll back owner_epoch from {} to {}",
            existing.owner_epoch(),
            candidate.owner_epoch()
        ))));
    }
    if candidate.owner_epoch() == existing.owner_epoch() {
        if candidate.head_seq() < existing.head_seq() {
            return Err(MobileError::Dag(DagError::RollbackRejected(format!(
                "cannot roll back head_seq from {} to {} within owner_epoch {}",
                existing.head_seq(),
                candidate.head_seq(),
                existing.owner_epoch()
            ))));
        }
        if candidate.head_seq() == existing.head_seq()
            && candidate.head_hash() != existing.head_hash()
        {
            return Err(MobileError::Dag(DagError::InvalidLog(
                "conflicting authority head_hash at identical (owner_epoch, head_seq)".to_owned(),
            )));
        }
    }
    Ok(())
}

fn updated_pin_after_verified_state(
    existing_pin: Option<&PenGenesisPin>,
    state: &AuthorityState,
) -> PenGenesisPin {
    match existing_pin {
        Some(pin) => PenGenesisPin {
            genesis_hash: pin.genesis_hash,
            pk_owner: pin.pk_owner,
            min_owner_epoch: pin.min_owner_epoch.max(state.owner_epoch()),
        },
        None => PenGenesisPin::from_authority_state(state),
    }
}

struct StagedAuthorityUpdate {
    state: AuthorityState,
    pin: PenGenesisPin,
    equivocation_err: Option<DagError>,
}

fn apply_entries_to_staged(
    pen_id: GroupId,
    staged: &mut AuthorityState,
    entries: impl IntoIterator<Item = (SignedLogEntry, Option<CheckpointBlob>)>,
) -> Result<Option<DagError>> {
    let prev_frozen = staged.is_frozen();
    for (entry, checkpoint_blob) in entries {
        if entry.body.group_id != pen_id {
            return Err(MobileError::Dag(DagError::InvalidLog(
                "authority entry group_id does not match pen_id".to_owned(),
            )));
        }
        if entry.body.seq <= staged.head_seq() {
            let is_rotate_owner = matches!(entry.body.op, LogOp::RotateOwner(_));
            let is_duplicate_rotate = is_rotate_owner
                && entry.body.owner_epoch == staged.owner_epoch()
                && entry
                    .entry_hash()
                    .ok()
                    .is_some_and(|h| staged.entry_hash(entry.body.seq) == Some(h));
            if !is_rotate_owner || is_duplicate_rotate {
                match staged.observe_conflicting_entry(&entry) {
                    Ok(EquivocationOutcome::Identical)
                    | Ok(EquivocationOutcome::IgnoredRetiredEpoch { .. }) => continue,
                    Ok(EquivocationOutcome::Frozen { owner_epoch, seq }) => {
                        return Ok(Some(DagError::Equivocation { owner_epoch, seq }));
                    }
                    Err(err) => {
                        if matches!(err, DagError::Equivocation { .. })
                            || (!prev_frozen && staged.is_frozen())
                        {
                            return Ok(Some(err));
                        }
                        return Err(MobileError::Dag(err));
                    }
                }
            }
        }
        if let Err(err) = staged.apply_entry(entry, checkpoint_blob) {
            if matches!(err, DagError::Equivocation { .. }) || (!prev_frozen && staged.is_frozen())
            {
                return Ok(Some(err));
            }
            return Err(MobileError::Dag(err));
        }
    }
    Ok(None)
}

fn verify_and_stage_batch(
    pen_id: GroupId,
    existing_state: Option<&AuthorityState>,
    existing_pin: Option<&PenGenesisPin>,
    batch: AuthoritySyncBatch,
) -> Result<StagedAuthorityUpdate> {
    match batch {
        AuthoritySyncBatch::ColdStartSpine {
            genesis,
            spine_entries,
            latest_checkpoint_entry,
            latest_checkpoint_blob,
            tail_entries,
        } => {
            let candidate = if let Some(pin) = existing_pin {
                pin.validate()?;
                let mut full_spine = Vec::with_capacity(spine_entries.len() + 1);
                full_spine.push((*genesis).clone());
                if spine_entries.first() == Some(genesis.as_ref()) {
                    full_spine.extend_from_slice(&spine_entries[1..]);
                } else {
                    full_spine.extend_from_slice(&spine_entries);
                }
                AuthorityState::from_spine_and_checkpoint_with_pin(
                    &full_spine,
                    Some(latest_checkpoint_entry.as_ref()),
                    Some(latest_checkpoint_blob.as_ref()),
                    &pin.genesis_hash,
                    &pin.pk_owner,
                    pin.min_owner_epoch,
                    &tail_entries,
                )?
            } else {
                AuthorityState::from_spine_and_checkpoint_strict(
                    genesis.as_ref(),
                    &spine_entries,
                    latest_checkpoint_entry.as_ref(),
                    latest_checkpoint_blob.as_ref(),
                    &tail_entries,
                )?
            };
            if candidate.group_id() != pen_id {
                return Err(MobileError::Dag(DagError::InvalidLog(
                    "cold-start authority state group_id does not match pen_id".to_owned(),
                )));
            }
            if let Some(pin) = existing_pin {
                pin.verify_state(pen_id, &candidate)?;
            }
            if let Some(existing) = existing_state {
                verify_monotonic_replacement(existing, &candidate)?;
            }
            let pin = updated_pin_after_verified_state(existing_pin, &candidate);
            Ok(StagedAuthorityUpdate {
                state: candidate,
                pin,
                equivocation_err: None,
            })
        }
        AuthoritySyncBatch::Entries(entries) => {
            if let Some(existing) = existing_state {
                let mut staged = existing.clone();
                let equivocation_err = apply_entries_to_staged(pen_id, &mut staged, entries)?;
                let pin = updated_pin_after_verified_state(existing_pin, &staged);
                if let Some(orig_pin) = existing_pin {
                    orig_pin.validate()?;
                    if staged.genesis_hash() != orig_pin.genesis_hash {
                        return Err(MobileError::Dag(DagError::Unauthorized(
                            "Genesis entry hash mismatch against pinned genesis_hash".to_owned(),
                        )));
                    }
                    if staged.owner_epoch() < orig_pin.min_owner_epoch {
                        return Err(MobileError::Dag(DagError::RollbackRejected(format!(
                            "authority state owner_epoch {} is below pinned min_owner_epoch {}",
                            staged.owner_epoch(),
                            orig_pin.min_owner_epoch
                        ))));
                    }
                }
                pin.verify_state(pen_id, &staged)?;
                Ok(StagedAuthorityUpdate {
                    state: staged,
                    pin,
                    equivocation_err,
                })
            } else {
                let mut iter = entries.into_iter();
                let Some((first_entry, _)) = iter.next() else {
                    return Err(MobileError::Dag(DagError::InvalidLog(
                        "authority entry batch is empty and no local state exists".to_owned(),
                    )));
                };
                if first_entry.body.group_id != pen_id {
                    return Err(MobileError::Dag(DagError::InvalidLog(
                        "Genesis entry group_id does not match pen_id".to_owned(),
                    )));
                }
                let mut staged = AuthorityState::from_genesis(first_entry)?;
                // Fail fast on Genesis hash mismatch before processing any tail entries.
                if let Some(pin) = existing_pin {
                    pin.validate()?;
                    if staged.genesis_hash() != pin.genesis_hash {
                        return Err(MobileError::Dag(DagError::Unauthorized(
                            "Genesis entry hash mismatch against pinned genesis_hash (possible fake-pen swap)"
                                .to_owned(),
                        )));
                    }
                }
                let equivocation_err = apply_entries_to_staged(pen_id, &mut staged, iter)?;
                if let Some(pin) = existing_pin {
                    pin.verify_state(pen_id, &staged)?;
                }
                let pin = updated_pin_after_verified_state(existing_pin, &staged);
                Ok(StagedAuthorityUpdate {
                    state: staged,
                    pin,
                    equivocation_err,
                })
            }
        }
    }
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

struct ListenerSlotState {
    closed: bool,
    in_flight: usize,
    active_threads: HashMap<ThreadId, usize>,
}

struct RegisteredListener {
    listener: Arc<dyn MobileEventListener>,
    state: StdMutex<ListenerSlotState>,
    drained: Condvar,
}

impl RegisteredListener {
    fn new(listener: Arc<dyn MobileEventListener>) -> Self {
        Self {
            listener,
            state: StdMutex::new(ListenerSlotState {
                closed: false,
                in_flight: 0,
                active_threads: HashMap::new(),
            }),
            drained: Condvar::new(),
        }
    }

    fn mark_closed(&self) {
        let mut st = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        st.closed = true;
        self.drained.notify_all();
    }

    fn invoke(&self, event: &MobileEvent) {
        let tid = thread::current().id();
        {
            let mut st = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if st.closed {
                return;
            }
            st.in_flight += 1;
            *st.active_threads.entry(tid).or_insert(0) += 1;
        }

        struct InFlightGuard<'a> {
            reg: &'a RegisteredListener,
            tid: ThreadId,
        }

        impl Drop for InFlightGuard<'_> {
            fn drop(&mut self) {
                let mut st = self
                    .reg
                    .state
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                st.in_flight = st.in_flight.saturating_sub(1);
                if let Some(depth) = st.active_threads.get_mut(&self.tid) {
                    if *depth <= 1 {
                        st.active_threads.remove(&self.tid);
                    } else {
                        *depth -= 1;
                    }
                }
                if st.closed {
                    self.reg.drained.notify_all();
                }
            }
        }

        let _guard = InFlightGuard { reg: self, tid };
        self.listener.on_event(event);
    }

    fn wait_drained(&self) {
        let tid = thread::current().id();
        let mut st = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        st.closed = true;
        loop {
            let own_depth = st.active_threads.get(&tid).copied().unwrap_or(0);
            if st.in_flight <= own_depth {
                break;
            }
            st = self
                .drained
                .wait(st)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
        }
    }

    fn has_in_flight(&self) -> bool {
        let st = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        st.in_flight > 0
    }
}

#[derive(Default)]
struct ListenerHubState {
    current: Option<Arc<RegisteredListener>>,
    retiring: Vec<Arc<RegisteredListener>>,
}

/// Thread-safe callback registry with a drain barrier guaranteeing that
/// unregistering (`None`), replacing, or destroying the runtime never returns
/// while any earlier callback invocation is still executing on another thread.
#[derive(Default)]
struct ListenerHub {
    state: StdMutex<ListenerHubState>,
}

impl ListenerHub {
    fn emit(&self, event: &MobileEvent) {
        let reg = {
            let guard = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.current.clone()
        };
        if let Some(reg) = reg {
            reg.invoke(event);
        }
    }

    fn emit_all(&self, events: &[MobileEvent]) {
        for event in events {
            self.emit(event);
        }
    }

    fn set_and_drain(&self, listener: Option<Arc<dyn MobileEventListener>>) {
        let new_reg = listener.map(|l| Arc::new(RegisteredListener::new(l)));
        let to_drain = {
            let mut guard = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(old) = std::mem::replace(&mut guard.current, new_reg) {
                old.mark_closed();
                guard.retiring.push(old);
            }
            guard.retiring.clone()
        };

        for reg in to_drain {
            reg.wait_drained();
        }

        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.retiring.retain(|reg| reg.has_in_flight());
    }
}

#[derive(Default)]
struct RuntimeState {
    backgrounded: bool,
    pens: HashMap<GroupId, PenState>,
    identities: HashMap<GroupId, PreservedPenIdentity>,
    scopes: HashMap<String, ScopeState>,
}

struct RuntimeInner {
    worker_threads: usize,
    endpoints: Arc<PenEndpointManager>,
    state: StdMutex<RuntimeState>,
    lifecycle_lock: AsyncMutex<()>,
    event_hub: ListenerHub,
    bg_event_tx: StdMutex<Option<mpsc::Sender<MobileEvent>>>,
    authority_syncer: StdRwLock<Option<Arc<dyn AuthorityLogSyncer>>>,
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
    fn emit(&self, event: &MobileEvent) {
        self.event_hub.emit(event);
    }

    fn emit_all(&self, events: &[MobileEvent]) {
        self.event_hub.emit_all(events);
    }

    fn dispatch_background_events(&self, events: Vec<MobileEvent>) {
        if events.is_empty() {
            return;
        }
        let guard = self
            .bg_event_tx
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(tx) = guard.as_ref() {
            for ev in events {
                if tx.send(ev).is_err() {
                    break;
                }
            }
        }
    }

    fn set_event_listener(&self, listener: Option<Arc<dyn MobileEventListener>>) {
        self.event_hub.set_and_drain(listener);
    }

    fn set_authority_syncer(&self, syncer: Option<Arc<dyn AuthorityLogSyncer>>) {
        let mut guard = self
            .authority_syncer
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = syncer;
    }

    fn authority_syncer(&self) -> Option<Arc<dyn AuthorityLogSyncer>> {
        self.authority_syncer
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    fn set_pen_genesis_pin(&self, pen_id: GroupId, pin: PenGenesisPin) -> Result<()> {
        pin.validate()?;
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let pen = guard.pens.entry(pen_id).or_insert_with(PenState::new);
        if let Some(ref existing_pin) = pen.genesis_pin {
            if existing_pin.genesis_hash != pin.genesis_hash {
                return Err(MobileError::Dag(DagError::Unauthorized(
                    "cannot replace pinned genesis_hash with a different Genesis root".to_owned(),
                )));
            }
            if pin.min_owner_epoch < existing_pin.min_owner_epoch {
                return Err(MobileError::Dag(DagError::RollbackRejected(format!(
                    "cannot lower pinned min_owner_epoch from {} to {}",
                    existing_pin.min_owner_epoch, pin.min_owner_epoch
                ))));
            }
            if existing_pin.pk_owner != pin.pk_owner {
                return Err(MobileError::Dag(DagError::Unauthorized(
                    "cannot replace pinned Genesis pk_owner with a different key".to_owned(),
                )));
            }
        }
        let mut final_pin = pin;
        if let Some(ref state) = pen.authority_state {
            final_pin.verify_state(pen_id, state)?;
            final_pin.min_owner_epoch = final_pin.min_owner_epoch.max(state.owner_epoch());
        }
        pen.genesis_pin = Some(final_pin);
        Ok(())
    }

    fn pen_genesis_pin(&self, pen_id: &GroupId) -> Option<PenGenesisPin> {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.pens.get(pen_id).and_then(|p| p.genesis_pin.clone())
    }

    fn pen_authority_state(&self, pen_id: &GroupId) -> Option<AuthorityState> {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard
            .pens
            .get(pen_id)
            .and_then(|p| p.authority_state.clone())
    }

    fn commit_staged_authority_update(
        &self,
        pen_id: GroupId,
        staged: StagedAuthorityUpdate,
        require_identity_present: bool,
    ) -> Result<AuthorityUpdateOutcome> {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let rt_state = &mut *guard;
        if require_identity_present && !rt_state.identities.contains_key(&pen_id) {
            return Err(MobileError::PenNotFound(pen_id));
        }

        let device_pubkey = rt_state
            .identities
            .get(&pen_id)
            .map(PreservedPenIdentity::device_public_key);

        let pen = rt_state.pens.entry(pen_id).or_insert_with(PenState::new);

        let should_install = match pen.authority_state.as_ref() {
            Some(live) => {
                if staged.state.genesis_hash() != live.genesis_hash() {
                    return Err(MobileError::Dag(DagError::Unauthorized(
                        "Genesis entry hash mismatch against live pen authority state".to_owned(),
                    )));
                }
                if staged.state.owner_epoch() > live.owner_epoch() {
                    true
                } else if staged.state.owner_epoch() < live.owner_epoch() {
                    false
                } else if (staged.state.is_frozen() && !live.is_frozen())
                    || staged.state.head_seq() > live.head_seq()
                {
                    true
                } else if staged.state.head_seq() == live.head_seq() {
                    if staged.state.head_hash() != live.head_hash() {
                        return Err(MobileError::Dag(DagError::InvalidLog(
                            "conflicting authority head_hash at identical (owner_epoch, head_seq)"
                                .to_owned(),
                        )));
                    }
                    false
                } else {
                    false
                }
            }
            None => {
                if let Some(ref live_pin) = pen.genesis_pin {
                    live_pin.verify_state(pen_id, &staged.state)?;
                }
                true
            }
        };

        if should_install {
            let prev_recovery_epoch = pen
                .authority_state
                .as_ref()
                .map(AuthorityState::recovery_epoch);
            let new_recovery_epoch = staged.state.recovery_epoch();
            let new_pk_recovery = staged.state.pk_recovery();
            let updated_pin =
                updated_pin_after_verified_state(pen.genesis_pin.as_ref(), &staged.state);
            pen.authority_state = Some(staged.state);
            pen.genesis_pin = Some(updated_pin);

            if let Some(prev_rec) = prev_recovery_epoch
                && new_recovery_epoch > prev_rec
                && let Some(identity) = rt_state.identities.get_mut(&pen_id)
            {
                identity.pk_recovery = new_pk_recovery;
            }
        } else if pen.genesis_pin.is_none() {
            pen.genesis_pin = Some(staged.pin);
        }

        let active_state = pen
            .authority_state
            .as_ref()
            .expect("pen authority state present after commit");
        let self_revoked = match device_pubkey {
            Some(pk) => matches!(
                evaluate_layer0_revocation(active_state, &pk),
                Layer0RevocationVerdict::ConfirmedRevoked(_)
            ),
            None => active_state.is_frozen(),
        };
        let outcome = AuthorityUpdateOutcome {
            pen_id,
            head_seq: active_state.head_seq(),
            owner_epoch: active_state.owner_epoch(),
            is_frozen: active_state.is_frozen(),
            self_revoked,
        };

        if let Some(equiv_err) = staged.equivocation_err {
            return Err(MobileError::Dag(equiv_err));
        }

        Ok(outcome)
    }

    fn set_pen_authority_state(
        &self,
        pen_id: GroupId,
        state: AuthorityState,
    ) -> Result<AuthorityUpdateOutcome> {
        if state.group_id() != pen_id {
            return Err(MobileError::Dag(DagError::InvalidLog(
                "authority state group_id does not match pen_id".to_owned(),
            )));
        }
        let (existing_state, existing_pin) = {
            let guard = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let pen = guard.pens.get(&pen_id);
            (
                pen.and_then(|p| p.authority_state.clone()),
                pen.and_then(|p| p.genesis_pin.clone()),
            )
        };
        if let Some(ref pin) = existing_pin {
            pin.verify_state(pen_id, &state)?;
        }
        if let Some(ref existing) = existing_state {
            verify_monotonic_replacement(existing, &state)?;
        }
        let pin = updated_pin_after_verified_state(existing_pin.as_ref(), &state);
        self.commit_staged_authority_update(
            pen_id,
            StagedAuthorityUpdate {
                state,
                pin,
                equivocation_err: None,
            },
            false,
        )
    }

    fn apply_pen_authority_batch(
        &self,
        pen_id: GroupId,
        batch: AuthoritySyncBatch,
    ) -> Result<AuthorityUpdateOutcome> {
        let (existing_state, existing_pin) = {
            let guard = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let pen = guard.pens.get(&pen_id);
            (
                pen.and_then(|p| p.authority_state.clone()),
                pen.and_then(|p| p.genesis_pin.clone()),
            )
        };
        let staged = verify_and_stage_batch(
            pen_id,
            existing_state.as_ref(),
            existing_pin.as_ref(),
            batch,
        )?;
        self.commit_staged_authority_update(pen_id, staged, false)
    }

    async fn verify_relay_revocation(
        &self,
        pen_id: GroupId,
        relay_url: Url,
        reason: String,
    ) -> RevocationAction {
        // Step 1: Snapshot pen status and Layer-0 trust anchor without holding the
        // state mutex across any async network sync.
        let (already_quarantined, device_pubkey, existing_state, existing_pin) = {
            let guard = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let pen = guard.pens.get(&pen_id);
            let already_quarantined = pen.is_some_and(|p| p.quarantined);
            let device_pubkey = guard
                .identities
                .get(&pen_id)
                .map(PreservedPenIdentity::device_public_key);
            let existing_state = pen.and_then(|p| p.authority_state.clone());
            let existing_pin = pen.and_then(|p| p.genesis_pin.clone());
            (already_quarantined, device_pubkey, existing_state, existing_pin)
        };

        if already_quarantined {
            return RevocationAction::ShutdownEndpoint;
        }
        if device_pubkey.is_none() {
            warn!(
                %pen_id,
                %relay_url,
                relay_reason = %reason,
                "ignoring unverified relay Access::Deny; pen identity not loaded"
            );
            return RevocationAction::KeepRunning;
        }

        // Step 2: If an optional Layer-0 syncer is wired AND we hold a verified
        // local AuthorityState or Genesis pin anchor, fetch and cryptographically
        // verify Layer-0 updates before deciding. Never accept an unpinned
        // cold-start Genesis from an untrusted network syncer.
        let has_trust_anchor = existing_state.is_some() || existing_pin.is_some();
        if has_trust_anchor && let Some(syncer) = self.authority_syncer() {
            let known_head_seq = existing_state
                .as_ref()
                .map(AuthorityState::head_seq)
                .unwrap_or(0);
            match syncer
                .fetch_authority_updates(pen_id, known_head_seq, relay_url.clone())
                .await
            {
                Ok(AuthoritySyncBatch::Entries(ref entries)) if entries.is_empty() => {}
                Ok(batch) => {
                    match verify_and_stage_batch(
                        pen_id,
                        existing_state.as_ref(),
                        existing_pin.as_ref(),
                        batch,
                    ) {
                        Ok(staged) => {
                            if let Err(err) =
                                self.commit_staged_authority_update(pen_id, staged, true)
                            {
                                warn!(
                                    %pen_id,
                                    %relay_url,
                                    error = %err,
                                    "Layer-0 sync commit reported authority error; evaluating verified state"
                                );
                            }
                        }
                        Err(err) => {
                            warn!(
                                %pen_id,
                                %relay_url,
                                error = %err,
                                "rejected unverifiable Layer-0 sync batch after relay Access::Deny; keeping verified local state"
                            );
                        }
                    }
                }
                Err(err) => {
                    warn!(
                        %pen_id,
                        %relay_url,
                        error = %err,
                        "Layer-0 authority sync failed after relay Access::Deny; relying on locally verified Layer-0 state"
                    );
                }
            }
        }

        // Step 3: Decide strictly from the locally verified Layer-0 AuthorityState.
        enum LocalCheck {
            AlreadyQuarantined,
            ConfirmedRevoked(String),
            StillActive,
            NoVerifiedState,
        }

        let verdict = {
            let guard = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let pen = guard.pens.get(&pen_id);
            if pen.is_some_and(|p| p.quarantined) {
                LocalCheck::AlreadyQuarantined
            } else if let (Some(identity), Some(state)) = (
                guard.identities.get(&pen_id),
                pen.and_then(|p| p.authority_state.as_ref()),
            ) {
                let pin_ok = match pen.and_then(|p| p.genesis_pin.as_ref()) {
                    Some(pin) => pin.verify_state(pen_id, state).is_ok(),
                    None => state.group_id() == pen_id,
                };
                if !pin_ok {
                    LocalCheck::NoVerifiedState
                } else {
                    match evaluate_layer0_revocation(state, &identity.device_public_key()) {
                        Layer0RevocationVerdict::ConfirmedRevoked(dag_reason) => {
                            LocalCheck::ConfirmedRevoked(dag_reason)
                        }
                        Layer0RevocationVerdict::StillActive => LocalCheck::StillActive,
                    }
                }
            } else {
                LocalCheck::NoVerifiedState
            }
        };

        match verdict {
            LocalCheck::AlreadyQuarantined => RevocationAction::ShutdownEndpoint,
            LocalCheck::ConfirmedRevoked(dag_reason) => {
                let full_reason = if reason.is_empty() {
                    dag_reason
                } else {
                    format!("{dag_reason} (relay hint: {reason})")
                };
                if let Ok((_report, events)) = self.on_revoked_pen(pen_id, full_reason).await {
                    // Dispatch on the dedicated non-Tokio event thread so native callbacks
                    // may safely call blocking FFI APIs re-entrantly without panicking.
                    self.dispatch_background_events(events);
                }
                RevocationAction::ShutdownEndpoint
            }
            LocalCheck::StillActive => {
                warn!(
                    %pen_id,
                    %relay_url,
                    relay_reason = %reason,
                    "ignoring unverified relay Access::Deny; device remains active in Layer-0 authority log"
                );
                RevocationAction::KeepRunning
            }
            LocalCheck::NoVerifiedState => {
                warn!(
                    %pen_id,
                    %relay_url,
                    relay_reason = %reason,
                    "ignoring unverified relay Access::Deny; device remains active in Layer-0 authority log (no verified Layer-0 revocation present)"
                );
                RevocationAction::KeepRunning
            }
        }
    }

    fn is_backgrounded(&self) -> bool {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.backgrounded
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
        let _lifecycle = self.lifecycle_lock.lock().await;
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
    ) -> Result<((String, u16), Vec<MobileEvent>)> {
        let _lifecycle = self.lifecycle_lock.lock().await;
        self.start_scope_locked(config, custom_dialer).await
    }

    async fn start_scope_locked(
        self: &Arc<Self>,
        config: ScopeStartConfig,
        custom_dialer: Option<Arc<dyn ScopeUpstreamDialer>>,
    ) -> Result<((String, u16), Vec<MobileEvent>)> {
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
                // If no other scopes use this pen or it was quarantined, deactivate the endpoint.
                let should_deactivate = {
                    let guard = self
                        .state
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    guard
                        .pens
                        .get(&pen_id)
                        .map(|p| p.active_scopes.is_empty() || p.quarantined)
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
                let pen_entry = guard.pens.entry(pen_id).or_insert_with(PenState::new);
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
            let should_deactivate = {
                let guard = self
                    .state
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                guard
                    .pens
                    .get(&pen_id)
                    .map(|p| p.active_scopes.is_empty() || p.quarantined)
                    .unwrap_or(true)
            };
            if should_deactivate {
                let _ = self.endpoints.deactivate_pen(pen_id.as_bytes()).await;
            }
            return Err(err);
        }

        info!(scope_id = %scope_id, port = bound_port, "mobile scope started");
        let events = vec![MobileEvent::ScopeStarted {
            scope_id: scope_id.clone(),
            pen_id,
            subpen_id,
            port: bound_port,
        }];

        Ok(((scope_id, bound_port), events))
    }

    async fn stop_scope(&self, scope_id: &str) -> Result<(u16, Vec<MobileEvent>)> {
        let _lifecycle = self.lifecycle_lock.lock().await;
        self.stop_scope_locked(scope_id).await
    }

    async fn stop_scope_locked(&self, scope_id: &str) -> Result<(u16, Vec<MobileEvent>)> {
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
                    if let Some(mut gmk) = pen.gmk.take() {
                        gmk.zeroize();
                    }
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
        let events = vec![MobileEvent::ScopeStopped {
            scope_id: scope_id.to_owned(),
            pen_id,
            port,
        }];
        Ok((port, events))
    }

    /// Gracefully suspends all active loopback proxy listeners (e.g. on
    /// `sceneDidEnterBackground`), preserving each scope's last bound port so
    /// [`on_foreground`] can reclaim the exact same port upon resume.
    async fn on_background(&self) -> usize {
        let _lifecycle = self.lifecycle_lock.lock().await;
        let proxies: Vec<BlindConnectProxy> = {
            let mut guard = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.backgrounded = true;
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
    async fn on_foreground(&self) -> Result<(ForegroundResumeReport, Vec<MobileEvent>)> {
        let _lifecycle = self.lifecycle_lock.lock().await;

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
            guard.backgrounded = false;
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
        let mut events = Vec::new();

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

            // Re-attach proxy only if runtime is foregrounded and scope is still active & non-quarantined.
            let mut discarded_proxy = None;
            {
                let mut guard = self
                    .state
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let is_bg = guard.backgrounded;
                match guard.scopes.get_mut(&item.scope_id) {
                    Some(scope) if !is_bg && !scope.quarantined => {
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
                events.push(MobileEvent::ScopePortChanged {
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

        let report = ForegroundResumeReport {
            scopes: statuses.clone(),
            any_webview_recreate_required,
            network_change_notified_pens: active_pens,
        };
        events.push(MobileEvent::ForegroundResumed {
            any_webview_recreate_required,
            network_change_notified_pens: active_pens,
            scopes: statuses,
        });

        Ok((report, events))
    }

    /// Serialized Android pen switch helper: tears down Pen A's loopback port
    /// (and awaits full socket/endpoint closure) strictly BEFORE exposing Pen B's
    /// loopback port.
    async fn switch_active_pen(
        self: &Arc<Self>,
        from_scope_id: Option<&str>,
        to_config: ScopeStartConfig,
        custom_dialer: Option<Arc<dyn ScopeUpstreamDialer>>,
    ) -> (Result<PenSwitchResult>, Vec<MobileEvent>) {
        let _lifecycle = self.lifecycle_lock.lock().await;
        let mut events = Vec::new();

        // Pre-validate `to_config` before tearing down Pen A so invalid JSON/config
        // does not unnecessarily kill the active pen.
        let preview = match to_config.validate_and_decode() {
            Ok(p) => p,
            Err(err) => return (Err(err), events),
        };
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
                    return (Err(MobileError::ScopeNotFound(from_id.to_owned())), events);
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
            match self.stop_scope_locked(&id).await {
                Ok((port, stop_events)) => {
                    events.extend(stop_events);
                    stopped_scopes.push((id, port));
                }
                Err(err) => return (Err(err), events),
            }
        }

        // Only after Pen A's loopback port(s) and endpoint have fully closed do we
        // bind and expose Pen B's loopback port.
        let (active_scope_id, active_port) =
            match self.start_scope_locked(to_config, custom_dialer).await {
                Ok((res, start_events)) => {
                    events.extend(start_events);
                    res
                }
                Err(err) => return (Err(err), events),
            };

        events.push(MobileEvent::PenSwitched {
            stopped_scopes: stopped_scopes.clone(),
            active_scope_id: active_scope_id.clone(),
            active_port,
        });

        (
            Ok(PenSwitchResult {
                stopped_scopes,
                active_scope_id,
                active_port,
            }),
            events,
        )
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
    async fn on_revoked(
        &self,
        scope_id: &str,
        reason: String,
    ) -> Result<(QuarantineReport, Vec<MobileEvent>)> {
        let _lifecycle = self.lifecycle_lock.lock().await;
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
            self.on_revoked_pen_locked(pen_id, reason).await
        } else {
            self.on_revoked_subpen_locked(scope_id, reason).await
        }
    }

    /// Quarantines an entire pen (root scope + all Sub-Pen scopes, or even when
    /// no root scope or no active scopes exist), tearing down all loopback proxies
    /// and the `iroh` endpoint, explicitly zeroizing `GMK`, preserving the pen
    /// identity keypair & `pk_recovery` pin, and returning quarantine events to emit.
    async fn on_revoked_pen(
        &self,
        pen_id: GroupId,
        reason: String,
    ) -> Result<(QuarantineReport, Vec<MobileEvent>)> {
        let _lifecycle = self.lifecycle_lock.lock().await;
        self.on_revoked_pen_locked(pen_id, reason).await
    }

    async fn on_revoked_pen_locked(
        &self,
        pen_id: GroupId,
        reason: String,
    ) -> Result<(QuarantineReport, Vec<MobileEvent>)> {
        struct AffectedScope {
            scope_id: String,
            subpen_id: Option<SubPenId>,
            scope_kind: String,
            proxy: Option<BlindConnectProxy>,
        }

        let (affected, pen_slug, pk_recovery, gmk_zeroized) = {
            let mut guard = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let Some(identity) = guard.identities.get(&pen_id) else {
                return Err(MobileError::PenNotFound(pen_id));
            };
            let pk_recovery = identity.pk_recovery;
            let pen_slug = identity.pen_slug.clone();

            let mut gmk_zeroized = false;
            let pen = guard.pens.entry(pen_id).or_insert_with(PenState::new);
            if let Some(mut gmk) = pen.gmk.take() {
                gmk.zeroize();
                gmk_zeroized = true;
            }
            pen.quarantined = true;
            pen.quarantine_reason = Some(reason.clone());
            pen.active_scopes.clear();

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

            (affected, pen_slug, pk_recovery, gmk_zeroized)
        };

        // Tear down every affected loopback listener and the pen's iroh Endpoint
        // strictly BEFORE returning events for native kick callback delivery.
        let mut affected = affected;
        affected.sort_by(|a, b| a.scope_id.cmp(&b.scope_id));

        let mut quarantined_scopes = Vec::with_capacity(affected.len());
        let mut events = Vec::with_capacity(affected.len() + 1);
        let mut had_root_pen_event = false;
        for item in affected {
            if let Some(proxy) = item.proxy {
                proxy.shutdown().await;
            }
            if item.scope_kind == "pen" {
                had_root_pen_event = true;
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
        // When quarantining a pen with zero active scopes or only Sub-Pen scopes,
        // also emit a pen-level quarantine event so native hosts purge root pen caches.
        if !had_root_pen_event {
            events.push(MobileEvent::ScopeQuarantined {
                scope_id: pen_slug,
                pen_id,
                subpen_id: None,
                scope_kind: "pen".to_owned(),
                purge_webview_data: true,
                identity_preserved: true,
                reason: reason.clone(),
            });
        }
        let _ = self.endpoints.deactivate_pen(pen_id.as_bytes()).await;

        info!(
            %pen_id,
            scopes = ?quarantined_scopes,
            "pen quarantined; GMK zeroized and identity + pk_recovery preserved"
        );

        Ok((
            QuarantineReport {
                pen_id,
                quarantined_scopes,
                gmk_zeroized,
                identity_preserved: true,
                pk_recovery,
                reason,
            },
            events,
        ))
    }

    async fn on_revoked_subpen_locked(
        &self,
        scope_id: &str,
        reason: String,
    ) -> Result<(QuarantineReport, Vec<MobileEvent>)> {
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

        let events = vec![MobileEvent::ScopeQuarantined {
            scope_id: scope_id.to_owned(),
            pen_id,
            subpen_id,
            scope_kind: "subpen".to_owned(),
            purge_webview_data: true,
            identity_preserved: true,
            reason: reason.clone(),
        }];

        info!(
            scope_id = %scope_id,
            %pen_id,
            "sub-pen scope quarantined; loopback closed and identity + pk_recovery preserved"
        );

        Ok((
            QuarantineReport {
                pen_id,
                quarantined_scopes: vec![scope_id.to_owned()],
                gmk_zeroized,
                identity_preserved: true,
                pk_recovery,
                reason,
            },
            events,
        ))
    }

    /// Explicitly deletes a pen's preserved identity keypair and `pk_recovery` pin
    /// (called ONLY upon explicit user deletion, never automatically on remote kick).
    async fn delete_pen_identity(&self, pen_id: GroupId) -> bool {
        let _lifecycle = self.lifecycle_lock.lock().await;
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

/// Layer-0 DAG-verified revocation verifier wired into `hogman-net`'s
/// `ManagedPenEndpoint` monitor (`#4324` Blocker #1).
///
/// Treats home relay `Access::Deny` strictly as an untrusted hint rather than a
/// cloud kill-switch: verifies revocation/freeze against the pen's Layer-0
/// [`AuthorityState`] (optionally syncing verified entries via an
/// [`AuthorityLogSyncer`] first) and ONLY wipes `GMK`, quarantines the pen, and
/// returns [`RevocationAction::ShutdownEndpoint`] when Layer-0 confirms this
/// device is revoked or the pen is frozen. Otherwise returns
/// [`RevocationAction::KeepRunning`].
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
        relay_url: Url,
        reason: String,
    ) -> BoxFuture<'_, RevocationAction> {
        Box::pin(async move {
            let Some(rt) = self.runtime.upgrade() else {
                return RevocationAction::ShutdownEndpoint;
            };
            rt.verify_relay_revocation(GroupId::from_bytes(pen_id), relay_url, reason)
                .await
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
        fqdn: &'a str,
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

            // Reuse an existing open QUIC connection when available, dropping the pool
            // mutex BEFORE awaiting `ep.connect(...)` so a slow/dead peer never stalls
            // dials to other hosts.
            let cached_conn = {
                let mut pool = self.conns.lock().await;
                match pool.get(&target_addr.peer_id) {
                    Some(existing) if !existing.is_closed() => Some(existing.clone()),
                    Some(_) => {
                        pool.remove(&target_addr.peer_id);
                        None
                    }
                    None => None,
                }
            };

            let conn = match cached_conn {
                Some(existing) => existing,
                None => {
                    let fresh = tokio::time::timeout(
                        IROH_CONNECT_TIMEOUT,
                        ep.connect(target_addr.clone(), ALPN_WEB),
                    )
                    .await
                    .map_err(|_| {
                        MobileError::Net(NetError::Connection(format!(
                            "timed out connecting to host peer for share {:?}",
                            label.share()
                        )))
                    })??;
                    let mut pool = self.conns.lock().await;
                    pool.insert(target_addr.peer_id, fresh.clone());
                    fresh
                }
            };

            let (mut send, recv) = match conn.open_bi().await {
                Ok(streams) => streams,
                Err(err) => {
                    // Evict stale/broken cached connection so the next dial reconnects cleanly.
                    self.conns.lock().await.remove(&target_addr.peer_id);
                    return Err(err.into());
                }
            };

            // Send the canonical V2 `ALPN_WEB` stream target preamble before handing the
            // bi-stream back to the blind CONNECT proxy to flush raw TLS ClientHello bytes.
            if let Err(err) = (WebStreamPreamble {
                target_fqdn: fqdn.to_owned(),
                gossip_entries_cbor: Vec::new(),
            })
            .write_to(&mut send)
            .await
            {
                self.conns.lock().await.remove(&target_addr.peer_id);
                return Err(err.into());
            }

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
    event_thread: Option<StdJoinHandle<()>>,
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
        // 1. Clear listener and block until all in-flight C callbacks return completely
        //    (while `self.rt` is still alive so re-entrant FFI calls finish cleanly).
        self.inner.set_event_listener(None);

        // 2. Tear down all loopback proxies, endpoints, and Tokio worker tasks so no
        //    background monitors can emit additional events.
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

        // 3. Close the background event queue and join the dedicated dispatcher thread.
        {
            let mut tx_guard = self
                .inner
                .bg_event_tx
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let _ = tx_guard.take();
        }
        if let Some(jh) = self.event_thread.take()
            && jh.thread().id() != thread::current().id()
        {
            let _ = jh.join();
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

        let (event_tx, event_rx) = mpsc::channel::<MobileEvent>();
        let inner = Arc::new(RuntimeInner {
            worker_threads: config.worker_threads,
            endpoints: Arc::new(PenEndpointManager::new()),
            state: StdMutex::new(RuntimeState::default()),
            lifecycle_lock: AsyncMutex::new(()),
            event_hub: ListenerHub::default(),
            bg_event_tx: StdMutex::new(Some(event_tx)),
            authority_syncer: StdRwLock::new(None),
        });

        let dispatcher_inner = Arc::downgrade(&inner);
        let event_thread = thread::Builder::new()
            .name("hogman-mobile-events".to_owned())
            .stack_size(1024 * 1024)
            .spawn(move || {
                while let Ok(event) = event_rx.recv() {
                    let Some(inner) = dispatcher_inner.upgrade() else {
                        break;
                    };
                    inner.emit(&event);
                }
            })
            .map_err(|err| {
                MobileError::Runtime(format!(
                    "failed to spawn mobile event dispatcher thread: {err}"
                ))
            })?;

        Ok(Self {
            rt: Some(rt),
            inner,
            event_thread: Some(event_thread),
        })
    }

    fn runtime_handle(&self) -> Result<&tokio::runtime::Handle> {
        self.rt
            .as_ref()
            .map(TokioRuntime::handle)
            .ok_or_else(|| MobileError::Runtime("mobile runtime already shut down".into()))
    }

    /// Registers (or clears when `None`) the lifecycle and quarantine event listener,
    /// blocking until all in-flight invocations of any previous listener have returned.
    pub fn register_event_listener(&self, listener: Option<Arc<dyn MobileEventListener>>) {
        self.inner.set_event_listener(listener);
    }

    /// Registers (or clears when `None`) the optional Layer-0 authority log
    /// syncer invoked by `MobileRevocationVerifier` after a relay `Access::Deny`.
    pub fn set_authority_syncer(&self, syncer: Option<Arc<dyn AuthorityLogSyncer>>) {
        self.inner.set_authority_syncer(syncer);
    }

    /// Pins a pen's expected Genesis root `(genesis_hash, pk_owner, min_owner_epoch)`.
    ///
    /// Enforced whenever Layer-0 [`AuthorityState`] is loaded, updated, or synced.
    pub fn set_pen_genesis_pin(&self, pen_id: GroupId, pin: PenGenesisPin) -> Result<()> {
        self.inner.set_pen_genesis_pin(pen_id, pin)
    }

    /// Returns the active [`PenGenesisPin`] recorded for `pen_id`, if any.
    pub fn pen_genesis_pin(&self, pen_id: &GroupId) -> Option<PenGenesisPin> {
        self.inner.pen_genesis_pin(pen_id)
    }

    /// Installs or monotonically updates a pen's verified Layer-0 [`AuthorityState`],
    /// enforcing any pinned [`PenGenesisPin`] (`verify_genesis_pin` + `min_owner_epoch`).
    pub fn set_pen_authority_state(
        &self,
        pen_id: GroupId,
        state: AuthorityState,
    ) -> Result<AuthorityUpdateOutcome> {
        self.inner.set_pen_authority_state(pen_id, state)
    }

    /// Applies and cryptographically verifies a single signed Layer-0 authority
    /// log entry against `pen_id`'s [`AuthorityState`] and [`PenGenesisPin`].
    pub fn apply_pen_authority_entry(
        &self,
        pen_id: GroupId,
        entry: SignedLogEntry,
        checkpoint_blob: Option<CheckpointBlob>,
    ) -> Result<AuthorityUpdateOutcome> {
        self.inner.apply_pen_authority_batch(
            pen_id,
            AuthoritySyncBatch::Entries(vec![(entry, checkpoint_blob)]),
        )
    }

    /// Applies and cryptographically verifies a batch of Layer-0 entries or a
    /// cold-start spine+checkpoint bundle against `pen_id`'s [`AuthorityState`]
    /// and [`PenGenesisPin`].
    pub fn apply_pen_authority_batch(
        &self,
        pen_id: GroupId,
        batch: AuthoritySyncBatch,
    ) -> Result<AuthorityUpdateOutcome> {
        self.inner.apply_pen_authority_batch(pen_id, batch)
    }

    /// Returns a clone of the pen's locally verified Layer-0 [`AuthorityState`], if loaded.
    pub fn pen_authority_state(&self, pen_id: &GroupId) -> Option<AuthorityState> {
        self.inner.pen_authority_state(pen_id)
    }

    /// Returns the Layer-0 [`RevocationVerifier`] wired into every active pen endpoint.
    pub fn revocation_verifier(&self) -> Arc<dyn RevocationVerifier> {
        Arc::new(MobileRevocationVerifier {
            runtime: Arc::downgrade(&self.inner),
        })
    }

    /// Returns `true` if the runtime is currently marked backgrounded.
    pub fn is_backgrounded(&self) -> bool {
        self.inner.is_backgrounded()
    }

    /// Synchronously starts a scope on the mobile runtime, returning `(scope_id, loopback_port)`.
    pub fn start_scope(&self, config: ScopeStartConfig) -> Result<(String, u16)> {
        let rt = self
            .rt
            .as_ref()
            .ok_or_else(|| MobileError::Runtime("mobile runtime already shut down".into()))?;
        let inner = Arc::clone(&self.inner);
        let (res, events) = rt.block_on(async move { inner.start_scope(config, None).await })?;
        self.inner.emit_all(&events);
        Ok(res)
    }

    /// Asynchronously starts a scope on the mobile runtime's capped Tokio pool.
    pub async fn start_scope_async(&self, config: ScopeStartConfig) -> Result<(String, u16)> {
        let handle = self.runtime_handle()?.clone();
        let inner = Arc::clone(&self.inner);
        let (res, events) = handle
            .spawn(async move { inner.start_scope(config, None).await })
            .await
            .map_err(|err| MobileError::Runtime(format!("start_scope task failed: {err}")))??;
        self.inner.emit_all(&events);
        Ok(res)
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
        let (res, events) = handle
            .spawn(async move { inner.start_scope(config, Some(dialer)).await })
            .await
            .map_err(|err| MobileError::Runtime(format!("start_scope task failed: {err}")))??;
        self.inner.emit_all(&events);
        Ok(res)
    }

    /// Synchronously stops a scope and waits for its loopback listener to close.
    pub fn stop_scope(&self, scope_id: &str) -> Result<u16> {
        let rt = self
            .rt
            .as_ref()
            .ok_or_else(|| MobileError::Runtime("mobile runtime already shut down".into()))?;
        let inner = Arc::clone(&self.inner);
        let id = scope_id.to_owned();
        let (port, events) = rt.block_on(async move { inner.stop_scope(&id).await })?;
        self.inner.emit_all(&events);
        Ok(port)
    }

    /// Asynchronously stops a scope on the mobile runtime's capped Tokio pool.
    pub async fn stop_scope_async(&self, scope_id: &str) -> Result<u16> {
        let handle = self.runtime_handle()?.clone();
        let inner = Arc::clone(&self.inner);
        let id = scope_id.to_owned();
        let (port, events) = handle
            .spawn(async move { inner.stop_scope(&id).await })
            .await
            .map_err(|err| MobileError::Runtime(format!("stop_scope task failed: {err}")))??;
        self.inner.emit_all(&events);
        Ok(port)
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
        let (report, events) = rt.block_on(async move { inner.on_foreground().await })?;
        self.inner.emit_all(&events);
        Ok(report)
    }

    /// Asynchronously handles foreground resume on the mobile runtime's Tokio pool.
    pub async fn on_foreground_async(&self) -> Result<ForegroundResumeReport> {
        let handle = self.runtime_handle()?.clone();
        let inner = Arc::clone(&self.inner);
        let (report, events) = handle
            .spawn(async move { inner.on_foreground().await })
            .await
            .map_err(|err| MobileError::Runtime(format!("on_foreground task failed: {err}")))??;
        self.inner.emit_all(&events);
        Ok(report)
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
        let (res, events) = rt.block_on(async move {
            inner
                .switch_active_pen(from_owned.as_deref(), to_config, None)
                .await
        });
        self.inner.emit_all(&events);
        res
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
        let (res, events) = handle
            .spawn(async move {
                inner
                    .switch_active_pen(from_owned.as_deref(), to_config, dialer)
                    .await
            })
            .await
            .map_err(|err| MobileError::Runtime(format!("switch_active_pen task failed: {err}")))?;
        self.inner.emit_all(&events);
        res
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
        let (report, events) = rt.block_on(async move { inner.on_revoked(&id, reason).await })?;
        self.inner.emit_all(&events);
        Ok(report)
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
        let (report, events) = handle
            .spawn(async move { inner.on_revoked(&id, reason).await })
            .await
            .map_err(|err| MobileError::Runtime(format!("on_revoked task failed: {err}")))??;
        self.inner.emit_all(&events);
        Ok(report)
    }

    /// Synchronously quarantines an entire pen by `pen_id` (even when no root-pen
    /// scope is active or only Sub-Pen scopes exist), zeroizing in-memory `GMK`s,
    /// shutting down all loopback proxies and the pen's `iroh` endpoint, firing
    /// quarantine callbacks, and preserving the pen identity + `pk_recovery` pin.
    pub fn on_revoked_pen(
        &self,
        pen_id: GroupId,
        reason: impl Into<String>,
    ) -> Result<QuarantineReport> {
        let rt = self
            .rt
            .as_ref()
            .ok_or_else(|| MobileError::Runtime("mobile runtime already shut down".into()))?;
        let inner = Arc::clone(&self.inner);
        let reason = reason.into();
        let (report, events) =
            rt.block_on(async move { inner.on_revoked_pen(pen_id, reason).await })?;
        self.inner.emit_all(&events);
        Ok(report)
    }

    /// Asynchronously quarantines an entire pen by `pen_id`.
    pub async fn on_revoked_pen_async(
        &self,
        pen_id: GroupId,
        reason: impl Into<String>,
    ) -> Result<QuarantineReport> {
        let handle = self.runtime_handle()?.clone();
        let inner = Arc::clone(&self.inner);
        let reason = reason.into();
        let (report, events) = handle
            .spawn(async move { inner.on_revoked_pen(pen_id, reason).await })
            .await
            .map_err(|err| MobileError::Runtime(format!("on_revoked_pen task failed: {err}")))??;
        self.inner.emit_all(&events);
        Ok(report)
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

#[cfg(test)]
mod tests {
    use std::sync::OnceLock;
    use std::sync::atomic::{AtomicBool, Ordering};

    use hogman_dag::{
        AddDeviceOp, DirectorySnapshot, GeneratedRecoveryBundle, GenesisOp, HybridKemKeyPair,
        PROTOCOL_VERSION, RevokeDeviceOp, SigAlg, UnsignedLogEntry, WrapAlg, compute_key_commit,
        encrypt_directory, sign_device_pop, wrap_gmk,
    };

    use super::*;

    struct TestLayer0Pen {
        pen_id: GroupId,
        sk_owner: Ed25519SecretKey,
        rec_bundle: GeneratedRecoveryBundle,
        mobile_sk: Ed25519SecretKey,
        gmk: Gmk,
        state: AuthorityState,
    }

    impl TestLayer0Pen {
        fn create() -> Self {
            let sk_owner = Ed25519SecretKey::generate().expect("sk_owner");
            let pk_owner = sk_owner.public_key();
            let (pen_id, rec_bundle) =
                GeneratedRecoveryBundle::generate_for_genesis(&pk_owner, WrapAlg::X25519MlKem768)
                    .expect("recovery bundle");

            let init_sk = Ed25519SecretKey::generate().expect("init_sk");
            let init_pk = init_sk.public_key();
            let init_kem = HybridKemKeyPair::generate().expect("init_kem");
            let init_ek = init_kem.public_key().expect("init_ek");
            let init_pop = sign_device_pop(&init_sk, &pen_id, &init_ek).expect("init_pop");

            let gmk = Gmk::generate().expect("gmk");
            let key_commit = compute_key_commit(&pen_id, 1, 1, &gmk);
            let init_wrap = wrap_gmk(&gmk, &init_ek, &pen_id, 1, 1, &init_pk).expect("init_wrap");
            let rec_wrap = wrap_gmk(
                &gmk,
                &rec_bundle.ek_recovery,
                &pen_id,
                1,
                1,
                &rec_bundle.pk_recovery,
            )
            .expect("rec_wrap");
            let dir = encrypt_directory(
                &gmk,
                &pen_id,
                1,
                1,
                1,
                &pk_owner,
                &DirectorySnapshot::default(),
            )
            .expect("dir");

            let genesis = UnsignedLogEntry {
                protocol_version: PROTOCOL_VERSION,
                group_id: pen_id,
                seq: 1,
                prev_hash: EntryHash::ZERO,
                owner_epoch: 1,
                recovery_epoch: 1,
                author: pk_owner,
                co_signer: None,
                sig_alg: SigAlg::Ed25519,
                wrap_alg: Some(WrapAlg::X25519MlKem768),
                op: LogOp::Genesis(Box::new(GenesisOp {
                    pk_owner,
                    owner_key_alg: SigAlg::Ed25519,
                    pk_recovery: rec_bundle.pk_recovery,
                    recovery_key_alg: SigAlg::Ed25519,
                    ek_recovery: rec_bundle.ek_recovery.clone(),
                    enc_dk_recovery: rec_bundle.enc_dk_recovery.clone(),
                    initial_device_pubkey: init_pk,
                    initial_device_key_alg: SigAlg::Ed25519,
                    initial_device_ek: init_ek,
                    initial_device_pop: init_pop,
                    initial_device_is_host: false,
                    initial_device_wrap: init_wrap,
                    recovery_wrap: rec_wrap,
                    key_commit,
                    directory: dir,
                    min_sig_alg: SigAlg::Ed25519,
                    min_wrap_alg: WrapAlg::X25519MlKem768,
                })),
            }
            .sign(&sk_owner)
            .expect("sign genesis");

            let mut state = AuthorityState::from_genesis(genesis).expect("from_genesis");

            // Add the mobile device as an active member (seq = 2).
            let mobile_sk = Ed25519SecretKey::generate().expect("mobile_sk");
            let mobile_pk = mobile_sk.public_key();
            let mobile_kem = HybridKemKeyPair::generate().expect("mobile_kem");
            let mobile_ek = mobile_kem.public_key().expect("mobile_ek");
            let mobile_pop = sign_device_pop(&mobile_sk, &pen_id, &mobile_ek).expect("mobile_pop");
            let mobile_wrap =
                wrap_gmk(&gmk, &mobile_ek, &pen_id, 1, 1, &mobile_pk).expect("mobile_wrap");
            let add_entry = UnsignedLogEntry {
                protocol_version: PROTOCOL_VERSION,
                group_id: pen_id,
                seq: 2,
                prev_hash: state.head_hash(),
                owner_epoch: 1,
                recovery_epoch: 1,
                author: pk_owner,
                co_signer: None,
                sig_alg: SigAlg::Ed25519,
                wrap_alg: Some(WrapAlg::X25519MlKem768),
                op: LogOp::AddDevice(Box::new(AddDeviceOp {
                    device_pubkey: mobile_pk,
                    device_key_alg: SigAlg::Ed25519,
                    device_ek: mobile_ek,
                    device_pop: mobile_pop,
                    is_host: false,
                    device_wrap: mobile_wrap,
                })),
            }
            .sign(&sk_owner)
            .expect("sign add_device");
            state.apply_entry(add_entry, None).expect("apply add_device");

            Self {
                pen_id,
                sk_owner,
                rec_bundle,
                mobile_sk,
                gmk,
                state,
            }
        }

        fn scope_config(&self, pen_slug: &str) -> ScopeStartConfig {
            ScopeStartConfig {
                scope_id: None,
                pen_id: self.pen_id,
                pen_slug: pen_slug.to_owned(),
                subpen_id: None,
                subpen_slug: None,
                pen_apex: "pens.example".to_owned(),
                transport_secret_key_hex: hex::encode(self.mobile_sk.as_bytes()),
                pk_recovery: self.rec_bundle.pk_recovery,
                gmk_hex: Some(hex::encode(self.gmk.as_bytes())),
                allowed_relay_urls: Vec::new(),
                relay_quic_port: None,
                preferred_port: 0,
                share_routes: Vec::new(),
                allow_relay_disabled: true,
            }
        }

        fn sign_revoke_mobile(&self) -> SignedLogEntry {
            let new_gmk = Gmk::generate().expect("new_gmk");
            let next_gmk_epoch = self.state.max_seen_gmk_epoch() + 1;
            let owner_epoch = self.state.owner_epoch();
            let next_seq = self.state.head_seq() + 1;
            let pk_owner = self.sk_owner.public_key();
            let kc = compute_key_commit(&self.pen_id, owner_epoch, next_gmk_epoch, &new_gmk);
            let rec_wrap = wrap_gmk(
                &new_gmk,
                &self.rec_bundle.ek_recovery,
                &self.pen_id,
                owner_epoch,
                next_gmk_epoch,
                &self.rec_bundle.pk_recovery,
            )
            .expect("rec_wrap");
            let dir = encrypt_directory(
                &new_gmk,
                &self.pen_id,
                next_seq,
                owner_epoch,
                next_gmk_epoch,
                &pk_owner,
                &DirectorySnapshot::default(),
            )
            .expect("dir");

            UnsignedLogEntry {
                protocol_version: PROTOCOL_VERSION,
                group_id: self.pen_id,
                seq: next_seq,
                prev_hash: self.state.head_hash(),
                owner_epoch,
                recovery_epoch: self.state.recovery_epoch(),
                author: pk_owner,
                co_signer: None,
                sig_alg: SigAlg::Ed25519,
                wrap_alg: Some(WrapAlg::X25519MlKem768),
                op: LogOp::RevokeDevice(Box::new(RevokeDeviceOp {
                    device_pubkey: self.mobile_sk.public_key(),
                    gmk_epoch: next_gmk_epoch,
                    key_commit: kc,
                    recovery_wrap: rec_wrap,
                    directory: dir,
                })),
            }
            .sign(&self.sk_owner)
            .expect("sign revoke_device")
        }
    }

    fn test_scope_config(pen_id: GroupId, pen_slug: &str) -> ScopeStartConfig {
        let sk = Ed25519SecretKey::generate().expect("sk");
        let rec = Ed25519SecretKey::generate().expect("rec");
        let gmk = Gmk::generate().expect("gmk");
        ScopeStartConfig {
            scope_id: None,
            pen_id,
            pen_slug: pen_slug.to_owned(),
            subpen_id: None,
            subpen_slug: None,
            pen_apex: "pens.example".to_owned(),
            transport_secret_key_hex: hex::encode(sk.as_bytes()),
            pk_recovery: rec.public_key(),
            gmk_hex: Some(hex::encode(gmk.as_bytes())),
            allowed_relay_urls: Vec::new(),
            relay_quic_port: None,
            preferred_port: 0,
            share_routes: Vec::new(),
            allow_relay_disabled: true,
        }
    }

    struct ReentrantBgListener {
        runtime: Arc<OnceLock<Arc<MobileRuntime>>>,
        ran_outside_tokio: Arc<AtomicBool>,
        reentrant_stop_ok: Arc<AtomicBool>,
        done: Arc<(StdMutex<bool>, Condvar)>,
    }

    impl fmt::Debug for ReentrantBgListener {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("ReentrantBgListener").finish_non_exhaustive()
        }
    }

    impl MobileEventListener for ReentrantBgListener {
        fn on_event(&self, event: &MobileEvent) {
            if let MobileEvent::ScopeQuarantined { scope_id, .. } = event
                && scope_id == "alpha"
            {
                // Must execute on the dedicated non-Tokio dispatcher thread.
                let outside_tokio = tokio::runtime::Handle::try_current().is_err();
                self.ran_outside_tokio
                    .store(outside_tokio, Ordering::SeqCst);

                if let Some(rt) = self.runtime.get() {
                    // Blocking FFI-style call from inside a background revocation callback
                    // MUST NOT panic with "Cannot start a runtime from within a runtime".
                    let stopped = rt.stop_scope("beta").is_ok();
                    self.reentrant_stop_ok.store(stopped, Ordering::SeqCst);
                }

                let (lock, cv) = &*self.done;
                let mut finished = lock.lock().expect("lock");
                *finished = true;
                cv.notify_all();
            }
        }
    }

    #[test]
    fn background_revocation_verifier_dispatches_outside_tokio_and_allows_reentrant_calls() {
        let runtime = Arc::new(MobileRuntime::new(MobileRuntimeConfig::default()).expect("rt"));
        let pen_a_dag = TestLayer0Pen::create();
        let pen_a = pen_a_dag.pen_id;
        let pen_b = GroupId::generate().expect("pen b");

        runtime
            .start_scope(pen_a_dag.scope_config("alpha"))
            .expect("start alpha");
        runtime
            .set_pen_authority_state(pen_a, pen_a_dag.state.clone())
            .expect("set pen_a authority state");
        runtime
            .start_scope(test_scope_config(pen_b, "beta"))
            .expect("start beta");

        let rt_slot = Arc::new(OnceLock::new());
        rt_slot.set(Arc::clone(&runtime)).expect("set rt");
        let ran_outside_tokio = Arc::new(AtomicBool::new(false));
        let reentrant_stop_ok = Arc::new(AtomicBool::new(false));
        let done = Arc::new((StdMutex::new(false), Condvar::new()));

        runtime.register_event_listener(Some(Arc::new(ReentrantBgListener {
            runtime: Arc::clone(&rt_slot),
            ran_outside_tokio: Arc::clone(&ran_outside_tokio),
            reentrant_stop_ok: Arc::clone(&reentrant_stop_ok),
            done: Arc::clone(&done),
        })));

        // First: a bare relay Access::Deny while this device is STILL active in Layer-0
        // MUST return KeepRunning and leave GMK + pen intact (no cloud kill-switch!).
        let verifier = MobileRevocationVerifier {
            runtime: Arc::downgrade(&runtime.inner),
        };
        let handle = runtime.runtime_handle().expect("handle").clone();
        let relay = Url::parse("https://relay.example.invalid").expect("url");
        let relay_clone = relay.clone();
        let bare_action = runtime.rt.as_ref().expect("rt").block_on(async move {
            handle
                .spawn(async move {
                    verifier
                        .verify_revocation(*pen_a.as_bytes(), relay_clone, "bare-relay-deny".into())
                        .await
                })
                .await
                .expect("verifier task")
        });
        assert_eq!(bare_action, RevocationAction::KeepRunning);
        let snap_mid = runtime.preserved_identity(&pen_a).expect("pen_a identity");
        assert!(!snap_mid.pen_quarantined);
        assert!(snap_mid.has_gmk_in_memory);

        // Apply a real Layer-0 RevokeDevice entry for this mobile device.
        let revoke_entry = pen_a_dag.sign_revoke_mobile();
        let update = runtime
            .apply_pen_authority_entry(pen_a, revoke_entry, None)
            .expect("apply revoke_device");
        assert!(update.self_revoked);

        // Now invoke MobileRevocationVerifier from inside the runtime's own Tokio worker pool,
        // mirroring `hogman-net`'s background relay revocation monitor.
        let verifier = MobileRevocationVerifier {
            runtime: Arc::downgrade(&runtime.inner),
        };
        let handle = runtime.runtime_handle().expect("handle").clone();
        let action = runtime.rt.as_ref().expect("rt").block_on(async move {
            handle
                .spawn(async move {
                    verifier
                        .verify_revocation(*pen_a.as_bytes(), relay, "remote-kick".into())
                        .await
                })
                .await
                .expect("verifier task")
        });
        assert_eq!(action, RevocationAction::ShutdownEndpoint);

        let (lock, cv) = &*done;
        let finished = lock.lock().expect("lock");
        let (finished, timeout) = cv
            .wait_timeout_while(finished, Duration::from_secs(5), |f| !*f)
            .expect("condvar");
        assert!(!timeout.timed_out(), "background revocation callback timed out");
        assert!(*finished);

        assert!(
            ran_outside_tokio.load(Ordering::SeqCst),
            "background revocation callback must execute on a non-Tokio dispatcher thread"
        );
        assert!(
            reentrant_stop_ok.load(Ordering::SeqCst),
            "re-entrant blocking stop_scope inside background callback must succeed without panic"
        );
        assert!(matches!(
            runtime.get_scope_port("beta"),
            Err(MobileError::ScopeNotFound(_))
        ));

        // Break Arc cycle inside listener before dropping runtime.
        runtime.register_event_listener(None);
    }

    #[test]
    fn start_scope_bind_failure_deactivates_endpoint_without_leaking() {
        let runtime = MobileRuntime::new(MobileRuntimeConfig::default()).expect("rt");
        let pen_id = GroupId::generate().expect("pen id");

        // Occupy a loopback port so BlindConnectProxy::bind fails.
        let occupied = std::net::TcpListener::bind("127.0.0.1:0").expect("bind occupied");
        let occupied_port = occupied.local_addr().expect("addr").port();

        let mut cfg = test_scope_config(pen_id, "leakcheck");
        cfg.preferred_port = occupied_port;

        let err = runtime
            .start_scope(cfg)
            .expect_err("occupied port must fail bind");
        assert!(matches!(err, MobileError::BindFailed { .. }));
        assert!(
            runtime.endpoint_manager().get_active(pen_id.as_bytes()).is_none(),
            "failed start_scope must not leak an active pen endpoint"
        );
        drop(occupied);
    }

    struct SlowBgListener {
        entered: Arc<(StdMutex<bool>, Condvar)>,
        exited: Arc<AtomicBool>,
    }

    impl fmt::Debug for SlowBgListener {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("SlowBgListener").finish_non_exhaustive()
        }
    }

    impl MobileEventListener for SlowBgListener {
        fn on_event(&self, event: &MobileEvent) {
            if matches!(event, MobileEvent::ScopeQuarantined { .. }) {
                {
                    let (lock, cv) = &*self.entered;
                    let mut flag = lock.lock().expect("lock");
                    *flag = true;
                    cv.notify_all();
                }
                thread::sleep(Duration::from_millis(80));
                self.exited.store(true, Ordering::SeqCst);
            }
        }
    }

    #[test]
    fn mobile_runtime_drop_drains_in_flight_background_callback() {
        let runtime = MobileRuntime::new(MobileRuntimeConfig::default()).expect("rt");
        let pen_dag = TestLayer0Pen::create();
        let pen_id = pen_dag.pen_id;
        runtime
            .start_scope(pen_dag.scope_config("dropdrain"))
            .expect("start scope");
        runtime
            .set_pen_authority_state(pen_id, pen_dag.state.clone())
            .expect("set authority state");
        runtime
            .apply_pen_authority_entry(pen_id, pen_dag.sign_revoke_mobile(), None)
            .expect("apply revoke_device");

        let entered = Arc::new((StdMutex::new(false), Condvar::new()));
        let exited = Arc::new(AtomicBool::new(false));
        runtime.register_event_listener(Some(Arc::new(SlowBgListener {
            entered: Arc::clone(&entered),
            exited: Arc::clone(&exited),
        })));

        // Trigger a verified background revocation event onto the dedicated dispatcher thread.
        let verifier = MobileRevocationVerifier {
            runtime: Arc::downgrade(&runtime.inner),
        };
        let handle = runtime.runtime_handle().expect("handle").clone();
        let relay = Url::parse("https://relay.example.invalid").expect("url");
        let action = runtime.rt.as_ref().expect("rt").block_on(async move {
            handle
                .spawn(async move {
                    verifier
                        .verify_revocation(*pen_id.as_bytes(), relay, "bg-drop-test".into())
                        .await
                })
                .await
                .expect("verifier")
        });
        assert_eq!(action, RevocationAction::ShutdownEndpoint);

        // Wait until the dispatcher thread is actively inside `SlowBgListener::on_event`.
        {
            let (lock, cv) = &*entered;
            let guard = lock.lock().expect("lock");
            let (_g, timeout) = cv
                .wait_timeout_while(guard, Duration::from_secs(5), |f| !*f)
                .expect("wait");
            assert!(!timeout.timed_out());
        }
        assert!(!exited.load(Ordering::SeqCst));

        // Dropping MobileRuntime MUST block until the in-flight background callback exits.
        drop(runtime);
        assert!(
            exited.load(Ordering::SeqCst),
            "MobileRuntime::drop returned before in-flight background callback completed"
        );
    }
}
