//! Public configuration, snapshot, event, authority sync, and identity types for [`super::MobileRuntime`].

use std::collections::HashMap;
use std::fmt;
use std::net::SocketAddr;

use hogman_dag::{
    AuthorityState, CheckpointBlob, DagError, Ed25519PublicKey, Ed25519SecretKey, EntryHash, Gmk,
    GroupId, SignedLogEntry, SubPenId, validate_pen_apex, validate_pen_slug, validate_share_slug,
    validate_subpen_slug,
};
use hogman_net::transport::{BoxFuture, PeerEndpointAddr, peer_id_to_endpoint_id};
use serde::{Deserialize, Serialize};
use url::Url;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::proxy::ScopeProxyPolicy;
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
        state.verify_genesis_and_epoch_pin(
            &self.genesis_hash,
            &self.pk_owner,
            self.min_owner_epoch,
        )?;
        Ok(())
    }
}

/// Layer-0 authority update batch returned by an optional [`AuthorityLogSyncer`]
/// or fed directly into [`super::MobileRuntime::apply_pen_authority_batch`].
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

/// Optional async Layer-0 authority log fetcher wired into [`super::MobileRuntime`].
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

/// Configuration for initializing [`super::MobileRuntime`].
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
pub(super) struct ValidatedScopeConfig {
    pub(super) scope_id: String,
    pub(super) pen_id: GroupId,
    pub(super) pen_slug: String,
    pub(super) subpen_id: Option<SubPenId>,
    pub(super) subpen_slug: Option<String>,
    pub(super) pen_apex: String,
    pub(super) transport_secret_key: Ed25519SecretKey,
    pub(super) pk_recovery: Ed25519PublicKey,
    pub(super) gmk: Option<Gmk>,
    pub(super) allowed_relay_urls: Vec<Url>,
    pub(super) relay_quic_port: Option<u16>,
    pub(super) preferred_port: u16,
    pub(super) routes: HashMap<String, PeerEndpointAddr>,
    pub(super) allow_relay_disabled: bool,
    pub(super) policy: ScopeProxyPolicy,
}

impl ScopeStartConfig {
    pub(super) fn validate_and_decode(&self) -> Result<ValidatedScopeConfig> {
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
    pub(super) transport_secret_key: Ed25519SecretKey,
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

/// Per-scope status reported by [`super::MobileRuntime::on_foreground`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeForegroundStatus {
    pub scope_id: String,
    pub previous_port: u16,
    pub current_port: u16,
    pub rebound_same_port: bool,
    pub requires_webview_recreate: bool,
}

/// Aggregate result of [`super::MobileRuntime::on_foreground`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForegroundResumeReport {
    pub scopes: Vec<ScopeForegroundStatus>,
    pub any_webview_recreate_required: bool,
    pub network_change_notified_pens: usize,
}

/// Result of an Android serialized pen switch via [`super::MobileRuntime::switch_active_pen`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PenSwitchResult {
    pub stopped_scopes: Vec<(String, u16)>,
    pub active_scope_id: String,
    pub active_port: u16,
}

/// Outcome of a quarantine transition triggered by [`super::MobileRuntime::on_revoked`].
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
