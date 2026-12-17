//! Public configuration, snapshot, event, authority sync, and identity types for [`super::MobileRuntime`].

use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::net::SocketAddr;
use std::time::{SystemTime, UNIX_EPOCH};

use hogman_dag::{
    AuthorityState, CheckpointBlob, DagError, Ed25519PublicKey, Ed25519SecretKey, EntryHash,
    FreshnessAttestation, Gmk, GrantId, GroupId, LogOp, SigAlg, SignedLogEntry, SubPenId, WrapAlg,
    validate_pen_apex, validate_pen_slug, validate_share_slug, validate_subpen_slug,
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

pub(super) fn current_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Cryptographic Genesis and monotonic head/attestation pin for a pen's Layer-0 authority log
/// (`#4322 #1`, `C3`, `M1`).
///
/// Enforced whenever a pen's Layer-0 [`AuthorityState`] is loaded, replaced, or
/// synced (including cold starts after an app restart when in-memory state is empty)
/// so a compromised registry or relay cannot substitute a fake pen under the same
/// `GroupId`, roll back `owner_epoch`, serve an older same-epoch spine from before a
/// `RevokeDevice` or `RaiseAlgFloor`, fork at `head_seq`, jump over unlinked
/// compaction, or replay an older-epoch recovery [`FreshnessAttestation`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PenGenesisPin {
    /// Pinned non-zero BLAKE3 hash of the pen's `seq = 1` `Genesis` entry.
    pub genesis_hash: EntryHash,
    /// Pinned `pk_owner` Ed25519 public key (Genesis or active owner key).
    pub pk_owner: Ed25519PublicKey,
    /// Monotonic minimum `owner_epoch` floor (`>= 1`).
    #[serde(default = "default_min_owner_epoch")]
    pub min_owner_epoch: u64,
    /// Monotonic verified `head_seq` pinned within `min_owner_epoch` (`0` before first verified sync).
    #[serde(default)]
    pub head_seq: u64,
    /// Pinned 32-byte `head_hash` at `head_seq` within `min_owner_epoch`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_hash: Option<[u8; 32]>,
    /// Whether `head_seq` itself was an `EmitCheckpoint` entry.
    #[serde(default)]
    pub head_is_checkpoint: bool,
    /// Rolling prefix-chain commitment at `head_seq`, if recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix_chain_hash: Option<[u8; 32]>,
    /// Monotonic high-water `owner_epoch` observed on verified recovery-signed
    /// [`FreshnessAttestation`]s (`M1`).
    #[serde(default)]
    pub max_attestation_owner_epoch: u64,
    /// Monotonic high-water `recovery_epoch` observed on verified recovery-signed
    /// [`FreshnessAttestation`]s (`M1`).
    #[serde(default)]
    pub max_attestation_recovery_epoch: u64,
    /// Monotonic minimum signature algorithm floor observed on verified authority states.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_sig_alg: Option<SigAlg>,
    /// Monotonic minimum wrap algorithm floor observed on verified authority states.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_wrap_alg: Option<WrapAlg>,
    /// Revoked device public keys pinned within `min_owner_epoch` (cleared on `RotateOwner`).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub revoked_pubkeys: BTreeSet<Ed25519PublicKey>,
    /// Revoked `CertGrant` IDs pinned within `min_owner_epoch` (cleared on `RotateOwner`).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub revoked_grants: BTreeSet<GrantId>,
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
            head_seq: 0,
            head_hash: None,
            head_is_checkpoint: false,
            prefix_chain_hash: None,
            max_attestation_owner_epoch: min_owner_epoch,
            max_attestation_recovery_epoch: 1,
            min_sig_alg: None,
            min_wrap_alg: None,
            revoked_pubkeys: BTreeSet::new(),
            revoked_grants: BTreeSet::new(),
        };
        pin.validate()?;
        Ok(pin)
    }

    /// Derives a full Genesis + head/checkpoint/attestation pin from an already-verified
    /// [`AuthorityState`].
    pub fn from_authority_state(state: &AuthorityState) -> Self {
        let head_seq = state.head_seq();
        let head_hash = if head_seq > 0 {
            Some(state.head_hash().0)
        } else {
            None
        };
        let head_is_checkpoint = state
            .checkpoint()
            .is_some_and(|cp| cp.blob.seq == head_seq)
            || state
                .entry(head_seq)
                .is_some_and(|e| matches!(e.body.op, LogOp::EmitCheckpoint(_)));
        let pch = state.prefix_chain_hash();
        let prefix_chain_hash = if pch == EntryHash::ZERO {
            None
        } else {
            Some(pch.0)
        };
        let att = state.latest_freshness_attestation();
        Self {
            genesis_hash: state.genesis_hash(),
            pk_owner: state.genesis_pk_owner(),
            min_owner_epoch: state.owner_epoch(),
            head_seq,
            head_hash,
            head_is_checkpoint,
            prefix_chain_hash,
            max_attestation_owner_epoch: att.owner_epoch.max(state.owner_epoch()),
            max_attestation_recovery_epoch: att.recovery_epoch.max(state.recovery_epoch()),
            min_sig_alg: Some(state.min_sig_alg()),
            min_wrap_alg: Some(state.min_wrap_alg()),
            revoked_pubkeys: state.revoked_pubkeys().clone(),
            revoked_grants: state.revoked_grants().clone(),
        }
    }

    /// Returns a monotonically advanced copy of this pin after verifying `state`.
    pub fn advance_from_state(&self, state: &AuthorityState) -> Self {
        let from_state = Self::from_authority_state(state);
        let new_min_owner_epoch = self.min_owner_epoch.max(state.owner_epoch());
        let (head_seq, head_hash, head_is_checkpoint, prefix_chain_hash, revoked_pubkeys, revoked_grants) =
            if state.owner_epoch() > self.min_owner_epoch {
                (
                    from_state.head_seq,
                    from_state.head_hash,
                    from_state.head_is_checkpoint,
                    from_state.prefix_chain_hash,
                    from_state.revoked_pubkeys,
                    from_state.revoked_grants,
                )
            } else if state.owner_epoch() == self.min_owner_epoch
                && (self.head_seq == 0 || state.head_seq() >= self.head_seq)
            {
                let mut merged_revoked_pubkeys = self.revoked_pubkeys.clone();
                merged_revoked_pubkeys.extend(from_state.revoked_pubkeys);
                let mut merged_revoked_grants = self.revoked_grants.clone();
                merged_revoked_grants.extend(from_state.revoked_grants);
                (
                    from_state.head_seq,
                    from_state.head_hash,
                    from_state.head_is_checkpoint,
                    from_state.prefix_chain_hash.or(self.prefix_chain_hash),
                    merged_revoked_pubkeys,
                    merged_revoked_grants,
                )
            } else {
                (
                    self.head_seq,
                    self.head_hash,
                    self.head_is_checkpoint,
                    self.prefix_chain_hash,
                    self.revoked_pubkeys.clone(),
                    self.revoked_grants.clone(),
                )
            };
        Self {
            genesis_hash: self.genesis_hash,
            pk_owner: self.pk_owner,
            min_owner_epoch: new_min_owner_epoch,
            head_seq,
            head_hash,
            head_is_checkpoint,
            prefix_chain_hash,
            max_attestation_owner_epoch: self
                .max_attestation_owner_epoch
                .max(from_state.max_attestation_owner_epoch)
                .max(new_min_owner_epoch),
            max_attestation_recovery_epoch: self
                .max_attestation_recovery_epoch
                .max(from_state.max_attestation_recovery_epoch)
                .max(1),
            min_sig_alg: match (self.min_sig_alg, from_state.min_sig_alg) {
                (Some(a), Some(b)) => Some(a.max(b)),
                (a, b) => a.or(b),
            },
            min_wrap_alg: match (self.min_wrap_alg, from_state.min_wrap_alg) {
                (Some(a), Some(b)) => Some(a.max(b)),
                (a, b) => a.or(b),
            },
            revoked_pubkeys,
            revoked_grants,
        }
    }

    /// Validates pin invariants (non-zero `genesis_hash`, valid Ed25519
    /// `pk_owner`, `min_owner_epoch >= 1`, and non-zero `head_hash` when `head_seq > 0`).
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
        if self.head_seq > 0 {
            match self.head_hash {
                Some(h) if h != [0u8; 32] => {}
                _ => {
                    return Err(MobileError::InvalidArgument(
                        "head_hash must be present and non-zero when head_seq > 0".to_owned(),
                    ));
                }
            }
        }
        Ok(())
    }

    /// Verifies that `state` belongs to `expected_pen_id`, matches this Genesis
    /// pin (`genesis_hash`, `pk_owner`), satisfies `owner_epoch >= min_owner_epoch`,
    /// carries a valid embedded recovery [`FreshnessAttestation`] satisfying the
    /// persisted `(max_attestation_owner_epoch, max_attestation_recovery_epoch)`
    /// high-water marks (`M1`), respects monotonic algorithm floors, and satisfies
    /// the persisted intra-epoch `(head_seq, head_hash, head_is_checkpoint,
    /// prefix_chain_hash, revoked_pubkeys, revoked_grants)` pin (`C3`).
    pub fn verify_state(&self, expected_pen_id: GroupId, state: &AuthorityState) -> Result<()> {
        self.verify_state_with_freshness(expected_pen_id, state, None)
    }

    /// Same as [`Self::verify_state`], additionally accepting an optional recovery-signed
    /// [`FreshnessAttestation`] `(attestation, now_unix)` to authorize same-epoch compacted
    /// checkpoint jumps (`cp.blob.seq >= self.head_seq + 2`).
    pub fn verify_state_with_freshness(
        &self,
        expected_pen_id: GroupId,
        state: &AuthorityState,
        freshness: Option<(&FreshnessAttestation, i64)>,
    ) -> Result<()> {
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
        let min_att_owner_epoch = self.max_attestation_owner_epoch.max(self.min_owner_epoch);
        let min_att_recovery_epoch = self.max_attestation_recovery_epoch.max(1);
        state.verify_latest_freshness_attestation_pinned(
            current_unix_secs(),
            min_att_owner_epoch,
            min_att_recovery_epoch,
        )?;
        if let Some(pin_min_sig) = self.min_sig_alg
            && state.min_sig_alg() < pin_min_sig
        {
            return Err(MobileError::Dag(DagError::RollbackRejected(format!(
                "candidate authority state lowered min_sig_alg from {:?} to {:?}",
                pin_min_sig,
                state.min_sig_alg()
            ))));
        }
        if let Some(pin_min_wrap) = self.min_wrap_alg
            && state.min_wrap_alg() < pin_min_wrap
        {
            return Err(MobileError::Dag(DagError::RollbackRejected(format!(
                "candidate authority state lowered min_wrap_alg from {:?} to {:?}",
                pin_min_wrap,
                state.min_wrap_alg()
            ))));
        }

        if self.head_seq > 0 && state.owner_epoch() == self.min_owner_epoch {
            if state.head_seq() < self.head_seq {
                return Err(MobileError::Dag(DagError::RollbackRejected(format!(
                    "cannot roll back head_seq from pinned {} to {} within owner_epoch {}",
                    self.head_seq,
                    state.head_seq(),
                    self.min_owner_epoch
                ))));
            }
            let pinned_head_hash = EntryHash(self.head_hash.ok_or_else(|| {
                MobileError::InvalidArgument(
                    "head_hash missing on pin with head_seq > 0".to_owned(),
                )
            })?);
            if state.head_seq() == self.head_seq {
                if state.head_hash() != pinned_head_hash {
                    return Err(MobileError::Dag(DagError::InvalidLog(format!(
                        "intra-epoch fork/equivocation detected at pinned head seq {} within owner_epoch {}",
                        self.head_seq, self.min_owner_epoch
                    ))));
                }
                if let Some(pin_pch) = self.prefix_chain_hash
                    && state.prefix_chain_hash().0 != pin_pch
                {
                    return Err(MobileError::Dag(DagError::InvalidLog(format!(
                        "intra-epoch fork/equivocation detected: prefix_chain_hash mismatch at pinned head seq {} within owner_epoch {}",
                        self.head_seq, self.min_owner_epoch
                    ))));
                }
            } else if let Some(observed_hash) = state.entry_hash(self.head_seq) {
                if observed_hash != pinned_head_hash {
                    return Err(MobileError::Dag(DagError::InvalidLog(format!(
                        "intra-epoch fork/equivocation detected at pinned seq {} within owner_epoch {}",
                        self.head_seq, self.min_owner_epoch
                    ))));
                }
            } else {
                let Some(cp) = state.checkpoint() else {
                    return Err(MobileError::Dag(DagError::InvalidLog(format!(
                        "authority state omits pinned seq {} without a covering checkpoint",
                        self.head_seq
                    ))));
                };
                if cp.blob.seq <= self.head_seq || state.head_seq() <= self.head_seq {
                    return Err(MobileError::Dag(DagError::InvalidLog(format!(
                        "authority state omits pinned seq {} despite checkpoint seq {}",
                        self.head_seq, cp.blob.seq
                    ))));
                }
                if cp.blob.genesis_hash != self.genesis_hash {
                    return Err(MobileError::Dag(DagError::Unauthorized(
                        "checkpoint blob genesis_hash does not match pinned genesis_hash"
                            .to_owned(),
                    )));
                }
                if cp.blob.last_spine_seq == self.head_seq
                    && cp.blob.last_spine_hash != pinned_head_hash
                {
                    return Err(MobileError::Dag(DagError::InvalidLog(
                        "checkpoint blob last_spine_hash diverges from pinned head_hash".to_owned(),
                    )));
                }
                if cp.blob.seq == self.head_seq.saturating_add(1) {
                    if cp.blob.prev_hash != pinned_head_hash {
                        return Err(MobileError::Dag(DagError::InvalidLog(
                            "checkpoint prev_hash does not match pinned head_hash".to_owned(),
                        )));
                    }
                    if let Some(pin_pch) = self.prefix_chain_hash
                        && cp.blob.prefix_chain_hash.0 != pin_pch
                    {
                        return Err(MobileError::Dag(DagError::InvalidLog(
                            "checkpoint prefix_chain_hash does not match pinned prefix_chain_hash"
                                .to_owned(),
                        )));
                    }
                    if self.head_is_checkpoint
                        && (cp.blob.prev_checkpoint_seq != Some(self.head_seq)
                            || cp.blob.prev_checkpoint_hash != Some(pinned_head_hash))
                    {
                        return Err(MobileError::Dag(DagError::InvalidLog(
                            "checkpoint prev_checkpoint link does not match pinned checkpoint"
                                .to_owned(),
                        )));
                    }
                    if let Some(pin_min_sig) = self.min_sig_alg
                        && cp.blob.min_sig_alg < pin_min_sig
                    {
                        return Err(MobileError::Dag(DagError::RollbackRejected(format!(
                            "checkpoint lowered min_sig_alg from {:?} to {:?}",
                            pin_min_sig, cp.blob.min_sig_alg
                        ))));
                    }
                    if let Some(pin_min_wrap) = self.min_wrap_alg
                        && cp.blob.min_wrap_alg < pin_min_wrap
                    {
                        return Err(MobileError::Dag(DagError::RollbackRejected(format!(
                            "checkpoint lowered min_wrap_alg from {:?} to {:?}",
                            pin_min_wrap, cp.blob.min_wrap_alg
                        ))));
                    }
                    if !self.revoked_pubkeys.is_subset(&cp.blob.revoked_pubkeys) {
                        return Err(MobileError::Dag(DagError::RollbackRejected(
                            "checkpoint dropped pinned revoked_pubkeys within the same owner_epoch"
                                .to_owned(),
                        )));
                    }
                    if !self.revoked_grants.is_subset(&cp.blob.revoked_grants) {
                        return Err(MobileError::Dag(DagError::RollbackRejected(
                            "checkpoint dropped pinned revoked_grants within the same owner_epoch"
                                .to_owned(),
                        )));
                    }
                } else if self.head_is_checkpoint
                    && cp.blob.prev_checkpoint_seq == Some(self.head_seq)
                {
                    if cp.blob.prev_checkpoint_hash != Some(pinned_head_hash) {
                        return Err(MobileError::Dag(DagError::InvalidLog(
                            "checkpoint prev_checkpoint_hash diverges from pinned checkpoint head_hash"
                                .to_owned(),
                        )));
                    }
                } else if let Some((att, now_unix)) = freshness {
                    state.verify_freshness_attestation(att, now_unix)?;
                    if att.owner_epoch != state.owner_epoch()
                        || att.owner_epoch < min_att_owner_epoch
                        || att.recovery_epoch != state.recovery_epoch()
                        || att.recovery_epoch < min_att_recovery_epoch
                    {
                        return Err(MobileError::Dag(DagError::Unauthorized(
                            "recovery freshness attestation epochs do not satisfy compacted checkpoint epochs/high-water marks"
                                .to_owned(),
                        )));
                    }
                    if att.head_seq < cp.blob.seq {
                        return Err(MobileError::Dag(DagError::Unauthorized(
                            "recovery freshness attestation head_seq does not cover compacted checkpoint seq"
                                .to_owned(),
                        )));
                    }
                } else {
                    return Err(MobileError::Dag(DagError::InvalidLog(format!(
                        "pinned seq {} was compacted behind checkpoint seq {} on the same owner_epoch {} without a direct prev_hash/prev_checkpoint link or recovery freshness attestation",
                        self.head_seq, cp.blob.seq, self.min_owner_epoch
                    ))));
                }
            }
            if !self.revoked_pubkeys.is_subset(state.revoked_pubkeys()) {
                return Err(MobileError::Dag(DagError::RollbackRejected(
                    "candidate authority state dropped pinned revoked device(s) within the same owner_epoch"
                        .to_owned(),
                )));
            }
            if !self.revoked_grants.is_subset(state.revoked_grants()) {
                return Err(MobileError::Dag(DagError::RollbackRejected(
                    "candidate authority state dropped pinned revoked CertGrant(s) within the same owner_epoch"
                        .to_owned(),
                )));
            }
        }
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
    /// [`AuthorityState::from_spine_and_checkpoint_with_pin`].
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
