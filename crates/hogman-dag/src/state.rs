//! Linear Layer-0 authority log state machine reducer matching `formal/hogman_v2.qnt`
//! 1:1 across all 14 operations, all 5 Gate 5 safety invariants, and all 5 Quint-verified
//! edge cases:
//!
//! 1. Reconstructibility guard on `RotateOwner` (cannot roll back across >30d GC'd Checkpoint)
//! 2. Sub-Pen Admin anti-kick on BOTH `RevokeSubPenAdmin` and `SubPenRemoveMember`
//! 3. `WrapBlobKey` includes `owner_epoch` + monotonic `max_seen_gmk_epoch + 1`
//! 4. `RaiseAlgFloor` recovery-lockout guard + monotonic carry-forward across rollback
//! 5. Active-epoch equivocation scoping, co-signed `RotateRecoveryKey`, and compaction spine protection

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::acme_proof::{
    AcmeGrantProofBundle, KeyRotationProof, verify_acme_owner_rotate, verify_acme_recovery_rotate,
    verify_acme_root_grant, verify_acme_subpen_delegation, verify_acme_subpen_grant,
};
use crate::crypto::{
    DnsScopeCommit, Ed25519PublicKey, Ed25519Signature, EntryHash, GrantId, GroupId,
    HybridKemPublicKey, KeyCommit, ScopeSalt, SigAlg, SubPenId, WrapAlg, verify_device_pop,
};
use crate::log::{
    CertGrant, CertGrantScope, CheckpointBlob, DeviceRecord, LogOp, SignedLogEntry,
    SubPenAdminDelegation, WrapBlobKey,
};
use crate::names::{ShareLabel, compute_dns_scope_commit};
use crate::recovery::{EncryptedRecoveryDk, RECOVERY_DK_CIPHERTEXT_LEN};
use crate::{DagError, PROTOCOL_VERSION, ROLLBACK_RETENTION_DAYS, Result};

/// Maximum number of non-anchor in-memory rollback snapshots retained alongside the
/// irreversible rollback floor anchor and active checkpoint (`#4322 #9`).
///
/// Prevents quadratic snapshot-clone memory growth on long Layer-0 chains while still
/// supporting full 30-day `RotateOwner` rollback (replaying from the nearest cached
/// anchor when rolling back beyond the 64-entry hot cache).
pub const MAX_IN_MEMORY_SNAPSHOTS: usize = 64;

/// Verifier abstraction separating strict V2.0 cryptographic verification
/// ([`StrictV2Verifier`]) from future algorithm-agility upgrades and tests.
pub trait EntryVerifier {
    /// Verifies signature(s) on `entry` and returns its canonical `EntryHash`.
    fn verify_entry_signatures(&self, entry: &SignedLogEntry) -> Result<EntryHash>;

    /// Validates whether `sig_alg` is supported by this verifier.
    fn check_sig_alg_supported(&self, sig_alg: SigAlg) -> Result<()>;

    /// Validates whether `wrap_alg` is supported by this verifier.
    fn check_wrap_alg_supported(&self, wrap_alg: WrapAlg) -> Result<()>;
}

/// Default production V2.0 verifier: strictly enforces Ed25519 `verify_strict`
/// (`SigAlg::Ed25519`) and hybrid `X25519 + ML-KEM-768` (`WrapAlg::X25519MlKem768`),
/// failing closed on any unimplemented algorithm tier.
#[derive(Debug, Default, Clone, Copy)]
pub struct StrictV2Verifier;

impl EntryVerifier for StrictV2Verifier {
    fn verify_entry_signatures(&self, entry: &SignedLogEntry) -> Result<EntryHash> {
        entry.verify_signatures_strict()
    }

    fn check_sig_alg_supported(&self, sig_alg: SigAlg) -> Result<()> {
        if !sig_alg.is_implemented_v2_0() {
            return Err(DagError::Crypto(format!(
                "signature algorithm {sig_alg:?} is not supported in V2.0"
            )));
        }
        Ok(())
    }

    fn check_wrap_alg_supported(&self, wrap_alg: WrapAlg) -> Result<()> {
        if !wrap_alg.is_implemented_v2_0() {
            return Err(DagError::Crypto(format!(
                "wrap algorithm {wrap_alg:?} is not supported in V2.0"
            )));
        }
        Ok(())
    }
}

/// Active verified Checkpoint tracked by [`AuthorityState`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveCheckpoint {
    pub entry_hash: EntryHash,
    pub blob: CheckpointBlob,
}

/// Retained superseded entry record kept for 30 days after a `RotateOwner` rollback.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SupersededRecord {
    pub seq: u64,
    pub entry_hash: EntryHash,
    pub superseded_day: u64,
}

/// Point-in-time state snapshot retained for `RotateOwner` rollback.
///
/// Uses a compact `(snapshot_seq, active_from_seq, spine_seqs)` representation instead
/// of cloning the full `active_seqs` set on every entry, and shares `ActiveCheckpoint`
/// via `Arc` to eliminate quadratic memory growth (`#4322 #9`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateSnapshot {
    pub active_devices: BTreeMap<Ed25519PublicKey, DeviceRecord>,
    pub revoked_pubkeys: BTreeSet<Ed25519PublicKey>,
    pub subpen_members: BTreeMap<SubPenId, BTreeSet<Ed25519PublicKey>>,
    pub subpen_admins: BTreeMap<SubPenId, BTreeSet<Ed25519PublicKey>>,
    pub subpen_commits: BTreeMap<SubPenId, DnsScopeCommit>,
    pub subpen_admin_delegations: BTreeMap<(SubPenId, Ed25519PublicKey), SubPenAdminDelegation>,
    pub grants: BTreeMap<GrantId, CertGrant>,
    pub revoked_grants: BTreeSet<GrantId>,
    pub min_sig_alg: SigAlg,
    pub min_wrap_alg: WrapAlg,
    pub snapshot_seq: u64,
    pub active_from_seq: u64,
    pub spine_seqs: Vec<u64>,
    pub checkpoint: Option<Arc<ActiveCheckpoint>>,
}

impl StateSnapshot {
    /// Materializes the exact `active_seqs` set at `self.snapshot_seq`.
    pub fn active_seqs_set(&self) -> BTreeSet<u64> {
        let mut out = BTreeSet::new();
        for &s in &self.spine_seqs {
            out.insert(s);
        }
        if self.active_from_seq <= self.snapshot_seq {
            for s in self.active_from_seq..=self.snapshot_seq {
                out.insert(s);
            }
        }
        out
    }

    fn all_active_seqs_match(&self, mut pred: impl FnMut(u64) -> bool) -> bool {
        for &s in &self.spine_seqs {
            if !pred(s) {
                return false;
            }
        }
        if self.active_from_seq <= self.snapshot_seq {
            for s in self.active_from_seq..=self.snapshot_seq {
                if !pred(s) {
                    return false;
                }
            }
        }
        true
    }
}

/// Outcome of inspecting a conflicting/duplicate Layer-0 log entry at `seq <= head_seq`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EquivocationOutcome {
    /// Entry matches the canonical chain entry byte-for-byte.
    Identical,
    /// Active-epoch `pk_owner` equivocation detected; the pen is now frozen until `RotateOwner`.
    Frozen { owner_epoch: u64, seq: u64 },
    /// Conflicting entry signed by a retired owner key from an older epoch; safely ignored.
    IgnoredRetiredEpoch {
        retired_owner_epoch: u64,
        seq: u64,
    },
}

/// Inputs for live `ns1` / `hogman-registry` ACME grant verification against Layer-0 state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcmeGrantCheck<'a> {
    pub group_id: GroupId,
    pub bound_pen_slug: &'a str,
    pub share_label: &'a str,
    pub grant_id: GrantId,
    pub host_pubkey: Ed25519PublicKey,
    pub scope_salt: Option<ScopeSalt>,
}

/// Complete reduced Layer-0 authority state for one pen (`GroupID`).
#[derive(Debug, Clone)]
pub struct AuthorityState {
    group_id: GroupId,
    head_seq: u64,
    entries: BTreeMap<u64, SignedLogEntry>,
    entry_hashes: BTreeMap<u64, EntryHash>,
    entry_hash_set: HashSet<EntryHash>,
    entry_gmk_epochs: BTreeMap<u64, u64>,
    entry_floors: BTreeMap<u64, (SigAlg, WrapAlg)>,
    active_seqs: BTreeSet<u64>,
    checkpoint: Option<Arc<ActiveCheckpoint>>,
    anchor_checkpoint_seq: Option<u64>,
    snapshots: BTreeMap<u64, StateSnapshot>,
    archived_at_day: BTreeMap<u64, u64>,
    superseded_retained: Vec<SupersededRecord>,

    owner_epoch: u64,
    genesis_pk_owner: Ed25519PublicKey,
    genesis_pk_recovery: Ed25519PublicKey,
    pk_owner: Ed25519PublicKey,
    owner_key_alg: SigAlg,
    owner_rotate_sig: Option<Ed25519Signature>,
    key_rotations: Vec<KeyRotationProof>,
    retired_owner_pks: BTreeSet<Ed25519PublicKey>,
    last_owner_rot_seq: u64,

    recovery_epoch: u64,
    pk_recovery: Ed25519PublicKey,
    recovery_key_alg: SigAlg,
    ek_recovery: HybridKemPublicKey,
    enc_dk_recovery: EncryptedRecoveryDk,
    retired_rec_pks: BTreeSet<Ed25519PublicKey>,
    retired_rec_eks: BTreeSet<HybridKemPublicKey>,
    last_rec_rot_seq: u64,

    frozen: bool,
    equiv_seq: Option<u64>,
    frozen_at_head_seq: Option<u64>,
    active_equiv_seen: bool,
    retired_equiv_ignored_count: u64,

    min_sig_alg: SigAlg,
    min_wrap_alg: WrapAlg,

    gmk_epoch: u64,
    max_seen_gmk_epoch: u64,
    key_commit: KeyCommit,

    active_devices: BTreeMap<Ed25519PublicKey, DeviceRecord>,
    revoked_pubkeys: BTreeSet<Ed25519PublicKey>,
    quarantined_pins: BTreeMap<Ed25519PublicKey, Ed25519PublicKey>,
    subpen_members: BTreeMap<SubPenId, BTreeSet<Ed25519PublicKey>>,
    subpen_admins: BTreeMap<SubPenId, BTreeSet<Ed25519PublicKey>>,
    subpen_commits: BTreeMap<SubPenId, DnsScopeCommit>,
    subpen_admin_delegations: BTreeMap<(SubPenId, Ed25519PublicKey), SubPenAdminDelegation>,
    grants: BTreeMap<GrantId, CertGrant>,
    revoked_grants: BTreeSet<GrantId>,
    ever_grants: BTreeSet<GrantId>,

    clock_day: u64,
}

impl AuthorityState {
    /// Initializes a pen's authority state from a signed `Genesis` entry (seq = 1)
    /// using [`StrictV2Verifier`].
    pub fn from_genesis(genesis: SignedLogEntry) -> Result<Self> {
        Self::from_genesis_with_verifier(genesis, &StrictV2Verifier)
    }

    /// Initializes a pen's authority state from a signed `Genesis` entry using a
    /// custom [`EntryVerifier`].
    pub fn from_genesis_with_verifier<V: EntryVerifier + ?Sized>(
        genesis: SignedLogEntry,
        verifier: &V,
    ) -> Result<Self> {
        if genesis.body.protocol_version != PROTOCOL_VERSION {
            return Err(DagError::InvalidLog(format!(
                "unsupported protocol_version {}, expected {PROTOCOL_VERSION}",
                genesis.body.protocol_version
            )));
        }
        let hash = verifier.verify_entry_signatures(&genesis)?;
        verifier.check_sig_alg_supported(genesis.body.sig_alg)?;

        if genesis.body.seq != 1 {
            return Err(DagError::InvalidLog(format!(
                "Genesis must have seq = 1, got {}",
                genesis.body.seq
            )));
        }
        if genesis.body.prev_hash != EntryHash::ZERO {
            return Err(DagError::InvalidLog(
                "Genesis must have all-zero prev_hash".to_owned(),
            ));
        }
        if genesis.body.owner_epoch != 1 || genesis.body.recovery_epoch != 1 {
            return Err(DagError::InvalidLog(
                "Genesis must have owner_epoch = 1 and recovery_epoch = 1".to_owned(),
            ));
        }
        if genesis.body.co_signer.is_some() || genesis.co_signature.is_some() {
            return Err(DagError::InvalidLog(
                "Genesis must not carry co_signer".to_owned(),
            ));
        }

        let LogOp::Genesis(ref g) = genesis.body.op else {
            return Err(DagError::InvalidLog(
                "seq = 1 entry must be Genesis".to_owned(),
            ));
        };

        if genesis.body.group_id != g.expected_group_id() {
            return Err(DagError::InvalidLog(
                "Genesis group_id does not match deterministic BLAKE3(pk_owner, pk_recovery)"
                    .to_owned(),
            ));
        }

        if genesis.body.author != g.pk_owner {
            return Err(DagError::Unauthorized(
                "Genesis must be signed by pk_owner".to_owned(),
            ));
        }

        // Validate keys and algorithm floors.
        g.pk_owner.validate()?;
        g.pk_recovery.validate()?;
        g.initial_device_pubkey.validate()?;
        g.ek_recovery.validate()?;
        g.initial_device_ek.validate()?;

        if g.pk_owner == g.pk_recovery {
            return Err(DagError::InvalidKey(
                "pk_owner and pk_recovery must be distinct keys".to_owned(),
            ));
        }
        if g.initial_device_ek.ek_x25519 == g.ek_recovery.ek_x25519
            || g.initial_device_ek.ek_mlkem == g.ek_recovery.ek_mlkem
        {
            return Err(DagError::InvalidKey(
                "initial device EK must be distinct from ek_recovery".to_owned(),
            ));
        }

        if g.enc_dk_recovery.ciphertext.len() != RECOVERY_DK_CIPHERTEXT_LEN {
            return Err(DagError::InvalidRecovery(
                "Genesis enc_dk_recovery has invalid ciphertext length".to_owned(),
            ));
        }
        if g.directory.ciphertext.len() < 16 {
            return Err(DagError::Crypto(
                "Genesis EncryptedDirectory ciphertext shorter than Poly1305 tag".to_owned(),
            ));
        }
        g.initial_device_wrap.eph_x25519_pk.validate()?;
        g.recovery_wrap.eph_x25519_pk.validate()?;

        verifier.check_sig_alg_supported(g.min_sig_alg)?;
        verifier.check_wrap_alg_supported(g.min_wrap_alg)?;
        verifier.check_sig_alg_supported(g.owner_key_alg)?;
        verifier.check_sig_alg_supported(g.recovery_key_alg)?;
        verifier.check_sig_alg_supported(g.initial_device_key_alg)?;
        verifier.check_wrap_alg_supported(g.ek_recovery.wrap_alg)?;
        verifier.check_wrap_alg_supported(g.initial_device_ek.wrap_alg)?;
        verifier.check_wrap_alg_supported(g.initial_device_wrap.wrap_alg)?;
        verifier.check_wrap_alg_supported(g.recovery_wrap.wrap_alg)?;
        let wrap_alg = genesis.body.wrap_alg.ok_or_else(|| {
            DagError::InvalidLog("Genesis entry must declare wrap_alg".to_owned())
        })?;
        verifier.check_wrap_alg_supported(wrap_alg)?;

        if genesis.body.sig_alg < g.min_sig_alg
            || wrap_alg < g.min_wrap_alg
            || g.owner_key_alg < g.min_sig_alg
            || g.recovery_key_alg < g.min_sig_alg
            || g.initial_device_key_alg < g.min_sig_alg
            || g.ek_recovery.wrap_alg < g.min_wrap_alg
            || g.initial_device_ek.wrap_alg < g.min_wrap_alg
        {
            return Err(DagError::AlgFloorViolation(
                "Genesis keys or algorithms violate initial min_sig_alg/min_wrap_alg".to_owned(),
            ));
        }
        if g.recovery_wrap.wrap_alg != g.ek_recovery.wrap_alg
            || g.initial_device_wrap.wrap_alg != g.initial_device_ek.wrap_alg
        {
            return Err(DagError::AlgFloorViolation(
                "Genesis wrap_alg mismatch between envelope and EK".to_owned(),
            ));
        }

        verify_device_pop(
            &g.initial_device_pubkey,
            &genesis.body.group_id,
            &g.initial_device_ek,
            &g.initial_device_pop,
        )?;

        let mut active_devices = BTreeMap::new();
        active_devices.insert(
            g.initial_device_pubkey,
            DeviceRecord {
                device_pubkey: g.initial_device_pubkey,
                key_alg: g.initial_device_key_alg,
                ek: g.initial_device_ek.clone(),
                is_host: g.initial_device_is_host,
            },
        );

        let group_id = genesis.body.group_id;
        let pk_owner = g.pk_owner;
        let owner_key_alg = g.owner_key_alg;
        let pk_recovery = g.pk_recovery;
        let recovery_key_alg = g.recovery_key_alg;
        let ek_recovery = g.ek_recovery.clone();
        let enc_dk_recovery = g.enc_dk_recovery.clone();
        let min_sig_alg = g.min_sig_alg;
        let min_wrap_alg = g.min_wrap_alg;
        let key_commit = g.key_commit;

        let mut entries = BTreeMap::new();
        entries.insert(1, genesis);
        let mut entry_hashes = BTreeMap::new();
        entry_hashes.insert(1, hash);
        let mut entry_hash_set = HashSet::new();
        entry_hash_set.insert(hash);
        let mut entry_gmk_epochs = BTreeMap::new();
        entry_gmk_epochs.insert(1, 1);
        let mut entry_floors = BTreeMap::new();
        entry_floors.insert(1, (min_sig_alg, min_wrap_alg));
        let mut active_seqs = BTreeSet::new();
        active_seqs.insert(1);

        let snap = StateSnapshot {
            active_devices: active_devices.clone(),
            revoked_pubkeys: BTreeSet::new(),
            subpen_members: BTreeMap::new(),
            subpen_admins: BTreeMap::new(),
            subpen_commits: BTreeMap::new(),
            subpen_admin_delegations: BTreeMap::new(),
            grants: BTreeMap::new(),
            revoked_grants: BTreeSet::new(),
            min_sig_alg,
            min_wrap_alg,
            snapshot_seq: 1,
            active_from_seq: 1,
            spine_seqs: Vec::new(),
            checkpoint: None,
        };
        let mut snapshots = BTreeMap::new();
        snapshots.insert(1, snap);

        Ok(Self {
            group_id,
            head_seq: 1,
            entries,
            entry_hashes,
            entry_hash_set,
            entry_gmk_epochs,
            entry_floors,
            active_seqs,
            checkpoint: None,
            anchor_checkpoint_seq: None,
            snapshots,
            archived_at_day: BTreeMap::new(),
            superseded_retained: Vec::new(),
            owner_epoch: 1,
            genesis_pk_owner: pk_owner,
            genesis_pk_recovery: pk_recovery,
            pk_owner,
            owner_key_alg,
            owner_rotate_sig: None,
            key_rotations: Vec::new(),
            retired_owner_pks: BTreeSet::new(),
            last_owner_rot_seq: 1,
            recovery_epoch: 1,
            pk_recovery,
            recovery_key_alg,
            ek_recovery,
            enc_dk_recovery,
            retired_rec_pks: BTreeSet::new(),
            retired_rec_eks: BTreeSet::new(),
            last_rec_rot_seq: 1,
            frozen: false,
            equiv_seq: None,
            frozen_at_head_seq: None,
            active_equiv_seen: false,
            retired_equiv_ignored_count: 0,
            min_sig_alg,
            min_wrap_alg,
            gmk_epoch: 1,
            max_seen_gmk_epoch: 1,
            key_commit,
            active_devices,
            revoked_pubkeys: BTreeSet::new(),
            quarantined_pins: BTreeMap::new(),
            subpen_members: BTreeMap::new(),
            subpen_admins: BTreeMap::new(),
            subpen_commits: BTreeMap::new(),
            subpen_admin_delegations: BTreeMap::new(),
            grants: BTreeMap::new(),
            revoked_grants: BTreeSet::new(),
            ever_grants: BTreeSet::new(),
            clock_day: 0,
        })
    }

    /// Reconstructs a pen's authority state from a complete Genesis-anchored key-rotation
    /// `spine` (`spine[0]` MUST be `Genesis` with `seq = 1` and deterministic `group_id`),
    /// an optional latest verified `EmitCheckpoint` entry + [`CheckpointBlob`], and any
    /// post-checkpoint `tail_entries` using [`StrictV2Verifier`], enforcing pinned
    /// `(expected_genesis_hash, expected_genesis_pk_owner)` and monotonic
    /// `state.owner_epoch() >= min_owner_epoch` (`#4324 #3`).
    #[allow(clippy::too_many_arguments)]
    pub fn from_spine_and_checkpoint_with_pin(
        spine: &[SignedLogEntry],
        checkpoint: Option<&SignedLogEntry>,
        checkpoint_blob: Option<&CheckpointBlob>,
        expected_genesis_hash: &EntryHash,
        expected_genesis_pk_owner: &Ed25519PublicKey,
        min_owner_epoch: u64,
        tail_entries: &[(SignedLogEntry, Option<CheckpointBlob>)],
    ) -> Result<Self> {
        Self::from_spine_and_checkpoint_with_pin_and_verifier(
            spine,
            checkpoint,
            checkpoint_blob,
            expected_genesis_hash,
            expected_genesis_pk_owner,
            min_owner_epoch,
            tail_entries,
            &StrictV2Verifier,
        )
    }

    /// Same as [`Self::from_spine_and_checkpoint_with_pin`] using a custom [`EntryVerifier`].
    #[allow(clippy::too_many_arguments)]
    pub fn from_spine_and_checkpoint_with_pin_and_verifier(
        spine: &[SignedLogEntry],
        checkpoint: Option<&SignedLogEntry>,
        checkpoint_blob: Option<&CheckpointBlob>,
        expected_genesis_hash: &EntryHash,
        expected_genesis_pk_owner: &Ed25519PublicKey,
        min_owner_epoch: u64,
        tail_entries: &[(SignedLogEntry, Option<CheckpointBlob>)],
        verifier: &dyn EntryVerifier,
    ) -> Result<Self> {
        let checkpoint_pair = match (checkpoint, checkpoint_blob) {
            (Some(entry), Some(blob)) => Some((entry, blob)),
            (None, None) => None,
            _ => {
                return Err(DagError::InvalidLog(
                    "checkpoint entry and checkpoint_blob must both be Some or both be None"
                        .to_owned(),
                ));
            }
        };
        Self::from_spine_and_checkpoint_inner(
            spine,
            checkpoint_pair,
            Some((expected_genesis_hash, expected_genesis_pk_owner, min_owner_epoch)),
            tail_entries,
            verifier,
        )
    }

    /// Reconstructs a pen's authority state from `Genesis`, all retained spine entries
    /// (`RotateOwner`, `RotateRecoveryKey`), the latest verified `EmitCheckpoint` entry +
    /// out-of-line [`CheckpointBlob`], and all post-checkpoint `tail_entries` using
    /// [`StrictV2Verifier`].
    ///
    /// Allows cold-start reconstruction after 30-day archive GC prunes pre-checkpoint
    /// non-spine entries while preserving full cryptographic verification of the owner
    /// and recovery key spine from `Genesis`.
    pub fn from_spine_and_checkpoint_strict(
        genesis: &SignedLogEntry,
        spine_entries: &[SignedLogEntry],
        latest_checkpoint_entry: &SignedLogEntry,
        latest_checkpoint_blob: &CheckpointBlob,
        tail_entries: &[(SignedLogEntry, Option<CheckpointBlob>)],
    ) -> Result<Self> {
        Self::from_spine_and_checkpoint(
            genesis,
            spine_entries,
            latest_checkpoint_entry,
            latest_checkpoint_blob,
            tail_entries,
            &StrictV2Verifier,
        )
    }

    /// Reconstructs a pen's authority state from `Genesis`, all retained spine entries
    /// (`RotateOwner`, `RotateRecoveryKey`), the latest verified `EmitCheckpoint` entry +
    /// out-of-line [`CheckpointBlob`], and all post-checkpoint `tail_entries` using a
    /// custom [`EntryVerifier`].
    pub fn from_spine_and_checkpoint(
        genesis: &SignedLogEntry,
        spine_entries: &[SignedLogEntry],
        latest_checkpoint_entry: &SignedLogEntry,
        latest_checkpoint_blob: &CheckpointBlob,
        tail_entries: &[(SignedLogEntry, Option<CheckpointBlob>)],
        verifier: &dyn EntryVerifier,
    ) -> Result<Self> {
        let mut full_spine = Vec::with_capacity(spine_entries.len() + 1);
        full_spine.push(genesis.clone());
        if spine_entries.first() == Some(genesis) {
            full_spine.extend_from_slice(&spine_entries[1..]);
        } else {
            full_spine.extend_from_slice(spine_entries);
        }
        Self::from_spine_and_checkpoint_inner(
            &full_spine,
            Some((latest_checkpoint_entry, latest_checkpoint_blob)),
            None,
            tail_entries,
            verifier,
        )
    }

    fn from_spine_and_checkpoint_inner(
        spine: &[SignedLogEntry],
        checkpoint: Option<(&SignedLogEntry, &CheckpointBlob)>,
        pin: Option<(&EntryHash, &Ed25519PublicKey, u64)>,
        tail_entries: &[(SignedLogEntry, Option<CheckpointBlob>)],
        verifier: &dyn EntryVerifier,
    ) -> Result<Self> {
        let Some(genesis) = spine.first() else {
            return Err(DagError::InvalidLog(
                "spine must not be empty (missing Genesis at seq = 1)".to_owned(),
            ));
        };
        if genesis.body.seq != 1 {
            return Err(DagError::InvalidLog(format!(
                "spine[0] must be Genesis with seq = 1, got {}",
                genesis.body.seq
            )));
        }

        // 1. Validate Genesis fully via the standard Genesis constructor (including deterministic group_id).
        let genesis_state = Self::from_genesis_with_verifier(genesis.clone(), verifier)?;
        if let Some((expected_genesis_hash, expected_genesis_pk_owner, _)) = pin {
            if *expected_genesis_hash == EntryHash::ZERO {
                return Err(DagError::Unauthorized(
                    "expected genesis_hash pin must be non-zero".to_owned(),
                ));
            }
            expected_genesis_pk_owner.validate()?;
            if genesis_state.genesis_hash() != *expected_genesis_hash {
                return Err(DagError::Unauthorized(
                    "Genesis entry hash mismatch against pinned genesis_hash (possible fake-pen swap)"
                        .to_owned(),
                ));
            }
            if genesis_state.genesis_pk_owner() != *expected_genesis_pk_owner {
                return Err(DagError::Unauthorized(
                    "Genesis pk_owner mismatch against pinned genesis_pk_owner (possible fake-pen swap)"
                        .to_owned(),
                ));
            }
        }

        // Fast path when no checkpoint is provided: spine must be a contiguous key-rotation
        // chain starting from Genesis, followed by post-spine tail_entries.
        let Some((latest_checkpoint_entry, latest_checkpoint_blob)) = checkpoint else {
            let mut state = genesis_state;
            for entry in &spine[1..] {
                if !matches!(
                    entry.body.op,
                    LogOp::RotateOwner(_) | LogOp::RotateRecoveryKey(_)
                ) {
                    return Err(DagError::InvalidLog(format!(
                        "non-rotation operation {} is not allowed in spine[1..]",
                        entry.body.op.op_name()
                    )));
                }
                if entry.body.group_id != state.group_id {
                    return Err(DagError::InvalidLog(
                        "spine entry group_id does not match Genesis".to_owned(),
                    ));
                }
                let expected_seq = checked_next(state.head_seq, "spine seq")?;
                if entry.body.seq != expected_seq || entry.body.prev_hash != state.head_hash() {
                    return Err(DagError::InvalidLog(format!(
                        "without a CheckpointBlob, spine entry at seq {} must be contiguous with prev seq {}",
                        entry.body.seq, state.head_seq
                    )));
                }
                state.apply_entry_with_verifier(entry.clone(), None, verifier)?;
            }
            let base_seq = state.head_seq;
            for (tail_entry, tail_cp_blob) in tail_entries {
                if tail_entry.body.seq <= base_seq {
                    return Err(DagError::InvalidLog(format!(
                        "tail entry seq {} must be greater than spine head seq {base_seq}",
                        tail_entry.body.seq
                    )));
                }
                state.apply_entry_with_verifier(
                    tail_entry.clone(),
                    tail_cp_blob.clone(),
                    verifier,
                )?;
            }
            if let Some((eh, epk, min_owner_epoch)) = pin {
                state.verify_genesis_and_epoch_pin(eh, epk, min_owner_epoch)?;
            }
            state.check_invariants()?;
            return Ok(state);
        };

        let group_id = genesis_state.group_id;
        let genesis_hash = genesis_state.head_hash();
        let genesis_min_sig = genesis_state.min_sig_alg;
        let genesis_min_wrap = genesis_state.min_wrap_alg;

        // 2. Validate latest_checkpoint_entry framing, signature, and blob hash commitment.
        if latest_checkpoint_entry.body.group_id != group_id {
            return Err(DagError::InvalidLog(
                "latest_checkpoint_entry group_id does not match Genesis".to_owned(),
            ));
        }
        let cp_hash = verifier.verify_entry_signatures(latest_checkpoint_entry)?;
        verifier.check_sig_alg_supported(latest_checkpoint_entry.body.sig_alg)?;
        if let Some(wa) = latest_checkpoint_entry.body.wrap_alg {
            verifier.check_wrap_alg_supported(wa)?;
        }
        let LogOp::EmitCheckpoint(ref cp_op) = latest_checkpoint_entry.body.op else {
            return Err(DagError::InvalidLog(
                "latest_checkpoint_entry must be EmitCheckpoint".to_owned(),
            ));
        };
        let cp_seq = latest_checkpoint_entry.body.seq;
        if cp_seq <= 1 {
            return Err(DagError::InvalidLog(
                "latest_checkpoint_entry seq must be > 1".to_owned(),
            ));
        }
        let computed_blob_hash = latest_checkpoint_blob.blob_hash()?;
        if computed_blob_hash != cp_op.checkpoint_blob_hash {
            return Err(DagError::InvalidLog(
                "latest_checkpoint_blob hash does not match EmitCheckpoint.checkpoint_blob_hash"
                    .to_owned(),
            ));
        }

        // 3. Walk and cryptographically verify the complete key-rotation spine from Genesis up to cp_seq.
        let genesis_pk_owner = genesis_state.genesis_pk_owner;
        let genesis_pk_recovery = genesis_state.genesis_pk_recovery;
        let mut cur_owner_epoch = genesis_state.owner_epoch;
        let mut cur_pk_owner = genesis_state.pk_owner;
        let mut cur_owner_key_alg = genesis_state.owner_key_alg;
        let mut cur_owner_rotate_sig: Option<Ed25519Signature> = None;
        let mut cur_key_rotations: Vec<KeyRotationProof> = Vec::new();
        let mut retired_owner_pks = BTreeSet::new();
        let mut last_owner_rot_seq = 1u64;

        let mut cur_recovery_epoch = genesis_state.recovery_epoch;
        let mut cur_pk_recovery = genesis_state.pk_recovery;
        let mut cur_recovery_key_alg = genesis_state.recovery_key_alg;
        let mut cur_ek_recovery = genesis_state.ek_recovery.clone();
        let mut cur_enc_dk_recovery = genesis_state.enc_dk_recovery.clone();
        let mut retired_rec_pks = BTreeSet::new();
        let mut retired_rec_eks = BTreeSet::new();
        let mut last_rec_rot_seq = 1u64;
        let mut cur_max_seen_gmk_epoch = 1u64;

        let mut entries = genesis_state.entries;
        let mut entry_hashes = genesis_state.entry_hashes;
        let mut entry_hash_set = genesis_state.entry_hash_set;
        let mut entry_gmk_epochs = genesis_state.entry_gmk_epochs;
        let mut entry_floors = genesis_state.entry_floors;
        let mut active_seqs = genesis_state.active_seqs;
        let mut snapshots = genesis_state.snapshots;

        let mut last_spine_seq = 1u64;
        let mut last_spine_hash = genesis_hash;

        for entry in &spine[1..] {
            if entry.body.group_id != group_id {
                return Err(DagError::InvalidLog(
                    "spine entry group_id does not match Genesis".to_owned(),
                ));
            }
            if entry.body.seq <= last_spine_seq || entry.body.seq >= cp_seq {
                return Err(DagError::InvalidLog(format!(
                    "spine entry seq {} must be strictly increasing in (1, {cp_seq})",
                    entry.body.seq
                )));
            }
            let hash = verifier.verify_entry_signatures(entry)?;
            if !entry_hash_set.insert(hash) {
                return Err(DagError::InvalidLog(
                    "duplicate entry_hash in spine_entries".to_owned(),
                ));
            }
            verifier.check_sig_alg_supported(entry.body.sig_alg)?;
            let wa = entry.body.wrap_alg.ok_or_else(|| {
                DagError::InvalidLog(format!(
                    "spine operation {} requires wrap_alg to be set",
                    entry.body.op.op_name()
                ))
            })?;
            verifier.check_wrap_alg_supported(wa)?;
            if entry.body.sig_alg < genesis_min_sig || wa < genesis_min_wrap {
                return Err(DagError::AlgFloorViolation(
                    "spine entry algorithm violates Genesis floor".to_owned(),
                ));
            }
            if last_spine_seq.checked_add(1) == Some(entry.body.seq)
                && entry.body.prev_hash != last_spine_hash
            {
                return Err(DagError::InvalidLog(format!(
                    "spine hash chain broken at seq {}",
                    entry.body.seq
                )));
            }

            let entry_gmk_epoch = match &entry.body.op {
                LogOp::RotateOwner(op) => {
                    if entry.body.author != cur_pk_recovery {
                        return Err(DagError::Unauthorized(
                            "spine RotateOwner must be signed by active pk_recovery".to_owned(),
                        ));
                    }
                    let expected_owner_epoch = checked_next(cur_owner_epoch, "owner_epoch")?;
                    if entry.body.owner_epoch != expected_owner_epoch
                        || op.new_owner_epoch != expected_owner_epoch
                    {
                        return Err(DagError::RollbackRejected(format!(
                            "spine RotateOwner owner_epoch must be {expected_owner_epoch}"
                        )));
                    }
                    if entry.body.recovery_epoch != cur_recovery_epoch {
                        return Err(DagError::RollbackRejected(format!(
                            "spine RotateOwner recovery_epoch must match {cur_recovery_epoch}"
                        )));
                    }
                    verifier.check_sig_alg_supported(op.pk_owner_new_alg)?;
                    verifier.check_wrap_alg_supported(op.recovery_wrap.wrap_alg)?;
                    if op.pk_owner_new_alg < genesis_min_sig
                        || op.recovery_wrap.wrap_alg != cur_ek_recovery.wrap_alg
                        || wa != op.recovery_wrap.wrap_alg
                    {
                        return Err(DagError::AlgFloorViolation(
                            "spine RotateOwner algorithm mismatch or floor violation".to_owned(),
                        ));
                    }
                    if op.pk_owner_new == cur_pk_owner
                        || op.pk_owner_new == cur_pk_recovery
                        || retired_owner_pks.contains(&op.pk_owner_new)
                        || retired_rec_pks.contains(&op.pk_owner_new)
                    {
                        return Err(DagError::InvalidKey(
                            "spine RotateOwner pk_owner_new must be fresh and distinct".to_owned(),
                        ));
                    }
                    op.pk_owner_new.validate()?;
                    op.recovery_wrap.eph_x25519_pk.validate()?;
                    if op.directory.ciphertext.len() < 16 {
                        return Err(DagError::Crypto(
                            "spine RotateOwner EncryptedDirectory ciphertext shorter than Poly1305 tag"
                                .to_owned(),
                        ));
                    }
                    let expected_ro_seq = checked_next(op.rollback_to_seq, "rollback_to_seq")?;
                    if op.rollback_to_seq < last_owner_rot_seq
                        || op.rollback_to_seq < last_rec_rot_seq
                        || entry.body.seq != expected_ro_seq
                    {
                        return Err(DagError::RollbackRejected(format!(
                            "spine RotateOwner seq/rollback_to_seq invalid at seq {}",
                            entry.body.seq
                        )));
                    }
                    if op.gmk_epoch <= cur_max_seen_gmk_epoch {
                        return Err(DagError::RollbackRejected(format!(
                            "spine RotateOwner gmk_epoch {} must exceed {}",
                            op.gmk_epoch, cur_max_seen_gmk_epoch
                        )));
                    }
                    verify_acme_owner_rotate(
                        &cur_pk_recovery,
                        &group_id,
                        op.new_owner_epoch,
                        &op.pk_owner_new,
                        &op.ns1_rotate_sig,
                    )?;

                    retired_owner_pks.insert(cur_pk_owner);
                    cur_owner_epoch = expected_owner_epoch;
                    cur_pk_owner = op.pk_owner_new;
                    cur_owner_key_alg = op.pk_owner_new_alg;
                    cur_owner_rotate_sig = Some(op.ns1_rotate_sig);
                    cur_key_rotations.push(KeyRotationProof::Owner {
                        owner_epoch: op.new_owner_epoch,
                        new_pk_owner: op.pk_owner_new,
                        recovery_sig: op.ns1_rotate_sig,
                    });
                    last_owner_rot_seq = entry.body.seq;
                    cur_max_seen_gmk_epoch = op.gmk_epoch;
                    op.gmk_epoch
                }
                LogOp::RotateRecoveryKey(op) => {
                    if entry.body.owner_epoch != cur_owner_epoch {
                        return Err(DagError::InvalidLog(format!(
                            "spine RotateRecoveryKey owner_epoch mismatch: expected {cur_owner_epoch}, got {}",
                            entry.body.owner_epoch
                        )));
                    }
                    let expected_rec_epoch = checked_next(cur_recovery_epoch, "recovery_epoch")?;
                    if entry.body.recovery_epoch != expected_rec_epoch
                        || op.new_recovery_epoch != expected_rec_epoch
                    {
                        return Err(DagError::InvalidLog(format!(
                            "spine RotateRecoveryKey recovery_epoch must be {expected_rec_epoch}"
                        )));
                    }
                    if entry.body.author != cur_pk_owner {
                        return Err(DagError::Unauthorized(
                            "spine RotateRecoveryKey must be signed by active pk_owner".to_owned(),
                        ));
                    }
                    if entry.body.co_signer != Some(cur_pk_recovery) {
                        return Err(DagError::Unauthorized(
                            "spine RotateRecoveryKey must be co-signed by active pk_recovery"
                                .to_owned(),
                        ));
                    }
                    verifier.check_sig_alg_supported(op.pk_recovery_new_alg)?;
                    verifier.check_wrap_alg_supported(op.ek_recovery_new.wrap_alg)?;
                    verifier.check_wrap_alg_supported(op.recovery_wrap.wrap_alg)?;
                    if op.pk_recovery_new_alg < genesis_min_sig
                        || op.ek_recovery_new.wrap_alg < genesis_min_wrap
                        || op.recovery_wrap.wrap_alg != op.ek_recovery_new.wrap_alg
                        || wa != op.recovery_wrap.wrap_alg
                    {
                        return Err(DagError::AlgFloorViolation(
                            "spine RotateRecoveryKey algorithm mismatch or floor violation"
                                .to_owned(),
                        ));
                    }
                    if op.pk_recovery_new == cur_pk_recovery
                        || op.pk_recovery_new == cur_pk_owner
                        || retired_rec_pks.contains(&op.pk_recovery_new)
                        || retired_owner_pks.contains(&op.pk_recovery_new)
                    {
                        return Err(DagError::InvalidKey(
                            "spine RotateRecoveryKey pk_recovery_new must be fresh and distinct"
                                .to_owned(),
                        ));
                    }
                    if op.ek_recovery_new == cur_ek_recovery
                        || retired_rec_eks.contains(&op.ek_recovery_new)
                    {
                        return Err(DagError::InvalidKey(
                            "spine RotateRecoveryKey ek_recovery_new must be fresh".to_owned(),
                        ));
                    }
                    op.pk_recovery_new.validate()?;
                    op.ek_recovery_new.validate()?;
                    op.recovery_wrap.eph_x25519_pk.validate()?;
                    if op.enc_dk_recovery_new.ciphertext.len() != RECOVERY_DK_CIPHERTEXT_LEN {
                        return Err(DagError::InvalidRecovery(
                            "spine RotateRecoveryKey enc_dk_recovery_new has invalid length"
                                .to_owned(),
                        ));
                    }
                    if op.directory.ciphertext.len() < 16 {
                        return Err(DagError::Crypto(
                            "spine RotateRecoveryKey EncryptedDirectory ciphertext shorter than Poly1305 tag"
                                .to_owned(),
                        ));
                    }
                    if op.gmk_epoch <= cur_max_seen_gmk_epoch {
                        return Err(DagError::InvalidLog(format!(
                            "spine RotateRecoveryKey gmk_epoch {} must exceed {}",
                            op.gmk_epoch, cur_max_seen_gmk_epoch
                        )));
                    }
                    verify_acme_recovery_rotate(
                        &cur_pk_owner,
                        &cur_pk_recovery,
                        &group_id,
                        cur_owner_epoch,
                        op.new_recovery_epoch,
                        &op.pk_recovery_new,
                        &op.ns1_recovery_rotate_owner_sig,
                        &op.ns1_recovery_rotate_old_sig,
                    )?;

                    retired_rec_pks.insert(cur_pk_recovery);
                    retired_rec_eks.insert(cur_ek_recovery);
                    cur_recovery_epoch = expected_rec_epoch;
                    cur_pk_recovery = op.pk_recovery_new;
                    cur_recovery_key_alg = op.pk_recovery_new_alg;
                    cur_ek_recovery = op.ek_recovery_new.clone();
                    cur_enc_dk_recovery = op.enc_dk_recovery_new.clone();
                    cur_key_rotations.push(KeyRotationProof::Recovery {
                        owner_epoch: cur_owner_epoch,
                        recovery_epoch: op.new_recovery_epoch,
                        new_pk_recovery: op.pk_recovery_new,
                        owner_sig: op.ns1_recovery_rotate_owner_sig,
                        old_recovery_sig: op.ns1_recovery_rotate_old_sig,
                    });
                    last_rec_rot_seq = entry.body.seq;
                    cur_max_seen_gmk_epoch = op.gmk_epoch;
                    op.gmk_epoch
                }
                _ => {
                    return Err(DagError::InvalidLog(format!(
                        "non-spine operation {} is not allowed in spine_entries",
                        entry.body.op.op_name()
                    )));
                }
            };

            let seq = entry.body.seq;
            entries.insert(seq, entry.clone());
            entry_hashes.insert(seq, hash);
            entry_gmk_epochs.insert(seq, entry_gmk_epoch);
            entry_floors.insert(seq, (genesis_min_sig, genesis_min_wrap));
            active_seqs.insert(seq);
            last_spine_seq = seq;
            last_spine_hash = hash;
        }

        // 4. Bind latest_checkpoint_entry and latest_checkpoint_blob to verified spine state.
        if !entry_hash_set.insert(cp_hash) {
            return Err(DagError::InvalidLog(
                "duplicate entry_hash at latest_checkpoint_entry".to_owned(),
            ));
        }
        if last_spine_seq.checked_add(1) == Some(cp_seq)
            && latest_checkpoint_entry.body.prev_hash != last_spine_hash
        {
            return Err(DagError::InvalidLog(
                "latest_checkpoint_entry prev_hash does not match preceding spine entry".to_owned(),
            ));
        }
        if latest_checkpoint_entry.body.owner_epoch != cur_owner_epoch
            || latest_checkpoint_entry.body.recovery_epoch != cur_recovery_epoch
        {
            return Err(DagError::InvalidLog(
                "latest_checkpoint_entry epochs do not match verified spine state".to_owned(),
            ));
        }
        if latest_checkpoint_entry.body.author != cur_pk_owner {
            return Err(DagError::Unauthorized(
                "latest_checkpoint_entry must be signed by spine-verified active pk_owner"
                    .to_owned(),
            ));
        }

        let blob = latest_checkpoint_blob;
        if blob.group_id != group_id
            || blob.seq != cp_seq
            || blob.prev_hash != latest_checkpoint_entry.body.prev_hash
            || blob.owner_epoch != cur_owner_epoch
            || blob.recovery_epoch != cur_recovery_epoch
            || blob.pk_owner != cur_pk_owner
            || blob.owner_key_alg != cur_owner_key_alg
            || blob.pk_recovery != cur_pk_recovery
            || blob.recovery_key_alg != cur_recovery_key_alg
            || blob.ek_recovery != cur_ek_recovery
            || blob.genesis_pk_owner != genesis_pk_owner
            || blob.genesis_pk_recovery != genesis_pk_recovery
            || blob.key_rotations != cur_key_rotations
        {
            return Err(DagError::InvalidLog(
                "latest_checkpoint_blob header/authority fields do not match verified spine or EmitCheckpoint entry"
                    .to_owned(),
            ));
        }

        verifier.check_sig_alg_supported(blob.min_sig_alg)?;
        verifier.check_wrap_alg_supported(blob.min_wrap_alg)?;
        verifier.check_sig_alg_supported(blob.owner_key_alg)?;
        verifier.check_sig_alg_supported(blob.recovery_key_alg)?;
        verifier.check_wrap_alg_supported(blob.ek_recovery.wrap_alg)?;

        if blob.min_sig_alg < genesis_min_sig
            || blob.min_wrap_alg < genesis_min_wrap
            || latest_checkpoint_entry.body.sig_alg < blob.min_sig_alg
            || blob.owner_key_alg < blob.min_sig_alg
            || blob.recovery_key_alg < blob.min_sig_alg
            || blob.ek_recovery.wrap_alg < blob.min_wrap_alg
        {
            return Err(DagError::AlgFloorViolation(
                "latest_checkpoint_blob algorithm floors or keys violate monotonicity/floor rules"
                    .to_owned(),
            ));
        }
        if blob.gmk_epoch < 1
            || blob.max_seen_gmk_epoch < blob.gmk_epoch
            || blob.max_seen_gmk_epoch < cur_max_seen_gmk_epoch
        {
            return Err(DagError::InvalidLog(
                "latest_checkpoint_blob gmk_epoch/max_seen_gmk_epoch inconsistent with spine"
                    .to_owned(),
            ));
        }

        // Validate devices, EKs, Sub-Pens, and CertGrants inside CheckpointBlob.
        let mut seen_x25519 = BTreeSet::new();
        let mut seen_mlkem = BTreeSet::new();
        seen_x25519.insert(cur_ek_recovery.ek_x25519);
        seen_mlkem.insert(cur_ek_recovery.ek_mlkem.clone());

        for (pk, rec) in &blob.active_devices {
            if rec.device_pubkey != *pk {
                return Err(DagError::InvalidLog(
                    "CheckpointBlob active_devices map key does not match DeviceRecord.device_pubkey"
                        .to_owned(),
                ));
            }
            if blob.revoked_pubkeys.contains(pk) {
                return Err(DagError::InvalidLog(
                    "CheckpointBlob active_devices intersects revoked_pubkeys".to_owned(),
                ));
            }
            pk.validate()?;
            rec.ek.validate()?;
            verifier.check_sig_alg_supported(rec.key_alg)?;
            verifier.check_wrap_alg_supported(rec.ek.wrap_alg)?;
            if !seen_x25519.insert(rec.ek.ek_x25519) || !seen_mlkem.insert(rec.ek.ek_mlkem.clone())
            {
                return Err(DagError::InvalidKey(
                    "CheckpointBlob contains duplicate or recovery-colliding device hybrid EK"
                        .to_owned(),
                ));
            }
        }
        for members in blob.subpen_members.values() {
            for m in members {
                if !blob.active_devices.contains_key(m) {
                    return Err(DagError::InvalidLog(
                        "CheckpointBlob subpen_members references non-active device".to_owned(),
                    ));
                }
            }
        }
        for (sp_id, admins) in &blob.subpen_admins {
            let members = blob.subpen_members.get(sp_id);
            for a in admins {
                if !members.is_some_and(|m| m.contains(a)) || !blob.active_devices.contains_key(a) {
                    return Err(DagError::InvalidLog(
                        "CheckpointBlob subpen_admins not subset of subpen_members/active_devices"
                            .to_owned(),
                    ));
                }
            }
        }
        for (&(sp_id, dev_pk), del) in &blob.subpen_admin_delegations {
            if !blob
                .subpen_admins
                .get(&sp_id)
                .is_some_and(|admins| admins.contains(&dev_pk))
            {
                return Err(DagError::InvalidLog(
                    "CheckpointBlob subpen_admin_delegations references non-admin device"
                        .to_owned(),
                ));
            }
            if del.owner_epoch < 1 || del.owner_epoch > cur_owner_epoch {
                return Err(DagError::InvalidLog(
                    "CheckpointBlob subpen_admin_delegations has out-of-range owner_epoch"
                        .to_owned(),
                ));
            }
            let Some(commit) = blob.subpen_commits.get(&sp_id) else {
                return Err(DagError::InvalidLog(
                    "CheckpointBlob subpen_admin_delegations references unknown Sub-Pen".to_owned(),
                ));
            };
            if del.owner_epoch == cur_owner_epoch {
                verify_acme_subpen_delegation(
                    &cur_pk_owner,
                    &group_id,
                    del.owner_epoch,
                    &sp_id,
                    &dev_pk,
                    commit,
                    &del.ns1_delegation_sig,
                )?;
            }
        }
        for (gid, g) in &blob.active_grants {
            if g.grant_id != *gid {
                return Err(DagError::InvalidLog(
                    "CheckpointBlob active_grants key does not match CertGrant.grant_id".to_owned(),
                ));
            }
            if blob.revoked_grants.contains(gid) {
                return Err(DagError::InvalidLog(
                    "CheckpointBlob active_grants intersects revoked_grants".to_owned(),
                ));
            }
            if g.owner_epoch < 1 || g.owner_epoch > cur_owner_epoch {
                return Err(DagError::InvalidLog(
                    "CheckpointBlob CertGrant has out-of-range owner_epoch".to_owned(),
                ));
            }
            if g.expires_at_unix <= 0 {
                return Err(DagError::InvalidLog(
                    "CheckpointBlob CertGrant expires_at_unix must be > 0".to_owned(),
                ));
            }
            g.host_pubkey.validate()?;
            g.issuer_pubkey.validate()?;
            match &g.scope {
                CertGrantScope::RootPen => {
                    if g.owner_epoch == cur_owner_epoch {
                        if g.issuer_pubkey != cur_pk_owner {
                            return Err(DagError::Unauthorized(
                                "CheckpointBlob active-epoch RootPen CertGrant issuer must be active pk_owner"
                                    .to_owned(),
                            ));
                        }
                        verify_acme_root_grant(
                            &g.issuer_pubkey,
                            &group_id,
                            g.owner_epoch,
                            &g.grant_id,
                            &g.host_pubkey,
                            g.expires_at_unix,
                            &g.ns1_grant_sig,
                        )?;
                    }
                }
                CertGrantScope::SubPen {
                    subpen_id,
                    dns_scope_commit,
                } => {
                    if blob.subpen_commits.get(subpen_id) != Some(dns_scope_commit) {
                        return Err(DagError::InvalidLog(
                            "CheckpointBlob Sub-Pen grant commit does not match subpen_commits"
                                .to_owned(),
                        ));
                    }
                    if g.owner_epoch == cur_owner_epoch {
                        verify_acme_subpen_grant(
                            &g.issuer_pubkey,
                            &group_id,
                            g.owner_epoch,
                            &g.grant_id,
                            &g.host_pubkey,
                            dns_scope_commit,
                            g.expires_at_unix,
                            &g.ns1_grant_sig,
                        )?;
                    }
                }
            }
        }

        // 5. Hydrate AuthorityState at cp_seq.
        entries.insert(cp_seq, latest_checkpoint_entry.clone());
        entry_hashes.insert(cp_seq, cp_hash);
        entry_gmk_epochs.insert(cp_seq, blob.gmk_epoch);
        entry_floors.insert(cp_seq, (blob.min_sig_alg, blob.min_wrap_alg));
        active_seqs.insert(cp_seq);

        let anchor_checkpoint_seq = if entries.len() as u64 == cp_seq {
            None
        } else {
            Some(cp_seq)
        };

        let active_checkpoint = Arc::new(ActiveCheckpoint {
            entry_hash: cp_hash,
            blob: blob.clone(),
        });
        let ever_grants: BTreeSet<GrantId> = blob
            .active_grants
            .keys()
            .copied()
            .chain(blob.revoked_grants.iter().copied())
            .collect();
        let quarantined_pins: BTreeMap<Ed25519PublicKey, Ed25519PublicKey> = blob
            .revoked_pubkeys
            .iter()
            .map(|&pk| (pk, cur_pk_recovery))
            .collect();

        let spine_seqs_before_cp: Vec<u64> = active_seqs
            .iter()
            .copied()
            .filter(|&s| s < cp_seq)
            .collect();
        let cp_snap = StateSnapshot {
            active_devices: blob.active_devices.clone(),
            revoked_pubkeys: blob.revoked_pubkeys.clone(),
            subpen_members: blob.subpen_members.clone(),
            subpen_admins: blob.subpen_admins.clone(),
            subpen_commits: blob.subpen_commits.clone(),
            subpen_admin_delegations: blob.subpen_admin_delegations.clone(),
            grants: blob.active_grants.clone(),
            revoked_grants: blob.revoked_grants.clone(),
            min_sig_alg: blob.min_sig_alg,
            min_wrap_alg: blob.min_wrap_alg,
            snapshot_seq: cp_seq,
            active_from_seq: cp_seq,
            spine_seqs: spine_seqs_before_cp,
            checkpoint: Some(active_checkpoint.clone()),
        };
        snapshots.insert(cp_seq, cp_snap);

        let mut state = Self {
            group_id,
            head_seq: cp_seq,
            entries,
            entry_hashes,
            entry_hash_set,
            entry_gmk_epochs,
            entry_floors,
            active_seqs,
            checkpoint: Some(active_checkpoint),
            anchor_checkpoint_seq,
            snapshots,
            archived_at_day: BTreeMap::new(),
            superseded_retained: Vec::new(),
            owner_epoch: cur_owner_epoch,
            genesis_pk_owner,
            genesis_pk_recovery,
            pk_owner: cur_pk_owner,
            owner_key_alg: cur_owner_key_alg,
            owner_rotate_sig: cur_owner_rotate_sig,
            key_rotations: cur_key_rotations,
            retired_owner_pks,
            last_owner_rot_seq,
            recovery_epoch: cur_recovery_epoch,
            pk_recovery: cur_pk_recovery,
            recovery_key_alg: cur_recovery_key_alg,
            ek_recovery: cur_ek_recovery,
            enc_dk_recovery: cur_enc_dk_recovery,
            retired_rec_pks,
            retired_rec_eks,
            last_rec_rot_seq,
            frozen: false,
            equiv_seq: None,
            frozen_at_head_seq: None,
            active_equiv_seen: false,
            retired_equiv_ignored_count: 0,
            min_sig_alg: blob.min_sig_alg,
            min_wrap_alg: blob.min_wrap_alg,
            gmk_epoch: blob.gmk_epoch,
            max_seen_gmk_epoch: blob.max_seen_gmk_epoch,
            key_commit: blob.key_commit,
            active_devices: blob.active_devices.clone(),
            revoked_pubkeys: blob.revoked_pubkeys.clone(),
            quarantined_pins,
            subpen_members: blob.subpen_members.clone(),
            subpen_admins: blob.subpen_admins.clone(),
            subpen_commits: blob.subpen_commits.clone(),
            subpen_admin_delegations: blob.subpen_admin_delegations.clone(),
            grants: blob.active_grants.clone(),
            revoked_grants: blob.revoked_grants.clone(),
            ever_grants,
            clock_day: 0,
        };
        state.prune_excess_snapshots();
        state.check_invariants()?;

        // 6. Replay all post-checkpoint tail entries cleanly.
        for (tail_entry, tail_cp_blob) in tail_entries {
            if tail_entry.body.seq <= cp_seq {
                return Err(DagError::InvalidLog(format!(
                    "tail entry seq {} must be greater than checkpoint seq {cp_seq}",
                    tail_entry.body.seq
                )));
            }
            state.apply_entry_with_verifier(
                tail_entry.clone(),
                tail_cp_blob.clone(),
                verifier,
            )?;
        }

        if let Some((eh, epk, min_owner_epoch)) = pin {
            state.verify_genesis_and_epoch_pin(eh, epk, min_owner_epoch)?;
        }

        Ok(state)
    }

    /// Applies the next signed Layer-0 entry (or a `RotateOwner` rollback entry)
    /// using [`StrictV2Verifier`].
    ///
    /// Pass `checkpoint_blob = Some(blob)` when applying `EmitCheckpoint`.
    pub fn apply_entry(
        &mut self,
        entry: SignedLogEntry,
        checkpoint_blob: Option<CheckpointBlob>,
    ) -> Result<EntryHash> {
        self.apply_entry_with_verifier(entry, checkpoint_blob, &StrictV2Verifier)
    }

    /// Applies a signed Layer-0 entry using a custom [`EntryVerifier`].
    pub fn apply_entry_with_verifier<V: EntryVerifier + ?Sized>(
        &mut self,
        entry: SignedLogEntry,
        checkpoint_blob: Option<CheckpointBlob>,
        verifier: &V,
    ) -> Result<EntryHash> {
        if entry.body.group_id != self.group_id {
            return Err(DagError::InvalidLog(
                "entry group_id does not match pen state".to_owned(),
            ));
        }

        let hash = verifier.verify_entry_signatures(&entry)?;
        verifier.check_sig_alg_supported(entry.body.sig_alg)?;
        if let Some(wa) = entry.body.wrap_alg {
            verifier.check_wrap_alg_supported(wa)?;
        }

        // RotateOwner is handled on its own rollback path (allowed while frozen,
        // and sets seq = rollback_to_seq + 1 <= head_seq + 1).
        if matches!(entry.body.op, LogOp::RotateOwner(_)) {
            return self.apply_rotate_owner(entry, hash, verifier);
        }

        // If a conflicting entry arrives for an already-committed seq, run scoped
        // equivocation detection.
        if entry.body.seq <= self.head_seq {
            match self.classify_conflicting_entry(&entry, hash)? {
                EquivocationOutcome::Frozen { owner_epoch, seq } => {
                    return Err(DagError::Equivocation { owner_epoch, seq });
                }
                EquivocationOutcome::IgnoredRetiredEpoch {
                    retired_owner_epoch,
                    seq,
                } => {
                    return Err(DagError::InvalidLog(format!(
                        "ignored retired-epoch fork at seq {seq} from epoch {retired_owner_epoch}"
                    )));
                }
                EquivocationOutcome::Identical => {
                    return Err(DagError::InvalidLog(format!(
                        "entry at seq {} already applied",
                        entry.body.seq
                    )));
                }
            }
        }

        // All non-RotateOwner entries are blocked while the pen is frozen.
        if self.frozen {
            return Err(DagError::Equivocation {
                owner_epoch: self.owner_epoch,
                seq: self.equiv_seq.unwrap_or(self.head_seq),
            });
        }

        // Strict linear chain seq == head_seq + 1 and prev_hash == head_hash.
        let expected_seq = checked_next(self.head_seq, "head_seq")?;
        if entry.body.seq != expected_seq {
            return Err(DagError::InvalidLog(format!(
                "linear chain violation: expected seq {expected_seq}, got {}",
                entry.body.seq
            )));
        }
        let expected_prev = self.head_hash();
        if entry.body.prev_hash != expected_prev {
            return Err(DagError::InvalidLog(
                "linear chain violation: prev_hash mismatch".to_owned(),
            ));
        }
        if self.entry_hash_set.contains(&hash) {
            return Err(DagError::InvalidLog(
                "duplicate entry_hash in chain".to_owned(),
            ));
        }

        // Algorithm floor check for writer signature.
        if entry.body.sig_alg < self.min_sig_alg {
            return Err(DagError::AlgFloorViolation(format!(
                "entry sig_alg {:?} below floor {:?}",
                entry.body.sig_alg, self.min_sig_alg
            )));
        }

        let floor_at_write = (self.min_sig_alg, self.min_wrap_alg);

        match &entry.body.op {
            LogOp::Genesis(_) => {
                return Err(DagError::InvalidLog(
                    "Genesis is only valid at seq = 1".to_owned(),
                ));
            }
            LogOp::AddDevice(op) => {
                self.require_same_epochs(&entry)?;
                self.require_owner(&entry)?;
                let wa = self.require_wrap_alg(&entry)?;
                verifier.check_sig_alg_supported(op.device_key_alg)?;
                verifier.check_wrap_alg_supported(op.device_ek.wrap_alg)?;
                verifier.check_wrap_alg_supported(op.device_wrap.wrap_alg)?;
                if op.device_key_alg < self.min_sig_alg
                    || op.device_ek.wrap_alg < self.min_wrap_alg
                    || op.device_wrap.wrap_alg != op.device_ek.wrap_alg
                    || wa != op.device_wrap.wrap_alg
                {
                    return Err(DagError::AlgFloorViolation(
                        "AddDevice key/wrap algorithm violates pen floor".to_owned(),
                    ));
                }
                if self.active_devices.contains_key(&op.device_pubkey)
                    || self.revoked_pubkeys.contains(&op.device_pubkey)
                {
                    return Err(DagError::InvalidLog(
                        "device already active or previously revoked (never resurrect without rollback)"
                            .to_owned(),
                    ));
                }
                op.device_pubkey.validate()?;
                op.device_ek.validate()?;
                op.device_wrap.eph_x25519_pk.validate()?;
                self.ensure_unique_device_ek(&op.device_ek, None)?;
                verify_device_pop(
                    &op.device_pubkey,
                    &self.group_id,
                    &op.device_ek,
                    &op.device_pop,
                )?;

                self.active_devices.insert(
                    op.device_pubkey,
                    DeviceRecord {
                        device_pubkey: op.device_pubkey,
                        key_alg: op.device_key_alg,
                        ek: op.device_ek.clone(),
                        is_host: op.is_host,
                    },
                );
                self.commit_append(entry, hash, floor_at_write);
            }
            LogOp::RevokeDevice(op) => {
                self.require_same_epochs(&entry)?;
                self.require_owner(&entry)?;
                let wa = self.require_wrap_alg(&entry)?;
                verifier.check_wrap_alg_supported(op.recovery_wrap.wrap_alg)?;
                if op.recovery_wrap.wrap_alg != self.ek_recovery.wrap_alg
                    || wa != op.recovery_wrap.wrap_alg
                {
                    return Err(DagError::AlgFloorViolation(
                        "RevokeDevice recovery_wrap alg mismatch".to_owned(),
                    ));
                }
                if !self.active_devices.contains_key(&op.device_pubkey) {
                    return Err(DagError::InvalidLog(
                        "cannot revoke device that is not active".to_owned(),
                    ));
                }
                if op.directory.ciphertext.len() < 16 {
                    return Err(DagError::Crypto(
                        "RevokeDevice EncryptedDirectory ciphertext shorter than Poly1305 tag"
                            .to_owned(),
                    ));
                }
                op.recovery_wrap.eph_x25519_pk.validate()?;
                let expected_gmk_epoch = checked_next(self.max_seen_gmk_epoch, "gmk_epoch")?;
                if op.gmk_epoch != expected_gmk_epoch {
                    return Err(DagError::InvalidLog(format!(
                        "RevokeDevice gmk_epoch must be {expected_gmk_epoch}, got {}",
                        op.gmk_epoch
                    )));
                }

                let dev = op.device_pubkey;
                let gmk_epoch = op.gmk_epoch;
                let key_commit = op.key_commit;

                self.active_devices.remove(&dev);
                self.revoked_pubkeys.insert(dev);
                self.quarantined_pins.insert(dev, self.pk_recovery);
                remove_from_all_subpens(&mut self.subpen_members, &dev);
                remove_from_all_subpens(&mut self.subpen_admins, &dev);
                self.subpen_admin_delegations
                    .retain(|&(_, pk), _| pk != dev);
                self.gmk_epoch = gmk_epoch;
                self.max_seen_gmk_epoch = gmk_epoch;
                self.key_commit = key_commit;

                self.commit_append(entry, hash, floor_at_write);
            }
            LogOp::Relink(op) => {
                self.require_same_epochs(&entry)?;
                self.require_owner(&entry)?;
                let wa = self.require_wrap_alg(&entry)?;
                verifier.check_sig_alg_supported(op.new_device_key_alg)?;
                verifier.check_wrap_alg_supported(op.new_device_ek.wrap_alg)?;
                verifier.check_wrap_alg_supported(op.recovery_wrap.wrap_alg)?;
                if op.recovery_wrap.wrap_alg != self.ek_recovery.wrap_alg
                    || wa != op.recovery_wrap.wrap_alg
                    || op.new_device_key_alg < self.min_sig_alg
                    || op.new_device_ek.wrap_alg < self.min_wrap_alg
                {
                    return Err(DagError::AlgFloorViolation(
                        "Relink algorithm violates pen floor".to_owned(),
                    ));
                }
                if !self.active_devices.contains_key(&op.old_device_pubkey) {
                    return Err(DagError::InvalidLog(
                        "Relink old_device_pubkey is not active".to_owned(),
                    ));
                }
                if op.new_device_pubkey == op.old_device_pubkey
                    || self.active_devices.contains_key(&op.new_device_pubkey)
                    || self.revoked_pubkeys.contains(&op.new_device_pubkey)
                {
                    return Err(DagError::InvalidLog(
                        "Relink new_device_pubkey must be fresh and unrevoked".to_owned(),
                    ));
                }
                op.new_device_pubkey.validate()?;
                op.new_device_ek.validate()?;
                op.recovery_wrap.eph_x25519_pk.validate()?;
                if op.directory.ciphertext.len() < 16 {
                    return Err(DagError::Crypto(
                        "Relink EncryptedDirectory ciphertext shorter than Poly1305 tag".to_owned(),
                    ));
                }
                self.ensure_unique_device_ek(&op.new_device_ek, None)?;
                verify_device_pop(
                    &op.new_device_pubkey,
                    &self.group_id,
                    &op.new_device_ek,
                    &op.new_device_pop,
                )?;
                let expected_gmk_epoch = checked_next(self.max_seen_gmk_epoch, "gmk_epoch")?;
                if op.gmk_epoch != expected_gmk_epoch {
                    return Err(DagError::InvalidLog(format!(
                        "Relink gmk_epoch must be {expected_gmk_epoch}, got {}",
                        op.gmk_epoch
                    )));
                }

                let old_dev = op.old_device_pubkey;
                let new_rec = DeviceRecord {
                    device_pubkey: op.new_device_pubkey,
                    key_alg: op.new_device_key_alg,
                    ek: op.new_device_ek.clone(),
                    is_host: op.is_host,
                };
                let gmk_epoch = op.gmk_epoch;
                let key_commit = op.key_commit;

                self.active_devices.remove(&old_dev);
                self.revoked_pubkeys.insert(old_dev);
                self.quarantined_pins.insert(old_dev, self.pk_recovery);
                remove_from_all_subpens(&mut self.subpen_members, &old_dev);
                remove_from_all_subpens(&mut self.subpen_admins, &old_dev);
                self.subpen_admin_delegations
                    .retain(|&(_, pk), _| pk != old_dev);
                self.active_devices.insert(new_rec.device_pubkey, new_rec);
                self.gmk_epoch = gmk_epoch;
                self.max_seen_gmk_epoch = gmk_epoch;
                self.key_commit = key_commit;

                self.commit_append(entry, hash, floor_at_write);
            }
            LogOp::GrantSubPenAdmin(op) => {
                self.require_same_epochs(&entry)?;
                self.require_owner(&entry)?;
                if !self.active_devices.contains_key(&op.device_pubkey) {
                    return Err(DagError::InvalidLog(
                        "GrantSubPenAdmin target device is not active".to_owned(),
                    ));
                }
                if let Some(existing_commit) = self.subpen_commits.get(&op.subpen_id)
                    && !existing_commit.ct_eq(&op.dns_scope_commit)
                {
                    return Err(DagError::InvalidLog(
                        "GrantSubPenAdmin cannot alter an established Sub-Pen dns_scope_commit"
                            .to_owned(),
                    ));
                }
                verify_acme_subpen_delegation(
                    &self.pk_owner,
                    &self.group_id,
                    self.owner_epoch,
                    &op.subpen_id,
                    &op.device_pubkey,
                    &op.dns_scope_commit,
                    &op.ns1_delegation_sig,
                )?;
                self.subpen_commits
                    .entry(op.subpen_id)
                    .or_insert(op.dns_scope_commit);
                self.subpen_members
                    .entry(op.subpen_id)
                    .or_default()
                    .insert(op.device_pubkey);
                self.subpen_admins
                    .entry(op.subpen_id)
                    .or_default()
                    .insert(op.device_pubkey);
                self.subpen_admin_delegations.insert(
                    (op.subpen_id, op.device_pubkey),
                    SubPenAdminDelegation {
                        owner_epoch: self.owner_epoch,
                        ns1_delegation_sig: op.ns1_delegation_sig,
                    },
                );
                self.commit_append(entry, hash, floor_at_write);
            }
            LogOp::RevokeSubPenAdmin(op) => {
                self.require_same_epochs(&entry)?;
                // Strictly Owner-only (Sub-Pen Admins cannot kick other Sub-Pen Admins).
                self.require_owner(&entry)?;
                let is_admin = self
                    .subpen_admins
                    .get(&op.subpen_id)
                    .is_some_and(|set| set.contains(&op.device_pubkey));
                if !is_admin {
                    return Err(DagError::InvalidLog(
                        "RevokeSubPenAdmin target is not a SubPenAdmin of that Sub-Pen".to_owned(),
                    ));
                }
                if let Some(set) = self.subpen_admins.get_mut(&op.subpen_id) {
                    set.remove(&op.device_pubkey);
                }
                self.subpen_admin_delegations
                    .remove(&(op.subpen_id, op.device_pubkey));
                self.commit_append(entry, hash, floor_at_write);
            }
            LogOp::SubPenAddMember(op) => {
                self.require_same_epochs(&entry)?;
                if !self.subpen_commits.contains_key(&op.subpen_id) {
                    return Err(DagError::InvalidLog(
                        "SubPenAddMember references unknown Sub-Pen".to_owned(),
                    ));
                }
                if !self.active_devices.contains_key(&op.device_pubkey) {
                    return Err(DagError::InvalidLog(
                        "SubPenAddMember target device is not an active pen device".to_owned(),
                    ));
                }
                if entry.body.author != self.pk_owner
                    && !self.is_subpen_admin_active(&entry.body.author, &op.subpen_id)
                {
                    return Err(DagError::Unauthorized(
                        "SubPenAddMember requires pk_owner or active SubPenAdmin".to_owned(),
                    ));
                }
                self.subpen_members
                    .entry(op.subpen_id)
                    .or_default()
                    .insert(op.device_pubkey);
                self.commit_append(entry, hash, floor_at_write);
            }
            LogOp::SubPenRemoveMember(op) => {
                self.require_same_epochs(&entry)?;
                if !self.subpen_commits.contains_key(&op.subpen_id) {
                    return Err(DagError::InvalidLog(
                        "SubPenRemoveMember references unknown Sub-Pen".to_owned(),
                    ));
                }
                let is_member = self
                    .subpen_members
                    .get(&op.subpen_id)
                    .is_some_and(|set| set.contains(&op.device_pubkey));
                if !is_member {
                    return Err(DagError::InvalidLog(
                        "SubPenRemoveMember target is not a member of that Sub-Pen".to_owned(),
                    ));
                }
                // Quint Edge Case #2: block removing ANY active SubPenAdmin via SubPenRemoveMember!
                let target_is_admin = self
                    .subpen_admins
                    .get(&op.subpen_id)
                    .is_some_and(|set| set.contains(&op.device_pubkey));
                if target_is_admin {
                    return Err(DagError::Unauthorized(
                        "SubPenRemoveMember cannot remove an active SubPenAdmin (Owner must RevokeSubPenAdmin first)"
                            .to_owned(),
                    ));
                }
                if entry.body.author != self.pk_owner
                    && !self.is_subpen_admin_active(&entry.body.author, &op.subpen_id)
                {
                    return Err(DagError::Unauthorized(
                        "SubPenRemoveMember requires pk_owner or active SubPenAdmin".to_owned(),
                    ));
                }
                if let Some(set) = self.subpen_members.get_mut(&op.subpen_id) {
                    set.remove(&op.device_pubkey);
                }
                self.commit_append(entry, hash, floor_at_write);
            }
            LogOp::IssueCertGrant(op) => {
                self.require_same_epochs(&entry)?;
                if self.ever_grants.contains(&op.grant_id) {
                    return Err(DagError::InvalidLog(
                        "CertGrant grant_id has already been used and cannot be reused".to_owned(),
                    ));
                }
                if op.expires_at_unix <= 0 {
                    return Err(DagError::InvalidLog(
                        "IssueCertGrant expires_at_unix must be > 0".to_owned(),
                    ));
                }
                if !self.is_host_active(&op.host_pubkey) {
                    return Err(DagError::InvalidLog(
                        "IssueCertGrant target host_pubkey is not an active compliant host"
                            .to_owned(),
                    ));
                }
                match &op.scope {
                    CertGrantScope::RootPen => {
                        self.require_owner(&entry)?;
                        verify_acme_root_grant(
                            &entry.body.author,
                            &self.group_id,
                            self.owner_epoch,
                            &op.grant_id,
                            &op.host_pubkey,
                            op.expires_at_unix,
                            &op.ns1_grant_sig,
                        )?;
                    }
                    CertGrantScope::SubPen {
                        subpen_id,
                        dns_scope_commit,
                    } => {
                        let Some(expected_commit) = self.subpen_commits.get(subpen_id) else {
                            return Err(DagError::InvalidLog(
                                "IssueCertGrant references unknown Sub-Pen".to_owned(),
                            ));
                        };
                        if !expected_commit.ct_eq(dns_scope_commit) {
                            return Err(DagError::Unauthorized(
                                "IssueCertGrant dns_scope_commit does not match Sub-Pen commitment"
                                    .to_owned(),
                            ));
                        }
                        if entry.body.author != self.pk_owner
                            && !self.is_subpen_admin_active(&entry.body.author, subpen_id)
                        {
                            return Err(DagError::Unauthorized(
                                "Sub-Pen IssueCertGrant requires pk_owner or active SubPenAdmin"
                                    .to_owned(),
                            ));
                        }
                        verify_acme_subpen_grant(
                            &entry.body.author,
                            &self.group_id,
                            self.owner_epoch,
                            &op.grant_id,
                            &op.host_pubkey,
                            dns_scope_commit,
                            op.expires_at_unix,
                            &op.ns1_grant_sig,
                        )?;
                    }
                }
                let grant = CertGrant {
                    grant_id: op.grant_id,
                    host_pubkey: op.host_pubkey,
                    scope: op.scope.clone(),
                    issuer_pubkey: entry.body.author,
                    owner_epoch: self.owner_epoch,
                    ns1_grant_sig: op.ns1_grant_sig,
                    expires_at_unix: op.expires_at_unix,
                };
                self.grants.insert(op.grant_id, grant);
                self.ever_grants.insert(op.grant_id);
                self.commit_append(entry, hash, floor_at_write);
            }
            LogOp::RevokeGrant(op) => {
                self.require_same_epochs(&entry)?;
                let Some(grant) = self.grants.get(&op.grant_id).cloned() else {
                    return Err(DagError::InvalidLog(
                        "RevokeGrant references unknown or already-revoked grant_id".to_owned(),
                    ));
                };
                let authorized = if entry.body.author == self.pk_owner {
                    true
                } else {
                    match &grant.scope {
                        CertGrantScope::RootPen => false,
                        CertGrantScope::SubPen { subpen_id, .. } => {
                            self.is_subpen_admin_active(&entry.body.author, subpen_id)
                        }
                    }
                };
                if !authorized {
                    return Err(DagError::Unauthorized(
                        "RevokeGrant actor is not authorized for this grant scope".to_owned(),
                    ));
                }
                self.grants.remove(&op.grant_id);
                self.revoked_grants.insert(op.grant_id);
                self.commit_append(entry, hash, floor_at_write);
            }
            LogOp::EmitCheckpoint(op) => {
                self.require_same_epochs(&entry)?;
                self.require_owner(&entry)?;
                let blob = checkpoint_blob.ok_or_else(|| {
                    DagError::InvalidLog(
                        "EmitCheckpoint requires matching out-of-line CheckpointBlob".to_owned(),
                    )
                })?;
                let computed_blob_hash = blob.blob_hash()?;
                if computed_blob_hash != op.checkpoint_blob_hash {
                    return Err(DagError::InvalidLog(
                        "CheckpointBlob hash does not match EmitCheckpoint.checkpoint_blob_hash"
                            .to_owned(),
                    ));
                }
                let expected_blob = self.build_checkpoint_blob()?;
                if blob != expected_blob {
                    return Err(DagError::InvalidLog(
                        "CheckpointBlob contents do not match live reduced Layer-0 state"
                            .to_owned(),
                    ));
                }

                // Compact all non-spine entries from active_seqs, NEVER pruning
                // Genesis, RotateOwner, or RotateRecoveryKey.
                let compacted: Vec<u64> = self
                    .active_seqs
                    .iter()
                    .copied()
                    .filter(|&k| {
                        self.entries
                            .get(&k)
                            .is_some_and(|e| !e.body.op.is_spine_op())
                    })
                    .collect();
                for k in &compacted {
                    self.active_seqs.remove(k);
                    self.archived_at_day.insert(*k, self.clock_day);
                }

                let seq = entry.body.seq;
                self.head_seq = seq;
                self.entries.insert(seq, entry);
                self.entry_hashes.insert(seq, hash);
                self.entry_hash_set.insert(hash);
                self.entry_gmk_epochs.insert(seq, self.gmk_epoch);
                self.entry_floors.insert(seq, floor_at_write);
                self.active_seqs.insert(seq);
                self.checkpoint = Some(Arc::new(ActiveCheckpoint {
                    entry_hash: hash,
                    blob,
                }));
                let snap = self.take_snapshot();
                self.snapshots.insert(seq, snap);
                self.prune_excess_snapshots();
            }
            LogOp::RaiseAlgFloor(op) => {
                self.require_same_epochs(&entry)?;
                self.require_owner(&entry)?;
                if op.new_min_sig_alg < self.min_sig_alg
                    || op.new_min_wrap_alg < self.min_wrap_alg
                    || (op.new_min_sig_alg == self.min_sig_alg
                        && op.new_min_wrap_alg == self.min_wrap_alg)
                {
                    return Err(DagError::AlgFloorViolation(
                        "RaiseAlgFloor must strictly raise at least one floor without lowering either"
                            .to_owned(),
                    ));
                }
                // Quint Edge Case #4: prevent owner or recovery key lockout!
                if self.owner_key_alg < op.new_min_sig_alg {
                    return Err(DagError::AlgFloorViolation(
                        "RaiseAlgFloor rejected: active pk_owner does not satisfy new min_sig_alg"
                            .to_owned(),
                    ));
                }
                if self.recovery_key_alg < op.new_min_sig_alg {
                    return Err(DagError::AlgFloorViolation(
                        "RaiseAlgFloor rejected: active pk_recovery does not satisfy new min_sig_alg (recovery lockout prevented)"
                            .to_owned(),
                    ));
                }
                if self.ek_recovery.wrap_alg < op.new_min_wrap_alg {
                    return Err(DagError::AlgFloorViolation(
                        "RaiseAlgFloor rejected: active ek_recovery does not satisfy new min_wrap_alg (recovery lockout prevented)"
                            .to_owned(),
                    ));
                }
                verifier.check_sig_alg_supported(op.new_min_sig_alg)?;
                verifier.check_wrap_alg_supported(op.new_min_wrap_alg)?;

                self.min_sig_alg = op.new_min_sig_alg;
                self.min_wrap_alg = op.new_min_wrap_alg;
                self.commit_append(entry, hash, floor_at_write);
            }
            LogOp::RotateRecoveryKey(op) => {
                // Strictly requires BOTH pk_owner (author) AND pk_recovery (co_signer).
                // Cryptographic co-signature was already strictly verified by `verifier`.
                if entry.body.owner_epoch != self.owner_epoch {
                    return Err(DagError::InvalidLog(format!(
                        "RotateRecoveryKey owner_epoch mismatch: expected {}, got {}",
                        self.owner_epoch, entry.body.owner_epoch
                    )));
                }
                let expected_rec_epoch = checked_next(self.recovery_epoch, "recovery_epoch")?;
                if entry.body.recovery_epoch != expected_rec_epoch
                    || op.new_recovery_epoch != expected_rec_epoch
                {
                    return Err(DagError::InvalidLog(format!(
                        "RotateRecoveryKey recovery_epoch must be {expected_rec_epoch}"
                    )));
                }
                self.require_owner(&entry)?;
                if entry.body.co_signer != Some(self.pk_recovery) {
                    return Err(DagError::Unauthorized(
                        "RotateRecoveryKey must be co-signed by active pk_recovery".to_owned(),
                    ));
                }

                let wa = self.require_wrap_alg(&entry)?;
                verifier.check_sig_alg_supported(op.pk_recovery_new_alg)?;
                verifier.check_wrap_alg_supported(op.ek_recovery_new.wrap_alg)?;
                verifier.check_wrap_alg_supported(op.recovery_wrap.wrap_alg)?;
                if op.pk_recovery_new_alg < self.min_sig_alg
                    || op.ek_recovery_new.wrap_alg < self.min_wrap_alg
                    || op.recovery_wrap.wrap_alg != op.ek_recovery_new.wrap_alg
                    || wa != op.recovery_wrap.wrap_alg
                {
                    return Err(DagError::AlgFloorViolation(
                        "RotateRecoveryKey new recovery key/wrap violates pen floor".to_owned(),
                    ));
                }

                if op.pk_recovery_new == self.pk_recovery
                    || op.pk_recovery_new == self.pk_owner
                    || self.retired_rec_pks.contains(&op.pk_recovery_new)
                    || self.retired_owner_pks.contains(&op.pk_recovery_new)
                {
                    return Err(DagError::InvalidKey(
                        "RotateRecoveryKey pk_recovery_new must be fresh and distinct".to_owned(),
                    ));
                }
                if op.ek_recovery_new == self.ek_recovery
                    || self.retired_rec_eks.contains(&op.ek_recovery_new)
                {
                    return Err(DagError::InvalidKey(
                        "RotateRecoveryKey ek_recovery_new must be fresh".to_owned(),
                    ));
                }
                op.pk_recovery_new.validate()?;
                op.ek_recovery_new.validate()?;
                self.ensure_unique_device_ek(&op.ek_recovery_new, None)?;
                if op.enc_dk_recovery_new.ciphertext.len() != RECOVERY_DK_CIPHERTEXT_LEN {
                    return Err(DagError::InvalidRecovery(
                        "RotateRecoveryKey enc_dk_recovery_new has invalid length".to_owned(),
                    ));
                }
                if op.directory.ciphertext.len() < 16 {
                    return Err(DagError::Crypto(
                        "RotateRecoveryKey EncryptedDirectory ciphertext shorter than Poly1305 tag"
                            .to_owned(),
                    ));
                }
                op.recovery_wrap.eph_x25519_pk.validate()?;

                let expected_gmk_epoch = checked_next(self.max_seen_gmk_epoch, "gmk_epoch")?;
                if op.gmk_epoch != expected_gmk_epoch {
                    return Err(DagError::InvalidLog(format!(
                        "RotateRecoveryKey gmk_epoch must be {expected_gmk_epoch}, got {}",
                        op.gmk_epoch
                    )));
                }
                verify_acme_recovery_rotate(
                    &self.pk_owner,
                    &self.pk_recovery,
                    &self.group_id,
                    self.owner_epoch,
                    op.new_recovery_epoch,
                    &op.pk_recovery_new,
                    &op.ns1_recovery_rotate_owner_sig,
                    &op.ns1_recovery_rotate_old_sig,
                )?;

                let new_rec_epoch = op.new_recovery_epoch;
                let new_pk_rec = op.pk_recovery_new;
                let new_pk_rec_alg = op.pk_recovery_new_alg;
                let new_ek_rec = op.ek_recovery_new.clone();
                let new_enc_dk = op.enc_dk_recovery_new.clone();
                let new_gmk_epoch = op.gmk_epoch;
                let new_key_commit = op.key_commit;
                let new_owner_sig = op.ns1_recovery_rotate_owner_sig;
                let new_old_rec_sig = op.ns1_recovery_rotate_old_sig;
                let new_seq = entry.body.seq;

                self.retired_rec_pks.insert(self.pk_recovery);
                self.retired_rec_eks.insert(self.ek_recovery.clone());
                self.recovery_epoch = new_rec_epoch;
                self.pk_recovery = new_pk_rec;
                self.recovery_key_alg = new_pk_rec_alg;
                self.ek_recovery = new_ek_rec;
                self.enc_dk_recovery = new_enc_dk;
                self.key_rotations.push(KeyRotationProof::Recovery {
                    owner_epoch: self.owner_epoch,
                    recovery_epoch: new_rec_epoch,
                    new_pk_recovery: new_pk_rec,
                    owner_sig: new_owner_sig,
                    old_recovery_sig: new_old_rec_sig,
                });
                self.last_rec_rot_seq = new_seq;
                self.gmk_epoch = new_gmk_epoch;
                self.max_seen_gmk_epoch = new_gmk_epoch;
                self.key_commit = new_key_commit;

                self.commit_append(entry, hash, floor_at_write);
            }
            LogOp::RotateOwner(_) => unreachable!("handled above"),
        }

        Ok(hash)
    }

    fn apply_rotate_owner<V: EntryVerifier + ?Sized>(
        &mut self,
        entry: SignedLogEntry,
        hash: EntryHash,
        verifier: &V,
    ) -> Result<EntryHash> {
        let LogOp::RotateOwner(ref op) = entry.body.op else {
            unreachable!();
        };

        if entry.body.author != self.pk_recovery {
            return Err(DagError::Unauthorized(
                "RotateOwner must be signed by active pk_recovery".to_owned(),
            ));
        }
        let expected_owner_epoch = checked_next(self.owner_epoch, "owner_epoch")?;
        if entry.body.owner_epoch != expected_owner_epoch
            || op.new_owner_epoch != expected_owner_epoch
        {
            return Err(DagError::RollbackRejected(format!(
                "RotateOwner owner_epoch must be {expected_owner_epoch}"
            )));
        }
        if entry.body.recovery_epoch != self.recovery_epoch {
            return Err(DagError::RollbackRejected(format!(
                "RotateOwner recovery_epoch must match active recovery_epoch {}",
                self.recovery_epoch
            )));
        }

        let wa = self.require_wrap_alg(&entry)?;
        verifier.check_sig_alg_supported(op.pk_owner_new_alg)?;
        verifier.check_wrap_alg_supported(op.recovery_wrap.wrap_alg)?;
        if entry.body.sig_alg < self.min_sig_alg
            || op.pk_owner_new_alg < self.min_sig_alg
            || op.recovery_wrap.wrap_alg != self.ek_recovery.wrap_alg
            || wa != op.recovery_wrap.wrap_alg
        {
            return Err(DagError::AlgFloorViolation(
                "RotateOwner signature or wrap algorithm violates pen floor".to_owned(),
            ));
        }

        if op.pk_owner_new == self.pk_owner
            || op.pk_owner_new == self.pk_recovery
            || self.retired_owner_pks.contains(&op.pk_owner_new)
            || self.retired_rec_pks.contains(&op.pk_owner_new)
        {
            return Err(DagError::InvalidKey(
                "RotateOwner pk_owner_new must be fresh and distinct from active/retired owners"
                    .to_owned(),
            ));
        }
        op.pk_owner_new.validate()?;
        op.recovery_wrap.eph_x25519_pk.validate()?;
        if op.directory.ciphertext.len() < 16 {
            return Err(DagError::Crypto(
                "RotateOwner EncryptedDirectory ciphertext shorter than Poly1305 tag".to_owned(),
            ));
        }
        verify_acme_owner_rotate(
            &self.pk_recovery,
            &self.group_id,
            op.new_owner_epoch,
            &op.pk_owner_new,
            &op.ns1_rotate_sig,
        )?;

        let rb_seq = op.rollback_to_seq;
        if rb_seq < self.last_owner_rot_seq
            || rb_seq < self.last_rec_rot_seq
            || rb_seq > self.head_seq
        {
            return Err(DagError::RollbackRejected(format!(
                "rollback_to_seq {rb_seq} out of valid range [max({}, {}), {}]",
                self.last_owner_rot_seq, self.last_rec_rot_seq, self.head_seq
            )));
        }

        // On equivocation, RotateOwner may roll back before equiv_seq (discarding thief
        // entry) or pin directly at equiv_seq via prev_hash (preserving finalized
        // Checkpoint or RotateRecoveryKey).
        if self.frozen
            && let Some(eq_seq) = self.equiv_seq
            && rb_seq > eq_seq
        {
            return Err(DagError::RollbackRejected(format!(
                "while frozen at equiv_seq {eq_seq}, rollback_to_seq ({rb_seq}) must be <= {eq_seq}"
            )));
        }

        // Strict reconstructibility & 30-day retention guard (Quint Edge Case #1).
        let base_retained = self.is_seq_retained(rb_seq);
        if !base_retained {
            return Err(DagError::RollbackRejected(format!(
                "rollback_to_seq {rb_seq} snapshot was garbage-collected (> {ROLLBACK_RETENTION_DAYS}d)"
            )));
        }
        let snap = self.reconstruct_snapshot_at(rb_seq).ok_or_else(|| {
            DagError::RollbackRejected(format!(
                "rollback_to_seq {rb_seq} snapshot was garbage-collected (> {ROLLBACK_RETENTION_DAYS}d)"
            ))
        })?;
        let deps_retained = snap.all_active_seqs_match(|s| {
            self.is_seq_retained(s)
                || (self
                    .entries
                    .get(&s)
                    .is_some_and(|e| e.body.op.is_spine_op())
                    && snap
                        .checkpoint
                        .as_ref()
                        .is_some_and(|cp| s < cp.blob.seq))
        }) && snap
            .checkpoint
            .as_ref()
            .is_none_or(|cp| self.is_seq_retained(cp.blob.seq));
        if !deps_retained {
            return Err(DagError::RollbackRejected(format!(
                "reconstructibility guard rejected rollback_to_seq {rb_seq}: depends on expired/GC'd Checkpoint or history"
            )));
        }

        let new_seq = checked_next(rb_seq, "rollback_to_seq")?;
        if entry.body.seq != new_seq {
            return Err(DagError::RollbackRejected(format!(
                "RotateOwner seq must be rollback_to_seq + 1 ({new_seq}), got {}",
                entry.body.seq
            )));
        }
        let expected_prev = *self.entry_hashes.get(&rb_seq).ok_or_else(|| {
            DagError::RollbackRejected(format!("missing anchor hash for rollback_to_seq {rb_seq}"))
        })?;
        if entry.body.prev_hash != expected_prev {
            return Err(DagError::RollbackRejected(
                "RotateOwner prev_hash does not match rollback_to_seq entry_hash".to_owned(),
            ));
        }

        // Monotonic GMK epoch across rollback (Quint Edge Case #3).
        let expected_gmk_epoch = checked_next(self.max_seen_gmk_epoch, "gmk_epoch")?;
        if op.gmk_epoch != expected_gmk_epoch {
            return Err(DagError::RollbackRejected(format!(
                "RotateOwner gmk_epoch must be max_seen_gmk_epoch + 1 ({expected_gmk_epoch}), got {}",
                op.gmk_epoch
            )));
        }

        // Record superseded entries > rb_seq for 30-day audit retention.
        let superseded_keys: Vec<u64> = self
            .entries
            .keys()
            .copied()
            .filter(|&k| k > rb_seq)
            .collect();
        for k in &superseded_keys {
            if let Some(h) = self.entry_hashes.remove(k) {
                self.entry_hash_set.remove(&h);
                self.superseded_retained.push(SupersededRecord {
                    seq: *k,
                    entry_hash: h,
                    superseded_day: self.clock_day,
                });
            }
            self.entries.remove(k);
            self.entry_gmk_epochs.remove(k);
            self.entry_floors.remove(k);
            self.snapshots.remove(k);
        }

        let floor_at_write = (self.min_sig_alg, self.min_wrap_alg);

        // Update active_seqs and archived_at_day cleanly.
        let mut new_active_seqs = snap.active_seqs_set();
        new_active_seqs.insert(new_seq);
        self.archived_at_day
            .retain(|&k, _| k <= rb_seq && !new_active_seqs.contains(&k));

        // Restore roster from snapshot, atomically revoking stolen device pubkeys.
        let mut restored_active = snap.active_devices;
        let mut restored_revoked = snap.revoked_pubkeys;
        let mut restored_sp_members = snap.subpen_members;
        let mut restored_sp_admins = snap.subpen_admins;
        let mut restored_sp_delegations = snap.subpen_admin_delegations;
        for rev_dev in &op.revoked_device_pubkeys {
            restored_active.remove(rev_dev);
            restored_revoked.insert(*rev_dev);
            remove_from_all_subpens(&mut restored_sp_members, rev_dev);
            remove_from_all_subpens(&mut restored_sp_admins, rev_dev);
            restored_sp_delegations.retain(|&(_, pk), _| pk != *rev_dev);
        }

        // Unquarantine restored honest devices; quarantine newly revoked stolen devices.
        self.quarantined_pins
            .retain(|dev, _| !restored_active.contains_key(dev));
        for rev_dev in &op.revoked_device_pubkeys {
            self.quarantined_pins.insert(*rev_dev, self.pk_recovery);
        }

        // Carry forward algorithm floor monotonically (never downgrade on rollback!).
        let new_min_sig = self.min_sig_alg.max(snap.min_sig_alg);
        let new_min_wrap = self.min_wrap_alg.max(snap.min_wrap_alg);

        let new_pk_owner = op.pk_owner_new;
        let new_pk_owner_alg = op.pk_owner_new_alg;
        let new_gmk_epoch = op.gmk_epoch;
        let new_key_commit = op.key_commit;
        let new_owner_rotate_sig = op.ns1_rotate_sig;

        // Commit state updates.
        self.retired_owner_pks.insert(self.pk_owner);
        self.owner_epoch = expected_owner_epoch;
        self.pk_owner = new_pk_owner;
        self.owner_key_alg = new_pk_owner_alg;
        self.owner_rotate_sig = Some(new_owner_rotate_sig);
        self.key_rotations.push(KeyRotationProof::Owner {
            owner_epoch: expected_owner_epoch,
            new_pk_owner,
            recovery_sig: new_owner_rotate_sig,
        });
        self.last_owner_rot_seq = new_seq;

        // Unfreeze pen!
        self.frozen = false;
        self.equiv_seq = None;
        self.frozen_at_head_seq = None;
        self.active_equiv_seen = false;

        self.min_sig_alg = new_min_sig;
        self.min_wrap_alg = new_min_wrap;
        self.gmk_epoch = new_gmk_epoch;
        self.max_seen_gmk_epoch = new_gmk_epoch;
        self.key_commit = new_key_commit;

        self.active_devices = restored_active;
        self.revoked_pubkeys = restored_revoked;
        self.subpen_members = restored_sp_members;
        self.subpen_admins = restored_sp_admins;
        self.subpen_commits = snap.subpen_commits;
        self.subpen_admin_delegations = restored_sp_delegations;
        self.grants = snap.grants;
        self.revoked_grants = snap.revoked_grants;
        // Note: `self.ever_grants` is intentionally NOT rolled back so rolled-back
        // grant IDs can never be replayed.

        self.head_seq = new_seq;
        self.active_seqs = new_active_seqs;
        self.checkpoint = snap.checkpoint;
        if let Some(ref cp) = self.checkpoint {
            // Re-pin the restored active checkpoint in `self.snapshots` if it had been evicted.
            if !self.snapshots.contains_key(&cp.blob.seq)
                && let Some(cp_snap) = self.reconstruct_snapshot_at(cp.blob.seq)
            {
                self.snapshots.insert(cp.blob.seq, cp_snap);
            }
        }
        if self.anchor_checkpoint_seq.is_some_and(|anchor| rb_seq < anchor) {
            self.anchor_checkpoint_seq = None;
        }
        self.entries.insert(new_seq, entry);
        self.entry_hashes.insert(new_seq, hash);
        self.entry_hash_set.insert(hash);
        self.entry_gmk_epochs.insert(new_seq, new_gmk_epoch);
        self.entry_floors.insert(new_seq, floor_at_write);

        let new_snap = self.take_snapshot();
        self.snapshots.insert(new_seq, new_snap);
        self.prune_excess_snapshots();

        Ok(hash)
    }

    /// Inspects a candidate signed entry received via gossip or sync for equivocation
    /// using [`StrictV2Verifier`].
    ///
    /// - Active-epoch `pk_owner` conflict at `last_owner_rot_seq < seq <= head_seq`:
    ///   freezes the pen until `RotateOwner`.
    /// - Retired-epoch conflict from a retired owner key (`owner_epoch < self.owner_epoch`):
    ///   safely ignored without freezing the pen.
    /// - Forged or unauthorized entries: rejected with `Err` without freezing.
    pub fn observe_conflicting_entry(
        &mut self,
        candidate: &SignedLogEntry,
    ) -> Result<EquivocationOutcome> {
        self.observe_conflicting_entry_with_verifier(candidate, &StrictV2Verifier)
    }

    /// Same as [`Self::observe_conflicting_entry`] with a custom [`EntryVerifier`].
    pub fn observe_conflicting_entry_with_verifier<V: EntryVerifier + ?Sized>(
        &mut self,
        candidate: &SignedLogEntry,
        verifier: &V,
    ) -> Result<EquivocationOutcome> {
        if candidate.body.group_id != self.group_id {
            return Err(DagError::InvalidLog(
                "conflicting entry group_id mismatch".to_owned(),
            ));
        }
        let hash = verifier.verify_entry_signatures(candidate)?;
        verifier.check_sig_alg_supported(candidate.body.sig_alg)?;
        self.classify_conflicting_entry(candidate, hash)
    }

    fn classify_conflicting_entry(
        &mut self,
        candidate: &SignedLogEntry,
        candidate_hash: EntryHash,
    ) -> Result<EquivocationOutcome> {
        let target_seq = candidate.body.seq;
        let target_epoch = candidate.body.owner_epoch;

        // Check identical entry first.
        if let Some(&existing_hash) = self.entry_hashes.get(&target_seq)
            && existing_hash == candidate_hash
        {
            return Ok(EquivocationOutcome::Identical);
        }

        // Active-epoch pk_owner equivocation -> FREEZE pen ONLY when BOTH the
        // existing committed entry at `target_seq` AND the incoming conflicting entry
        // were authored by the active `pk_owner` in the active `owner_epoch` (`#4322 #8`).
        // If a SubPenAdmin won a 409 race at `target_seq`, a stale replayed `pk_owner`
        // entry (or a SubPenAdmin entry colliding with an owner/admin winner) returns
        // `Err(DagError::SequenceConflict)` WITHOUT freezing!
        if !self.frozen
            && target_epoch == self.owner_epoch
            && target_seq > self.last_owner_rot_seq
            && target_seq <= self.head_seq
            && candidate.body.sig_alg >= self.min_sig_alg
            && let Some(existing) = self.entries.get(&target_seq)
            && existing.body.owner_epoch == self.owner_epoch
        {
            if candidate.body.author == self.pk_owner {
                if existing.body.author == self.pk_owner {
                    self.frozen = true;
                    self.equiv_seq = Some(target_seq);
                    self.frozen_at_head_seq = Some(self.head_seq);
                    self.active_equiv_seen = true;
                    return Ok(EquivocationOutcome::Frozen {
                        owner_epoch: self.owner_epoch,
                        seq: target_seq,
                    });
                }
                return Err(DagError::SequenceConflict {
                    owner_epoch: target_epoch,
                    seq: target_seq,
                });
            }
            let is_active_subpen_admin = self
                .active_devices
                .get(&candidate.body.author)
                .is_some_and(|rec| rec.key_alg >= self.min_sig_alg)
                && self
                    .subpen_admins
                    .values()
                    .any(|admins| admins.contains(&candidate.body.author));
            if is_active_subpen_admin {
                return Err(DagError::SequenceConflict {
                    owner_epoch: target_epoch,
                    seq: target_seq,
                });
            }
        }

        // Retired-epoch fork -> safely ignored without changing freeze state!
        if self.retired_owner_pks.contains(&candidate.body.author)
            && target_epoch < self.owner_epoch
        {
            self.retired_equiv_ignored_count = self.retired_equiv_ignored_count.saturating_add(1);
            return Ok(EquivocationOutcome::IgnoredRetiredEpoch {
                retired_owner_epoch: target_epoch,
                seq: target_seq,
            });
        }

        Err(DagError::Unauthorized(format!(
            "rejected non-matching conflicting entry at seq {target_seq} epoch {target_epoch}"
        )))
    }

    /// Builds the exact [`CheckpointBlob`] corresponding to the current state for
    /// an `EmitCheckpoint` entry at `seq = head_seq + 1`.
    pub fn build_checkpoint_blob(&self) -> Result<CheckpointBlob> {
        let next_seq = checked_next(self.head_seq, "head_seq")?;
        Ok(CheckpointBlob {
            group_id: self.group_id,
            seq: next_seq,
            prev_hash: self.head_hash(),
            owner_epoch: self.owner_epoch,
            recovery_epoch: self.recovery_epoch,
            pk_owner: self.pk_owner,
            owner_key_alg: self.owner_key_alg,
            pk_recovery: self.pk_recovery,
            recovery_key_alg: self.recovery_key_alg,
            ek_recovery: self.ek_recovery.clone(),
            min_sig_alg: self.min_sig_alg,
            min_wrap_alg: self.min_wrap_alg,
            gmk_epoch: self.gmk_epoch,
            max_seen_gmk_epoch: self.max_seen_gmk_epoch,
            key_commit: self.key_commit,
            active_devices: self.active_devices.clone(),
            revoked_pubkeys: self.revoked_pubkeys.clone(),
            subpen_members: self.subpen_members.clone(),
            subpen_admins: self.subpen_admins.clone(),
            subpen_commits: self.subpen_commits.clone(),
            subpen_admin_delegations: self.subpen_admin_delegations.clone(),
            active_grants: self.grants.clone(),
            revoked_grants: self.revoked_grants.clone(),
            genesis_pk_owner: self.genesis_pk_owner,
            genesis_pk_recovery: self.genesis_pk_recovery,
            key_rotations: self.key_rotations.clone(),
        })
    }

    /// Advances the logical retention clock by `delta` days.
    pub fn advance_day(&mut self, delta: u64) {
        self.clock_day = self.clock_day.saturating_add(delta);
    }

    /// Garbage-collects archived snapshots and superseded history older than
    /// [`ROLLBACK_RETENTION_DAYS`] (30 days). NEVER prunes `active_seqs` or spine ops.
    pub fn gc_expired_archive(&mut self) {
        let expired: Vec<u64> = self
            .archived_at_day
            .iter()
            .filter(|&(&seq, &day)| {
                !self.active_seqs.contains(&seq)
                    && self.clock_day.saturating_sub(day) > ROLLBACK_RETENTION_DAYS
            })
            .map(|(&seq, _)| seq)
            .collect();
        for seq in expired {
            self.archived_at_day.remove(&seq);
            self.snapshots.remove(&seq);
        }
        let now = self.clock_day;
        self.superseded_retained
            .retain(|r| now.saturating_sub(r.superseded_day) <= ROLLBACK_RETENTION_DAYS);
    }

    /// Live ACME grant verification for `hogman-registry` / `ns1` (zero positive caching).
    pub fn verify_acme_grant(&self, req: &AcmeGrantCheck<'_>) -> Result<&CertGrant> {
        if self.frozen {
            return Err(DagError::Equivocation {
                owner_epoch: self.owner_epoch,
                seq: self.equiv_seq.unwrap_or(self.head_seq),
            });
        }
        if req.group_id != self.group_id {
            return Err(DagError::Unauthorized(
                "ACME request group_id mismatch".to_owned(),
            ));
        }

        // Strict V2 URL grammar validation + bound pen_slug check.
        let parsed = ShareLabel::parse(req.share_label)?;
        if parsed.pen() != req.bound_pen_slug {
            return Err(DagError::Unauthorized(format!(
                "cross-pen ACME hijack rejected: label pen {:?} != bound pen {:?}",
                parsed.pen(),
                req.bound_pen_slug
            )));
        }

        if self.revoked_grants.contains(&req.grant_id) {
            return Err(DagError::Unauthorized(
                "ACME CertGrant has been revoked".to_owned(),
            ));
        }
        let Some(grant) = self.grants.get(&req.grant_id) else {
            return Err(DagError::Unauthorized(
                "ACME CertGrant is not active".to_owned(),
            ));
        };
        if grant.owner_epoch != self.owner_epoch {
            return Err(DagError::Unauthorized(
                "ACME CertGrant was issued in a superseded owner_epoch".to_owned(),
            ));
        }
        if grant.expires_at_unix <= 0 {
            return Err(DagError::Unauthorized(
                "ACME CertGrant expires_at_unix must be > 0".to_owned(),
            ));
        }
        if !self.is_host_active(&req.host_pubkey) {
            return Err(DagError::Unauthorized(
                "ACME host_pubkey is not an active compliant host".to_owned(),
            ));
        }
        if grant.host_pubkey != req.host_pubkey {
            return Err(DagError::Unauthorized(
                "ACME CertGrant host_pubkey mismatch".to_owned(),
            ));
        }

        let issuer_is_active_owner =
            grant.issuer_pubkey == self.pk_owner && self.owner_key_alg >= self.min_sig_alg;

        match (parsed.subpen(), &grant.scope) {
            (None, CertGrantScope::RootPen) => {
                if !issuer_is_active_owner {
                    return Err(DagError::Unauthorized(
                        "RootPen ACME CertGrant issuer_pubkey is not the active compliant pk_owner"
                            .to_owned(),
                    ));
                }
                Ok(grant)
            }
            (
                Some(subpen_slug),
                CertGrantScope::SubPen {
                    subpen_id,
                    dns_scope_commit,
                },
            ) => {
                let salt = req.scope_salt.ok_or_else(|| {
                    DagError::Unauthorized(
                        "Sub-Pen ACME request requires scope_salt matching dns_scope_commit"
                            .to_owned(),
                    )
                })?;
                let computed = compute_dns_scope_commit(&self.group_id, subpen_slug, &salt)?;
                if !computed.ct_eq(dns_scope_commit) {
                    return Err(DagError::Unauthorized(
                        "Sub-Pen dns_scope_commit mismatch".to_owned(),
                    ));
                }
                let Some(active_commit) = self.subpen_commits.get(subpen_id) else {
                    return Err(DagError::Unauthorized(
                        "Sub-Pen commitment no longer active".to_owned(),
                    ));
                };
                if !active_commit.ct_eq(dns_scope_commit) {
                    return Err(DagError::Unauthorized(
                        "Sub-Pen grant commitment does not match active Layer-0 Sub-Pen commitment"
                            .to_owned(),
                    ));
                }
                if !issuer_is_active_owner {
                    if !self.is_subpen_admin_active(&grant.issuer_pubkey, subpen_id) {
                        return Err(DagError::Unauthorized(
                            "Sub-Pen ACME CertGrant issuer_pubkey is no longer active pk_owner or active SubPenAdmin"
                                .to_owned(),
                        ));
                    }
                    let Some(del) = self
                        .subpen_admin_delegations
                        .get(&(*subpen_id, grant.issuer_pubkey))
                    else {
                        return Err(DagError::Unauthorized(
                            "Sub-Pen ACME CertGrant issuer is missing ns1 delegation attestation"
                                .to_owned(),
                        ));
                    };
                    if del.owner_epoch != self.owner_epoch {
                        return Err(DagError::Unauthorized(
                            "Sub-Pen Admin delegation was issued in a superseded owner_epoch"
                                .to_owned(),
                        ));
                    }
                }
                Ok(grant)
            }
            (None, CertGrantScope::SubPen { .. }) => Err(DagError::Unauthorized(
                "Sub-Pen CertGrant cannot authorize root-pen share".to_owned(),
            )),
            (Some(_), CertGrantScope::RootPen) => Err(DagError::Unauthorized(
                "RootPen CertGrant cannot authorize Sub-Pen share without Sub-Pen scope".to_owned(),
            )),
        }
    }

    /// Live ACME grant verification with explicit wall-clock expiry enforcement
    /// (`grant.expires_at_unix > now_unix`) (`#4324 #4`).
    pub fn verify_acme_grant_at(
        &self,
        req: &AcmeGrantCheck<'_>,
        now_unix: i64,
    ) -> Result<&CertGrant> {
        let grant = self.verify_acme_grant(req)?;
        if grant.expires_at_unix <= now_unix {
            return Err(DagError::Unauthorized(format!(
                "ACME CertGrant expired at {} (now {})",
                grant.expires_at_unix, now_unix
            )));
        }
        Ok(grant)
    }

    /// Builds the Genesis-anchored zero-CBOR cryptographic `ns1` proof bundle for an active
    /// `CertGrant` (`#4322 #3`, `#4324 #4`) so `hogman-registry` can return verifiable Ed25519
    /// attestations + ordered key-rotation history to Go `challenge-dns` without any CBOR parsing.
    pub fn acme_grant_proof_bundle(&self, grant_id: &GrantId) -> Result<AcmeGrantProofBundle> {
        if self.frozen {
            return Err(DagError::Equivocation {
                owner_epoch: self.owner_epoch,
                seq: self.equiv_seq.unwrap_or(self.head_seq),
            });
        }
        if self.revoked_grants.contains(grant_id) {
            return Err(DagError::Unauthorized(
                "ACME CertGrant has been revoked".to_owned(),
            ));
        }
        let Some(grant) = self.grants.get(grant_id) else {
            return Err(DagError::Unauthorized(
                "ACME CertGrant is not active".to_owned(),
            ));
        };
        if grant.owner_epoch != self.owner_epoch {
            return Err(DagError::Unauthorized(
                "ACME CertGrant was issued in a superseded owner_epoch".to_owned(),
            ));
        }
        if grant.expires_at_unix <= 0 {
            return Err(DagError::Unauthorized(
                "ACME CertGrant expires_at_unix must be > 0".to_owned(),
            ));
        }
        if !self.is_host_active(&grant.host_pubkey) {
            return Err(DagError::Unauthorized(
                "ACME host_pubkey is not an active compliant host".to_owned(),
            ));
        }
        let issuer_is_active_owner =
            grant.issuer_pubkey == self.pk_owner && self.owner_key_alg >= self.min_sig_alg;

        let (subpen_id, delegation_sig) = match &grant.scope {
            CertGrantScope::RootPen => {
                if !issuer_is_active_owner {
                    return Err(DagError::Unauthorized(
                        "RootPen ACME CertGrant issuer_pubkey is not the active compliant pk_owner"
                            .to_owned(),
                    ));
                }
                (None, None)
            }
            CertGrantScope::SubPen {
                subpen_id,
                dns_scope_commit,
            } => {
                let Some(active_commit) = self.subpen_commits.get(subpen_id) else {
                    return Err(DagError::Unauthorized(
                        "Sub-Pen commitment no longer active".to_owned(),
                    ));
                };
                if !active_commit.ct_eq(dns_scope_commit) {
                    return Err(DagError::Unauthorized(
                        "Sub-Pen grant commitment does not match active Layer-0 Sub-Pen commitment"
                            .to_owned(),
                    ));
                }
                if issuer_is_active_owner {
                    (Some(*subpen_id), None)
                } else {
                    if !self.is_subpen_admin_active(&grant.issuer_pubkey, subpen_id) {
                        return Err(DagError::Unauthorized(
                            "Sub-Pen ACME CertGrant issuer_pubkey is no longer active pk_owner or active SubPenAdmin"
                                .to_owned(),
                        ));
                    }
                    let Some(del) = self
                        .subpen_admin_delegations
                        .get(&(*subpen_id, grant.issuer_pubkey))
                    else {
                        return Err(DagError::Unauthorized(
                            "missing ns1 delegation signature for active SubPenAdmin".to_owned(),
                        ));
                    };
                    if del.owner_epoch != self.owner_epoch {
                        return Err(DagError::Unauthorized(
                            "SubPenAdmin delegation was signed in a superseded owner_epoch"
                                .to_owned(),
                        ));
                    }
                    (Some(*subpen_id), Some(del.ns1_delegation_sig))
                }
            }
        };

        let expected_rotations = (self.owner_epoch.saturating_sub(1))
            .saturating_add(self.recovery_epoch.saturating_sub(1));
        if self.key_rotations.len() as u64 != expected_rotations {
            return Err(DagError::InvalidLog(
                "key_rotations chain length does not match active owner/recovery epochs".to_owned(),
            ));
        }

        Ok(AcmeGrantProofBundle {
            owner_epoch: self.owner_epoch,
            recovery_epoch: self.recovery_epoch,
            genesis_pk_owner: self.genesis_pk_owner,
            genesis_pk_recovery: self.genesis_pk_recovery,
            pk_owner: self.pk_owner,
            pk_recovery: self.pk_recovery,
            issuer_pubkey: grant.issuer_pubkey,
            expires_at_unix: grant.expires_at_unix,
            grant_sig: grant.ns1_grant_sig,
            subpen_id,
            delegation_sig,
            key_rotations: self.key_rotations.clone(),
        })
    }

    /// Verifies that this pen's Layer-0 authority state matches the pinned
    /// `(expected_genesis_hash, expected_pk_owner)` from an out-of-band invite or
    /// persisted client pin (`#4322 #1`), rejecting fake-pen Genesis swaps.
    pub fn verify_genesis_pin(
        &self,
        expected_genesis_hash: &EntryHash,
        expected_pk_owner: &Ed25519PublicKey,
    ) -> Result<()> {
        if *expected_genesis_hash == EntryHash::ZERO {
            return Err(DagError::Unauthorized(
                "expected genesis_hash pin must be non-zero".to_owned(),
            ));
        }
        expected_pk_owner.validate()?;
        if self.genesis_hash() != *expected_genesis_hash {
            return Err(DagError::Unauthorized(
                "Genesis entry hash mismatch against pinned genesis_hash (possible fake-pen swap)"
                    .to_owned(),
            ));
        }
        if self.genesis_pk_owner != *expected_pk_owner && self.pk_owner != *expected_pk_owner {
            return Err(DagError::Unauthorized(
                "owner public key mismatch against pinned pk_owner (possible fake-pen swap)"
                    .to_owned(),
            ));
        }
        Ok(())
    }

    /// Strictly verifies that this pen's Layer-0 authority state matches the pinned
    /// `(expected_genesis_hash, expected_genesis_pk_owner)` AND has reached at least the
    /// client's monotonic high-water mark `min_owner_epoch` (`#4324 #3`), rejecting both
    /// fake-pen Genesis swaps and retired-owner epoch downgrades fail-closed.
    pub fn verify_genesis_and_epoch_pin(
        &self,
        expected_genesis_hash: &EntryHash,
        expected_genesis_pk_owner: &Ed25519PublicKey,
        min_owner_epoch: u64,
    ) -> Result<()> {
        if *expected_genesis_hash == EntryHash::ZERO {
            return Err(DagError::Unauthorized(
                "expected genesis_hash pin must be non-zero".to_owned(),
            ));
        }
        expected_genesis_pk_owner.validate()?;
        if self.genesis_hash() != *expected_genesis_hash {
            return Err(DagError::Unauthorized(
                "Genesis entry hash mismatch against pinned genesis_hash (possible fake-pen swap)"
                    .to_owned(),
            ));
        }
        if self.genesis_pk_owner != *expected_genesis_pk_owner {
            return Err(DagError::Unauthorized(
                "Genesis pk_owner mismatch against pinned genesis_pk_owner (possible fake-pen swap)"
                    .to_owned(),
            ));
        }
        if self.owner_epoch < min_owner_epoch {
            return Err(DagError::RollbackRejected(format!(
                "owner_epoch {} is below pinned min_owner_epoch {} (possible retired-owner fork or epoch downgrade)",
                self.owner_epoch, min_owner_epoch
            )));
        }
        Ok(())
    }

    /// Returns `true` iff `device` is an active pen member, an admin of `subpen_id`,
    /// and its per-key `key_alg >= min_sig_alg`.
    pub fn is_subpen_admin_active(&self, device: &Ed25519PublicKey, subpen_id: &SubPenId) -> bool {
        let Some(rec) = self.active_devices.get(device) else {
            return false;
        };
        if rec.key_alg < self.min_sig_alg {
            return false;
        }
        self.subpen_admins
            .get(subpen_id)
            .is_some_and(|admins| admins.contains(device))
    }

    /// Returns `true` iff `host` is an active non-revoked host with `key_alg >= min_sig_alg`.
    pub fn is_host_active(&self, host: &Ed25519PublicKey) -> bool {
        if self.revoked_pubkeys.contains(host) {
            return false;
        }
        self.active_devices
            .get(host)
            .is_some_and(|rec| rec.is_host && rec.key_alg >= self.min_sig_alg)
    }

    /// Constructs the canonical [`WrapBlobKey`] for `device_pubkey` at the current
    /// `(group_id, owner_epoch, gmk_epoch)`.
    pub const fn wrap_blob_key_for(&self, device_pubkey: Ed25519PublicKey) -> WrapBlobKey {
        WrapBlobKey::new(self.group_id, self.owner_epoch, self.gmk_epoch, device_pubkey)
    }

    /// Lists all active devices' [`WrapBlobKey`]s for the current `(owner_epoch, gmk_epoch)`.
    pub fn expected_wrap_blob_keys(&self) -> Vec<WrapBlobKey> {
        self.active_devices
            .keys()
            .map(|&pk| self.wrap_blob_key_for(pk))
            .collect()
    }

    /// Verifies ALL 5 Gate 5 Quint invariants on the current live state.
    pub fn check_invariants(&self) -> Result<()> {
        // Invariant 1: Linear chain & equivocation
        if self.head_seq < 1 {
            return Err(DagError::InvalidLog(
                "Inv1 failed: head_seq < 1".to_owned(),
            ));
        }
        match self.anchor_checkpoint_seq {
            None => {
                if self.entries.len() as u64 != self.head_seq {
                    return Err(DagError::InvalidLog(
                        "Inv1 failed: entry count does not match 1..=head_seq".to_owned(),
                    ));
                }
            }
            Some(anchor) => {
                if anchor <= 1 || anchor > self.head_seq {
                    return Err(DagError::InvalidLog(
                        "Inv1 failed: invalid anchor_checkpoint_seq".to_owned(),
                    ));
                }
                for s in anchor..=self.head_seq {
                    if !self.entries.contains_key(&s) {
                        return Err(DagError::InvalidLog(format!(
                            "Inv1 failed: missing post-checkpoint seq {s}"
                        )));
                    }
                }
                for (&s, e) in &self.entries {
                    if s > self.head_seq {
                        return Err(DagError::InvalidLog(
                            "Inv1 failed: entry seq exceeds head_seq".to_owned(),
                        ));
                    }
                    if s > 1 && s < anchor && !e.body.op.is_spine_op() {
                        return Err(DagError::InvalidLog(format!(
                            "Inv1 failed: non-spine entry at compacted seq {s}"
                        )));
                    }
                }
            }
        }
        if !self.active_seqs.iter().all(|&s| s >= 1 && s <= self.head_seq) {
            return Err(DagError::InvalidLog(
                "Inv1 failed: active_seqs outside 1..=head_seq".to_owned(),
            ));
        }
        let genesis = self
            .entries
            .get(&1)
            .ok_or_else(|| DagError::InvalidLog("Inv1 failed: missing seq 1".to_owned()))?;
        let LogOp::Genesis(ref g) = genesis.body.op else {
            return Err(DagError::InvalidLog(
                "Inv1 failed: seq 1 is not valid Genesis".to_owned(),
            ));
        };
        if genesis.body.prev_hash != EntryHash::ZERO
            || genesis.body.group_id != g.expected_group_id()
            || self.group_id != g.expected_group_id()
            || self.genesis_pk_owner != g.pk_owner
            || self.genesis_pk_recovery != g.pk_recovery
        {
            return Err(DagError::InvalidLog(
                "Inv1 failed: seq 1 Genesis group_id or root keys invariant broken".to_owned(),
            ));
        }
        let expected_rot_len = (self.owner_epoch.saturating_sub(1))
            .saturating_add(self.recovery_epoch.saturating_sub(1));
        if self.key_rotations.len() as u64 != expected_rot_len {
            return Err(DagError::InvalidLog(
                "Inv1 failed: key_rotations length does not match active epochs".to_owned(),
            ));
        }
        if self.entry_hash_set.len() != self.entry_hashes.len() {
            return Err(DagError::InvalidLog(
                "Inv1 failed: entry_hash_set size diverges from entry_hashes".to_owned(),
            ));
        }
        let mut seen_hashes = BTreeSet::new();
        let mut prev_seen: Option<(u64, &SignedLogEntry, EntryHash)> = None;
        for (&s, e) in &self.entries {
            let h = *self.entry_hashes.get(&s).ok_or_else(|| {
                DagError::InvalidLog(format!("Inv1 failed: missing hash for seq {s}"))
            })?;
            if !self.entry_hash_set.contains(&h) {
                return Err(DagError::InvalidLog(format!(
                    "Inv1 failed: entry_hash_set missing hash for seq {s}"
                )));
            }
            if !seen_hashes.insert(h) {
                return Err(DagError::InvalidLog(
                    "Inv1 failed: duplicate entry_hash".to_owned(),
                ));
            }
            if e.body.seq != s {
                return Err(DagError::InvalidLog(
                    "Inv1 failed: seq mismatch".to_owned(),
                ));
            }
            if let Some((prev_s, prev_e, prev_h)) = prev_seen {
                if e.body.owner_epoch < prev_e.body.owner_epoch
                    || e.body.recovery_epoch < prev_e.body.recovery_epoch
                {
                    return Err(DagError::InvalidLog(format!(
                        "Inv1 failed: epoch monotonicity broken at seq {s}"
                    )));
                }
                if prev_s.checked_add(1) == Some(s) && e.body.prev_hash != prev_h {
                    return Err(DagError::InvalidLog(format!(
                        "Inv1 failed: chain link broken at seq {s}"
                    )));
                }
            }
            prev_seen = Some((s, e, h));
        }
        if self.frozen != self.active_equiv_seen {
            return Err(DagError::InvalidLog(
                "Inv1 failed: frozen != active_equiv_seen".to_owned(),
            ));
        }
        if self.frozen
            && (self.frozen_at_head_seq != Some(self.head_seq)
                || self.equiv_seq.is_none_or(|eq| eq <= self.last_owner_rot_seq))
        {
            return Err(DagError::InvalidLog(
                "Inv1 failed: invalid frozen metadata".to_owned(),
            ));
        }

        // Invariant 2: Recovery completeness
        if self.retired_rec_eks.contains(&self.ek_recovery) {
            return Err(DagError::InvalidLog(
                "Inv2 failed: active ek_recovery in retired_rec_eks".to_owned(),
            ));
        }
        let mut prev_known_gmk_epoch = 0u64;
        for (&s, e) in &self.entries {
            if e.body.op.is_gmk_rotate_op() && e.body.op.recovery_wrap_info().is_none() {
                return Err(DagError::InvalidLog(format!(
                    "Inv2 failed: GMK rotate op at seq {s} missing recovery_wrap"
                )));
            }
            let cur_gmk = self.entry_gmk_epochs[&s];
            if matches!(e.body.op, LogOp::RotateRecoveryKey(_))
                && (e.body.co_signer.is_none()
                    || e.co_signature.is_none()
                    || e.body.co_signer == Some(e.body.author)
                    || s <= 1
                    || cur_gmk <= prev_known_gmk_epoch
                    || !self.active_seqs.contains(&s))
            {
                return Err(DagError::InvalidLog(format!(
                    "Inv2 failed: RotateRecoveryKey invariant broken at seq {s}"
                )));
            }
            prev_known_gmk_epoch = cur_gmk;
        }

        // Invariant 3: Theft rollback safety
        if self.retired_owner_pks.contains(&self.pk_owner) {
            return Err(DagError::InvalidLog(
                "Inv3 failed: active pk_owner in retired_owner_pks".to_owned(),
            ));
        }
        for (&s, e) in &self.entries {
            if let LogOp::RotateOwner(ref ro) = e.body.op {
                let hash_ok = self
                    .entry_hashes
                    .get(&ro.rollback_to_seq)
                    .is_none_or(|&h| e.body.prev_hash == h);
                let gmk_ok = self
                    .entry_gmk_epochs
                    .get(&ro.rollback_to_seq)
                    .is_none_or(|&g| ro.gmk_epoch > g);
                if ro.rollback_to_seq.checked_add(1) != Some(s)
                    || !hash_ok
                    || !gmk_ok
                    || !self.active_seqs.contains(&s)
                    || self
                        .entries
                        .range(s..=self.head_seq)
                        .any(|(_, k_entry)| k_entry.body.owner_epoch < e.body.owner_epoch)
                {
                    return Err(DagError::InvalidLog(format!(
                        "Inv3 failed: RotateOwner invariant broken at seq {s}"
                    )));
                }
            }
        }
        if self.snapshots.len() > MAX_IN_MEMORY_SNAPSHOTS + 3 {
            return Err(DagError::InvalidLog(format!(
                "Inv3 failed: in-memory snapshots ({}) exceeded bound {}",
                self.snapshots.len(),
                MAX_IN_MEMORY_SNAPSHOTS + 3
            )));
        }
        if !self.snapshots.contains_key(&self.head_seq) {
            return Err(DagError::InvalidLog(
                "Inv3 failed: head_seq missing snapshot".to_owned(),
            ));
        }
        let min_floor = self.last_owner_rot_seq.max(self.last_rec_rot_seq);
        if self.anchor_checkpoint_seq.is_none_or(|a| min_floor >= a)
            && !self.snapshots.contains_key(&min_floor)
        {
            return Err(DagError::InvalidLog(format!(
                "Inv3 failed: rollback floor anchor seq {min_floor} missing snapshot"
            )));
        }
        if !self.active_seqs.iter().all(|&s| {
            s < min_floor
                || self.snapshots.contains_key(&s)
                || self.entries.contains_key(&s)
        }) {
            return Err(DagError::InvalidLog(
                "Inv3 failed: active_seqs entry not reconstructible".to_owned(),
            ));
        }
        for (&k, &day) in &self.archived_at_day {
            if k >= min_floor
                && self.clock_day.saturating_sub(day) <= ROLLBACK_RETENTION_DAYS
                && !self.snapshots.contains_key(&k)
                && !self.entries.contains_key(&k)
            {
                return Err(DagError::InvalidLog(format!(
                    "Inv3 failed: non-expired archived seq {k} not reconstructible"
                )));
            }
        }
        if let Some(ref cp) = self.checkpoint
            && (cp.blob.seq > self.head_seq
                || cp.blob.owner_epoch > self.owner_epoch
                || !self.snapshots.contains_key(&cp.blob.seq)
                || self.entry_hashes.get(&cp.blob.seq) != Some(&cp.entry_hash))
        {
            return Err(DagError::InvalidLog(
                "Inv3 failed: stale or invalid active checkpoint".to_owned(),
            ));
        }

        // Invariant 4: Checkpoint & revocation safety
        for (&s, e) in &self.entries {
            if e.body.op.is_spine_op() && !self.active_seqs.contains(&s) {
                return Err(DagError::InvalidLog(format!(
                    "Inv4 failed: spine op at seq {s} was compacted"
                )));
            }
        }
        if let Some(ref cp) = self.checkpoint
            && (!cp.blob.revoked_pubkeys.is_subset(&self.revoked_pubkeys)
                || !cp.blob.revoked_grants.is_subset(&self.revoked_grants)
                || cp.blob.recovery_epoch > self.recovery_epoch
                || (cp.blob.recovery_epoch == self.recovery_epoch
                    && (cp.blob.pk_recovery != self.pk_recovery
                        || cp.blob.ek_recovery != self.ek_recovery)))
        {
            return Err(DagError::InvalidLog(
                "Inv4 failed: Checkpoint monotonicity or recovery params broken".to_owned(),
            ));
        }
        if self
            .active_devices
            .keys()
            .any(|pk| self.revoked_pubkeys.contains(pk))
        {
            return Err(DagError::InvalidLog(
                "Inv4 failed: active_devices intersects revoked_pubkeys".to_owned(),
            ));
        }
        if self
            .grants
            .keys()
            .any(|gid| self.revoked_grants.contains(gid))
        {
            return Err(DagError::InvalidLog(
                "Inv4 failed: active grants intersects revoked_grants".to_owned(),
            ));
        }
        for (sp_id, admins) in &self.subpen_admins {
            let members = self.subpen_members.get(sp_id);
            for a in admins {
                if !members.is_some_and(|m| m.contains(a)) || !self.active_devices.contains_key(a) {
                    return Err(DagError::InvalidLog(
                        "Inv4 failed: SubPenAdmin not subset of SubPenMembers/active_devices"
                            .to_owned(),
                    ));
                }
            }
        }
        for members in self.subpen_members.values() {
            for m in members {
                if !self.active_devices.contains_key(m) {
                    return Err(DagError::InvalidLog(
                        "Inv4 failed: SubPenMember not in active_devices".to_owned(),
                    ));
                }
            }
        }

        // Invariant 5: Algorithm floor & DNS scope
        if self.owner_key_alg < self.min_sig_alg
            || self.recovery_key_alg < self.min_sig_alg
            || self.ek_recovery.wrap_alg < self.min_wrap_alg
        {
            return Err(DagError::InvalidLog(
                "Inv5 failed: active owner/recovery keys below algorithm floor".to_owned(),
            ));
        }
        for (&s, e) in &self.entries {
            let (floor_sig, floor_wrap) = self.entry_floors[&s];
            if e.body.sig_alg < floor_sig
                || e.body.wrap_alg.is_some_and(|wa| wa < floor_wrap)
            {
                return Err(DagError::InvalidLog(format!(
                    "Inv5 failed: entry at seq {s} below algorithm floor at write time"
                )));
            }
        }
        for (gid, g) in &self.grants {
            if self.revoked_grants.contains(gid) {
                return Err(DagError::InvalidLog(
                    "Inv5 failed: active grant is in revoked_grants".to_owned(),
                ));
            }
            if let CertGrantScope::SubPen {
                subpen_id,
                dns_scope_commit,
            } = &g.scope
                && self.subpen_commits.get(subpen_id) != Some(dns_scope_commit)
            {
                return Err(DagError::InvalidLog(
                    "Inv5 failed: active Sub-Pen grant commit mismatch".to_owned(),
                ));
            }
        }

        Ok(())
    }

    // ---- Read-only getters ----

    #[inline]
    pub const fn group_id(&self) -> GroupId {
        self.group_id
    }

    #[inline]
    pub const fn head_seq(&self) -> u64 {
        self.head_seq
    }

    #[inline]
    pub fn head_hash(&self) -> EntryHash {
        self.entry_hashes[&self.head_seq]
    }

    /// Returns the canonical `EntryHash` of the pen's `Genesis` entry (`seq = 1`).
    #[inline]
    pub fn genesis_hash(&self) -> EntryHash {
        self.entry_hashes[&1]
    }

    /// Returns the initial `pk_owner` committed in the pen's `Genesis` entry (`seq = 1`).
    #[inline]
    pub const fn genesis_pk_owner(&self) -> Ed25519PublicKey {
        self.genesis_pk_owner
    }

    /// Returns the initial `pk_recovery` committed in the pen's `Genesis` entry (`seq = 1`).
    #[inline]
    pub const fn genesis_pk_recovery(&self) -> Ed25519PublicKey {
        self.genesis_pk_recovery
    }

    /// Returns the complete ordered chain of verified `RotateOwner` and `RotateRecoveryKey`
    /// zero-CBOR rotation proofs from Genesis up to the current active authority keys.
    #[inline]
    pub fn key_rotations(&self) -> &[KeyRotationProof] {
        &self.key_rotations
    }

    #[inline]
    pub const fn owner_epoch(&self) -> u64 {
        self.owner_epoch
    }

    #[inline]
    pub const fn pk_owner(&self) -> Ed25519PublicKey {
        self.pk_owner
    }

    #[inline]
    pub const fn owner_rotate_sig(&self) -> Option<Ed25519Signature> {
        self.owner_rotate_sig
    }

    #[inline]
    pub const fn owner_key_alg(&self) -> SigAlg {
        self.owner_key_alg
    }

    #[inline]
    pub fn retired_owner_pks(&self) -> &BTreeSet<Ed25519PublicKey> {
        &self.retired_owner_pks
    }

    #[inline]
    pub const fn recovery_epoch(&self) -> u64 {
        self.recovery_epoch
    }

    #[inline]
    pub const fn pk_recovery(&self) -> Ed25519PublicKey {
        self.pk_recovery
    }

    #[inline]
    pub const fn recovery_key_alg(&self) -> SigAlg {
        self.recovery_key_alg
    }

    #[inline]
    pub const fn ek_recovery(&self) -> &HybridKemPublicKey {
        &self.ek_recovery
    }

    #[inline]
    pub const fn enc_dk_recovery(&self) -> &EncryptedRecoveryDk {
        &self.enc_dk_recovery
    }

    #[inline]
    pub const fn last_owner_rot_seq(&self) -> u64 {
        self.last_owner_rot_seq
    }

    #[inline]
    pub const fn last_rec_rot_seq(&self) -> u64 {
        self.last_rec_rot_seq
    }

    #[inline]
    pub const fn is_frozen(&self) -> bool {
        self.frozen
    }

    #[inline]
    pub const fn equiv_seq(&self) -> Option<u64> {
        self.equiv_seq
    }

    #[inline]
    pub const fn retired_equiv_ignored_count(&self) -> u64 {
        self.retired_equiv_ignored_count
    }

    #[inline]
    pub const fn min_sig_alg(&self) -> SigAlg {
        self.min_sig_alg
    }

    #[inline]
    pub const fn min_wrap_alg(&self) -> WrapAlg {
        self.min_wrap_alg
    }

    #[inline]
    pub const fn gmk_epoch(&self) -> u64 {
        self.gmk_epoch
    }

    #[inline]
    pub const fn max_seen_gmk_epoch(&self) -> u64 {
        self.max_seen_gmk_epoch
    }

    #[inline]
    pub const fn key_commit(&self) -> KeyCommit {
        self.key_commit
    }

    #[inline]
    pub fn active_devices(&self) -> &BTreeMap<Ed25519PublicKey, DeviceRecord> {
        &self.active_devices
    }

    #[inline]
    pub fn revoked_pubkeys(&self) -> &BTreeSet<Ed25519PublicKey> {
        &self.revoked_pubkeys
    }

    #[inline]
    pub fn quarantined_pins(&self) -> &BTreeMap<Ed25519PublicKey, Ed25519PublicKey> {
        &self.quarantined_pins
    }

    #[inline]
    pub fn subpen_members(&self) -> &BTreeMap<SubPenId, BTreeSet<Ed25519PublicKey>> {
        &self.subpen_members
    }

    #[inline]
    pub fn subpen_admins(&self) -> &BTreeMap<SubPenId, BTreeSet<Ed25519PublicKey>> {
        &self.subpen_admins
    }

    #[inline]
    pub fn subpen_commits(&self) -> &BTreeMap<SubPenId, DnsScopeCommit> {
        &self.subpen_commits
    }

    #[inline]
    pub fn subpen_admin_delegations(
        &self,
    ) -> &BTreeMap<(SubPenId, Ed25519PublicKey), SubPenAdminDelegation> {
        &self.subpen_admin_delegations
    }

    #[inline]
    pub fn active_grants(&self) -> &BTreeMap<GrantId, CertGrant> {
        &self.grants
    }

    #[inline]
    pub fn revoked_grants(&self) -> &BTreeSet<GrantId> {
        &self.revoked_grants
    }

    #[inline]
    pub fn active_seqs(&self) -> &BTreeSet<u64> {
        &self.active_seqs
    }

    #[inline]
    pub fn checkpoint(&self) -> Option<&ActiveCheckpoint> {
        self.checkpoint.as_deref()
    }

    #[inline]
    pub fn entry(&self, seq: u64) -> Option<&SignedLogEntry> {
        self.entries.get(&seq)
    }

    #[inline]
    pub fn entry_hash(&self, seq: u64) -> Option<EntryHash> {
        self.entry_hashes.get(&seq).copied()
    }

    #[inline]
    pub fn has_snapshot(&self, seq: u64) -> bool {
        self.snapshots.contains_key(&seq)
    }

    /// Returns the number of snapshots currently cached in memory (strictly bounded
    /// to at most `MAX_IN_MEMORY_SNAPSHOTS + 3`).
    #[inline]
    pub fn snapshot_count(&self) -> usize {
        self.snapshots.len()
    }

    #[inline]
    pub const fn clock_day(&self) -> u64 {
        self.clock_day
    }

    // ---- Internal helpers ----

    fn require_owner(&self, entry: &SignedLogEntry) -> Result<()> {
        if entry.body.author != self.pk_owner {
            return Err(DagError::Unauthorized(format!(
                "{} must be signed by active pk_owner",
                entry.body.op.op_name()
            )));
        }
        Ok(())
    }

    fn require_same_epochs(&self, entry: &SignedLogEntry) -> Result<()> {
        if entry.body.owner_epoch != self.owner_epoch {
            return Err(DagError::InvalidLog(format!(
                "owner_epoch mismatch: expected {}, got {}",
                self.owner_epoch, entry.body.owner_epoch
            )));
        }
        if entry.body.recovery_epoch != self.recovery_epoch {
            return Err(DagError::InvalidLog(format!(
                "recovery_epoch mismatch: expected {}, got {}",
                self.recovery_epoch, entry.body.recovery_epoch
            )));
        }
        Ok(())
    }

    fn require_wrap_alg(&self, entry: &SignedLogEntry) -> Result<WrapAlg> {
        let wa = entry.body.wrap_alg.ok_or_else(|| {
            DagError::InvalidLog(format!(
                "{} requires wrap_alg to be set",
                entry.body.op.op_name()
            ))
        })?;
        if wa < self.min_wrap_alg {
            return Err(DagError::AlgFloorViolation(format!(
                "wrap_alg {wa:?} below floor {:?}",
                self.min_wrap_alg
            )));
        }
        Ok(wa)
    }

    fn ensure_unique_device_ek(
        &self,
        ek: &HybridKemPublicKey,
        ignore_device: Option<&Ed25519PublicKey>,
    ) -> Result<()> {
        if ek.ek_x25519 == self.ek_recovery.ek_x25519 || ek.ek_mlkem == self.ek_recovery.ek_mlkem {
            return Err(DagError::InvalidKey(
                "device hybrid EK collides with active ek_recovery".to_owned(),
            ));
        }
        for (pk, rec) in &self.active_devices {
            if ignore_device == Some(pk) {
                continue;
            }
            if ek.ek_x25519 == rec.ek.ek_x25519 || ek.ek_mlkem == rec.ek.ek_mlkem {
                return Err(DagError::InvalidKey(
                    "device hybrid EK collides with an existing active device".to_owned(),
                ));
            }
        }
        Ok(())
    }

    fn commit_append(
        &mut self,
        entry: SignedLogEntry,
        hash: EntryHash,
        floor_at_write: (SigAlg, WrapAlg),
    ) {
        let seq = entry.body.seq;
        self.head_seq = seq;
        self.entries.insert(seq, entry);
        self.entry_hashes.insert(seq, hash);
        self.entry_hash_set.insert(hash);
        self.entry_gmk_epochs.insert(seq, self.gmk_epoch);
        self.entry_floors.insert(seq, floor_at_write);
        self.active_seqs.insert(seq);
        let snap = self.take_snapshot();
        self.snapshots.insert(seq, snap);
        self.prune_excess_snapshots();
    }

    fn take_snapshot(&self) -> StateSnapshot {
        let active_from_seq = self
            .checkpoint
            .as_ref()
            .map_or(1, |cp| cp.blob.seq);
        let spine_seqs: Vec<u64> = self
            .active_seqs
            .iter()
            .copied()
            .filter(|&s| s < active_from_seq)
            .collect();
        StateSnapshot {
            active_devices: self.active_devices.clone(),
            revoked_pubkeys: self.revoked_pubkeys.clone(),
            subpen_members: self.subpen_members.clone(),
            subpen_admins: self.subpen_admins.clone(),
            subpen_commits: self.subpen_commits.clone(),
            subpen_admin_delegations: self.subpen_admin_delegations.clone(),
            grants: self.grants.clone(),
            revoked_grants: self.revoked_grants.clone(),
            min_sig_alg: self.min_sig_alg,
            min_wrap_alg: self.min_wrap_alg,
            snapshot_seq: self.head_seq,
            active_from_seq,
            spine_seqs,
            checkpoint: self.checkpoint.clone(),
        }
    }

    /// Bounds in-memory rollback snapshots to at most `MAX_IN_MEMORY_SNAPSHOTS` recent
    /// entries plus the irreversible rollback floor anchor, retained cold-start anchor,
    /// and active checkpoint (`#4322 #9`).
    fn prune_excess_snapshots(&mut self) {
        let min_floor = self.last_owner_rot_seq.max(self.last_rec_rot_seq);
        let active_cp_seq = self.checkpoint.as_ref().map(|cp| cp.blob.seq);
        let retained_anchor_seq = self
            .anchor_checkpoint_seq
            .filter(|&seq| seq >= min_floor && self.is_seq_retained(seq));

        self.snapshots.retain(|&seq, _| {
            seq >= min_floor || Some(seq) == active_cp_seq || Some(seq) == retained_anchor_seq
        });

        let non_pinned: Vec<u64> = self
            .snapshots
            .keys()
            .copied()
            .filter(|&seq| {
                seq != min_floor
                    && Some(seq) != active_cp_seq
                    && Some(seq) != retained_anchor_seq
            })
            .collect();
        if non_pinned.len() > MAX_IN_MEMORY_SNAPSHOTS {
            let excess = non_pinned.len() - MAX_IN_MEMORY_SNAPSHOTS;
            for seq in non_pinned.into_iter().take(excess) {
                self.snapshots.remove(&seq);
            }
        }
    }

    fn is_seq_retained(&self, seq: u64) -> bool {
        self.active_seqs.contains(&seq)
            || self
                .archived_at_day
                .get(&seq)
                .is_some_and(|&day| self.clock_day.saturating_sub(day) <= ROLLBACK_RETENTION_DAYS)
    }

    /// Returns the `StateSnapshot` at `target_seq` from the in-memory hot cache or, if
    /// evicted by [`MAX_IN_MEMORY_SNAPSHOTS`], deterministically replays already-verified
    /// Layer-0 entries from the nearest earlier cached snapshot up to `target_seq`.
    fn reconstruct_snapshot_at(&self, target_seq: u64) -> Option<StateSnapshot> {
        if let Some(snap) = self.snapshots.get(&target_seq) {
            return Some(snap.clone());
        }
        let (&anchor_seq, anchor_snap) = self.snapshots.range(..target_seq).next_back()?;
        let mut snap = anchor_snap.clone();
        let mut cur_gmk_epoch = *self.entry_gmk_epochs.get(&anchor_seq)?;
        let mut cur_max_seen_gmk = snap
            .checkpoint
            .as_ref()
            .map_or(cur_gmk_epoch, |cp| cp.blob.max_seen_gmk_epoch.max(cur_gmk_epoch));
        let mut cur_key_commit = self.key_commit_at_or_before(anchor_seq)?;

        for s in anchor_seq.checked_add(1)?..=target_seq {
            let entry = self.entries.get(&s)?;
            let hash = *self.entry_hashes.get(&s)?;
            if let Some(&g) = self.entry_gmk_epochs.get(&s) {
                cur_gmk_epoch = g;
                cur_max_seen_gmk = cur_max_seen_gmk.max(g);
            }
            if let Some((_, kc, _)) = entry.body.op.recovery_wrap_info() {
                cur_key_commit = *kc;
            }
            match &entry.body.op {
                LogOp::AddDevice(op) => {
                    snap.active_devices.insert(
                        op.device_pubkey,
                        DeviceRecord {
                            device_pubkey: op.device_pubkey,
                            key_alg: op.device_key_alg,
                            ek: op.device_ek.clone(),
                            is_host: op.is_host,
                        },
                    );
                }
                LogOp::RevokeDevice(op) => {
                    snap.active_devices.remove(&op.device_pubkey);
                    snap.revoked_pubkeys.insert(op.device_pubkey);
                    remove_from_all_subpens(&mut snap.subpen_members, &op.device_pubkey);
                    remove_from_all_subpens(&mut snap.subpen_admins, &op.device_pubkey);
                    snap.subpen_admin_delegations
                        .retain(|&(_, pk), _| pk != op.device_pubkey);
                }
                LogOp::Relink(op) => {
                    snap.active_devices.remove(&op.old_device_pubkey);
                    snap.revoked_pubkeys.insert(op.old_device_pubkey);
                    remove_from_all_subpens(&mut snap.subpen_members, &op.old_device_pubkey);
                    remove_from_all_subpens(&mut snap.subpen_admins, &op.old_device_pubkey);
                    snap.subpen_admin_delegations
                        .retain(|&(_, pk), _| pk != op.old_device_pubkey);
                    snap.active_devices.insert(
                        op.new_device_pubkey,
                        DeviceRecord {
                            device_pubkey: op.new_device_pubkey,
                            key_alg: op.new_device_key_alg,
                            ek: op.new_device_ek.clone(),
                            is_host: op.is_host,
                        },
                    );
                }
                LogOp::GrantSubPenAdmin(op) => {
                    snap.subpen_commits
                        .entry(op.subpen_id)
                        .or_insert(op.dns_scope_commit);
                    snap.subpen_members
                        .entry(op.subpen_id)
                        .or_default()
                        .insert(op.device_pubkey);
                    snap.subpen_admins
                        .entry(op.subpen_id)
                        .or_default()
                        .insert(op.device_pubkey);
                    snap.subpen_admin_delegations.insert(
                        (op.subpen_id, op.device_pubkey),
                        SubPenAdminDelegation {
                            owner_epoch: entry.body.owner_epoch,
                            ns1_delegation_sig: op.ns1_delegation_sig,
                        },
                    );
                }
                LogOp::RevokeSubPenAdmin(op) => {
                    if let Some(set) = snap.subpen_admins.get_mut(&op.subpen_id) {
                        set.remove(&op.device_pubkey);
                    }
                    snap.subpen_admin_delegations
                        .remove(&(op.subpen_id, op.device_pubkey));
                }
                LogOp::SubPenAddMember(op) => {
                    snap.subpen_members
                        .entry(op.subpen_id)
                        .or_default()
                        .insert(op.device_pubkey);
                }
                LogOp::SubPenRemoveMember(op) => {
                    if let Some(set) = snap.subpen_members.get_mut(&op.subpen_id) {
                        set.remove(&op.device_pubkey);
                    }
                }
                LogOp::IssueCertGrant(op) => {
                    snap.grants.insert(
                        op.grant_id,
                        CertGrant {
                            grant_id: op.grant_id,
                            host_pubkey: op.host_pubkey,
                            scope: op.scope.clone(),
                            issuer_pubkey: entry.body.author,
                            owner_epoch: entry.body.owner_epoch,
                            ns1_grant_sig: op.ns1_grant_sig,
                            expires_at_unix: op.expires_at_unix,
                        },
                    );
                }
                LogOp::RevokeGrant(op) => {
                    snap.grants.remove(&op.grant_id);
                    snap.revoked_grants.insert(op.grant_id);
                }
                LogOp::RaiseAlgFloor(op) => {
                    snap.min_sig_alg = op.new_min_sig_alg;
                    snap.min_wrap_alg = op.new_min_wrap_alg;
                }
                LogOp::EmitCheckpoint(op) => {
                    let blob = CheckpointBlob {
                        group_id: self.group_id,
                        seq: s,
                        prev_hash: entry.body.prev_hash,
                        owner_epoch: self.owner_epoch,
                        recovery_epoch: self.recovery_epoch,
                        pk_owner: self.pk_owner,
                        owner_key_alg: self.owner_key_alg,
                        pk_recovery: self.pk_recovery,
                        recovery_key_alg: self.recovery_key_alg,
                        ek_recovery: self.ek_recovery.clone(),
                        min_sig_alg: snap.min_sig_alg,
                        min_wrap_alg: snap.min_wrap_alg,
                        gmk_epoch: cur_gmk_epoch,
                        max_seen_gmk_epoch: cur_max_seen_gmk,
                        key_commit: cur_key_commit,
                        active_devices: snap.active_devices.clone(),
                        revoked_pubkeys: snap.revoked_pubkeys.clone(),
                        subpen_members: snap.subpen_members.clone(),
                        subpen_admins: snap.subpen_admins.clone(),
                        subpen_commits: snap.subpen_commits.clone(),
                        subpen_admin_delegations: snap.subpen_admin_delegations.clone(),
                        active_grants: snap.grants.clone(),
                        revoked_grants: snap.revoked_grants.clone(),
                        genesis_pk_owner: self.genesis_pk_owner,
                        genesis_pk_recovery: self.genesis_pk_recovery,
                        key_rotations: self.key_rotations.clone(),
                    };
                    if blob.blob_hash().ok()? != op.checkpoint_blob_hash {
                        return None;
                    }
                    // Promote any spine ops in the previous uncompacted range into spine_seqs.
                    if snap.active_from_seq < s {
                        for k in snap.active_from_seq..s {
                            if self
                                .entries
                                .get(&k)
                                .is_some_and(|e| e.body.op.is_spine_op())
                                && !snap.spine_seqs.contains(&k)
                            {
                                snap.spine_seqs.push(k);
                            }
                        }
                        snap.spine_seqs.sort_unstable();
                    }
                    snap.active_from_seq = s;
                    snap.checkpoint = Some(Arc::new(ActiveCheckpoint {
                        entry_hash: hash,
                        blob,
                    }));
                }
                LogOp::Genesis(_) | LogOp::RotateOwner(_) | LogOp::RotateRecoveryKey(_) => {
                    // Spine ops are always pinned at or below `min_floor`, so replay
                    // after `anchor_seq` never crosses a spine op.
                    return None;
                }
            }
            snap.snapshot_seq = s;
        }
        Some(snap)
    }

    fn key_commit_at_or_before(&self, seq: u64) -> Option<KeyCommit> {
        for (&_s, entry) in self.entries.range(..=seq).rev() {
            if let Some((_, kc, _)) = entry.body.op.recovery_wrap_info() {
                return Some(*kc);
            }
        }
        self.checkpoint.as_ref().map(|cp| cp.blob.key_commit)
    }
}

#[inline]
fn checked_next(val: u64, label: &str) -> Result<u64> {
    val.checked_add(1)
        .ok_or_else(|| DagError::InvalidLog(format!("{label} overflow")))
}

fn remove_from_all_subpens(
    map: &mut BTreeMap<SubPenId, BTreeSet<Ed25519PublicKey>>,
    dev: &Ed25519PublicKey,
) {
    for set in map.values_mut() {
        set.remove(dev);
    }
}

#[cfg(test)]
mod checked_arithmetic_tests {
    use super::*;

    #[test]
    fn checked_next_rejects_u64_max_overflow() {
        assert_eq!(checked_next(0, "seq").unwrap(), 1);
        assert_eq!(checked_next(41, "epoch").unwrap(), 42);
        let err = checked_next(u64::MAX, "head_seq").expect_err("u64::MAX + 1 must fail");
        assert!(matches!(err, DagError::InvalidLog(ref m) if m.contains("overflow")));
    }
}
