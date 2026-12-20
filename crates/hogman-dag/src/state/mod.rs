//! Linear Layer-0 authority log state machine reducer matching `formal/hogman_v2.qnt`
//! 1:1 across all 19 operations, all 8 Gate 5 safety invariants, and all 5 Quint-verified
//! edge cases:
//!
//! 1. Reconstructibility guard on `RotateOwner` (cannot roll back across >30d GC'd Checkpoint)
//! 2. Sub-Pen Admin anti-kick on BOTH `RevokeSubPenAdmin` and `SubPenRemoveMember`
//! 3. `WrapBlobKey` includes `owner_epoch` + monotonic `max_seen_gmk_epoch + 1`
//! 4. `RaiseAlgFloor` recovery-lockout guard + monotonic carry-forward across rollback
//! 5. Active-epoch equivocation scoping, co-signed `RotateRecoveryKey`, and compaction spine protection

mod acme;
mod apply;
mod apply_subpen;
mod checkpoint_verify;
mod cold_start;
mod genesis;
mod invariants;
mod rollback;
mod snapshots;
mod types;

#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::Arc;

use crate::acme_proof::{FreshnessAttestation, KeyRotationProof};
use crate::crypto::{
    DnsScopeCommit, Ed25519PublicKey, Ed25519Signature, EntryHash, GrantId, GroupId,
    HybridKemPublicKey, KeyCommit, SigAlg, SubPenId, WrapAlg,
};
use crate::log::{
    CertGrant, CertGrantScope, DeviceRecord, SignedLogEntry, SubPenAdminDelegation, WrapBlobKey,
    next_prefix_chain_hash,
};
use crate::recovery::EncryptedRecoveryDk;
use crate::{DagError, Result};

pub use types::{
    AcmeGrantCheck, ActiveCheckpoint, EntryVerifier, EquivocationOutcome, MAX_IN_MEMORY_SNAPSHOTS,
    StateSnapshot, StrictV2Verifier, SupersededRecord,
};

/// Complete reduced Layer-0 authority state for one pen (`GroupID`).
#[derive(Debug, Clone)]
pub struct AuthorityState {
    group_id: GroupId,
    genesis_hash: EntryHash,
    head_seq: u64,
    last_spine_seq: u64,
    last_spine_hash: EntryHash,
    last_checkpoint_seq: Option<u64>,
    last_checkpoint_hash: Option<EntryHash>,
    prefix_chain_hash: EntryHash,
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
    owner_ek_hash: Option<[u8; 32]>,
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
    latest_freshness_attestation: FreshnessAttestation,

    frozen: bool,
    equiv_seq: Option<u64>,
    frozen_at_head_seq: Option<u64>,
    active_equiv_seen: bool,
    retired_equiv_ignored_count: u64,

    pending_delete: bool,
    pending_delete_seq: Option<u64>,
    pending_delete_requested_at_unix: Option<u64>,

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

    /// Returns `true` iff `grant` is currently operationally valid:
    /// the pen is not frozen or pending deletion, `grant` is present in `self.grants` and not in
    /// `self.revoked_grants`, matches the active `owner_epoch`, its `host_pubkey` is an active
    /// compliant host, and (for Sub-Pen grants) `host_pubkey` is currently a member of that Sub-Pen.
    pub fn is_grant_valid(&self, grant: &CertGrant) -> bool {
        if self.frozen
            || self.pending_delete
            || self.revoked_grants.contains(&grant.grant_id)
            || self.grants.get(&grant.grant_id) != Some(grant)
            || grant.owner_epoch != self.owner_epoch
            || !self.is_host_active(&grant.host_pubkey)
        {
            return false;
        }
        match &grant.scope {
            CertGrantScope::RootPen => true,
            CertGrantScope::SubPen { subpen_id, .. } => self
                .subpen_members
                .get(subpen_id)
                .is_some_and(|members| members.contains(&grant.host_pubkey)),
        }
    }

    /// Iterates over all operationally valid (effective) active grants, excluding any
    /// inert legacy grants whose host was revoked/demoted or removed from the Sub-Pen,
    /// or whose `owner_epoch` was superseded.
    pub fn effective_active_grants(&self) -> impl Iterator<Item = (&GrantId, &CertGrant)> {
        self.grants.iter().filter(|(_, g)| self.is_grant_valid(g))
    }

    /// Constructs the canonical [`WrapBlobKey`] for `device_pubkey` at the current
    /// `(group_id, owner_epoch, gmk_epoch)`.
    pub const fn wrap_blob_key_for(&self, device_pubkey: Ed25519PublicKey) -> WrapBlobKey {
        WrapBlobKey::new(
            self.group_id,
            self.owner_epoch,
            self.gmk_epoch,
            device_pubkey,
        )
    }

    /// Lists all active devices' [`WrapBlobKey`]s for the current `(owner_epoch, gmk_epoch)`.
    pub fn expected_wrap_blob_keys(&self) -> Vec<WrapBlobKey> {
        self.active_devices
            .keys()
            .map(|&pk| self.wrap_blob_key_for(pk))
            .collect()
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
    pub const fn genesis_hash(&self) -> EntryHash {
        self.genesis_hash
    }

    /// Returns the sequence number of the latest spine entry (`Genesis`, `RotateOwner`,
    /// or `RotateRecoveryKey`) applied to this state.
    #[inline]
    pub const fn last_spine_seq(&self) -> u64 {
        self.last_spine_seq
    }

    /// Returns the canonical `EntryHash` of the spine entry at [`Self::last_spine_seq`].
    #[inline]
    pub const fn last_spine_hash(&self) -> EntryHash {
        self.last_spine_hash
    }

    /// Returns the sequence number of the latest active `EmitCheckpoint` entry, if any.
    #[inline]
    pub const fn last_checkpoint_seq(&self) -> Option<u64> {
        self.last_checkpoint_seq
    }

    /// Returns the canonical `EntryHash` of the latest active `EmitCheckpoint` entry, if any.
    #[inline]
    pub const fn last_checkpoint_hash(&self) -> Option<EntryHash> {
        self.last_checkpoint_hash
    }

    /// Returns the cumulative rolling BLAKE3 prefix-chain commitment through `head_seq`.
    #[inline]
    pub const fn prefix_chain_hash(&self) -> EntryHash {
        self.prefix_chain_hash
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

    /// Returns the Layer-0 committed BLAKE3 hash of the active Owner's hybrid KEM
    /// encapsulation key (`owner_ek`), if committed in `Genesis`, `RotateOwner`, or
    /// one-shot `CommitOwnerEk` for the current `owner_epoch`.
    #[inline]
    pub const fn owner_ek_hash(&self) -> Option<&[u8; 32]> {
        self.owner_ek_hash.as_ref()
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

    /// Returns the latest verified recovery-signed [`FreshnessAttestation`] (`M1`)
    /// carried from the active spine (`Genesis`, `RotateOwner`, or `RotateRecoveryKey`).
    #[inline]
    pub const fn latest_freshness_attestation(&self) -> &FreshnessAttestation {
        &self.latest_freshness_attestation
    }

    #[inline]
    pub const fn is_frozen(&self) -> bool {
        self.frozen
    }

    #[inline]
    pub const fn is_pending_delete(&self) -> bool {
        self.pending_delete
    }

    #[inline]
    pub const fn pending_delete_seq(&self) -> Option<u64> {
        self.pending_delete_seq
    }

    #[inline]
    pub const fn pending_delete_requested_at_unix(&self) -> Option<u64> {
        self.pending_delete_requested_at_unix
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

    fn require_no_wrap_alg(&self, entry: &SignedLogEntry) -> Result<()> {
        if entry.body.wrap_alg.is_some() {
            return Err(DagError::InvalidLog(format!(
                "{} must not set wrap_alg (no GMK rotation)",
                entry.body.op.op_name()
            )));
        }
        Ok(())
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
        if entry.body.op.is_spine_op() {
            self.last_spine_seq = seq;
            self.last_spine_hash = hash;
        }
        self.prefix_chain_hash = next_prefix_chain_hash(&self.prefix_chain_hash, &hash);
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

pub(super) fn revoke_all_grants_for_device(
    grants: &mut BTreeMap<GrantId, CertGrant>,
    revoked_grants: &mut BTreeSet<GrantId>,
    device: &Ed25519PublicKey,
) {
    let to_revoke: Vec<GrantId> = grants
        .iter()
        .filter_map(|(&gid, g)| (g.host_pubkey == *device).then_some(gid))
        .collect();
    for gid in to_revoke {
        grants.remove(&gid);
        revoked_grants.insert(gid);
    }
}
