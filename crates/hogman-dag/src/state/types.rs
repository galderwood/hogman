use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::crypto::{
    DnsScopeCommit, Ed25519PublicKey, EntryHash, GrantId, GroupId, ScopeSalt, SigAlg, SubPenId,
    WrapAlg,
};
use crate::log::{CertGrant, CheckpointBlob, DeviceRecord, SignedLogEntry, SubPenAdminDelegation};
use crate::{DagError, Result};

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

    /// Returns the current Unix timestamp (seconds) for time-aware verification hooks.
    fn current_unix_secs(&self) -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
    }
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

/// Active verified Checkpoint tracked by [`super::AuthorityState`].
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
    pub last_spine_seq: u64,
    pub last_spine_hash: EntryHash,
    pub prefix_chain_hash: EntryHash,
    pub owner_ek_hash: Option<[u8; 32]>,
    pub pending_delete: bool,
    pub pending_delete_seq: Option<u64>,
    pub pending_delete_requested_at_unix: Option<u64>,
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

    pub(super) fn all_active_seqs_match(&self, mut pred: impl FnMut(u64) -> bool) -> bool {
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
    IgnoredRetiredEpoch { retired_owner_epoch: u64, seq: u64 },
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
