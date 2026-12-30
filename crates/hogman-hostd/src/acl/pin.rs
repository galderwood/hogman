//! In-memory authority pin record and monotonicity / fork-resistance verification (`#4388`).
//!
//! Used by [`super::AclController::replace_verified_authority_state_with_identities`] to enforce
//! Genesis pinning, monotonic `owner_epoch` / `FreshnessAttestation` high-water marks (`M1`),
//! monotonic algorithm floors, monotonic revocations, and cryptographic prefix/checkpoint
//! continuity fail-closed before swapping live Layer-0 state.

use std::collections::BTreeSet;
use std::time::{SystemTime, UNIX_EPOCH};

use hogman_dag::{
    AuthorityState, Ed25519PublicKey, EntryHash, FreshnessAttestation, GrantId, GroupId, SigAlg,
    WrapAlg,
};
use serde::{Deserialize, Serialize};

use crate::{HostdError, Result};

/// Current schema version for [`AuthorityPinRecord`].
pub const AUTHORITY_PIN_VERSION: u8 = 1;

/// In-memory authority pin snapshot capturing Genesis identity, monotonic epochs,
/// algorithm floors, revocations, and `(head_seq, head_hash)` prefix/checkpoint anchors.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorityPinRecord {
    pub version: u8,
    pub group_id: GroupId,
    pub pinned_genesis_hash: EntryHash,
    pub pinned_pk_owner: Ed25519PublicKey,
    pub min_owner_epoch: u64,
    pub head_seq: u64,
    pub head_hash: EntryHash,
    /// Whether `head_seq` itself was an `EmitCheckpoint` entry.
    #[serde(default)]
    pub head_is_checkpoint: bool,
    /// Rolling prefix-chain commitment at `head_seq`, if recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix_chain_hash: Option<EntryHash>,
    /// Monotonic high-water `owner_epoch` observed on a verified `FreshnessAttestation` (`M1`).
    #[serde(default)]
    pub max_attestation_owner_epoch: u64,
    /// Monotonic high-water `recovery_epoch` observed on a verified `FreshnessAttestation` (`M1`).
    #[serde(default)]
    pub max_attestation_recovery_epoch: u64,
    /// Monotonic minimum signature algorithm floor observed across this pen's history.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_sig_alg: Option<SigAlg>,
    /// Monotonic minimum wrap algorithm floor observed across this pen's history.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_wrap_alg: Option<WrapAlg>,
    /// Revoked device public keys observed at `head_seq` (monotonic across epochs).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub revoked_pubkeys: BTreeSet<Ed25519PublicKey>,
    /// Revoked CertGrant IDs observed at `head_seq` (monotonic across epochs).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub revoked_grants: BTreeSet<GrantId>,
}

impl AuthorityPinRecord {
    /// Builds a complete [`AuthorityPinRecord`] from a verified [`AuthorityState`].
    pub fn from_state(state: &AuthorityState, min_owner_epoch: u64) -> Self {
        let att = state.latest_freshness_attestation();
        Self {
            version: AUTHORITY_PIN_VERSION,
            group_id: state.group_id(),
            pinned_genesis_hash: state.genesis_hash(),
            pinned_pk_owner: state.genesis_pk_owner(),
            min_owner_epoch: min_owner_epoch.max(state.owner_epoch()).max(1),
            head_seq: state.head_seq(),
            head_hash: state.head_hash(),
            head_is_checkpoint: state.last_checkpoint_seq() == Some(state.head_seq()),
            prefix_chain_hash: Some(state.prefix_chain_hash()),
            max_attestation_owner_epoch: att.owner_epoch.max(state.owner_epoch()),
            max_attestation_recovery_epoch: att.recovery_epoch.max(state.recovery_epoch()),
            min_sig_alg: Some(state.min_sig_alg()),
            min_wrap_alg: Some(state.min_wrap_alg()),
            revoked_pubkeys: state.revoked_pubkeys().clone(),
            revoked_grants: state.revoked_grants().clone(),
        }
    }

    /// Validates basic structural invariants on a constructed pin record.
    pub fn validate(&self) -> Result<()> {
        if self.version != AUTHORITY_PIN_VERSION {
            return Err(HostdError::Config(format!(
                "unsupported authority pin version {} (expected {AUTHORITY_PIN_VERSION})",
                self.version
            )));
        }
        if self.pinned_genesis_hash == EntryHash::ZERO {
            return Err(HostdError::Config(
                "authority pin pinned_genesis_hash must be non-zero".to_owned(),
            ));
        }
        self.pinned_pk_owner
            .validate()
            .map_err(|err| HostdError::Config(format!("invalid authority pin pk_owner: {err}")))?;
        if self.min_owner_epoch < 1 {
            return Err(HostdError::Config(
                "authority pin min_owner_epoch must be >= 1".to_owned(),
            ));
        }
        if self.head_seq < 1 {
            return Err(HostdError::Config(
                "authority pin head_seq must be >= 1".to_owned(),
            ));
        }
        if self.head_hash == EntryHash::ZERO {
            return Err(HostdError::Config(
                "authority pin head_hash must be non-zero".to_owned(),
            ));
        }
        if self.prefix_chain_hash == Some(EntryHash::ZERO) {
            return Err(HostdError::Config(
                "authority pin prefix_chain_hash must be non-zero when present".to_owned(),
            ));
        }
        Ok(())
    }
}

fn current_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// Enforces that `state` does not violate `pin`:
/// - `group_id`, `genesis_hash`, `genesis_pk_owner` match fail-closed,
/// - `state.owner_epoch() >= pin.min_owner_epoch`,
/// - `state.latest_freshness_attestation()` strictly verifies against the Genesis-anchored
///   rotation chain and persisted `(max_attestation_owner_epoch, max_attestation_recovery_epoch)` (`M1`),
/// - `min_sig_alg` / `min_wrap_alg` never regress,
/// - and when at the same `owner_epoch == pin.min_owner_epoch`, `revoked_pubkeys` and
///   `revoked_grants` are monotonically non-decreasing and `head_seq >= pin.head_seq`
///   with cryptographic prefix/checkpoint continuity at `pin.head_seq` (blocking silent
///   truncation, same-epoch forks, and same-epoch fork-then-compact attacks).
pub fn verify_state_against_pin(state: &AuthorityState, pin: &AuthorityPinRecord) -> Result<()> {
    verify_state_against_pin_with_freshness(state, pin, None)
}

/// Same as [`verify_state_against_pin`], additionally accepting an optional recovery-signed
/// [`FreshnessAttestation`] `(attestation, now_unix)` to authorize same-epoch compacted
/// checkpoint jumps (`cp.seq >= pin.head_seq + 2` without a direct `prev_hash` /
/// `prev_checkpoint_hash` link to `pin.head_hash`).
pub fn verify_state_against_pin_with_freshness(
    state: &AuthorityState,
    pin: &AuthorityPinRecord,
    freshness: Option<(&FreshnessAttestation, i64)>,
) -> Result<()> {
    pin.validate()?;
    if state.group_id() != pin.group_id {
        return Err(HostdError::Forbidden(format!(
            "authority state group_id {} does not match authority pin group_id {}",
            state.group_id().to_hex(),
            pin.group_id.to_hex()
        )));
    }
    state.verify_genesis_and_epoch_pin(
        &pin.pinned_genesis_hash,
        &pin.pinned_pk_owner,
        pin.min_owner_epoch,
    )?;

    // M1: Unconditionally verify the embedded spine FreshnessAttestation against the
    // Genesis-anchored rotation chain and monotonic high-water marks.
    let min_att_owner_epoch = pin.max_attestation_owner_epoch.max(pin.min_owner_epoch);
    let min_att_recovery_epoch = pin.max_attestation_recovery_epoch.max(1);
    state.verify_latest_freshness_attestation_pinned(
        current_unix_secs(),
        min_att_owner_epoch,
        min_att_recovery_epoch,
    )?;

    // Algorithm floors are strictly monotonic across all epochs (never downgrade even on rollback).
    if let Some(pin_min_sig) = pin.min_sig_alg
        && state.min_sig_alg() < pin_min_sig
    {
        return Err(HostdError::Forbidden(format!(
            "authority state lowered min_sig_alg from {pin_min_sig:?} to {:?}",
            state.min_sig_alg()
        )));
    }
    if let Some(pin_min_wrap) = pin.min_wrap_alg
        && state.min_wrap_alg() < pin_min_wrap
    {
        return Err(HostdError::Forbidden(format!(
            "authority state lowered min_wrap_alg from {pin_min_wrap:?} to {:?}",
            state.min_wrap_alg()
        )));
    }

    // Forward-only monotonicity across ALL epochs (D-106): head_seq, revoked_pubkeys, and
    // revoked_grants must never regress even across owner_epoch increments.
    if state.head_seq() < pin.head_seq {
        return Err(HostdError::Forbidden(format!(
            "authority state rolled back: head_seq {} < pinned head_seq {} (incoming owner_epoch={}, pinned owner_epoch={})",
            state.head_seq(),
            pin.head_seq,
            state.owner_epoch(),
            pin.min_owner_epoch
        )));
    }
    if !pin.revoked_pubkeys.is_subset(state.revoked_pubkeys()) {
        return Err(HostdError::Forbidden(
            "authority state dropped previously revoked device(s)".to_owned(),
        ));
    }
    if !pin.revoked_grants.is_subset(state.revoked_grants()) {
        return Err(HostdError::Forbidden(
            "authority state dropped previously revoked CertGrant(s)".to_owned(),
        ));
    }

    if state.owner_epoch() == pin.min_owner_epoch {
        if state.head_seq() == pin.head_seq {
            if state.head_hash() != pin.head_hash {
                return Err(HostdError::Forbidden(format!(
                    "authority state head_hash mismatch at pinned (owner_epoch={}, seq={}): expected {}, got {}",
                    pin.min_owner_epoch,
                    pin.head_seq,
                    pin.head_hash.to_hex(),
                    state.head_hash().to_hex()
                )));
            }
            if let Some(pin_pch) = pin.prefix_chain_hash
                && state.prefix_chain_hash() != pin_pch
            {
                return Err(HostdError::Forbidden(format!(
                    "authority state prefix_chain_hash mismatch at pinned (owner_epoch={}, seq={}): expected {}, got {}",
                    pin.min_owner_epoch,
                    pin.head_seq,
                    pin_pch.to_hex(),
                    state.prefix_chain_hash().to_hex()
                )));
            }
        } else if let Some(observed_hash) = state.entry_hash(pin.head_seq) {
            if observed_hash != pin.head_hash {
                return Err(HostdError::Forbidden(format!(
                    "authority state diverged from authority pin at (owner_epoch={}, seq={}): expected {}, got {}",
                    pin.min_owner_epoch,
                    pin.head_seq,
                    pin.head_hash.to_hex(),
                    observed_hash.to_hex()
                )));
            }
        } else {
            // `pin.head_seq` was compacted away behind a checkpoint `cp` with `cp.blob.seq > pin.head_seq`.
            let Some(cp) = state.checkpoint() else {
                return Err(HostdError::Forbidden(format!(
                    "authority state is missing pinned entry seq {} at owner_epoch {} without a covering checkpoint",
                    pin.head_seq, pin.min_owner_epoch
                )));
            };
            if cp.blob.seq <= pin.head_seq {
                return Err(HostdError::Forbidden(format!(
                    "authority state is missing pinned entry seq {} despite checkpoint seq {} <= pinned seq",
                    pin.head_seq, cp.blob.seq
                )));
            }
            if cp.blob.genesis_hash != pin.pinned_genesis_hash {
                return Err(HostdError::Forbidden(format!(
                    "checkpoint blob genesis_hash {} does not match pinned genesis_hash {}",
                    cp.blob.genesis_hash.to_hex(),
                    pin.pinned_genesis_hash.to_hex()
                )));
            }
            if cp.blob.last_spine_seq == pin.head_seq && cp.blob.last_spine_hash != pin.head_hash {
                return Err(HostdError::Forbidden(format!(
                    "checkpoint blob last_spine_hash diverges from authority pin at seq {}",
                    pin.head_seq
                )));
            }
            if cp.blob.seq == pin.head_seq.saturating_add(1) {
                if cp.blob.prev_hash != pin.head_hash {
                    return Err(HostdError::Forbidden(format!(
                        "checkpoint at seq {} prev_hash {} does not link to pinned head_hash {} at seq {}",
                        cp.blob.seq,
                        cp.blob.prev_hash.to_hex(),
                        pin.head_hash.to_hex(),
                        pin.head_seq
                    )));
                }
                if let Some(pin_pch) = pin.prefix_chain_hash
                    && cp.blob.prefix_chain_hash != pin_pch
                {
                    return Err(HostdError::Forbidden(format!(
                        "checkpoint at seq {} prefix_chain_hash {} does not match pinned prefix_chain_hash {}",
                        cp.blob.seq,
                        cp.blob.prefix_chain_hash.to_hex(),
                        pin_pch.to_hex()
                    )));
                }
                if cp.blob.prev_checkpoint_seq == Some(pin.head_seq)
                    && (!pin.head_is_checkpoint || cp.blob.prev_checkpoint_hash != Some(pin.head_hash))
                {
                    return Err(HostdError::Forbidden(format!(
                        "checkpoint at seq {} has inconsistent prev_checkpoint linkage to pinned seq {}",
                        cp.blob.seq, pin.head_seq
                    )));
                }
                if !pin.revoked_pubkeys.is_subset(&cp.blob.revoked_pubkeys) {
                    return Err(HostdError::Forbidden(format!(
                        "checkpoint at seq {} dropped previously revoked device(s) within owner_epoch {}",
                        cp.blob.seq, pin.min_owner_epoch
                    )));
                }
                if !pin.revoked_grants.is_subset(&cp.blob.revoked_grants) {
                    return Err(HostdError::Forbidden(format!(
                        "checkpoint at seq {} dropped previously revoked CertGrant(s) within owner_epoch {}",
                        cp.blob.seq, pin.min_owner_epoch
                    )));
                }
                if let Some(pin_min_sig) = pin.min_sig_alg
                    && cp.blob.min_sig_alg < pin_min_sig
                {
                    return Err(HostdError::Forbidden(format!(
                        "checkpoint at seq {} lowered min_sig_alg from {pin_min_sig:?} to {:?}",
                        cp.blob.seq, cp.blob.min_sig_alg
                    )));
                }
                if let Some(pin_min_wrap) = pin.min_wrap_alg
                    && cp.blob.min_wrap_alg < pin_min_wrap
                {
                    return Err(HostdError::Forbidden(format!(
                        "checkpoint at seq {} lowered min_wrap_alg from {pin_min_wrap:?} to {:?}",
                        cp.blob.seq, cp.blob.min_wrap_alg
                    )));
                }
            } else if pin.head_is_checkpoint && cp.blob.prev_checkpoint_seq == Some(pin.head_seq) {
                if cp.blob.prev_checkpoint_hash != Some(pin.head_hash) {
                    return Err(HostdError::Forbidden(format!(
                        "checkpoint at seq {} prev_checkpoint_hash diverges from pinned checkpoint hash at seq {}",
                        cp.blob.seq, pin.head_seq
                    )));
                }
            } else if let Some((att, now_unix)) = freshness {
                state.verify_freshness_attestation(att, now_unix)?;
                if att.owner_epoch < min_att_owner_epoch
                    || att.recovery_epoch < min_att_recovery_epoch
                {
                    return Err(HostdError::Forbidden(format!(
                        "recovery freshness attestation ({}, {}) is below high-water mark ({min_att_owner_epoch}, {min_att_recovery_epoch})",
                        att.owner_epoch, att.recovery_epoch
                    )));
                }
                if att.owner_epoch != state.owner_epoch() {
                    return Err(HostdError::Forbidden(format!(
                        "recovery freshness attestation owner_epoch {} does not match compacted checkpoint owner_epoch {}",
                        att.owner_epoch,
                        state.owner_epoch()
                    )));
                }
                if att.head_seq < cp.blob.seq {
                    return Err(HostdError::Forbidden(format!(
                        "recovery freshness attestation head_seq {} does not cover compacted checkpoint seq {}",
                        att.head_seq, cp.blob.seq
                    )));
                }
            } else {
                return Err(HostdError::Forbidden(format!(
                    "pinned seq {} was compacted behind checkpoint seq {} on the same owner_epoch {} without a direct prev_hash/prev_checkpoint link or recovery freshness attestation (possible same-epoch fork-then-compact)",
                    pin.head_seq, cp.blob.seq, pin.min_owner_epoch
                )));
            }
        }
    }
    Ok(())
}
