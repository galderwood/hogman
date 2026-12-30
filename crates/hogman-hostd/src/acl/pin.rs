//! Companion authority pin file (`<authority_log_path>.pin.json`) persistence and rollback
//! verification (`A3`, `#4388`).
//!
//! # Threat Boundary
//!
//! The companion `.pin.json` file sits beside `authority_log_path` in the same host directory.
//!
//! - **Protected against:** partial log loss or corruption, truncated or divergent same-epoch
//!   log replacement, epoch downgrade, and accidental deletion of `authority_log_path` alone.
//!   When `.pin.json` is present without the log, `hogman-hostd` refuses a silent cold-start
//!   rebootstrap unless `--rebootstrap` is passed explicitly.
//! - **Not protected against:** deleting **both** `authority_log_path` and
//!   `<authority_log_path>.pin.json` together. When neither file exists, `hogman-hostd`
//!   permits a fresh Genesis-pinned cold start (still pinned to the configured
//!   `(group_id, genesis_hash, pk_owner)`). Enforcing rollback resistance against an attacker
//!   who can unlink files across the entire state directory requires storing the pin
//!   out-of-band in a separate protected directory or OS keychain.

use std::collections::BTreeSet;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::time::{SystemTime, UNIX_EPOCH};

use hogman_dag::{
    AuthorityState, Ed25519PublicKey, EntryHash, FreshnessAttestation, GrantId, GroupId, SigAlg,
    WrapAlg,
};
use serde::{Deserialize, Serialize};

use super::persistence::PERSIST_TMP_NONCE;
use crate::{HostdError, Result};

/// Current schema version for the companion authority pin file (`<log>.pin.json`).
pub const AUTHORITY_PIN_VERSION: u8 = 1;

/// Maximum allowed size of a companion authority pin file (`4 MiB`).
pub const MAX_AUTHORITY_PIN_FILE_BYTES: u64 = 4 * 1024 * 1024;

/// Durable companion pin record written atomically alongside `authority_log_path` (`#4388`).
///
/// Survives deletion of the authority log file so `hogman-hostd` refuses silent cold-start
/// rebootstrap without `--rebootstrap` and rejects rollbacks to an older `owner_epoch`,
/// older freshness attestation epoch (`M1`), lowered algorithm floors, dropped revocations,
/// or truncated/divergent same-epoch `(head_seq, head_hash)`.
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
    /// Revoked device public keys observed at `head_seq` (monotonic within `min_owner_epoch`).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub revoked_pubkeys: BTreeSet<Ed25519PublicKey>,
    /// Revoked CertGrant IDs observed at `head_seq` (monotonic within `min_owner_epoch`).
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

    /// Validates basic structural invariants on a loaded or newly constructed pin record.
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

/// Returns the sibling companion pin file path (`<filename>.pin.json`) for `log_path`.
pub fn authority_pin_path_for_log(log_path: &Path) -> PathBuf {
    let mut os = log_path.as_os_str().to_os_string();
    os.push(".pin.json");
    PathBuf::from(os)
}

/// Loads and validates the companion pin file for `log_path` if it exists.
///
/// Opens with `O_NOFOLLOW | O_NONBLOCK` on Unix, verifies via `fstat` on the open handle
/// that the file is a regular file owned by the current effective UID with strict owner-only
/// permissions (`0600` or `0400`), enforces a strict `<= 4 MiB` read bound, and validates
/// all pin fields fail-closed.
pub fn load_authority_pin_file(log_path: &Path) -> Result<Option<AuthorityPinRecord>> {
    let pin_path = authority_pin_path_for_log(log_path);
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(crate::sidecar::unix_o_nofollow() | crate::sidecar::unix_o_nonblock());
    }
    let file = match opts.open(&pin_path) {
        Ok(file) => file,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(HostdError::Config(format!(
                "failed to open authority pin file {} with O_NOFOLLOW: {err}",
                pin_path.display()
            )));
        }
    };

    let meta = file.metadata().map_err(|err| {
        HostdError::Config(format!(
            "failed to fstat authority pin file {}: {err}",
            pin_path.display()
        ))
    })?;
    if !meta.file_type().is_file() {
        return Err(HostdError::Config(format!(
            "authority pin path {} must be a regular file",
            pin_path.display()
        )));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let mode = meta.permissions().mode() & 0o7777;
        if mode != 0o600 && mode != 0o400 {
            return Err(HostdError::Config(format!(
                "authority pin file {} has unsafe permissions {:04o}; require 0600",
                pin_path.display(),
                mode
            )));
        }
        let expected_uid = crate::config::current_effective_uid()?;
        let file_uid = meta.uid();
        if file_uid != expected_uid {
            return Err(HostdError::Config(format!(
                "authority pin file {} is owned by UID {file_uid}, expected current UID {expected_uid}",
                pin_path.display()
            )));
        }
    }

    let limit = MAX_AUTHORITY_PIN_FILE_BYTES.saturating_add(1);
    let mut bytes = Vec::new();
    file.take(limit).read_to_end(&mut bytes).map_err(|err| {
        HostdError::Config(format!(
            "failed to read authority pin file {}: {err}",
            pin_path.display()
        ))
    })?;
    if (bytes.len() as u64) > MAX_AUTHORITY_PIN_FILE_BYTES {
        return Err(HostdError::Config(format!(
            "authority pin file {} exceeds maximum allowed size of {MAX_AUTHORITY_PIN_FILE_BYTES} bytes",
            pin_path.display()
        )));
    }

    let record: AuthorityPinRecord = serde_json::from_slice(&bytes).map_err(|err| {
        HostdError::Config(format!(
            "failed to parse authority pin file {}: {err}",
            pin_path.display()
        ))
    })?;
    record.validate()?;
    Ok(Some(record))
}

/// Validates that a companion [`AuthorityPinRecord`] matches the configured
/// `(group_id, pinned_genesis_hash, pinned_pk_owner)` identity fail-closed.
pub fn verify_pin_matches_genesis(
    pin: &AuthorityPinRecord,
    expected_group_id: GroupId,
    expected_genesis_hash: &EntryHash,
    expected_pk_owner: &Ed25519PublicKey,
) -> Result<()> {
    pin.validate()?;
    if pin.group_id != expected_group_id {
        return Err(HostdError::Forbidden(format!(
            "companion authority pin group_id {} does not match configured group_id {}",
            pin.group_id.to_hex(),
            expected_group_id.to_hex()
        )));
    }
    if pin.pinned_genesis_hash != *expected_genesis_hash
        || pin.pinned_pk_owner != *expected_pk_owner
    {
        return Err(HostdError::Forbidden(
            "companion authority pin Genesis identity does not match configured pin".to_owned(),
        ));
    }
    Ok(())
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
            "authority state group_id {} does not match companion pin group_id {}",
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
    // Genesis-anchored rotation chain and persisted monotonic high-water marks.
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
                    "authority state diverged from companion pin at (owner_epoch={}, seq={}): expected {}, got {}",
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
                    "checkpoint blob last_spine_hash diverges from companion pin at seq {}",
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
                        "recovery freshness attestation ({}, {}) is below persisted high-water mark ({min_att_owner_epoch}, {min_att_recovery_epoch})",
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

/// Validates and merges a newly persisted candidate pin against any existing companion pin,
/// preserving monotonic `min_owner_epoch` and refusing epoch downgrades or same-epoch
/// `(head_seq, head_hash)` rollbacks/divergences.
pub(super) fn merge_pin_record(
    existing: Option<&AuthorityPinRecord>,
    candidate: AuthorityPinRecord,
) -> Result<AuthorityPinRecord> {
    candidate.validate()?;
    let Some(prev) = existing else {
        return Ok(candidate);
    };
    prev.validate()?;
    verify_pin_matches_genesis(
        prev,
        candidate.group_id,
        &candidate.pinned_genesis_hash,
        &candidate.pinned_pk_owner,
    )?;
    if candidate.min_owner_epoch < prev.min_owner_epoch {
        return Err(HostdError::Forbidden(format!(
            "refusing to downgrade authority pin min_owner_epoch {} below {}",
            candidate.min_owner_epoch, prev.min_owner_epoch
        )));
    }
    if candidate.max_attestation_owner_epoch > 0
        && prev.max_attestation_owner_epoch > 0
        && candidate.max_attestation_owner_epoch < prev.max_attestation_owner_epoch
    {
        return Err(HostdError::Forbidden(format!(
            "refusing to downgrade authority pin max_attestation_owner_epoch {} below {}",
            candidate.max_attestation_owner_epoch, prev.max_attestation_owner_epoch
        )));
    }
    if candidate.max_attestation_recovery_epoch > 0
        && prev.max_attestation_recovery_epoch > 0
        && candidate.max_attestation_recovery_epoch < prev.max_attestation_recovery_epoch
    {
        return Err(HostdError::Forbidden(format!(
            "refusing to downgrade authority pin max_attestation_recovery_epoch {} below {}",
            candidate.max_attestation_recovery_epoch, prev.max_attestation_recovery_epoch
        )));
    }
    if let (Some(prev_sig), Some(cand_sig)) = (prev.min_sig_alg, candidate.min_sig_alg)
        && cand_sig < prev_sig
    {
        return Err(HostdError::Forbidden(format!(
            "refusing to downgrade authority pin min_sig_alg from {prev_sig:?} to {cand_sig:?}"
        )));
    }
    if let (Some(prev_wrap), Some(cand_wrap)) = (prev.min_wrap_alg, candidate.min_wrap_alg)
        && cand_wrap < prev_wrap
    {
        return Err(HostdError::Forbidden(format!(
            "refusing to downgrade authority pin min_wrap_alg from {prev_wrap:?} to {cand_wrap:?}"
        )));
    }
    if candidate.head_seq < prev.head_seq {
        return Err(HostdError::Forbidden(format!(
            "refusing to roll back authority pin head_seq {} below {} (candidate owner_epoch={}, pinned owner_epoch={})",
            candidate.head_seq, prev.head_seq, candidate.min_owner_epoch, prev.min_owner_epoch
        )));
    }
    if candidate.min_owner_epoch == prev.min_owner_epoch {
        if candidate.head_seq == prev.head_seq && candidate.head_hash != prev.head_hash {
            return Err(HostdError::Forbidden(format!(
                "refusing to overwrite authority pin with conflicting head_hash at (owner_epoch={}, seq={})",
                prev.min_owner_epoch, prev.head_seq
            )));
        }
        if candidate.head_seq == prev.head_seq
            && let (Some(prev_pch), Some(cand_pch)) =
                (prev.prefix_chain_hash, candidate.prefix_chain_hash)
            && prev_pch != cand_pch
        {
            return Err(HostdError::Forbidden(format!(
                "refusing to overwrite authority pin with conflicting prefix_chain_hash at (owner_epoch={}, seq={})",
                prev.min_owner_epoch, prev.head_seq
            )));
        }
    }
    let merged_pch = if candidate.min_owner_epoch == prev.min_owner_epoch
        && candidate.head_seq == prev.head_seq
    {
        candidate.prefix_chain_hash.or(prev.prefix_chain_hash)
    } else {
        candidate.prefix_chain_hash
    };
    let merged_min_sig = match (prev.min_sig_alg, candidate.min_sig_alg) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (a, b) => a.or(b),
    };
    let merged_min_wrap = match (prev.min_wrap_alg, candidate.min_wrap_alg) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (a, b) => a.or(b),
    };
    let mut merged_revoked_pubkeys = prev.revoked_pubkeys.clone();
    merged_revoked_pubkeys.extend(candidate.revoked_pubkeys);
    let mut merged_revoked_grants = prev.revoked_grants.clone();
    merged_revoked_grants.extend(candidate.revoked_grants);
    let merged_min_owner_epoch = prev.min_owner_epoch.max(candidate.min_owner_epoch);
    Ok(AuthorityPinRecord {
        version: AUTHORITY_PIN_VERSION,
        group_id: candidate.group_id,
        pinned_genesis_hash: candidate.pinned_genesis_hash,
        pinned_pk_owner: candidate.pinned_pk_owner,
        min_owner_epoch: merged_min_owner_epoch,
        head_seq: candidate.head_seq,
        head_hash: candidate.head_hash,
        head_is_checkpoint: candidate.head_is_checkpoint,
        prefix_chain_hash: merged_pch,
        max_attestation_owner_epoch: prev
            .max_attestation_owner_epoch
            .max(candidate.max_attestation_owner_epoch)
            .max(merged_min_owner_epoch),
        max_attestation_recovery_epoch: prev
            .max_attestation_recovery_epoch
            .max(candidate.max_attestation_recovery_epoch)
            .max(1),
        min_sig_alg: merged_min_sig,
        min_wrap_alg: merged_min_wrap,
        revoked_pubkeys: merged_revoked_pubkeys,
        revoked_grants: merged_revoked_grants,
    })
}

/// Ensures `parent` exists, is not an untrusted symlink, and is not non-sticky world-writable.
pub(super) fn ensure_safe_parent_dir(parent: &Path) -> Result<()> {
    std::fs::create_dir_all(parent)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let lmeta = std::fs::symlink_metadata(parent).map_err(|err| {
            HostdError::Config(format!(
                "failed to stat parent directory {}: {err}",
                parent.display()
            ))
        })?;
        if lmeta.file_type().is_symlink() {
            let is_os_compat = matches!(
                parent.to_str(),
                Some("/tmp" | "/var" | "/var/run" | "/var/lock")
            ) && lmeta.uid() == 0;
            if !is_os_compat {
                return Err(HostdError::Config(format!(
                    "refusing to write authority persistence file under symlink parent directory {}",
                    parent.display()
                )));
            }
        }
        let rmeta = std::fs::metadata(parent).map_err(|err| {
            HostdError::Config(format!(
                "failed to resolve parent directory {}: {err}",
                parent.display()
            ))
        })?;
        if !rmeta.is_dir() {
            return Err(HostdError::Config(format!(
                "parent path {} is not a directory",
                parent.display()
            )));
        }
        let mode = rmeta.permissions().mode() & 0o7777;
        if (mode & 0o002) != 0 && (rmeta.uid() != 0 || (mode & 0o1000) == 0) {
            return Err(HostdError::Config(format!(
                "parent directory {} has unsafe world-writable permissions {:04o}",
                parent.display(),
                mode
            )));
        }
    }
    Ok(())
}

/// Maximum attempts for atomic file replacement on Windows when Defender or the search
/// indexer briefly holds the target file open (`I-169`).
#[cfg_attr(not(windows), allow(dead_code))]
const WINDOWS_ATOMIC_RENAME_MAX_ATTEMPTS: usize = 6;

/// Short per-retry backoff schedule (milliseconds) between Windows rename retries.
#[cfg_attr(not(windows), allow(dead_code))]
const WINDOWS_ATOMIC_RENAME_BACKOFF_MS: [u64; 5] = [10, 15, 20, 25, 25];

/// Returns `true` iff `err` matches a transient Windows Defender / search-indexer sharing
/// violation (`ERROR_SHARING_VIOLATION` = 32, `ERROR_ACCESS_DENIED` = 5, or
/// `ErrorKind::PermissionDenied`).
#[cfg_attr(not(windows), allow(dead_code))]
fn is_transient_windows_rename_error(err: &std::io::Error) -> bool {
    const ERROR_ACCESS_DENIED: i32 = 5;
    const ERROR_SHARING_VIOLATION: i32 = 32;
    matches!(
        err.raw_os_error(),
        Some(ERROR_SHARING_VIOLATION | ERROR_ACCESS_DENIED)
    ) || err.kind() == std::io::ErrorKind::PermissionDenied
}

#[cfg_attr(not(windows), allow(dead_code))]
fn retry_windows_rename_with<F, S>(mut op: F, mut sleep: S) -> std::io::Result<()>
where
    F: FnMut() -> std::io::Result<()>,
    S: FnMut(std::time::Duration),
{
    for attempt in 0..WINDOWS_ATOMIC_RENAME_MAX_ATTEMPTS {
        match op() {
            Ok(()) => return Ok(()),
            Err(err)
                if attempt + 1 < WINDOWS_ATOMIC_RENAME_MAX_ATTEMPTS
                    && is_transient_windows_rename_error(&err) =>
            {
                let delay_ms = WINDOWS_ATOMIC_RENAME_BACKOFF_MS
                    .get(attempt)
                    .copied()
                    .unwrap_or(25);
                sleep(std::time::Duration::from_millis(delay_ms));
            }
            Err(err) => return Err(err),
        }
    }
    unreachable!("WINDOWS_ATOMIC_RENAME_MAX_ATTEMPTS >= 1")
}

/// Atomically replaces `dst` with `src`, retrying briefly ONLY on Windows for transient
/// Defender / search-indexer sharing violations (`ERROR_SHARING_VIOLATION` /
/// `ERROR_ACCESS_DENIED` / `PermissionDenied`). Propagates all errors strictly once
/// retries exhaust or on any non-transient error.
pub(crate) fn rename_replace_atomic(src: &Path, dst: &Path) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        retry_windows_rename_with(|| std::fs::rename(src, dst), std::thread::sleep)
    }
    #[cfg(not(windows))]
    {
        std::fs::rename(src, dst)
    }
}

/// Atomically writes `bytes` to `target` with `0600` permissions, `create_new` + `O_NOFOLLOW`,
/// parent directory validation, non-symlink target verification, `fsync`, and directory `fsync`.
pub(super) fn atomic_write_private_file(target: &Path, bytes: &[u8]) -> Result<()> {
    let parent = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    ensure_safe_parent_dir(parent)?;

    #[cfg(unix)]
    {
        match std::fs::symlink_metadata(target) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(HostdError::Config(format!(
                        "refusing to overwrite symlink at {}",
                        target.display()
                    )));
                }
                if !meta.file_type().is_file() {
                    return Err(HostdError::Config(format!(
                        "refusing to overwrite non-regular file at {}",
                        target.display()
                    )));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(HostdError::Io(err)),
        }
    }

    let base_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("authority.log");
    let nonce = PERSIST_TMP_NONCE.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".{base_name}.tmp.{}.{nonce}", std::process::id()));

    let write_res: std::io::Result<()> = (|| {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
            opts.custom_flags(
                crate::sidecar::unix_o_nofollow() | crate::sidecar::unix_o_nonblock(),
            );
        }
        let mut file = opts.open(&tmp_path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        rename_replace_atomic(&tmp_path, target)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            let mut dir_opts = std::fs::OpenOptions::new();
            dir_opts
                .read(true)
                .custom_flags(crate::sidecar::unix_o_nofollow());
            if let Ok(dir) = dir_opts.open(parent) {
                let _ = dir.sync_all();
            }
        }
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(HostdError::Io(err));
    }
    Ok(())
}

/// Validates and serializes an [`AuthorityPinRecord`] to compact JSON while enforcing
/// [`MAX_AUTHORITY_PIN_FILE_BYTES`] (`4 MiB`) fail-closed BEFORE any filesystem write.
pub(super) fn serialize_authority_pin(record: &AuthorityPinRecord) -> Result<Vec<u8>> {
    record.validate()?;
    let bytes = serde_json::to_vec(record).map_err(|err| {
        HostdError::Protocol(format!("failed to serialize authority pin record: {err}"))
    })?;
    if (bytes.len() as u64) > MAX_AUTHORITY_PIN_FILE_BYTES {
        return Err(HostdError::Config(format!(
            "serialized authority pin record ({} bytes) exceeds maximum allowed size of {MAX_AUTHORITY_PIN_FILE_BYTES} bytes",
            bytes.len()
        )));
    }
    Ok(bytes)
}

/// Atomically persists the companion [`AuthorityPinRecord`] sibling to `log_path`.
pub(super) fn save_authority_pin_atomic(
    log_path: &Path,
    record: &AuthorityPinRecord,
) -> Result<()> {
    let bytes = serialize_authority_pin(record)?;
    let pin_path = authority_pin_path_for_log(log_path);
    atomic_write_private_file(&pin_path, &bytes)
}

#[cfg(test)]
mod rename_retry_tests {
    use super::*;

    #[test]
    fn i169_windows_rename_retry_recovers_after_transient_sharing_violations() {
        let mut attempts = 0usize;
        let mut sleeps = Vec::new();
        let res = retry_windows_rename_with(
            || {
                attempts += 1;
                match attempts {
                    1 => Err(std::io::Error::from_raw_os_error(32)),
                    2 => Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "defender scan lock",
                    )),
                    _ => Ok(()),
                }
            },
            |d| sleeps.push(d),
        );
        assert!(res.is_ok(), "attempt 3 should succeed: {res:?}");
        assert_eq!(attempts, 3);
        assert_eq!(
            sleeps,
            vec![
                std::time::Duration::from_millis(10),
                std::time::Duration::from_millis(15),
            ]
        );
    }

    #[test]
    fn i169_windows_rename_retry_propagates_after_exhaustion_and_non_transient_immediately() {
        let mut exhausted_attempts = 0usize;
        let mut exhausted_sleeps = Vec::new();
        let exhausted = retry_windows_rename_with(
            || {
                exhausted_attempts += 1;
                Err(std::io::Error::from_raw_os_error(5))
            },
            |d| exhausted_sleeps.push(d),
        );
        let err = exhausted.expect_err("exhausted retries must propagate final error");
        assert_eq!(err.raw_os_error(), Some(5));
        assert_eq!(exhausted_attempts, WINDOWS_ATOMIC_RENAME_MAX_ATTEMPTS);
        assert_eq!(exhausted_sleeps.len(), WINDOWS_ATOMIC_RENAME_MAX_ATTEMPTS - 1);

        let mut non_transient_attempts = 0usize;
        let mut non_transient_sleeps = 0usize;
        let non_transient = retry_windows_rename_with(
            || {
                non_transient_attempts += 1;
                Err(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "missing temp file",
                ))
            },
            |_| non_transient_sleeps += 1,
        );
        assert_eq!(
            non_transient.expect_err("NotFound must fail immediately").kind(),
            std::io::ErrorKind::NotFound
        );
        assert_eq!(non_transient_attempts, 1);
        assert_eq!(non_transient_sleeps, 0);
    }
}
