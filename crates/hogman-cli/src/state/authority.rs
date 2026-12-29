//! Layer-0 authority log verification, monotonic prefix pinning (`R8-82-1`, `D-106`),
//! cold-start spine + checkpoint reconstruction, and disk log persistence.

use std::collections::BTreeMap;
#[cfg(unix)]
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
#[cfg(unix)]
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use hogman_dag::{
    AuthorityState, CanonicalCbor, CheckpointBlob, Ed25519PublicKey, EntryHash,
    EquivocationOutcome, FreshnessAttestation, GroupId, LogOp, SignedLogEntry,
};

use crate::{CliError, Result};

#[cfg(unix)]
use super::fs_security::{PrivateFileStamp, read_private_file_bounded_readonly_with_stamp};
use super::fs_security::{acquire_state_lock_shared, atomic_write_private};
use super::storage::{ClientStore, read_persisted_pens};
use super::types::PenClientRecord;
#[cfg(unix)]
use super::types::PenLifecycleStatus;

fn current_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

impl PenClientRecord {
    /// Verifies that an [`AuthorityState`] loaded from disk or synced from `hogman-registry`
    /// strictly matches this record's `group_id`, pinned `(genesis_hash, genesis_pk_owner)`,
    /// monotonic `min_owner_epoch` (`#4324 #2c, #3`), embedded recovery-signed
    /// [`FreshnessAttestation`] + persisted `(max_attestation_owner_epoch,
    /// max_attestation_recovery_epoch)` high-water marks (`M1`), monotonic algorithm floors,
    /// AND monotonic intra-epoch `(head_seq, head_hash, prefix_chain_hash, revoked_pubkeys,
    /// revoked_grants)` prefix/checkpoint pin (`R8-82-1`), rejecting fake-pen Genesis swaps,
    /// retired-owner epoch downgrades, old-epoch attestation replay, intra-epoch log
    /// truncation/rollback, intra-epoch forks, and unlinked same-epoch fork-then-compact jumps
    /// fail-closed.
    pub fn verify_authority_state(&self, state: &AuthorityState) -> Result<()> {
        self.verify_authority_state_with_freshness(state, None)
    }

    /// Same as [`Self::verify_authority_state`], additionally accepting an optional recovery-signed
    /// [`FreshnessAttestation`] `(attestation, now_unix)` to authorize same-epoch compacted
    /// checkpoint jumps (`cp.blob.seq >= self.head_seq + 2` without a direct `prev_hash` or
    /// `prev_checkpoint_hash` link to `self.head_hash`) (`M1`).
    pub fn verify_authority_state_with_freshness(
        &self,
        state: &AuthorityState,
        freshness: Option<(&FreshnessAttestation, i64)>,
    ) -> Result<()> {
        if state.group_id() != self.group_id {
            return Err(CliError::Config(
                "authority state group_id does not match pinned pen record".to_string(),
            ));
        }
        let pinned_min_epoch = self.min_owner_epoch.max(1);
        state.verify_genesis_and_epoch_pin(
            &self.genesis_hash,
            &self.genesis_pk_owner,
            pinned_min_epoch,
        )?;
        let min_att_owner_epoch = self.max_attestation_owner_epoch.max(pinned_min_epoch);
        let min_att_recovery_epoch = self.max_attestation_recovery_epoch.max(1);
        state.verify_latest_freshness_attestation_pinned(
            current_unix_secs(),
            min_att_owner_epoch,
            min_att_recovery_epoch,
        )?;
        if let Some(pin_min_sig) = self.min_sig_alg
            && state.min_sig_alg() < pin_min_sig
        {
            return Err(CliError::Config(format!(
                "authority log min_sig_alg {:?} regressed below pinned {:?}",
                state.min_sig_alg(),
                pin_min_sig
            )));
        }
        if let Some(pin_min_wrap) = self.min_wrap_alg
            && state.min_wrap_alg() < pin_min_wrap
        {
            return Err(CliError::Config(format!(
                "authority log min_wrap_alg {:?} regressed below pinned {:?}",
                state.min_wrap_alg(),
                pin_min_wrap
            )));
        }
        // Monotonic head_seq across ALL epochs (forward-only RotateOwner, D-106).
        if self.head_seq > 0 && state.head_seq() < self.head_seq {
            return Err(CliError::Config(format!(
                "authority log rollback detected: incoming head_seq {} < pinned head_seq {} (incoming owner_epoch={}, pinned owner_epoch={})",
                state.head_seq(),
                self.head_seq,
                state.owner_epoch(),
                pinned_min_epoch
            )));
        }
        // Monotonic intra-epoch prefix pin: within the same owner_epoch, the authority log
        // MUST NEVER diverge at the pinned (head_seq, head_hash, prefix_chain_hash).
        if self.head_seq > 0 && state.owner_epoch() == pinned_min_epoch {
            if state.head_seq() == self.head_seq {
                if state.head_hash() != self.head_hash {
                    return Err(CliError::Config(format!(
                        "authority log intra-epoch fork/equivocation detected at head seq {} within owner_epoch {}: incoming head_hash {} != pinned head_hash {}",
                        self.head_seq,
                        pinned_min_epoch,
                        state.head_hash().to_hex(),
                        self.head_hash.to_hex()
                    )));
                }
                if let Some(pin_pch) = self.prefix_chain_hash
                    && state.prefix_chain_hash().0 != pin_pch
                {
                    return Err(CliError::Config(format!(
                        "authority log intra-epoch fork/equivocation detected at head seq {} within owner_epoch {}: incoming prefix_chain_hash {} != pinned prefix_chain_hash {}",
                        self.head_seq,
                        pinned_min_epoch,
                        state.prefix_chain_hash().to_hex(),
                        hex::encode(pin_pch)
                    )));
                }
            } else if let Some(entry) = state.entry(self.head_seq) {
                let entry_hash = entry.entry_hash()?;
                if entry_hash != self.head_hash {
                    return Err(CliError::Config(format!(
                        "authority log intra-epoch fork/equivocation detected at seq {} within owner_epoch {}: incoming entry_hash {} != pinned head_hash {}",
                        self.head_seq,
                        pinned_min_epoch,
                        entry_hash.to_hex(),
                        self.head_hash.to_hex()
                    )));
                }
            } else if let Some(entry_hash) = state.entry_hash(self.head_seq) {
                if entry_hash != self.head_hash {
                    return Err(CliError::Config(format!(
                        "authority log intra-epoch fork/equivocation detected at seq {} within owner_epoch {}: incoming entry_hash {} != pinned head_hash {}",
                        self.head_seq,
                        pinned_min_epoch,
                        entry_hash.to_hex(),
                        self.head_hash.to_hex()
                    )));
                }
            } else {
                // Entry at `self.head_seq` was pruned by compaction behind a checkpoint `cp`
                // with `cp.blob.seq > self.head_seq`.
                let Some(cp) = state.checkpoint() else {
                    return Err(CliError::Config(format!(
                        "authority log missing pinned entry at seq {} without a verified checkpoint (head_seq={}, owner_epoch={})",
                        self.head_seq,
                        state.head_seq(),
                        pinned_min_epoch
                    )));
                };
                if cp.blob.seq <= self.head_seq || state.head_seq() <= self.head_seq {
                    return Err(CliError::Config(format!(
                        "authority log missing pinned entry at seq {} without a newer verified checkpoint (checkpoint_seq={}, head_seq={}, owner_epoch={})",
                        self.head_seq,
                        cp.blob.seq,
                        state.head_seq(),
                        pinned_min_epoch
                    )));
                }
                if cp.blob.genesis_hash != self.genesis_hash {
                    return Err(CliError::Config(format!(
                        "checkpoint blob genesis_hash {} does not match pinned genesis_hash {}",
                        cp.blob.genesis_hash.to_hex(),
                        self.genesis_hash.to_hex()
                    )));
                }
                if cp.blob.last_spine_seq == self.head_seq
                    && cp.blob.last_spine_hash != self.head_hash
                {
                    return Err(CliError::Config(format!(
                        "authority log intra-epoch fork/equivocation detected: checkpoint blob last_spine_hash diverges from pinned head_hash at seq {}",
                        self.head_seq
                    )));
                }
                if cp.blob.seq == self.head_seq.saturating_add(1) {
                    if cp.blob.prev_hash != self.head_hash {
                        return Err(CliError::Config(format!(
                            "authority log intra-epoch fork/equivocation detected before checkpoint at seq {} within owner_epoch {}: checkpoint prev_hash {} != pinned head_hash {}",
                            self.head_seq,
                            pinned_min_epoch,
                            cp.blob.prev_hash.to_hex(),
                            self.head_hash.to_hex()
                        )));
                    }
                    if let Some(pin_pch) = self.prefix_chain_hash
                        && cp.blob.prefix_chain_hash.0 != pin_pch
                    {
                        return Err(CliError::Config(format!(
                            "authority log intra-epoch fork/equivocation detected before checkpoint at seq {} within owner_epoch {}: checkpoint prefix_chain_hash {} != pinned prefix_chain_hash {}",
                            self.head_seq,
                            pinned_min_epoch,
                            cp.blob.prefix_chain_hash.to_hex(),
                            hex::encode(pin_pch)
                        )));
                    }
                    if self.head_is_checkpoint
                        && (cp.blob.prev_checkpoint_seq != Some(self.head_seq)
                            || cp.blob.prev_checkpoint_hash != Some(self.head_hash))
                    {
                        return Err(CliError::Config(format!(
                            "authority log intra-epoch fork/equivocation detected: checkpoint at seq {} prev_checkpoint link does not match pinned checkpoint at seq {}",
                            cp.blob.seq, self.head_seq
                        )));
                    }
                    if let Some(pin_min_sig) = self.min_sig_alg
                        && cp.blob.min_sig_alg < pin_min_sig
                    {
                        return Err(CliError::Config(format!(
                            "checkpoint at seq {} regressed min_sig_alg {:?} below pinned {:?}",
                            cp.blob.seq, cp.blob.min_sig_alg, pin_min_sig
                        )));
                    }
                    if let Some(pin_min_wrap) = self.min_wrap_alg
                        && cp.blob.min_wrap_alg < pin_min_wrap
                    {
                        return Err(CliError::Config(format!(
                            "checkpoint at seq {} regressed min_wrap_alg {:?} below pinned {:?}",
                            cp.blob.seq, cp.blob.min_wrap_alg, pin_min_wrap
                        )));
                    }
                    if !self.revoked_pubkeys.is_subset(&cp.blob.revoked_pubkeys) {
                        return Err(CliError::Config(format!(
                            "checkpoint at seq {} dropped pinned revoked_pubkeys within owner_epoch {pinned_min_epoch}",
                            cp.blob.seq
                        )));
                    }
                    if !self.revoked_grants.is_subset(&cp.blob.revoked_grants) {
                        return Err(CliError::Config(format!(
                            "checkpoint at seq {} dropped pinned revoked_grants within owner_epoch {pinned_min_epoch}",
                            cp.blob.seq
                        )));
                    }
                } else if self.head_is_checkpoint
                    && cp.blob.prev_checkpoint_seq == Some(self.head_seq)
                {
                    if cp.blob.prev_checkpoint_hash != Some(self.head_hash) {
                        return Err(CliError::Config(format!(
                            "authority log intra-epoch fork/equivocation detected: checkpoint at seq {} prev_checkpoint_hash diverges from pinned checkpoint hash at seq {}",
                            cp.blob.seq, self.head_seq
                        )));
                    }
                } else if let Some((att, now_unix)) = freshness {
                    state.verify_freshness_attestation(att, now_unix)?;
                    if att.owner_epoch != state.owner_epoch()
                        || att.owner_epoch < min_att_owner_epoch
                        || att.recovery_epoch != state.recovery_epoch()
                        || att.recovery_epoch < min_att_recovery_epoch
                    {
                        return Err(CliError::Config(format!(
                            "recovery freshness attestation epochs (owner={}, recovery={}) do not satisfy compacted checkpoint epochs ({}, {}) / high-water marks ({}, {})",
                            att.owner_epoch,
                            att.recovery_epoch,
                            state.owner_epoch(),
                            state.recovery_epoch(),
                            min_att_owner_epoch,
                            min_att_recovery_epoch
                        )));
                    }
                    if att.head_seq < cp.blob.seq {
                        return Err(CliError::Config(format!(
                            "recovery freshness attestation head_seq {} does not cover compacted checkpoint seq {}",
                            att.head_seq, cp.blob.seq
                        )));
                    }
                } else {
                    return Err(CliError::Config(format!(
                        "authority log intra-epoch fork/equivocation or unlinked compaction detected: pinned seq {} was compacted behind checkpoint seq {} on the same owner_epoch {} without a direct prev_hash/prev_checkpoint link or recovery freshness attestation",
                        self.head_seq, cp.blob.seq, pinned_min_epoch
                    )));
                }
            }
        }
        // Unconditional monotonic revocation sets across ALL epochs (forward-only RotateOwner, D-106).
        if self.head_seq > 0 {
            if !self.revoked_pubkeys.is_subset(state.revoked_pubkeys()) {
                return Err(CliError::Config(format!(
                    "authority log revoked_pubkeys regressed (incoming owner_epoch={}, pinned owner_epoch={pinned_min_epoch})",
                    state.owner_epoch()
                )));
            }
            if !self.revoked_grants.is_subset(state.revoked_grants()) {
                return Err(CliError::Config(format!(
                    "authority log revoked_grants regressed (incoming owner_epoch={}, pinned owner_epoch={pinned_min_epoch})",
                    state.owner_epoch()
                )));
            }
        }
        Ok(())
    }
}

fn default_client_log_min_owner_epoch() -> u64 {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedClientAuthorityLog {
    entries_cbor_hex: Vec<String>,
    #[serde(default)]
    checkpoints_cbor_hex: BTreeMap<u64, String>,
    #[serde(default)]
    pinned_genesis_hash: Option<EntryHash>,
    #[serde(default)]
    pinned_pk_owner: Option<Ed25519PublicKey>,
    #[serde(default = "default_client_log_min_owner_epoch")]
    min_owner_epoch: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    equivocation_entry_cbor_hex: Option<String>,
}

fn apply_verified_state_progress_to_record(
    rec: &mut PenClientRecord,
    state: &AuthorityState,
) -> bool {
    // Never advance `rec.head_seq` onto a non-pending-delete state while leaving `rec.status`
    // in `PendingDelete`; callers must transition `rec.status` atomically (e.g., `hogman sync`).
    if rec.is_pending_delete() && !state.is_pending_delete() {
        return false;
    }
    let mut dirty = false;
    let observed_epoch = state.owner_epoch();
    let observed_seq = state.head_seq();
    if observed_epoch > rec.min_owner_epoch {
        rec.min_owner_epoch = observed_epoch;
        rec.owner_epoch = observed_epoch;
        rec.pk_owner = state.pk_owner();
        rec.recovery_epoch = state.recovery_epoch();
        rec.pk_recovery = state.pk_recovery();
        rec.gmk_epoch = state.gmk_epoch();
        rec.record_verified_authority_head(state);
        rec.directory = None;
        rec.directory_seq = 0;
        rec.pen_slug_binding = None;
        rec.reset_host_shares_for_new_epoch();
        rec.auto_renew_grants.clear();
        dirty = true;
    } else if observed_epoch == rec.min_owner_epoch {
        if observed_epoch > rec.owner_epoch {
            rec.owner_epoch = observed_epoch;
            rec.pk_owner = state.pk_owner();
            rec.directory = None;
            rec.directory_seq = 0;
            rec.pen_slug_binding = None;
            rec.reset_host_shares_for_new_epoch();
            rec.auto_renew_grants.clear();
            dirty = true;
        }
        if observed_seq > rec.head_seq
            || (observed_seq == rec.head_seq
                && observed_seq > 0
                && (rec.head_hash == EntryHash::ZERO
                    || rec.prefix_chain_hash.is_none()
                    || rec.min_sig_alg.is_none()
                    || rec.min_wrap_alg.is_none()
                    || rec.freshness_attestation.is_none()))
        {
            if state.gmk_epoch() != rec.gmk_epoch {
                rec.directory = None;
                rec.directory_seq = 0;
                rec.reset_host_shares_for_new_epoch();
            }
            rec.record_verified_authority_head(state);
            rec.recovery_epoch = state.recovery_epoch();
            rec.pk_recovery = state.pk_recovery();
            rec.gmk_epoch = state.gmk_epoch();
            dirty = true;
        }
    }
    let att = state.latest_freshness_attestation();
    let next_att_owner = rec
        .max_attestation_owner_epoch
        .max(att.owner_epoch)
        .max(state.owner_epoch());
    if next_att_owner != rec.max_attestation_owner_epoch {
        rec.max_attestation_owner_epoch = next_att_owner;
        dirty = true;
    }
    let next_att_recovery = rec
        .max_attestation_recovery_epoch
        .max(att.recovery_epoch)
        .max(state.recovery_epoch());
    if next_att_recovery != rec.max_attestation_recovery_epoch {
        rec.max_attestation_recovery_epoch = next_att_recovery;
        dirty = true;
    }
    let next_min_sig = Some(
        rec.min_sig_alg
            .map_or(state.min_sig_alg(), |prev| prev.max(state.min_sig_alg())),
    );
    if next_min_sig != rec.min_sig_alg {
        rec.min_sig_alg = next_min_sig;
        dirty = true;
    }
    let next_min_wrap = Some(
        rec.min_wrap_alg
            .map_or(state.min_wrap_alg(), |prev| prev.max(state.min_wrap_alg())),
    );
    if next_min_wrap != rec.min_wrap_alg {
        rec.min_wrap_alg = next_min_wrap;
        dirty = true;
    }
    if rec.pk_recovery == Ed25519PublicKey([0u8; 32]) {
        rec.pk_recovery = state.pk_recovery();
        dirty = true;
    }
    if matches!(rec.status, super::PenLifecycleStatus::Active) {
        let prev_pinned = rec.pinned_share_hosts.clone();
        let prev_orphaned = rec.orphaned_share_slugs.clone();
        rec.reconcile_share_pins_with_state(state);
        if rec.pinned_share_hosts != prev_pinned || rec.orphaned_share_slugs != prev_orphaned {
            dirty = true;
        }
    }
    dirty
}

pub(super) fn serialize_authority_log_entries(
    state: &AuthorityState,
) -> Result<(Vec<String>, BTreeMap<u64, String>)> {
    let mut entries_cbor_hex = Vec::new();
    let mut checkpoints_cbor_hex = BTreeMap::new();
    let latest_cp = state.checkpoint();
    for seq in 1..=state.head_seq() {
        let Some(entry) = state.entry(seq) else {
            continue;
        };
        entries_cbor_hex.push(hex::encode(entry.to_canonical_cbor()?));
        if matches!(entry.body.op, LogOp::EmitCheckpoint(_))
            && let Some(cp) = latest_cp.filter(|c| c.blob.seq == seq)
        {
            checkpoints_cbor_hex.insert(seq, hex::encode(cp.blob.to_canonical_cbor()?));
        }
    }
    Ok((entries_cbor_hex, checkpoints_cbor_hex))
}

pub(super) fn write_pen_authority_log_prebuilt_locked(
    root_dir: &Path,
    disk_rec: &mut PenClientRecord,
    state: &AuthorityState,
    entries_cbor_hex: Vec<String>,
    checkpoints_cbor_hex: BTreeMap<u64, String>,
) -> Result<bool> {
    write_pen_authority_log_prebuilt_with_equiv_locked(
        root_dir,
        disk_rec,
        state,
        entries_cbor_hex,
        checkpoints_cbor_hex,
        None,
    )
}

#[derive(Debug, Deserialize)]
struct ExistingEquivocationHeader {
    #[serde(default = "default_client_log_min_owner_epoch")]
    min_owner_epoch: u64,
    #[serde(default)]
    equivocation_entry_cbor_hex: Option<String>,
}

fn read_existing_equivocation_proof_locked(path: &Path) -> Option<(String, u64)> {
    const MAX_AUTHORITY_LOG_FILE_BYTES: usize = 32 * 1024 * 1024;
    let raw_bytes =
        super::fs_security::read_private_file_bounded_readonly(path, MAX_AUTHORITY_LOG_FILE_BYTES)
            .ok()??;
    let header: ExistingEquivocationHeader = serde_json::from_slice(&raw_bytes).ok()?;
    let proof = header
        .equivocation_entry_cbor_hex
        .filter(|s| !s.is_empty())?;
    Some((proof, header.min_owner_epoch.max(1)))
}

fn write_pen_authority_log_prebuilt_with_equiv_locked(
    root_dir: &Path,
    disk_rec: &mut PenClientRecord,
    state: &AuthorityState,
    entries_cbor_hex: Vec<String>,
    checkpoints_cbor_hex: BTreeMap<u64, String>,
    equivocation_entry_cbor_hex: Option<String>,
) -> Result<bool> {
    // Re-verify against the latest on-disk pin under the exclusive state lock so a
    // concurrent writer's advanced head_seq/owner_epoch can never be rolled back.
    disk_rec.verify_authority_state(state)?;
    let log_path = root_dir
        .join("logs")
        .join(format!("{}.json", state.group_id().to_hex()));

    // Monotonic equivocation freeze protection: never allow an unfrozen state within the same
    // (or lower) `owner_epoch` to overwrite a persisted cryptographic equivocation freeze proof
    // (`logs/<gid>.json` or `PenLifecycleStatus::Frozen`). Only a strictly higher verified
    // `owner_epoch` (`RotateOwner`) may clear an existing freeze proof.
    let mut effective_equivocation_hex = equivocation_entry_cbor_hex;
    if effective_equivocation_hex.is_none() {
        let existing_log_equiv = read_existing_equivocation_proof_locked(&log_path);
        let existing_epoch_floor = existing_log_equiv
            .as_ref()
            .map_or(disk_rec.min_owner_epoch, |(_, min_ep)| {
                disk_rec.min_owner_epoch.max(*min_ep)
            })
            .max(1);
        if state.owner_epoch() <= existing_epoch_floor {
            let existing_proof = existing_log_equiv.map(|(proof, _)| proof);
            if state.is_frozen() {
                effective_equivocation_hex = existing_proof;
            } else if matches!(disk_rec.status, super::PenLifecycleStatus::Frozen { .. })
                || existing_proof.is_some()
            {
                return Err(CliError::Config(format!(
                    "refusing to overwrite equivocation-frozen authority log for pen {} within owner_epoch {} without advancing owner_epoch",
                    state.group_id().to_hex(),
                    existing_epoch_floor
                )));
            }
        }
    }

    let effective_min_owner_epoch = disk_rec.min_owner_epoch.max(state.owner_epoch()).max(1);
    let payload = PersistedClientAuthorityLog {
        entries_cbor_hex,
        checkpoints_cbor_hex,
        pinned_genesis_hash: Some(state.genesis_hash()),
        pinned_pk_owner: Some(state.genesis_pk_owner()),
        min_owner_epoch: effective_min_owner_epoch,
        equivocation_entry_cbor_hex: effective_equivocation_hex,
    };
    let bytes = serde_json::to_vec_pretty(&payload)
        .map_err(|err| CliError::Config(format!("failed serializing authority log: {err}")))?;
    atomic_write_private(&log_path, &bytes)?;
    Ok(apply_verified_state_progress_to_record(disk_rec, state))
}

impl ClientStore {
    /// Monotonically advances a pinned pen record's `min_owner_epoch` and intra-epoch
    /// `(head_seq, head_hash)` prefix pin whenever verified authority state progresses
    /// (or transitions to a higher verified `owner_epoch` via `RotateOwner`).
    fn record_verified_state_progress(&mut self, state: &AuthorityState) -> Result<()> {
        let gid = state.group_id();
        let needs_update = self.pens.get(&gid).is_some_and(|rec| {
            let mut probe = rec.clone();
            apply_verified_state_progress_to_record(&mut probe, state)
        });
        if !needs_update {
            return Ok(());
        }
        self.with_exclusive_pen_tx(|merged| {
            if let Some(rec) = merged.get_mut(&gid) {
                Ok(apply_verified_state_progress_to_record(rec, state))
            } else {
                Ok(false)
            }
        })
    }

    /// Reconstructs and verifies a pen's [`AuthorityState`] from a cold-start spine +
    /// checkpoint returned by `hogman-registry`, enforcing
    /// `AuthorityState::from_spine_and_checkpoint_with_pin` against the locally pinned
    /// `(genesis_hash, genesis_pk_owner, min_owner_epoch)` BEFORE accepting any entries
    /// (`#4322 #1`, `#4324 #3`), and atomically persisting `logs/<group_id>.json` before
    /// advancing `client_state.json` pins.
    pub fn verify_and_load_cold_start_spine(
        &mut self,
        group_id: &GroupId,
        genesis: &SignedLogEntry,
        spine_entries: &[SignedLogEntry],
        latest_checkpoint_entry: &SignedLogEntry,
        latest_checkpoint_blob: &CheckpointBlob,
        tail_entries: &[(SignedLogEntry, Option<CheckpointBlob>)],
    ) -> Result<AuthorityState> {
        let (genesis_hash, genesis_pk_owner, min_owner_epoch) = {
            let Some(rec) = self.pens.get(group_id) else {
                return Err(CliError::Config(
                    "pen not found in client store".to_string(),
                ));
            };
            (
                rec.genesis_hash,
                rec.genesis_pk_owner,
                rec.min_owner_epoch.max(1),
            )
        };
        let mut full_spine = Vec::with_capacity(1 + spine_entries.len());
        full_spine.push(genesis.clone());
        full_spine.extend_from_slice(spine_entries);

        let state = AuthorityState::from_spine_and_checkpoint_with_pin(
            &full_spine,
            Some(latest_checkpoint_entry),
            Some(latest_checkpoint_blob),
            &genesis_hash,
            &genesis_pk_owner,
            min_owner_epoch,
            tail_entries,
        )?;
        self.pens
            .get(group_id)
            .expect("checked present")
            .verify_authority_state(&state)?;
        // Persist `logs/<group_id>.json` atomically before advancing `client_state.json` pins
        // so subsequent `load_pen_authority_log*` calls never observe pins ahead of the log.
        self.save_pen_authority_log(&state)?;
        Ok(state)
    }

    /// Replays a contiguous list of synced Layer-0 entries from `hogman-registry`, enforcing
    /// `verify_genesis_and_epoch_pin` against the pinned `(genesis_hash, genesis_pk_owner,
    /// min_owner_epoch)` BEFORE accepting any entries (`#4322 #1`, `#4324 #3`), and atomically
    /// persisting `logs/<group_id>.json` before advancing `client_state.json` pins.
    pub fn verify_and_sync_entries(
        &mut self,
        group_id: &GroupId,
        entries: Vec<(SignedLogEntry, Option<CheckpointBlob>)>,
    ) -> Result<AuthorityState> {
        let (genesis_hash, genesis_pk_owner) = {
            let Some(rec) = self.pens.get(group_id) else {
                return Err(CliError::Config(
                    "pen not found in client store".to_string(),
                ));
            };
            (rec.genesis_hash, rec.genesis_pk_owner)
        };
        let mut iter = entries.into_iter();
        let Some((genesis, _)) = iter.next() else {
            return Err(CliError::Config(
                "synced entries list is empty (missing Genesis)".to_string(),
            ));
        };
        let mut state = AuthorityState::from_genesis(genesis)?;
        if state.group_id() != *group_id {
            return Err(CliError::Config(
                "synced Genesis group_id does not match pinned pen record".to_string(),
            ));
        }
        state.verify_genesis_and_epoch_pin(&genesis_hash, &genesis_pk_owner, 1)?;
        for (entry, blob) in iter {
            state.apply_entry(entry, blob)?;
        }
        self.pens
            .get(group_id)
            .expect("checked present")
            .verify_authority_state(&state)?;
        // Persist `logs/<group_id>.json` atomically before advancing `client_state.json` pins
        // so subsequent `load_pen_authority_log*` calls never observe pins ahead of the log.
        self.save_pen_authority_log(&state)?;
        Ok(state)
    }

    /// Verifies and ingests either a full Layer-0 log (starting at Genesis) OR incremental
    /// delta/gossip/push entries (including proven active-epoch equivocation conflicts at
    /// `seq <= head_seq`) against the locally persisted `logs/<group_id>.json`.
    ///
    /// When a verified active-epoch `pk_owner` conflicting entry proves equivocation, transitions
    /// the in-memory state to `is_frozen() == true` and persists the self-verifying conflicting
    /// proof entry alongside `logs/<group_id>.json` so subsequent reloads remain frozen (`P2-3`).
    pub fn verify_and_ingest_entries(
        &mut self,
        group_id: &GroupId,
        entries: Vec<(SignedLogEntry, Option<CheckpointBlob>)>,
    ) -> Result<AuthorityState> {
        let (genesis_hash, genesis_pk_owner) = {
            let Some(rec) = self.pens.get(group_id) else {
                return Err(CliError::Config(
                    "pen not found in client store".to_string(),
                ));
            };
            (rec.genesis_hash, rec.genesis_pk_owner)
        };
        if entries.is_empty() {
            return Err(CliError::Config(
                "ingested entries list is empty".to_string(),
            ));
        }

        let existing_opt = self.load_pen_authority_log(group_id)?;
        let was_already_frozen = existing_opt.as_ref().is_some_and(AuthorityState::is_frozen);

        let (mut state, remaining): (
            AuthorityState,
            Vec<(SignedLogEntry, Option<CheckpointBlob>)>,
        ) = match existing_opt {
            Some(existing) => (existing, entries),
            None => {
                let mut iter = entries.into_iter();
                let (genesis, _) = iter.next().expect("checked non-empty");
                let state = AuthorityState::from_genesis(genesis)?;
                if state.group_id() != *group_id {
                    return Err(CliError::Config(
                        "ingested Genesis group_id does not match pinned pen record".to_string(),
                    ));
                }
                state.verify_genesis_and_epoch_pin(&genesis_hash, &genesis_pk_owner, 1)?;
                (state, iter.collect())
            }
        };

        let mut equiv_proof: Option<SignedLogEntry> = None;
        for (entry, blob) in remaining {
            if entry.body.seq <= state.head_seq() {
                match state.observe_conflicting_entry(&entry) {
                    Ok(EquivocationOutcome::Identical)
                    | Ok(EquivocationOutcome::IgnoredRetiredEpoch { .. }) => continue,
                    Ok(EquivocationOutcome::Frozen { .. }) => {
                        equiv_proof = Some(entry);
                        break;
                    }
                    Err(err) => {
                        if state.is_frozen() {
                            break;
                        }
                        return Err(err.into());
                    }
                }
            } else {
                if state.is_frozen() && !matches!(entry.body.op, LogOp::RotateOwner(_)) {
                    break;
                }
                match state.apply_entry(entry, blob) {
                    Ok(_) => {
                        if !state.is_frozen() {
                            equiv_proof = None;
                        }
                    }
                    Err(hogman_dag::DagError::Equivocation { .. }) if state.is_frozen() => {
                        break;
                    }
                    Err(err) => return Err(err.into()),
                }
            }
        }

        self.pens
            .get(group_id)
            .expect("checked present")
            .verify_authority_state(&state)?;

        // Preserve any previously persisted equivocation proof if already frozen and unchanged.
        if !was_already_frozen || equiv_proof.is_some() || !state.is_frozen() {
            self.save_pen_authority_log_with_equivocation(&state, equiv_proof.as_ref())?;
        }
        Ok(state)
    }

    /// Atomically persists a verified pen's Layer-0 authority log to `logs/<group_id>.json`
    /// with `0600` permissions on Unix.
    ///
    /// ALWAYS requires a matching pinned [`PenClientRecord`] (fails closed if unpinned),
    /// enforces `verify_genesis_and_epoch_pin`, and monotonically bumps `min_owner_epoch`
    /// when a higher verified `owner_epoch` is observed (`#4324 #2c, #3`).
    pub fn save_pen_authority_log(&mut self, state: &AuthorityState) -> Result<()> {
        self.save_pen_authority_log_with_equivocation(state, None)
    }

    fn save_pen_authority_log_with_equivocation(
        &mut self,
        state: &AuthorityState,
        equivocation_proof: Option<&SignedLogEntry>,
    ) -> Result<()> {
        let gid = state.group_id();
        let Some(rec) = self.pens.get(&gid) else {
            return Err(CliError::Config(
                "cannot save authority log for unpinned pen; init or join pen first".to_string(),
            ));
        };
        rec.verify_authority_state(state)?;

        let (entries_cbor_hex, checkpoints_cbor_hex) = serialize_authority_log_entries(state)?;
        let equivocation_entry_cbor_hex = match equivocation_proof {
            Some(proof) => Some(hex::encode(proof.to_canonical_cbor()?)),
            None => None,
        };
        let root_dir = self.root_dir.clone();
        self.with_exclusive_pen_tx(move |merged| {
            let Some(disk_rec) = merged.get_mut(&gid) else {
                return Err(CliError::Config(
                    "cannot save authority log for unpinned pen; init or join pen first"
                        .to_string(),
                ));
            };
            write_pen_authority_log_prebuilt_with_equiv_locked(
                &root_dir,
                disk_rec,
                state,
                entries_cbor_hex,
                checkpoints_cbor_hex,
                equivocation_entry_cbor_hex,
            )
        })
    }

    /// Loads and cryptographically verifies a persisted pen authority log from disk.
    ///
    /// ALWAYS requires a matching pinned [`PenClientRecord`] (fails closed if unpinned),
    /// enforces `verify_genesis_and_epoch_pin` / `from_spine_and_checkpoint_with_pin`, and
    /// monotonically bumps `min_owner_epoch` when a higher verified `owner_epoch` is observed
    /// (`#4324 #2c, #3`).
    pub fn load_pen_authority_log(&mut self, group_id: &GroupId) -> Result<Option<AuthorityState>> {
        let path = self.authority_log_path(group_id);
        let (state_opt, disk_rec_opt) = {
            let _lock = acquire_state_lock_shared(&self.root_dir)?;
            let disk_pens = read_persisted_pens(&self.root_dir)?;
            let disk_rec = disk_pens.get(group_id).cloned();
            let mem_rec = self.pens.get(group_id);
            let Some(pin_rec) = disk_rec.as_ref().or(mem_rec) else {
                return Err(CliError::Config(
                    "cannot load authority log for unpinned pen; init or join pen first"
                        .to_string(),
                ));
            };
            let min_owner_epoch = match (disk_rec.as_ref(), mem_rec) {
                (Some(d), Some(m)) => d.min_owner_epoch.max(m.min_owner_epoch).max(1),
                _ => pin_rec.min_owner_epoch.max(1),
            };
            if !path.exists() {
                (None, disk_rec)
            } else {
                let state = load_authority_state_from_file_with_pin(
                    &path,
                    &pin_rec.genesis_hash,
                    &pin_rec.genesis_pk_owner,
                    min_owner_epoch,
                )?;
                (Some(state), disk_rec)
            }
        };
        let Some(state) = state_opt else {
            return Ok(None);
        };
        if let Some(ref disk_rec) = disk_rec_opt {
            disk_rec.verify_authority_state(&state)?;
        }
        if let Some(mem_rec) = self.pens.get(group_id) {
            mem_rec.verify_authority_state(&state)?;
        }
        self.record_verified_state_progress(&state)?;
        Ok(Some(state))
    }

    /// Loads and cryptographically verifies a persisted pen authority log strictly read-only
    /// (zero lock file creation, zero disk writes, zero mutations to `client_state.json`),
    /// returning both the verified [`AuthorityState`] and the exact `fstat` [`PrivateFileStamp`]
    /// captured from the `O_NOFOLLOW | O_NONBLOCK` file descriptor that was read.
    #[cfg(unix)]
    pub fn load_pen_authority_log_readonly_with_stamp(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<(AuthorityState, PrivateFileStamp)>> {
        const MAX_AUTHORITY_LOG_FILE_BYTES: usize = 32 * 1024 * 1024;
        let Some(rec) = self.pens.get(group_id) else {
            return Err(CliError::Config(
                "cannot load authority log for unpinned pen; init or join pen first".to_string(),
            ));
        };
        let path = self.authority_log_path(group_id);
        let Some((raw_bytes, stamp)) =
            read_private_file_bounded_readonly_with_stamp(&path, MAX_AUTHORITY_LOG_FILE_BYTES)?
        else {
            return Ok(None);
        };
        let min_owner_epoch = rec.min_owner_epoch.max(1);
        validate_authority_pin_args(&rec.genesis_hash, &rec.genesis_pk_owner, min_owner_epoch)?;
        let state = parse_and_verify_authority_log_bytes(
            &path,
            &raw_bytes,
            &rec.genesis_hash,
            &rec.genesis_pk_owner,
            min_owner_epoch,
        )?;
        rec.verify_authority_state(&state)?;
        Ok(Some((state, stamp)))
    }

    /// Loads and cryptographically verifies a persisted pen authority log strictly read-only
    /// (zero lock file creation, zero disk writes, zero mutations to `client_state.json`).
    pub fn load_pen_authority_log_readonly(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<AuthorityState>> {
        #[cfg(unix)]
        {
            Ok(self
                .load_pen_authority_log_readonly_with_stamp(group_id)?
                .map(|(state, _)| state))
        }
        #[cfg(not(unix))]
        {
            const MAX_AUTHORITY_LOG_FILE_BYTES: usize = 32 * 1024 * 1024;
            let Some(rec) = self.pens.get(group_id) else {
                return Err(CliError::Config(
                    "cannot load authority log for unpinned pen; init or join pen first".to_string(),
                ));
            };
            let path = self.authority_log_path(group_id);
            let Some(raw_bytes) = super::fs_security::read_private_file_bounded_readonly(
                &path,
                MAX_AUTHORITY_LOG_FILE_BYTES,
            )?
            else {
                return Ok(None);
            };
            let min_owner_epoch = rec.min_owner_epoch.max(1);
            validate_authority_pin_args(&rec.genesis_hash, &rec.genesis_pk_owner, min_owner_epoch)?;
            let state = parse_and_verify_authority_log_bytes(
                &path,
                &raw_bytes,
                &rec.genesis_hash,
                &rec.genesis_pk_owner,
                min_owner_epoch,
            )?;
            rec.verify_authority_state(&state)?;
            Ok(Some(state))
        }
    }

    /// Returns the filesystem path where this pen's persisted Layer-0 authority log JSON lives.
    pub fn authority_log_path(&self, group_id: &GroupId) -> PathBuf {
        self.root_dir
            .join("logs")
            .join(format!("{}.json", group_id.to_hex()))
    }
}

/// Hard upper bound on entries retained in [`ValidatedAuthorityCache`].
#[cfg(unix)]
const MAX_VALIDATED_AUTHORITY_CACHE_ENTRIES: usize = 256;

#[cfg(unix)]
#[derive(Debug, Clone)]
struct CachedAuthority {
    file_stamp: PrivateFileStamp,
    genesis_hash: EntryHash,
    genesis_pk_owner: Ed25519PublicKey,
    min_owner_epoch: u64,
    head_seq: u64,
    head_hash: EntryHash,
    owner_epoch: u64,
    status: PenLifecycleStatus,
    state: Arc<AuthorityState>,
}

/// Fail-closed in-memory cache of cryptographically verified Layer-0 [`AuthorityState`]s
/// keyed by `GroupId` and validated on every lookup via `lstat` (`symlink_metadata`) against
/// the `fstat` [`PrivateFileStamp`] captured when the log was read plus pinned [`PenClientRecord`]
/// security fields (`PERF-003`).
///
/// Compile-time `#5608` isolation invariant: holds ZERO keychain handles and imports ZERO
/// keychain, `DaemonInner`, or Owner-op symbols so it can be shared directly with `api.sock`.
#[derive(Debug, Default)]
pub struct ValidatedAuthorityCache {
    #[cfg(unix)]
    entries: Mutex<HashMap<GroupId, CachedAuthority>>,
}

impl ValidatedAuthorityCache {
    /// Creates an empty [`ValidatedAuthorityCache`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Removes any cached authority state for `group_id`.
    pub fn evict(&self, group_id: &GroupId) {
        #[cfg(unix)]
        {
            let mut guard = self
                .entries
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.remove(group_id);
        }
        #[cfg(not(unix))]
        {
            let _ = group_id;
        }
    }

    /// Returns a verified read-only `Arc<AuthorityState>` for `rec`, serving a cached `Arc`
    /// ONLY when `lstat` confirms the underlying regular file (`0600`/`0400`, owner UID,
    /// non-symlink) has the exact same [`PrivateFileStamp`] AND record pins match, while
    /// ALWAYS re-running `rec.verify_authority_state(&cached_state)?` on every hit.
    ///
    /// On any non-`NotFound` metadata error, symlink/non-regular file, wrong UID, or unsafe
    /// mode `(mode & 0o7177) != 0`, evicts the cache entry and falls through fail-closed to
    /// `ClientStore::load_pen_authority_log_readonly` so exact errors are preserved.
    pub fn get_or_load_readonly(
        &self,
        store: &ClientStore,
        rec: &PenClientRecord,
    ) -> Result<Option<Arc<AuthorityState>>> {
        #[cfg(not(unix))]
        {
            let Some(state) = store.load_pen_authority_log_readonly(&rec.group_id)? else {
                return Ok(None);
            };
            rec.verify_authority_state(&state)?;
            Ok(Some(Arc::new(state)))
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};

            if store.get_pen(&rec.group_id).is_none() {
                self.evict(&rec.group_id);
                return Err(CliError::Config(
                    "cannot load authority log for unpinned pen; init or join pen first".to_string(),
                ));
            }

            let log_path = store.authority_log_path(&rec.group_id);
            let lstat_meta = match std::fs::symlink_metadata(&log_path) {
                Ok(meta) => meta,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    self.evict(&rec.group_id);
                    return Ok(None);
                }
                Err(_) => {
                    self.evict(&rec.group_id);
                    return match store.load_pen_authority_log_readonly(&rec.group_id)? {
                        Some(state) => {
                            rec.verify_authority_state(&state)?;
                            Ok(Some(Arc::new(state)))
                        }
                        None => Ok(None),
                    };
                }
            };

            let expected_uid = match crate::peer_uid::current_uid() {
                Ok(uid) => uid,
                Err(_) => {
                    self.evict(&rec.group_id);
                    return match store.load_pen_authority_log_readonly(&rec.group_id)? {
                        Some(state) => {
                            rec.verify_authority_state(&state)?;
                            Ok(Some(Arc::new(state)))
                        }
                        None => Ok(None),
                    };
                }
            };
            let mode = lstat_meta.permissions().mode() & 0o7777;
            if !lstat_meta.file_type().is_file()
                || lstat_meta.uid() != expected_uid
                || (mode & 0o7177) != 0
            {
                self.evict(&rec.group_id);
                return match store.load_pen_authority_log_readonly(&rec.group_id)? {
                    Some(state) => {
                        rec.verify_authority_state(&state)?;
                        Ok(Some(Arc::new(state)))
                    }
                    None => Ok(None),
                };
            }

            let lstat_stamp = PrivateFileStamp::from_unix_metadata(&lstat_meta);
            let hit = {
                let mut guard = self
                    .entries
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let matched = guard.get(&rec.group_id).and_then(|entry| {
                    if entry.file_stamp == lstat_stamp
                        && entry.genesis_hash == rec.genesis_hash
                        && entry.genesis_pk_owner == rec.genesis_pk_owner
                        && entry.min_owner_epoch == rec.min_owner_epoch
                        && entry.head_seq == rec.head_seq
                        && entry.head_hash == rec.head_hash
                        && entry.owner_epoch == rec.owner_epoch
                        && entry.status == rec.status
                    {
                        Some(Arc::clone(&entry.state))
                    } else {
                        None
                    }
                });
                if matched.is_none() {
                    guard.remove(&rec.group_id);
                }
                matched
            };

            if let Some(cached_state) = hit {
                if let Err(err) = rec.verify_authority_state(&cached_state) {
                    self.evict(&rec.group_id);
                    return Err(err);
                }
                return Ok(Some(cached_state));
            }

            let Some((state, fstat_stamp)) =
                store.load_pen_authority_log_readonly_with_stamp(&rec.group_id)?
            else {
                self.evict(&rec.group_id);
                return Ok(None);
            };
            rec.verify_authority_state(&state)?;
            let arc = Arc::new(state);
            {
                let mut guard = self
                    .entries
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if guard.len() >= MAX_VALIDATED_AUTHORITY_CACHE_ENTRIES
                    && !guard.contains_key(&rec.group_id)
                    && let Some(evict_key) = guard.keys().next().copied()
                {
                    guard.remove(&evict_key);
                }
                guard.insert(
                    rec.group_id,
                    CachedAuthority {
                        file_stamp: fstat_stamp,
                        genesis_hash: rec.genesis_hash,
                        genesis_pk_owner: rec.genesis_pk_owner,
                        min_owner_epoch: rec.min_owner_epoch,
                        head_seq: rec.head_seq,
                        head_hash: rec.head_hash,
                        owner_epoch: rec.owner_epoch,
                        status: rec.status.clone(),
                        state: Arc::clone(&arc),
                    },
                );
            }
            Ok(Some(arc))
        }
    }
}

/// Loads and cryptographically verifies a persisted private JSON Layer-0 authority log file
/// (either contiguous from Genesis or compacted spine + checkpoint + tail), enforcing
/// mandatory `(expected_genesis_hash, expected_genesis_pk_owner, min_owner_epoch)` pin
/// verification AND strict private file security (`O_NOFOLLOW | O_NONBLOCK`, owner UID,
/// `0600`/`0400` on Unix, non-reparse-point on Windows, 32 MiB cap) fail-closed (`#4324`, `CC-10`).
pub fn load_authority_state_from_file_with_pin(
    path: &Path,
    expected_genesis_hash: &EntryHash,
    expected_genesis_pk_owner: &Ed25519PublicKey,
    min_owner_epoch: u64,
) -> Result<AuthorityState> {
    validate_authority_pin_args(
        expected_genesis_hash,
        expected_genesis_pk_owner,
        min_owner_epoch,
    )?;

    const MAX_AUTHORITY_LOG_FILE_BYTES: usize = 32 * 1024 * 1024;
    let raw_bytes =
        super::fs_security::read_private_file_bounded_readonly(path, MAX_AUTHORITY_LOG_FILE_BYTES)?
            .ok_or_else(|| {
                CliError::Config(format!(
                    "refusing file '{}' (symlinks are not allowed): No such file or directory",
                    path.display()
                ))
            })?;
    parse_and_verify_authority_log_bytes(
        path,
        &raw_bytes,
        expected_genesis_hash,
        expected_genesis_pk_owner,
        min_owner_epoch,
    )
}

/// Loads and cryptographically verifies a user-supplied `--authority-log <path>` backup file,
/// enforcing `O_NOFOLLOW | O_NONBLOCK`, regular file, owner UID on Unix, non-reparse-point on
/// Windows, 32 MiB cap, and mandatory pin verification without rejecting `0644` backup files.
pub(crate) fn load_authority_state_from_user_file_with_pin(
    path: &Path,
    expected_genesis_hash: &EntryHash,
    expected_genesis_pk_owner: &Ed25519PublicKey,
    min_owner_epoch: u64,
) -> Result<AuthorityState> {
    validate_authority_pin_args(
        expected_genesis_hash,
        expected_genesis_pk_owner,
        min_owner_epoch,
    )?;

    const MAX_AUTHORITY_LOG_FILE_BYTES: usize = 32 * 1024 * 1024;
    let raw_bytes = super::fs_security::read_regular_file_owner_nofollow_bounded_optional(
        path,
        MAX_AUTHORITY_LOG_FILE_BYTES,
    )?
    .ok_or_else(|| {
        CliError::Config(format!(
            "refusing file '{}' (symlinks are not allowed): No such file or directory",
            path.display()
        ))
    })?;
    parse_and_verify_authority_log_bytes(
        path,
        &raw_bytes,
        expected_genesis_hash,
        expected_genesis_pk_owner,
        min_owner_epoch,
    )
}

fn validate_authority_pin_args(
    expected_genesis_hash: &EntryHash,
    expected_genesis_pk_owner: &Ed25519PublicKey,
    min_owner_epoch: u64,
) -> Result<()> {
    if min_owner_epoch < 1 {
        return Err(CliError::Config("min_owner_epoch must be >= 1".to_string()));
    }
    if *expected_genesis_hash == EntryHash::ZERO {
        return Err(CliError::Config(
            "expected_genesis_hash pin must be non-zero".to_string(),
        ));
    }
    expected_genesis_pk_owner.validate()?;
    Ok(())
}

fn parse_and_verify_authority_log_bytes(
    path: &Path,
    raw_bytes: &[u8],
    expected_genesis_hash: &EntryHash,
    expected_genesis_pk_owner: &Ed25519PublicKey,
    min_owner_epoch: u64,
) -> Result<AuthorityState> {
    let raw = std::str::from_utf8(raw_bytes).map_err(|err| {
        CliError::Config(format!(
            "invalid UTF-8 in authority log {}: {err}",
            path.display()
        ))
    })?;
    let persisted: PersistedClientAuthorityLog = serde_json::from_str(raw).map_err(|err| {
        CliError::Config(format!("invalid authority log {}: {err}", path.display()))
    })?;
    if let Some(file_gh) = persisted.pinned_genesis_hash
        && file_gh != *expected_genesis_hash
    {
        return Err(CliError::Config(format!(
            "authority log {} pinned_genesis_hash mismatch",
            path.display()
        )));
    }
    if let Some(file_pk) = persisted.pinned_pk_owner
        && file_pk != *expected_genesis_pk_owner
    {
        return Err(CliError::Config(format!(
            "authority log {} pinned_pk_owner mismatch",
            path.display()
        )));
    }
    let effective_min_owner_epoch = min_owner_epoch.max(persisted.min_owner_epoch.max(1));
    if persisted.entries_cbor_hex.is_empty() {
        return Err(CliError::Config(format!(
            "authority log {} is empty",
            path.display()
        )));
    }
    let mut entries = Vec::with_capacity(persisted.entries_cbor_hex.len());
    for h in &persisted.entries_cbor_hex {
        let raw =
            hex::decode(h).map_err(|err| CliError::Config(format!("invalid entry hex: {err}")))?;
        entries.push(SignedLogEntry::from_canonical_cbor(&raw)?);
    }
    let mut checkpoints = BTreeMap::new();
    for (&seq, h) in &persisted.checkpoints_cbor_hex {
        let raw = hex::decode(h).map_err(|err| {
            CliError::Config(format!("invalid checkpoint hex at seq {seq}: {err}"))
        })?;
        checkpoints.insert(seq, CheckpointBlob::from_canonical_cbor(&raw)?);
    }
    let contiguous = entries
        .iter()
        .enumerate()
        .all(|(i, e)| e.body.seq == (i as u64) + 1);
    let reconstruct_from_checkpoint = || -> Result<AuthorityState> {
        let cp_idx = entries
            .iter()
            .enumerate()
            .skip(1)
            .rfind(|(_, e)| {
                matches!(e.body.op, LogOp::EmitCheckpoint(_))
                    && checkpoints.contains_key(&e.body.seq)
            })
            .map(|(i, _)| i)
            .ok_or_else(|| {
                CliError::Config(
                    "compacted authority log missing checkpoint entry/blob".to_string(),
                )
            })?;
        let mut spine = Vec::with_capacity(cp_idx);
        spine.push(entries[0].clone());
        spine.extend(
            entries[1..cp_idx]
                .iter()
                .filter(|e| e.body.op.is_spine_op())
                .cloned(),
        );
        let cp_entry = &entries[cp_idx];
        let cp_blob = checkpoints.get(&cp_entry.body.seq).ok_or_else(|| {
            CliError::Config("missing checkpoint blob for compacted log".to_string())
        })?;
        let tail: Vec<(SignedLogEntry, Option<CheckpointBlob>)> = entries[cp_idx + 1..]
            .iter()
            .cloned()
            .map(|e| {
                let b = checkpoints.get(&e.body.seq).cloned();
                (e, b)
            })
            .collect();
        Ok(AuthorityState::from_spine_and_checkpoint_with_pin(
            &spine,
            Some(cp_entry),
            Some(cp_blob),
            expected_genesis_hash,
            expected_genesis_pk_owner,
            effective_min_owner_epoch,
            &tail,
        )?)
    };
    let mut state = if contiguous {
        let mut iter = entries.into_iter();
        let genesis = iter.next().expect("checked non-empty");
        let mut state = AuthorityState::from_genesis(genesis)?;
        state.verify_genesis_and_epoch_pin(expected_genesis_hash, expected_genesis_pk_owner, 1)?;
        for entry in iter {
            let blob = checkpoints.get(&entry.body.seq).cloned();
            state.apply_entry(entry, blob)?;
        }
        state.verify_genesis_and_epoch_pin(
            expected_genesis_hash,
            expected_genesis_pk_owner,
            effective_min_owner_epoch,
        )?;
        state
    } else {
        reconstruct_from_checkpoint()?
    };

    if let Some(ref eq_hex) = persisted.equivocation_entry_cbor_hex {
        let eq_raw = hex::decode(eq_hex)
            .map_err(|err| CliError::Config(format!("invalid equivocation entry hex: {err}")))?;
        let eq_entry = SignedLogEntry::from_canonical_cbor(&eq_raw)?;
        let _ = state.observe_conflicting_entry(&eq_entry)?;
    }

    Ok(state)
}
