//! Layer-0 authority log verification, monotonic intra-epoch prefix pinning (`R8-82-1`),
//! cold-start spine + checkpoint reconstruction, disk log persistence, and rollback reactivation analysis.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use hogman_dag::{
    AuthorityState, CanonicalCbor, CheckpointBlob, DirectorySnapshot, Ed25519PublicKey, EntryHash,
    FreshnessAttestation, GroupId, LogOp, SignedLogEntry,
};

use crate::{CliError, Result};

use super::fs_security::{acquire_state_lock_shared, atomic_write_private};
use super::storage::{ClientStore, read_persisted_pens};
use super::types::{PenClientRecord, ReactivatedDevice};

/// Computes the exact set of devices that were revoked after `rollback_to_seq` (via
/// `RevokeDevice` or `Relink`) and will be **reactivated** by rolling back `state` to
/// `rollback_to_seq` (`#4322` Low).
///
/// Devices revoked at or before `rollback_to_seq` remain revoked and are excluded.
/// Devices that were both added AND revoked strictly after `rollback_to_seq` were never
/// active at `rollback_to_seq` and are likewise excluded.
pub fn find_reactivated_devices_on_rollback(
    state: &AuthorityState,
    rollback_to_seq: u64,
    directory: Option<&DirectorySnapshot>,
) -> Result<Vec<ReactivatedDevice>> {
    if rollback_to_seq == 0 || rollback_to_seq > state.head_seq() {
        return Err(CliError::Config(format!(
            "rollback_to_seq {rollback_to_seq} out of range 1..={}",
            state.head_seq()
        )));
    }
    if rollback_to_seq < state.last_owner_rot_seq() || rollback_to_seq < state.last_rec_rot_seq() {
        return Err(CliError::Config(format!(
            "rollback_to_seq {rollback_to_seq} cannot cross prior owner/recovery rotation spine (owner={}, recovery={})",
            state.last_owner_rot_seq(),
            state.last_rec_rot_seq()
        )));
    }

    let mut active_at_target: BTreeSet<Ed25519PublicKey> =
        state.active_devices().keys().copied().collect();
    let mut revoked_after: BTreeMap<Ed25519PublicKey, u64> = BTreeMap::new();

    for seq in ((rollback_to_seq + 1)..=state.head_seq()).rev() {
        let Some(entry) = state.entry(seq) else {
            return Err(CliError::Config(format!(
                "missing authority log entry at seq {seq}; cannot compute rollback reactivation list"
            )));
        };
        match &entry.body.op {
            LogOp::AddDevice(op) => {
                active_at_target.remove(&op.device_pubkey);
            }
            LogOp::RevokeDevice(op) => {
                active_at_target.insert(op.device_pubkey);
                revoked_after.entry(op.device_pubkey).or_insert(seq);
            }
            LogOp::Relink(op) => {
                active_at_target.remove(&op.new_device_pubkey);
                active_at_target.insert(op.old_device_pubkey);
                revoked_after.entry(op.old_device_pubkey).or_insert(seq);
            }
            _ => {}
        }
    }

    let mut reactivated = Vec::new();
    for pk in active_at_target {
        if state.revoked_pubkeys().contains(&pk)
            && let Some(&revoked_at_seq) = revoked_after.get(&pk)
        {
            let profile = directory.and_then(|d| d.members.get(&pk));
            reactivated.push(ReactivatedDevice {
                device_pubkey: pk,
                revoked_at_seq,
                handle: profile.map(|p| p.handle.clone()),
                device_name: profile.map(|p| p.device_name.clone()),
            });
        }
    }
    reactivated.sort_by_key(|d| (d.revoked_at_seq, d.device_pubkey));
    Ok(reactivated)
}

/// Formats a prominent operator warning banner listing every device reactivated by a
/// `RotateOwner` rollback, reminding the operator to re-revoke any compromised devices.
pub fn format_reactivated_devices_warning(
    devices: &[ReactivatedDevice],
    rollback_to_seq: u64,
) -> Option<String> {
    if devices.is_empty() {
        return None;
    }
    let mut out = format!(
        "WARNING: Rolling back to seq {rollback_to_seq} will REACTIVATE {} previously revoked device(s):\n",
        devices.len()
    );
    for dev in devices {
        let label = match (&dev.handle, &dev.device_name) {
            (Some(h), Some(n)) => format!(" ({h} / {n})"),
            (Some(h), None) => format!(" ({h})"),
            (None, Some(n)) => format!(" ({n})"),
            (None, None) => String::new(),
        };
        out.push_str(&format!(
            "  - {}{} [was revoked at seq {}]\n",
            dev.device_pubkey.to_hex(),
            label,
            dev.revoked_at_seq
        ));
    }
    out.push_str(
        "ACTION REQUIRED: Immediately run `hogman kick --pen <pen> --device <pubkey> --confirm` \
         for any compromised or untrusted device listed above after recovery completes.",
    );
    Some(out)
}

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
        if let Some(ref pin) = self.pending_invite_owner_pin {
            if state.owner_epoch() < pin.owner_epoch {
                return Err(CliError::Config(format!(
                    "authority state owner_epoch {} is below owner-signed invite pin owner_epoch {}",
                    state.owner_epoch(),
                    pin.owner_epoch
                )));
            }
            if state.owner_epoch() == pin.owner_epoch && state.pk_owner() != pin.active_pk_owner {
                return Err(CliError::Config(format!(
                    "authority state active pk_owner {} at owner_epoch {} does not match owner-signed invite active_pk_owner {} (possible forged or retired-owner invite)",
                    state.pk_owner().to_hex(),
                    pin.owner_epoch,
                    pin.active_pk_owner.to_hex()
                )));
            }
        }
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
        // Monotonic intra-epoch prefix pin: within the same owner_epoch, the authority log
        // MUST NEVER regress in head_seq, revocations, or diverge at the pinned (head_seq,
        // head_hash, prefix_chain_hash). A verified RotateOwner advances `state.owner_epoch() >
        // pinned_min_epoch` and is legitimately permitted to roll back head_seq.
        if self.head_seq > 0 && state.owner_epoch() == pinned_min_epoch {
            if state.head_seq() < self.head_seq {
                return Err(CliError::Config(format!(
                    "authority log rollback detected: incoming head_seq {} < pinned head_seq {} within owner_epoch {}",
                    state.head_seq(),
                    self.head_seq,
                    pinned_min_epoch
                )));
            }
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
            if !self.revoked_pubkeys.is_subset(state.revoked_pubkeys()) {
                return Err(CliError::Config(format!(
                    "authority log revoked_pubkeys regressed within owner_epoch {pinned_min_epoch}"
                )));
            }
            if !self.revoked_grants.is_subset(state.revoked_grants()) {
                return Err(CliError::Config(format!(
                    "authority log revoked_grants regressed within owner_epoch {pinned_min_epoch}"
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
    // Re-verify against the latest on-disk pin under the exclusive state lock so a
    // concurrent writer's advanced head_seq/owner_epoch can never be rolled back.
    disk_rec.verify_authority_state(state)?;
    let effective_min_owner_epoch = disk_rec.min_owner_epoch.max(state.owner_epoch()).max(1);
    let payload = PersistedClientAuthorityLog {
        entries_cbor_hex,
        checkpoints_cbor_hex,
        pinned_genesis_hash: Some(state.genesis_hash()),
        pinned_pk_owner: Some(state.genesis_pk_owner()),
        min_owner_epoch: effective_min_owner_epoch,
    };
    let bytes = serde_json::to_vec_pretty(&payload)
        .map_err(|err| CliError::Config(format!("failed serializing authority log: {err}")))?;
    let log_path = root_dir
        .join("logs")
        .join(format!("{}.json", state.group_id().to_hex()));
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

    /// Atomically persists a verified pen's Layer-0 authority log to `logs/<group_id>.json`
    /// with `0600` permissions on Unix.
    ///
    /// ALWAYS requires a matching pinned [`PenClientRecord`] (fails closed if unpinned),
    /// enforces `verify_genesis_and_epoch_pin`, and monotonically bumps `min_owner_epoch`
    /// when a higher verified `owner_epoch` is observed (`#4324 #2c, #3`).
    pub fn save_pen_authority_log(&mut self, state: &AuthorityState) -> Result<()> {
        let gid = state.group_id();
        let Some(rec) = self.pens.get(&gid) else {
            return Err(CliError::Config(
                "cannot save authority log for unpinned pen; init or join pen first".to_string(),
            ));
        };
        rec.verify_authority_state(state)?;

        let (entries_cbor_hex, checkpoints_cbor_hex) = serialize_authority_log_entries(state)?;
        let root_dir = self.root_dir.clone();
        self.with_exclusive_pen_tx(move |merged| {
            let Some(disk_rec) = merged.get_mut(&gid) else {
                return Err(CliError::Config(
                    "cannot save authority log for unpinned pen; init or join pen first"
                        .to_string(),
                ));
            };
            write_pen_authority_log_prebuilt_locked(
                &root_dir,
                disk_rec,
                state,
                entries_cbor_hex,
                checkpoints_cbor_hex,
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
    /// (zero lock file creation, zero disk writes, zero mutations to `client_state.json`).
    pub fn load_pen_authority_log_readonly(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<AuthorityState>> {
        let Some(rec) = self.pens.get(group_id) else {
            return Err(CliError::Config(
                "cannot load authority log for unpinned pen; init or join pen first".to_string(),
            ));
        };
        let path = self.authority_log_path(group_id);
        if !path.exists() {
            return Ok(None);
        }
        let state = load_authority_state_from_file_with_pin(
            &path,
            &rec.genesis_hash,
            &rec.genesis_pk_owner,
            rec.min_owner_epoch.max(1),
        )?;
        rec.verify_authority_state(&state)?;
        Ok(Some(state))
    }

    /// Returns the filesystem path where this pen's persisted Layer-0 authority log JSON lives.
    pub fn authority_log_path(&self, group_id: &GroupId) -> PathBuf {
        self.root_dir
            .join("logs")
            .join(format!("{}.json", group_id.to_hex()))
    }
}

/// Loads and cryptographically verifies a persisted JSON Layer-0 authority log file
/// (either contiguous from Genesis or compacted spine + checkpoint + tail), enforcing
/// mandatory `(expected_genesis_hash, expected_genesis_pk_owner, min_owner_epoch)` pin
/// verification fail-closed (`#4324 #2c, #3`).
pub fn load_authority_state_from_file_with_pin(
    path: &Path,
    expected_genesis_hash: &EntryHash,
    expected_genesis_pk_owner: &Ed25519PublicKey,
    min_owner_epoch: u64,
) -> Result<AuthorityState> {
    if min_owner_epoch < 1 {
        return Err(CliError::Config("min_owner_epoch must be >= 1".to_string()));
    }
    if *expected_genesis_hash == EntryHash::ZERO {
        return Err(CliError::Config(
            "expected_genesis_hash pin must be non-zero".to_string(),
        ));
    }
    expected_genesis_pk_owner.validate()?;

    const MAX_AUTHORITY_LOG_FILE_BYTES: usize = 32 * 1024 * 1024;
    let raw_bytes =
        super::fs_security::read_regular_file_nofollow_bounded(path, MAX_AUTHORITY_LOG_FILE_BYTES)?;
    let raw = String::from_utf8(raw_bytes).map_err(|err| {
        CliError::Config(format!(
            "invalid UTF-8 in authority log {}: {err}",
            path.display()
        ))
    })?;
    let persisted: PersistedClientAuthorityLog = serde_json::from_str(&raw).map_err(|err| {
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
    if contiguous {
        let replay_contiguous = || -> Result<AuthorityState> {
            let mut iter = entries.iter().cloned();
            let genesis = iter.next().expect("checked non-empty");
            let mut state = AuthorityState::from_genesis(genesis)?;
            state.verify_genesis_and_epoch_pin(
                expected_genesis_hash,
                expected_genesis_pk_owner,
                1,
            )?;
            for entry in iter {
                let blob = checkpoints.get(&entry.body.seq).cloned();
                state.apply_entry(entry, blob)?;
            }
            state.verify_genesis_and_epoch_pin(
                expected_genesis_hash,
                expected_genesis_pk_owner,
                effective_min_owner_epoch,
            )?;
            Ok(state)
        };
        match replay_contiguous() {
            Ok(state) => Ok(state),
            Err(CliError::Dag(hogman_dag::DagError::RollbackRejected(_)))
                if !checkpoints.is_empty() =>
            {
                // Active chain after a RotateOwner rollback past a GMK-rotating op may jump
                // over rolled-back gmk_epochs; reconstruct cleanly via verified spine + checkpoint.
                reconstruct_from_checkpoint()
            }
            Err(err) => Err(err),
        }
    } else {
        reconstruct_from_checkpoint()
    }
}
