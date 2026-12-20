//! Layer-0 authority state verification, monotonic sync staging/commit,
//! and DAG-verified relay revocation (`MobileRevocationVerifier`).

use std::fmt;
use std::sync::Arc;

use hogman_dag::{
    AuthorityState, CheckpointBlob, DagError, Ed25519PublicKey, EquivocationOutcome, GroupId,
    LogOp, SigAlg, SignedLogEntry,
};
use hogman_net::endpoint::{RevocationAction, RevocationVerifier};
use hogman_net::transport::{BoxFuture, PenId};
use tracing::warn;
use url::Url;

use super::RuntimeInner;
use super::storage::PenState;
use super::types::{
    AuthorityLogSyncer, AuthoritySyncBatch, AuthorityUpdateOutcome, PenGenesisPin,
    PreservedPenIdentity, current_unix_secs,
};
use crate::{MobileError, Result};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Layer0RevocationVerdict {
    /// Device remains an active, eligible member (or active owner) and pen is not frozen or pending delete.
    StillActive,
    /// Pen is in a reversible `DeletePen` grace window (not frozen and device not revoked).
    PendingDelete(String),
    /// Device is absent from `active_devices` without an explicit Layer-0 `RevokeDevice`
    /// record or pen freeze (e.g., stale pre-enrollment log snapshot); MUST NOT wipe GMK (`M2`).
    NotInActiveLog,
    /// Verified Layer-0 `AuthorityState` confirms this device is revoked, below `min_sig_alg`,
    /// or the pen is frozen.
    ConfirmedRevoked(String),
}

pub(super) fn evaluate_layer0_revocation_parts(
    is_frozen: bool,
    is_revoked: bool,
    active_device_alg: Option<SigAlg>,
    is_owner: bool,
    owner_key_alg: SigAlg,
    min_sig_alg: SigAlg,
) -> Layer0RevocationVerdict {
    if is_frozen {
        return Layer0RevocationVerdict::ConfirmedRevoked(
            "pen is frozen in Layer-0 authority log due to active-epoch equivocation".to_owned(),
        );
    }
    if is_revoked {
        return Layer0RevocationVerdict::ConfirmedRevoked(
            "device revoked in Layer-0 authority log".to_owned(),
        );
    }
    if let Some(key_alg) = active_device_alg {
        if key_alg < min_sig_alg {
            return Layer0RevocationVerdict::ConfirmedRevoked(
                "device key algorithm is below Layer-0 min_sig_alg floor".to_owned(),
            );
        }
        return Layer0RevocationVerdict::StillActive;
    }
    if is_owner {
        if owner_key_alg < min_sig_alg {
            return Layer0RevocationVerdict::ConfirmedRevoked(
                "owner key algorithm is below Layer-0 min_sig_alg floor".to_owned(),
            );
        }
        return Layer0RevocationVerdict::StillActive;
    }
    Layer0RevocationVerdict::NotInActiveLog
}

pub(super) fn evaluate_layer0_revocation(
    state: &AuthorityState,
    device_pubkey: &Ed25519PublicKey,
) -> Layer0RevocationVerdict {
    let verdict = evaluate_layer0_revocation_parts(
        state.is_frozen(),
        state.revoked_pubkeys().contains(device_pubkey),
        state.active_devices().get(device_pubkey).map(|r| r.key_alg),
        *device_pubkey == state.pk_owner(),
        state.owner_key_alg(),
        state.min_sig_alg(),
    );
    if state.is_pending_delete() && !matches!(verdict, Layer0RevocationVerdict::ConfirmedRevoked(_))
    {
        return Layer0RevocationVerdict::PendingDelete(
            "pen is pending deletion in Layer-0 authority log".to_owned(),
        );
    }
    verdict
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
    let min_att_owner_epoch = existing
        .latest_freshness_attestation()
        .owner_epoch
        .max(existing.owner_epoch());
    let min_att_recovery_epoch = existing
        .latest_freshness_attestation()
        .recovery_epoch
        .max(existing.recovery_epoch());
    candidate.verify_latest_freshness_attestation_pinned(
        current_unix_secs(),
        min_att_owner_epoch,
        min_att_recovery_epoch,
    )?;
    if candidate.min_sig_alg() < existing.min_sig_alg() {
        return Err(MobileError::Dag(DagError::RollbackRejected(format!(
            "candidate authority state lowered min_sig_alg from {:?} to {:?}",
            existing.min_sig_alg(),
            candidate.min_sig_alg()
        ))));
    }
    if candidate.min_wrap_alg() < existing.min_wrap_alg() {
        return Err(MobileError::Dag(DagError::RollbackRejected(format!(
            "candidate authority state lowered min_wrap_alg from {:?} to {:?}",
            existing.min_wrap_alg(),
            candidate.min_wrap_alg()
        ))));
    }
    if candidate.owner_epoch() == existing.owner_epoch() {
        if !existing
            .revoked_pubkeys()
            .is_subset(candidate.revoked_pubkeys())
        {
            return Err(MobileError::Dag(DagError::RollbackRejected(
                "candidate authority state dropped previously revoked device(s) within the same owner_epoch"
                    .to_owned(),
            )));
        }
        if !existing
            .revoked_grants()
            .is_subset(candidate.revoked_grants())
        {
            return Err(MobileError::Dag(DagError::RollbackRejected(
                "candidate authority state dropped previously revoked CertGrant(s) within the same owner_epoch"
                    .to_owned(),
            )));
        }
        if candidate.head_seq() < existing.head_seq() {
            return Err(MobileError::Dag(DagError::RollbackRejected(format!(
                "cannot roll back head_seq from {} to {} within owner_epoch {}",
                existing.head_seq(),
                candidate.head_seq(),
                existing.owner_epoch()
            ))));
        }
        if candidate.head_seq() == existing.head_seq() {
            if candidate.head_hash() != existing.head_hash() {
                return Err(MobileError::Dag(DagError::InvalidLog(
                    "conflicting authority head_hash at identical (owner_epoch, head_seq)"
                        .to_owned(),
                )));
            }
            if candidate.prefix_chain_hash() != existing.prefix_chain_hash() {
                return Err(MobileError::Dag(DagError::InvalidLog(
                    "conflicting authority prefix_chain_hash at identical (owner_epoch, head_seq)"
                        .to_owned(),
                )));
            }
        } else if let Some(observed_hash) = candidate.entry_hash(existing.head_seq()) {
            if observed_hash != existing.head_hash() {
                return Err(MobileError::Dag(DagError::InvalidLog(format!(
                    "candidate authority state diverged from existing head_hash at (owner_epoch={}, seq={})",
                    existing.owner_epoch(),
                    existing.head_seq()
                ))));
            }
        } else {
            // `existing.head_seq()` was compacted behind a checkpoint in `candidate`.
            let Some(cp) = candidate.checkpoint() else {
                return Err(MobileError::Dag(DagError::InvalidLog(format!(
                    "candidate authority state omits existing head_seq {} without a covering checkpoint",
                    existing.head_seq()
                ))));
            };
            if cp.blob.seq <= existing.head_seq() {
                return Err(MobileError::Dag(DagError::InvalidLog(format!(
                    "candidate authority state omits existing head_seq {} despite checkpoint seq {}",
                    existing.head_seq(),
                    cp.blob.seq
                ))));
            }
            if cp.blob.genesis_hash != existing.genesis_hash() {
                return Err(MobileError::Dag(DagError::Unauthorized(
                    "candidate checkpoint blob genesis_hash mismatch against existing state"
                        .to_owned(),
                )));
            }
            if cp.blob.last_spine_seq == existing.head_seq()
                && cp.blob.last_spine_hash != existing.head_hash()
            {
                return Err(MobileError::Dag(DagError::InvalidLog(
                    "candidate checkpoint last_spine_hash diverges from existing head_hash"
                        .to_owned(),
                )));
            }
            if cp.blob.seq == existing.head_seq().saturating_add(1) {
                if cp.blob.prev_hash != existing.head_hash()
                    || cp.blob.prefix_chain_hash != existing.prefix_chain_hash()
                {
                    return Err(MobileError::Dag(DagError::InvalidLog(
                        "candidate checkpoint prev_hash/prefix_chain_hash does not link to existing head"
                            .to_owned(),
                    )));
                }
                let expected_blob = existing.build_checkpoint_blob()?;
                if cp.blob != expected_blob {
                    return Err(MobileError::Dag(DagError::InvalidLog(
                        "candidate checkpoint blob at existing.head_seq + 1 diverges from existing authority state"
                            .to_owned(),
                    )));
                }
            } else if existing.last_checkpoint_seq() == Some(existing.head_seq())
                && cp.blob.prev_checkpoint_seq == Some(existing.head_seq())
            {
                if cp.blob.prev_checkpoint_hash != Some(existing.head_hash()) {
                    return Err(MobileError::Dag(DagError::InvalidLog(
                        "candidate checkpoint prev_checkpoint_hash diverges from existing checkpoint head_hash"
                            .to_owned(),
                    )));
                }
            } else {
                return Err(MobileError::Dag(DagError::InvalidLog(format!(
                    "candidate compacted existing head_seq {} behind checkpoint seq {} on the same owner_epoch {} without a direct prev_hash/prev_checkpoint link",
                    existing.head_seq(),
                    cp.blob.seq,
                    existing.owner_epoch()
                ))));
            }
        }
    }
    Ok(())
}

fn updated_pin_after_verified_state(
    existing_pin: Option<&PenGenesisPin>,
    state: &AuthorityState,
) -> PenGenesisPin {
    match existing_pin {
        Some(pin) => pin.advance_from_state(state),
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
            let effective_pin = if let Some(pin) = existing_pin {
                pin.validate()?;
                pin.clone()
            } else if let Some(existing) = existing_state {
                PenGenesisPin::from_authority_state(existing)
            } else {
                return Err(MobileError::Dag(DagError::Unauthorized(
                    "ColdStartSpine requires a pinned PenGenesisPin or verified local AuthorityState"
                        .to_owned(),
                )));
            };
            let mut full_spine = Vec::with_capacity(spine_entries.len() + 1);
            full_spine.push((*genesis).clone());
            if spine_entries.first() == Some(genesis.as_ref()) {
                full_spine.extend_from_slice(&spine_entries[1..]);
            } else {
                full_spine.extend_from_slice(&spine_entries);
            }
            let candidate = AuthorityState::from_spine_and_checkpoint_with_pin(
                &full_spine,
                Some(latest_checkpoint_entry.as_ref()),
                Some(latest_checkpoint_blob.as_ref()),
                &effective_pin.genesis_hash,
                &effective_pin.pk_owner,
                effective_pin.min_owner_epoch,
                &tail_entries,
            )?;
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
                if let Some(orig_pin) = existing_pin {
                    orig_pin.verify_state(pen_id, &staged)?;
                }
                verify_monotonic_replacement(existing, &staged)?;
                let pin = updated_pin_after_verified_state(existing_pin, &staged);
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

impl RuntimeInner {
    pub(super) fn set_authority_syncer(&self, syncer: Option<Arc<dyn AuthorityLogSyncer>>) {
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
                } else if staged.state.owner_epoch() < live.owner_epoch()
                    || staged.state.head_seq() < live.head_seq()
                {
                    false
                } else {
                    verify_monotonic_replacement(live, &staged.state)?;
                    (staged.state.is_frozen() && !live.is_frozen())
                        || (staged.state.is_pending_delete() && !live.is_pending_delete())
                        || staged.state.head_seq() > live.head_seq()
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
            let now_pending_delete = staged.state.is_pending_delete();
            let now_frozen = staged.state.is_frozen();
            pen.authority_state = Some(staged.state);
            pen.genesis_pin = Some(updated_pin);
            pen.pending_delete = now_pending_delete;
            if now_pending_delete && !now_frozen {
                pen.pending_delete_reason =
                    Some("pen is pending deletion in Layer-0 authority log".to_owned());
            } else if !now_pending_delete {
                pen.pending_delete_reason = None;
            }

            if let Some(prev_rec) = prev_recovery_epoch
                && new_recovery_epoch > prev_rec
                && let Some(identity) = rt_state.identities.get_mut(&pen_id)
            {
                identity.pk_recovery = new_pk_recovery;
            }

            if now_pending_delete && !now_frozen {
                // Immediately cancel & drop active loopback proxies without zeroizing GMK
                // or setting `quarantined = true` (reversible `DeletePen` grace window).
                for scope in rt_state.scopes.values_mut().filter(|s| s.pen_id == pen_id) {
                    let _ = scope.proxy.take();
                }
            }
        } else if pen.genesis_pin.is_none() {
            pen.genesis_pin = Some(staged.pin);
        }

        let active_state = pen
            .authority_state
            .as_ref()
            .expect("pen authority state present after commit");
        let is_frozen = active_state.is_frozen();
        let is_pending_delete = active_state.is_pending_delete();
        let self_revoked = match device_pubkey {
            Some(pk) => matches!(
                evaluate_layer0_revocation(active_state, &pk),
                Layer0RevocationVerdict::ConfirmedRevoked(_)
            ),
            None => is_frozen,
        };
        let outcome = AuthorityUpdateOutcome {
            pen_id,
            head_seq: active_state.head_seq(),
            owner_epoch: active_state.owner_epoch(),
            is_frozen,
            is_pending_delete,
            self_revoked,
        };

        if let Some(equiv_err) = staged.equivocation_err {
            return Err(MobileError::Dag(equiv_err));
        }

        Ok(outcome)
    }

    pub(super) fn set_pen_authority_state(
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
        } else {
            state.verify_latest_freshness_attestation_pinned(
                current_unix_secs(),
                state.owner_epoch(),
                state.recovery_epoch(),
            )?;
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

    pub(super) fn apply_pen_authority_batch(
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

    pub(super) async fn verify_relay_revocation(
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
            (
                already_quarantined,
                device_pubkey,
                existing_state,
                existing_pin,
            )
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
            PendingDelete(String),
            StillActive,
            NotInActiveLog,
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
                        Layer0RevocationVerdict::PendingDelete(dag_reason) => {
                            LocalCheck::PendingDelete(dag_reason)
                        }
                        Layer0RevocationVerdict::StillActive => LocalCheck::StillActive,
                        Layer0RevocationVerdict::NotInActiveLog => LocalCheck::NotInActiveLog,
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
            LocalCheck::PendingDelete(dag_reason) => {
                let full_reason = if reason.is_empty() {
                    dag_reason
                } else {
                    format!("{dag_reason} (relay hint: {reason})")
                };
                self.suspend_pen_pending_delete(pen_id, full_reason).await;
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
            LocalCheck::NotInActiveLog => {
                warn!(
                    %pen_id,
                    %relay_url,
                    relay_reason = %reason,
                    "ignoring unverified relay Access::Deny; device is absent from local Layer-0 active_devices without explicit RevokeDevice or pen freeze (preserving GMK)"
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
}

/// Layer-0 DAG-verified revocation verifier wired into `hogman-net`'s
/// `ManagedPenEndpoint` monitor (`#4324` Blocker #1).
///
/// Treats home relay `Access::Deny` strictly as an untrusted hint rather than a
/// cloud kill-switch: verifies revocation/freeze/deletion against the pen's Layer-0
/// [`AuthorityState`] (optionally syncing verified entries via an
/// [`AuthorityLogSyncer`] first). Permanently wipes `GMK`, quarantines the pen,
/// and returns [`RevocationAction::ShutdownEndpoint`] ONLY when Layer-0 confirms
/// this device is revoked or the pen is frozen. When Layer-0 reports
/// `PendingDelete`, reversibly suspends the pen (tearing down loopback listeners
/// and shutting down the endpoint without quarantining or wiping `GMK`) and
/// returns [`RevocationAction::ShutdownEndpoint`]. Otherwise returns
/// [`RevocationAction::KeepRunning`].
pub(super) struct MobileRevocationVerifier {
    pub(super) runtime: std::sync::Weak<RuntimeInner>,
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
