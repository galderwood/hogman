use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::Ordering;
use std::time::{SystemTime, UNIX_EPOCH};

use hogman_dag::{
    CanonicalCbor, CheckpointBlob, DagError, Ed25519PublicKey, EntryHash, EquivocationOutcome,
    LogOp, RevocationAck, RevocationAckBody, SignedLogEntry, SubPenId,
};
use tracing::{info, warn};

use super::controller::AclController;
use super::push::MAX_LOG_PUSH_FRAME_BYTES;
use super::session::{
    AclScope, ApplyOutcome, HOSTD_CLOSE_CODE_FROZEN, HOSTD_CLOSE_CODE_PENDING_DELETE,
    HOSTD_CLOSE_CODE_REVOKED,
};
use crate::{HostdError, Result};

impl AclController {
    /// Applies one verified Layer-0 [`SignedLogEntry`], immediately enforces any resulting
    /// Sub-Pen kicks, Root-Pen kicks, or active-epoch equivocation freeze, atomically persists
    /// to `authority_log_path` (if configured), and emits a signed [`RevocationAck`] receipt.
    pub async fn apply_log_entry(
        &self,
        entry: SignedLogEntry,
        checkpoint_blob: Option<CheckpointBlob>,
    ) -> Result<ApplyOutcome> {
        self.apply_log_entry_inner(entry, checkpoint_blob, false)
            .await?
            .ok_or_else(|| HostdError::Protocol("unexpected skipped entry".to_owned()))
    }

    async fn apply_log_entry_inner(
        &self,
        entry: SignedLogEntry,
        checkpoint_blob: Option<CheckpointBlob>,
        skip_existing_or_retired: bool,
    ) -> Result<Option<ApplyOutcome>> {
        let (
            seq,
            entry_hash,
            owner_epoch,
            root_kicked_peers,
            subpen_kicked_peers,
            became_frozen,
            is_frozen_now,
            became_pending_delete,
            left_pending_delete,
            is_pending_delete_now,
            self_revoked_now,
        ) = {
            let mut runtime = self.state.write().await;
            let state = &mut runtime.state;
            let prev_frozen = state.is_frozen();
            let prev_pending_delete = state.is_pending_delete();

            // When called from `ingest_log_batch` (SSE watch, direct push, or peer gossip),
            // fold the `seq <= head_seq` check inside the SINGLE `state.write()` critical
            // section so concurrent streams never race or abort valid trailing entries.
            if skip_existing_or_retired && entry.body.seq <= state.head_seq() {
                let is_rotate_owner = matches!(entry.body.op, LogOp::RotateOwner(_));
                let is_duplicate_rotate = is_rotate_owner
                    && entry.body.owner_epoch == state.owner_epoch()
                    && entry
                        .entry_hash()
                        .ok()
                        .is_some_and(|h| state.entry_hash(entry.body.seq) == Some(h));

                if !is_rotate_owner || is_duplicate_rotate {
                    let conflict = state.observe_conflicting_entry(&entry);
                    let froze_now = !prev_frozen && state.is_frozen();
                    match conflict {
                        Ok(EquivocationOutcome::Identical)
                        | Ok(EquivocationOutcome::IgnoredRetiredEpoch { .. }) => {
                            return Ok(None);
                        }
                        Ok(EquivocationOutcome::Frozen { owner_epoch, seq }) => {
                            self.frozen.store(state.is_frozen(), Ordering::Release);
                            self.pending_delete
                                .store(state.is_pending_delete(), Ordering::Release);
                            drop(runtime);
                            warn!(
                                owner_epoch,
                                seq, "equivocation proven via gossip/push; freezing pen"
                            );
                            self.clear_attached_cert_resolver();
                            self.cancel_all_sessions_and_connections(
                                HOSTD_CLOSE_CODE_FROZEN,
                                b"pen frozen due to equivocation",
                            );
                            self.state_rev_tx
                                .send_modify(|rev| *rev = rev.wrapping_add(1));
                            return Err(HostdError::Dag(DagError::Equivocation {
                                owner_epoch,
                                seq,
                            }));
                        }
                        Err(err) => {
                            let should_cancel =
                                matches!(err, DagError::Equivocation { .. }) || froze_now;
                            self.frozen.store(state.is_frozen(), Ordering::Release);
                            self.pending_delete
                                .store(state.is_pending_delete(), Ordering::Release);
                            drop(runtime);
                            if should_cancel {
                                warn!(
                                    %err,
                                    "equivocation detected while inspecting entry; terminating all active peer sessions"
                                );
                                self.clear_attached_cert_resolver();
                                self.cancel_all_sessions_and_connections(
                                    HOSTD_CLOSE_CODE_FROZEN,
                                    b"pen frozen due to equivocation",
                                );
                                self.state_rev_tx
                                    .send_modify(|rev| *rev = rev.wrapping_add(1));
                            }
                            return Err(HostdError::Dag(err));
                        }
                    }
                }
            }

            let current_min_epoch = self.min_owner_epoch();
            if entry.body.seq > state.head_seq() && entry.body.owner_epoch < current_min_epoch {
                return Err(HostdError::Dag(DagError::RollbackRejected(format!(
                    "entry owner_epoch {} is below pinned min_owner_epoch {}",
                    entry.body.owner_epoch, current_min_epoch
                ))));
            }

            // Snapshot authorized peers and Sub-Pen memberships prior to reduction.
            let prev_active: BTreeSet<Ed25519PublicKey> = state
                .active_devices()
                .iter()
                .filter(|(_, rec)| rec.key_alg >= state.min_sig_alg())
                .map(|(pk, _)| *pk)
                .collect();
            let prev_subpens: BTreeMap<SubPenId, BTreeSet<Ed25519PublicKey>> =
                state.subpen_members().clone();

            let blob_to_store = checkpoint_blob.clone();
            let entry_hash = match state.apply_entry(entry, checkpoint_blob) {
                Ok(h) => h,
                Err(err) => {
                    let should_cancel = matches!(err, DagError::Equivocation { .. })
                        || (!prev_frozen && state.is_frozen());
                    self.frozen.store(state.is_frozen(), Ordering::Release);
                    self.pending_delete
                        .store(state.is_pending_delete(), Ordering::Release);
                    drop(runtime);
                    if should_cancel {
                        warn!(
                            %err,
                            "active-epoch equivocation detected in apply_log_entry; terminating all active peer sessions"
                        );
                        self.clear_attached_cert_resolver();
                        self.cancel_all_sessions_and_connections(
                            HOSTD_CLOSE_CODE_FROZEN,
                            b"pen frozen due to equivocation",
                        );
                        self.state_rev_tx
                            .send_modify(|rev| *rev = rev.wrapping_add(1));
                    }
                    return Err(HostdError::Dag(err));
                }
            };

            let post_active: BTreeSet<Ed25519PublicKey> = state
                .active_devices()
                .iter()
                .filter(|(_, rec)| rec.key_alg >= state.min_sig_alg())
                .map(|(pk, _)| *pk)
                .collect();

            // 1. Peers removed from Root-Pen active devices (RevokeDevice, Relink old key,
            //    RotateOwner rollback, or RaiseAlgFloor).
            let root_kicked: Vec<Ed25519PublicKey> =
                prev_active.difference(&post_active).copied().collect();
            let root_kicked_set: BTreeSet<Ed25519PublicKey> = root_kicked.iter().copied().collect();

            // 2. Peers removed from a specific Sub-Pen while remaining active in Root-Pen.
            let mut subpen_kicked = Vec::new();
            for (subpen_id, prev_members) in &prev_subpens {
                let post_members = state.subpen_members().get(subpen_id);
                for peer in prev_members {
                    if root_kicked_set.contains(peer) {
                        continue; // Already getting full Root-Pen kick!
                    }
                    let still_member = post_members.is_some_and(|set| set.contains(peer));
                    if !still_member {
                        subpen_kicked.push((*peer, *subpen_id));
                    }
                }
            }

            let head_seq = state.head_seq();
            let owner_epoch = state.owner_epoch();
            let att_owner_epoch = state.latest_freshness_attestation().owner_epoch;
            let att_recovery_epoch = state.latest_freshness_attestation().recovery_epoch;
            let next_min_epoch = self
                .min_owner_epoch
                .fetch_max(owner_epoch, Ordering::AcqRel)
                .max(owner_epoch);
            let next_att_owner_epoch = self
                .max_attestation_owner_epoch
                .fetch_max(att_owner_epoch, Ordering::AcqRel)
                .max(att_owner_epoch)
                .max(next_min_epoch);
            let next_att_recovery_epoch = self
                .max_attestation_recovery_epoch
                .fetch_max(att_recovery_epoch, Ordering::AcqRel)
                .max(att_recovery_epoch)
                .max(1);
            state.verify_genesis_and_epoch_pin(
                &self.pinned_genesis_hash,
                &self.pinned_pk_owner,
                next_min_epoch,
            )?;
            let now_unix = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
            state.verify_latest_freshness_attestation_pinned(
                now_unix,
                next_att_owner_epoch,
                next_att_recovery_epoch,
            )?;
            let is_frozen_now = state.is_frozen();
            let became_frozen = !prev_frozen && is_frozen_now;
            let is_pending_delete_now = state.is_pending_delete();
            let became_pending_delete = !prev_pending_delete && is_pending_delete_now;
            let left_pending_delete = prev_pending_delete && !is_pending_delete_now;
            let self_revoked_now = !state.is_host_active(&self.host_pubkey);
            self.frozen.store(is_frozen_now, Ordering::Release);
            self.pending_delete
                .store(is_pending_delete_now, Ordering::Release);

            let valid_cp_seqs: BTreeSet<u64> = (1..=head_seq)
                .filter(|&s| {
                    state
                        .entry(s)
                        .is_some_and(|e| matches!(e.body.op, LogOp::EmitCheckpoint(_)))
                })
                .collect();
            let latest_cp = state.checkpoint().map(|cp| (cp.blob.seq, cp.blob.clone()));

            runtime
                .checkpoint_blobs
                .retain(|s, _| valid_cp_seqs.contains(s));
            if let Some(blob) = blob_to_store
                && valid_cp_seqs.contains(&head_seq)
            {
                runtime.checkpoint_blobs.insert(head_seq, blob);
            }
            if let Some((cp_seq, cp_blob)) = latest_cp {
                runtime.checkpoint_blobs.insert(cp_seq, cp_blob);
            }

            (
                head_seq,
                entry_hash,
                owner_epoch,
                root_kicked,
                subpen_kicked,
                became_frozen,
                is_frozen_now,
                became_pending_delete,
                left_pending_delete,
                is_pending_delete_now,
                self_revoked_now,
            )
        };
        // Write lock dropped — NOW execute immediate cancellations and connection closes.
        // Because any concurrent register_and_authorize either saw the post-mutation state
        // or already registered its token before we acquired the write lock, cancelling now
        // is guaranteed race-free!

        for peer in &root_kicked_peers {
            self.enforce_root_pen_kick(peer);
        }

        for (peer, subpen_id) in &subpen_kicked_peers {
            self.enforce_subpen_kick(peer, *subpen_id);
        }

        if became_frozen {
            warn!(
                seq,
                "pen frozen by equivocation; terminating all active peer sessions"
            );
            self.clear_attached_cert_resolver();
            self.cancel_all_sessions_and_connections(
                HOSTD_CLOSE_CODE_FROZEN,
                b"pen frozen due to equivocation",
            );
        }

        if is_pending_delete_now && !self_revoked_now {
            if became_pending_delete {
                warn!(
                    seq,
                    "pen entered pending deletion; terminating active peer sessions and clearing cached TLS certificates while keeping watch loop alive"
                );
            }
            self.clear_attached_cert_resolver();
            self.cancel_all_sessions_and_connections(
                HOSTD_CLOSE_CODE_PENDING_DELETE,
                b"pen pending deletion",
            );
        } else if left_pending_delete && !self_revoked_now {
            info!(
                seq,
                "pen left pending deletion; waking ACME worker to restore certificates and resume serving"
            );
        }

        if self_revoked_now {
            let newly_revoked = !self.self_revoked.swap(true, Ordering::AcqRel);
            self.clear_attached_cert_resolver();
            if newly_revoked {
                warn!(
                    seq,
                    "hostd is no longer an active server in Layer-0 state; entering quarantined state and clearing cached TLS certificates"
                );
                self.self_revoked_cancel.cancel();
                self.cancel_all_sessions_and_connections(
                    HOSTD_CLOSE_CODE_REVOKED,
                    b"host quarantined",
                );
            }
        }

        // Atomically persist updated log (write-temp + fsync + rename, 0600 on Unix)
        // BEFORE signing and emitting RevocationAck!
        self.persist_current_state_if_configured().await?;

        let ack = self.sign_and_publish_ack(owner_epoch, seq, entry_hash)?;
        self.state_rev_tx
            .send_modify(|rev| *rev = rev.saturating_add(1));

        Ok(Some(ApplyOutcome {
            seq,
            entry_hash,
            root_kicked_peers,
            subpen_kicked_peers,
            pen_frozen: is_frozen_now,
            pen_pending_delete: is_pending_delete_now,
            self_revoked: self_revoked_now,
            ack,
        }))
    }

    /// Immediately cancels ALL active sessions for `(peer, SubPen(subpen_id))` ONLY.
    /// Does NOT touch Root-Pen streams, other Sub-Pens, or the peer's `iroh::Connection`.
    fn enforce_subpen_kick(&self, peer: &Ed25519PublicKey, subpen_id: SubPenId) {
        let key = (*peer, AclScope::SubPen(subpen_id));
        let mut cancelled_count = 0usize;
        if let Some(bucket) = self.sessions.get(&key) {
            for entry in bucket.iter() {
                entry.value().cancel_and_abort();
                cancelled_count += 1;
            }
        }
        info!(
            peer = %hex::encode(peer.as_bytes()),
            subpen = %hex::encode(subpen_id.as_bytes()),
            cancelled_count,
            "enforced instant Sub-Pen kick"
        );
    }

    /// Immediately cancels ALL active sessions for `peer` (Root-Pen + ALL Sub-Pens)
    /// AND closes EVERY active `iroh::Connection` held by `peer`.
    fn enforce_root_pen_kick(&self, peer: &Ed25519PublicKey) {
        let mut cancelled_sessions = 0usize;
        let matching_keys: Vec<(Ed25519PublicKey, AclScope)> = self
            .sessions
            .iter()
            .filter(|entry| entry.key().0 == *peer)
            .map(|entry| *entry.key())
            .collect();

        for key in matching_keys {
            if let Some(bucket) = self.sessions.get(&key) {
                for entry in bucket.iter() {
                    entry.value().cancel_and_abort();
                    cancelled_sessions += 1;
                }
            }
        }

        let mut closed_conns = 0usize;
        if let Some(conn_bucket) = self.connections.get(peer) {
            for entry in conn_bucket.iter() {
                entry
                    .value()
                    .close_connection(HOSTD_CLOSE_CODE_REVOKED, b"peer revoked from pen");
                closed_conns += 1;
            }
        }

        info!(
            peer = %hex::encode(peer.as_bytes()),
            cancelled_sessions,
            closed_conns,
            "enforced instant Root-Pen kick"
        );
    }

    fn cancel_all_sessions_and_connections(&self, close_code: u32, reason: &[u8]) {
        for bucket in self.sessions.iter() {
            for entry in bucket.value().iter() {
                entry.value().cancel_and_abort();
            }
        }
        for bucket in self.connections.iter() {
            for entry in bucket.value().iter() {
                entry.value().close_connection(close_code, reason);
            }
        }
    }

    /// Signs and broadcasts an out-of-log [`RevocationAck`] if a host signing key is configured.
    fn sign_and_publish_ack(
        &self,
        owner_epoch: u64,
        acked_seq: u64,
        acked_entry_hash: EntryHash,
    ) -> Result<Option<RevocationAck>> {
        let Some(ref host_sk) = self.host_sk else {
            return Ok(None);
        };
        let timestamp_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let body = RevocationAckBody {
            group_id: self.group_id,
            host_pubkey: self.host_pubkey,
            owner_epoch,
            acked_seq,
            acked_entry_hash,
            timestamp_unix,
        };
        let ack = body.sign(host_sk)?;
        *self.latest_ack.write().expect("poisoned") = Some(ack.clone());
        let _ = self.ack_tx.send(ack.clone());
        Ok(Some(ack))
    }

    /// Local-first ingestion of a batch of self-verifying Layer-0 entries received via
    /// **direct Owner->`hostd` push** or **peer gossip**.
    ///
    /// - Entries at `seq > head_seq` or `LogOp::RotateOwner` are applied cleanly.
    /// - Entries at `seq <= head_seq` are checked for equivocation: identical or retired-epoch
    ///   entries are safely skipped; proven active-epoch `pk_owner` equivocation freezes the pen!
    /// - Returns the applied outcomes plus the latest signed [`RevocationAck`].
    pub async fn ingest_log_batch(
        &self,
        items: Vec<(SignedLogEntry, Option<CheckpointBlob>)>,
    ) -> Result<(Vec<ApplyOutcome>, Option<RevocationAck>)> {
        let mut outcomes = Vec::new();
        for (entry, blob) in items {
            if let Some(res) = self.apply_log_entry_inner(entry, blob, true).await? {
                outcomes.push(res);
            }
        }

        let ack = if let Some(last) = outcomes.last().and_then(|o| o.ack.clone()) {
            Some(last)
        } else {
            let runtime = self.state.read().await;
            self.sign_and_publish_ack(
                runtime.state.owner_epoch(),
                runtime.state.head_seq(),
                runtime.state.head_hash(),
            )?
        };

        Ok((outcomes, ack))
    }

    /// Convenience wrapper for automatic peer gossip ingestion of raw canonical CBOR
    /// `SignedLogEntry` blobs presented by any connecting peer.
    ///
    /// Never trusts the peer: every entry is cryptographically verified against the
    /// Layer-0 hash chain. Invalid/forged gossip is rejected without mutating valid state.
    pub async fn ingest_peer_gossip_cbor(&self, raw_entries: &[Vec<u8>]) -> Result<usize> {
        let mut decoded = Vec::with_capacity(raw_entries.len());
        for raw in raw_entries {
            if raw.len() > MAX_LOG_PUSH_FRAME_BYTES {
                return Err(HostdError::Protocol(
                    "gossip entry exceeds maximum frame size".to_owned(),
                ));
            }
            let entry = SignedLogEntry::from_canonical_cbor(raw)?;
            decoded.push((entry, None));
        }
        let (outcomes, _) = self.ingest_log_batch(decoded).await?;
        Ok(outcomes.len())
    }
}
