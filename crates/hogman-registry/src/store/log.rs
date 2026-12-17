//! Linear Layer-0 log mutations: pen genesis, entry append/rollback, and equivocation freeze.

use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};

use hogman_dag::{
    AuthorityState, CanonicalCbor, CheckpointBlob, Ed25519PublicKey, EquivocationOutcome, GroupId,
    LogOp, SignedLogEntry, StrictV2Verifier, WrapBlobKey,
};
use rusqlite::{OptionalExtension, TransactionBehavior, params};
use tokio::sync::{broadcast, watch};

use super::blobs::{
    insert_wrap_blob_strict, op_allows_wrap_uploads, validate_genesis_and_wraps,
    validate_wrap_uploads,
};
use super::schema::{advance_state_clock, bump_relay_acl_seq};
use super::types::{
    CommitOutcome, Ns1RevokeNotice, PeerRelayState, RelayAclDelta, WATCH_BROADCAST_CAPACITY,
    WatchEvent, WrapUpload,
};
use super::{PenRuntime, RegistryStore};
use crate::{PlanTier, ROLLBACK_RETENTION_SECS, RegistryError, Result};

impl RegistryStore {
    /// Creates a new pen from a signed `Genesis` entry (seq = 1) and stores its initial
    /// `WrappedGmk` blob (plus any validated extra wraps not colliding with `initial_device_pubkey`).
    pub fn create_pen(
        &self,
        genesis_entry: SignedLogEntry,
        extra_wraps: &[WrapUpload],
        now_unix: i64,
    ) -> Result<CommitOutcome> {
        let group_id = genesis_entry.body.group_id;
        if self.pens.contains_key(&group_id) {
            return Err(RegistryError::PenAlreadyExists);
        }

        let entry_cbor = genesis_entry.to_canonical_cbor()?;
        let validated = validate_genesis_and_wraps(&genesis_entry, extra_wraps)?;
        let state = validated.state;
        let initial_dev_pk = validated.initial_dev_pk;
        let initial_dev_wrap_cbor = validated.initial_dev_wrap_cbor;
        let validated_wraps = validated.validated_wraps;
        let entry_hash = state.head_hash();

        let pinned_relay_url = self.choose_pinned_relay_url(&group_id);
        let plan_tier = PlanTier::Free;

        let relay_seq = {
            let mut conn = self.db.lock().expect("sqlite lock poisoned");
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

            let exists: Option<i64> = tx
                .query_row(
                    "SELECT 1 FROM pens WHERE group_id = ?1",
                    params![group_id.as_bytes().as_slice()],
                    |r| r.get(0),
                )
                .optional()?;
            if exists.is_some() {
                return Err(RegistryError::PenAlreadyExists);
            }

            tx.execute(
                "INSERT INTO pens (
                    group_id, plan_tier, pinned_relay_url, billing_seq, active_sub_id,
                    latest_seq, owner_epoch, frozen, equiv_entry_cbor, created_at
                 ) VALUES (?1, ?2, ?3, 0, NULL, 1, 1, 0, NULL, ?4)",
                params![
                    group_id.as_bytes().as_slice(),
                    plan_tier.as_str(),
                    pinned_relay_url,
                    now_unix,
                ],
            )?;

            tx.execute(
                "INSERT INTO log_entries (
                    group_id, seq, owner_epoch, entry_hash, cbor_bytes,
                    superseded_at, is_spine, is_rolled_back
                 ) VALUES (?1, 1, 1, ?2, ?3, NULL, 1, 0)",
                params![
                    group_id.as_bytes().as_slice(),
                    entry_hash.as_bytes().as_slice(),
                    entry_cbor.as_slice(),
                ],
            )?;

            // Store initial device's 1.15 KB WrappedGmk keyed strictly by WrapBlobKey.
            let initial_key = WrapBlobKey::new(group_id, 1, 1, initial_dev_pk);
            insert_wrap_blob_strict(&tx, &initial_key, &initial_dev_wrap_cbor)?;

            for (key, wrap_bytes) in &validated_wraps {
                insert_wrap_blob_strict(&tx, key, wrap_bytes)?;
            }

            let next_relay_seq = bump_relay_acl_seq(&tx)?;
            tx.commit()?;
            next_relay_seq
        };

        let (watch_tx, _) = broadcast::channel(WATCH_BROADCAST_CAPACITY);
        let (watch_auth_tx, _) = watch::channel(0u64);
        let upserts = vec![PeerRelayState {
            peer_id: *initial_dev_pk.as_bytes(),
            group_id,
            plan_tier,
            pinned_relay_url: pinned_relay_url.clone(),
            active: true,
        }];
        let allowed_relay_urls = self.allowed_relay_urls_for(plan_tier, &pinned_relay_url);

        let runtime = PenRuntime {
            state,
            plan_tier,
            pinned_relay_url: pinned_relay_url.clone(),
            billing_seq: 0,
            active_sub_id: None,
            created_at: now_unix,
            watch_tx,
            watch_auth_tx,
        };
        self.pens.insert(group_id, Arc::new(RwLock::new(runtime)));

        Ok(CommitOutcome {
            group_id,
            seq: 1,
            owner_epoch: 1,
            recovery_epoch: 1,
            gmk_epoch: 1,
            entry_hash,
            plan_tier,
            pinned_relay_url: pinned_relay_url.clone(),
            allowed_relay_urls,
            relay_delta: Some(RelayAclDelta {
                seq: relay_seq,
                group_id,
                plan_tier,
                pinned_relay_url,
                upserts,
                revocations: Vec::new(),
                revoke_on_non_pinned_relays: false,
            }),
            ns1_notices: Vec::new(),
        })
    }

    /// Appends a signed Layer-0 log entry (including `RotateOwner` rollback, `EmitCheckpoint`,
    /// and GMK-rotating ops with out-of-line wrap blobs).
    ///
    /// - Verifies with `AuthorityState` + `StrictV2Verifier` on a staged clone before writing.
    /// - Enforces strict `seq == current_seq + 1` for non-`RotateOwner` ops, returning
    ///   [`RegistryError::SequenceConflict`] (`409 Conflict`) WITHOUT storing conflicting ops.
    /// - Executes Quint-verified `RotateOwner` rollback + reconstructibility guard + stamps
    ///   `superseded_at = now_unix` on rolled-back entries/wraps/checkpoints.
    /// - Enforces Free plan active device cap on `AddDevice` (grandfathering existing devices
    ///   after Paid→Free downgrades).
    pub fn append_entry(
        &self,
        group_id: GroupId,
        entry: SignedLogEntry,
        checkpoint_blob: Option<CheckpointBlob>,
        wraps: &[WrapUpload],
        now_unix: i64,
    ) -> Result<CommitOutcome> {
        let pen_arc = self
            .pens
            .get(&group_id)
            .map(|r| r.value().clone())
            .ok_or(RegistryError::PenNotFound)?;

        let entry_cbor = entry.to_canonical_cbor()?;
        let is_rotate_owner = matches!(entry.body.op, LogOp::RotateOwner(_));
        let is_spine = entry.body.op.is_spine_op();
        let is_gmk_rotate = entry.body.op.is_gmk_rotate_op();

        let checkpoint_cbor_and_hash = match &checkpoint_blob {
            Some(blob) => Some((blob.blob_hash()?, blob.to_canonical_cbor()?)),
            None => None,
        };

        // Hold per-pen write lock during staging + SQLite commit so in-memory state and
        // SQLite never diverge (lock order: PenRuntime write -> SQLite mutex).
        let mut pen = pen_arc.write().expect("pen rwlock poisoned");

        // Advance AuthorityState logical day to match `now_unix`.
        let created_at = pen.created_at;
        advance_state_clock(&mut pen.state, created_at, now_unix);

        let prev_head_seq = pen.state.head_seq();
        let prev_head_hash = pen.state.head_hash();
        let prev_owner_epoch = pen.state.owner_epoch();
        let prev_pk_owner = pen.state.pk_owner();
        let prev_pk_recovery = pen.state.pk_recovery();
        let prev_active_devices: BTreeMap<Ed25519PublicKey, bool> = pen
            .state
            .active_devices()
            .iter()
            .map(|(pk, rec)| (*pk, rec.is_host))
            .collect();

        // Linear chain serialization: enforce strict seq == current_seq + 1 BEFORE touching
        // AuthorityState for non-RotateOwner entries. If an entry arrives at seq <= head_seq
        // in the current owner_epoch with a different canonical entry_hash, evaluate whether it
        // is a valid active-pk_owner equivocation and freeze immediately if so!
        if !is_rotate_owner {
            if pen.state.is_frozen() {
                return Err(RegistryError::PenFrozen {
                    equiv_seq: pen.state.equiv_seq(),
                });
            }
            let expected_seq = prev_head_seq + 1;
            if entry.body.seq != expected_seq || entry.body.prev_hash != prev_head_hash {
                if entry.body.owner_epoch == prev_owner_epoch
                    && entry.body.seq <= prev_head_seq
                    && entry.body.author == prev_pk_owner
                {
                    let mut eq_staged = pen.state.clone();
                    if let Ok(EquivocationOutcome::Frozen { owner_epoch, seq }) = eq_staged
                        .observe_conflicting_entry_with_verifier(&entry, &StrictV2Verifier)
                    {
                        let (relay_delta, ns1_notice) = self.persist_equivocation_freeze(
                            &mut pen,
                            group_id,
                            eq_staged,
                            &entry_cbor,
                        )?;
                        return Err(RegistryError::EquivocationFrozen {
                            owner_epoch,
                            equiv_seq: seq,
                            relay_delta: Box::new(relay_delta),
                            ns1_notice: Box::new(ns1_notice),
                        });
                    }
                }
                return Err(RegistryError::SequenceConflict {
                    expected: expected_seq,
                    got: entry.body.seq,
                    head_seq: prev_head_seq,
                    head_hash: prev_head_hash,
                    owner_epoch: prev_owner_epoch,
                });
            }
            // Enforce Free plan active device cap on new AddDevice admissions (existing
            // devices grandfathered on Paid->Free downgrade remain untouched).
            if matches!(entry.body.op, LogOp::AddDevice(_))
                && pen.plan_tier == PlanTier::Free
                && pen.state.active_devices().len() >= self.config.free_max_devices
            {
                return Err(RegistryError::PlanLimitExceeded {
                    cap: self.config.free_max_devices,
                    active: pen.state.active_devices().len(),
                });
            }
        }

        // Only GMK-bearing ops authored by pk_owner or pk_recovery may carry out-of-line wraps.
        if !wraps.is_empty() {
            if !op_allows_wrap_uploads(&entry.body.op) {
                return Err(RegistryError::Forbidden(format!(
                    "wrap uploads are not allowed on {} entries",
                    entry.body.op.op_name()
                )));
            }
            if entry.body.author != prev_pk_owner && entry.body.author != prev_pk_recovery {
                return Err(RegistryError::Forbidden(
                    "wrap uploads require pk_owner or pk_recovery author".to_owned(),
                ));
            }
        }

        // For RotateOwner, also check SQLite retention directly (sub-day 30d precision!).
        if let LogOp::RotateOwner(ref ro) = entry.body.op {
            let conn = self.db.lock().expect("sqlite lock poisoned");
            let anchor_superseded: Option<Option<i64>> = conn
                .query_row(
                    "SELECT superseded_at FROM log_entries
                     WHERE group_id = ?1 AND seq = ?2 AND is_rolled_back = 0",
                    params![group_id.as_bytes().as_slice(), ro.rollback_to_seq as i64],
                    |r| r.get(0),
                )
                .optional()?;
            match anchor_superseded {
                None => {
                    return Err(RegistryError::Dag(hogman_dag::DagError::RollbackRejected(
                        format!(
                            "rollback_to_seq {} has been garbage-collected (> 30d)",
                            ro.rollback_to_seq
                        ),
                    )));
                }
                Some(Some(sup_at)) if now_unix.saturating_sub(sup_at) > ROLLBACK_RETENTION_SECS => {
                    return Err(RegistryError::Dag(hogman_dag::DagError::RollbackRejected(
                        format!(
                            "rollback_to_seq {} exceeded 30-day retention window",
                            ro.rollback_to_seq
                        ),
                    )));
                }
                Some(_) => {}
            }
        }

        // Stage transition on a clone of AuthorityState so any error leaves live state clean.
        let mut staged = pen.state.clone();
        let entry_hash =
            staged.apply_entry_with_verifier(entry.clone(), checkpoint_blob.clone(), &StrictV2Verifier)?;

        // For RotateOwner, verify any checkpoint restored by the snapshot still exists in SQLite.
        if is_rotate_owner
            && let Some(restored_cp) = staged.checkpoint()
        {
            let restored_hash = restored_cp.blob.blob_hash()?;
            let conn = self.db.lock().expect("sqlite lock poisoned");
            let cp_sup: Option<Option<i64>> = conn
                .query_row(
                    "SELECT superseded_at FROM checkpoint_blobs
                     WHERE group_id = ?1 AND blob_hash = ?2",
                    params![
                        group_id.as_bytes().as_slice(),
                        restored_hash.as_bytes().as_slice(),
                    ],
                    |r| r.get(0),
                )
                .optional()?;
            match cp_sup {
                None => {
                    return Err(RegistryError::Dag(hogman_dag::DagError::RollbackRejected(
                        "restored CheckpointBlob has been garbage-collected (> 30d)".to_owned(),
                    )));
                }
                Some(Some(sup_at)) if now_unix.saturating_sub(sup_at) > ROLLBACK_RETENTION_SECS => {
                    return Err(RegistryError::Dag(hogman_dag::DagError::RollbackRejected(
                        "restored CheckpointBlob exceeded 30-day retention window".to_owned(),
                    )));
                }
                Some(_) => {}
            }
        }

        // Validate out-of-line wraps against the post-entry staged state.
        let mut validated_wraps = validate_wrap_uploads(&staged, wraps)?;

        // AddDevice carries its device_wrap inline; reject any extra wrap targeting the same
        // device_pubkey, then extract and store the signed inline wrap automatically.
        if let LogOp::AddDevice(ref add_op) = entry.body.op {
            if validated_wraps
                .iter()
                .any(|(key, _)| key.device_pubkey == add_op.device_pubkey)
            {
                return Err(RegistryError::BadRequest(
                    "AddDevice extra wraps must not target device_pubkey (already supplied inline)"
                        .to_owned(),
                ));
            }
            let key = staged.wrap_blob_key_for(add_op.device_pubkey);
            let wrap_bytes = add_op.device_wrap.to_canonical_cbor()?;
            validated_wraps.push((key, wrap_bytes));
        }

        let new_seq = staged.head_seq();
        let new_owner_epoch = staged.owner_epoch();
        let new_gmk_epoch = staged.gmk_epoch();
        let new_recovery_epoch = staged.recovery_epoch();

        // Compute relay ACL delta and ns1 revoke-host notices.
        let new_active_devices: BTreeMap<Ed25519PublicKey, bool> = staged
            .active_devices()
            .iter()
            .map(|(pk, rec)| (*pk, rec.is_host))
            .collect();

        let mut added_or_kept_changed = Vec::new();
        let mut removed_peers = Vec::new();
        let mut ns1_notices = Vec::new();

        for pk in new_active_devices.keys() {
            if !prev_active_devices.contains_key(pk) || is_rotate_owner {
                added_or_kept_changed.push(PeerRelayState {
                    peer_id: *pk.as_bytes(),
                    group_id,
                    plan_tier: pen.plan_tier,
                    pinned_relay_url: pen.pinned_relay_url.clone(),
                    active: true,
                });
            }
        }
        for (pk, was_host) in &prev_active_devices {
            if !new_active_devices.contains_key(pk) {
                removed_peers.push(*pk.as_bytes());
                if *was_host && !is_rotate_owner {
                    ns1_notices.push(Ns1RevokeNotice {
                        group_id: group_id.to_hex(),
                        host_pubkey: Some(pk.to_hex()),
                        grant_id: None,
                        all_hosts: false,
                    });
                }
            }
        }

        match &entry.body.op {
            LogOp::RevokeGrant(rg) => {
                ns1_notices.push(Ns1RevokeNotice {
                    group_id: group_id.to_hex(),
                    host_pubkey: None,
                    grant_id: Some(rg.grant_id.to_hex()),
                    all_hosts: false,
                });
            }
            LogOp::RotateOwner(_) => {
                ns1_notices.push(Ns1RevokeNotice {
                    group_id: group_id.to_hex(),
                    host_pubkey: None,
                    grant_id: None,
                    all_hosts: true,
                });
            }
            _ => {}
        }

        let needs_relay_push = !added_or_kept_changed.is_empty() || !removed_peers.is_empty();

        // Commit atomically to SQLite.
        let relay_seq = {
            let mut conn = self.db.lock().expect("sqlite lock poisoned");
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

            if let LogOp::RotateOwner(ref ro) = entry.body.op {
                // 1. Mark rolled-back thief entries (> rollback_to_seq) as superseded + rolled_back.
                tx.execute(
                    "UPDATE log_entries
                     SET superseded_at = COALESCE(superseded_at, ?1), is_rolled_back = 1
                     WHERE group_id = ?2 AND is_rolled_back = 0 AND seq > ?3",
                    params![
                        now_unix,
                        group_id.as_bytes().as_slice(),
                        ro.rollback_to_seq as i64,
                    ],
                )?;

                // 2. Restore active status (`superseded_at = NULL`) for any pre-rollback
                //    entries that became active again because a thief Checkpoint was discarded.
                for &active_s in staged.active_seqs() {
                    if active_s <= ro.rollback_to_seq {
                        tx.execute(
                            "UPDATE log_entries
                             SET superseded_at = NULL
                             WHERE group_id = ?1 AND is_rolled_back = 0 AND seq = ?2",
                            params![group_id.as_bytes().as_slice(), active_s as i64],
                        )?;
                    }
                }

                // 3. Mark rolled-back checkpoints superseded; un-supersede restored checkpoint if any.
                tx.execute(
                    "UPDATE checkpoint_blobs
                     SET superseded_at = COALESCE(superseded_at, ?1)
                     WHERE group_id = ?2 AND superseded_at IS NULL",
                    params![now_unix, group_id.as_bytes().as_slice()],
                )?;
                if let Some(restored_cp) = staged.checkpoint() {
                    let restored_hash = restored_cp.blob.blob_hash()?;
                    tx.execute(
                        "UPDATE checkpoint_blobs
                         SET superseded_at = NULL
                         WHERE group_id = ?1 AND blob_hash = ?2",
                        params![
                            group_id.as_bytes().as_slice(),
                            restored_hash.as_bytes().as_slice(),
                        ],
                    )?;
                }
            } else if matches!(entry.body.op, LogOp::EmitCheckpoint(_)) {
                // Compact all pre-checkpoint non-spine entries (NEVER setting superseded_at on spine ops!).
                tx.execute(
                    "UPDATE log_entries
                     SET superseded_at = ?1
                     WHERE group_id = ?2 AND is_rolled_back = 0 AND superseded_at IS NULL
                       AND is_spine = 0 AND seq < ?3",
                    params![now_unix, group_id.as_bytes().as_slice(), new_seq as i64],
                )?;

                // Mark previous active CheckpointBlob superseded and insert the new one.
                tx.execute(
                    "UPDATE checkpoint_blobs
                     SET superseded_at = ?1
                     WHERE group_id = ?2 AND superseded_at IS NULL",
                    params![now_unix, group_id.as_bytes().as_slice()],
                )?;
                if let Some((ref blob_hash, ref blob_cbor)) = checkpoint_cbor_and_hash {
                    tx.execute(
                        "INSERT OR REPLACE INTO checkpoint_blobs (
                            group_id, blob_hash, cbor_bytes, superseded_at
                         ) VALUES (?1, ?2, ?3, NULL)",
                        params![
                            group_id.as_bytes().as_slice(),
                            blob_hash.as_bytes().as_slice(),
                            blob_cbor.as_slice(),
                        ],
                    )?;
                }
            }

            // Stamp superseded_at on replaced wrap_blobs whenever GMK rotates.
            if is_gmk_rotate {
                tx.execute(
                    "UPDATE wrap_blobs
                     SET superseded_at = ?1
                     WHERE group_id = ?2 AND superseded_at IS NULL",
                    params![now_unix, group_id.as_bytes().as_slice()],
                )?;
            }

            // Insert new log entry row.
            tx.execute(
                "INSERT INTO log_entries (
                    group_id, seq, owner_epoch, entry_hash, cbor_bytes,
                    superseded_at, is_spine, is_rolled_back
                 ) VALUES (?1, ?2, ?3, ?4, ?5, NULL, ?6, 0)",
                params![
                    group_id.as_bytes().as_slice(),
                    new_seq as i64,
                    new_owner_epoch as i64,
                    entry_hash.as_bytes().as_slice(),
                    entry_cbor.as_slice(),
                    i64::from(is_spine),
                ],
            )?;

            // Insert out-of-line wrap blobs keyed strictly by WrapBlobKey (never overwrite!).
            for (key, wrap_bytes) in &validated_wraps {
                insert_wrap_blob_strict(&tx, key, wrap_bytes)?;
            }

            // Update pen head metadata (unfreezing on RotateOwner).
            tx.execute(
                "UPDATE pens
                 SET latest_seq = ?1, owner_epoch = ?2, frozen = ?3,
                     equiv_entry_cbor = CASE WHEN ?3 = 0 THEN NULL ELSE equiv_entry_cbor END
                 WHERE group_id = ?4",
                params![
                    new_seq as i64,
                    new_owner_epoch as i64,
                    i64::from(staged.is_frozen()),
                    group_id.as_bytes().as_slice(),
                ],
            )?;

            let next_relay_seq = if needs_relay_push {
                Some(bump_relay_acl_seq(&tx)?)
            } else {
                None
            };

            tx.commit()?;
            next_relay_seq
        };

        // Commit staged state into memory and emit live watch event.
        let auth_changed = !removed_peers.is_empty()
            || is_rotate_owner
            || staged.pk_owner() != prev_pk_owner;
        pen.state = staged;
        if auth_changed {
            pen.watch_auth_tx.send_modify(|rev| *rev = rev.wrapping_add(1));
        }
        let watch_event = WatchEvent {
            group_id: group_id.to_hex(),
            seq: new_seq,
            owner_epoch: new_owner_epoch,
            entry_hash: entry_hash.to_hex(),
            entry_cbor_hex: hex::encode(&entry_cbor),
            checkpoint_blob_cbor_hex: checkpoint_cbor_and_hash
                .as_ref()
                .map(|(_, bytes)| hex::encode(bytes)),
        };
        let _ = pen.watch_tx.send(watch_event);

        let plan_tier = pen.plan_tier;
        let pinned_relay_url = pen.pinned_relay_url.clone();
        let allowed_relay_urls = self.allowed_relay_urls_for(plan_tier, &pinned_relay_url);

        let relay_delta = relay_seq.map(|seq| RelayAclDelta {
            seq,
            group_id,
            plan_tier,
            pinned_relay_url: pinned_relay_url.clone(),
            upserts: added_or_kept_changed,
            revocations: removed_peers,
            revoke_on_non_pinned_relays: false,
        });

        Ok(CommitOutcome {
            group_id,
            seq: new_seq,
            owner_epoch: new_owner_epoch,
            recovery_epoch: new_recovery_epoch,
            gmk_epoch: new_gmk_epoch,
            entry_hash,
            plan_tier,
            pinned_relay_url,
            allowed_relay_urls,
            relay_delta,
            ns1_notices,
        })
    }

    /// Evaluates an explicit conflicting-entry equivocation proof via `AuthorityState`.
    ///
    /// If active-epoch `pk_owner` equivocation is proven, persists `frozen = 1`, emits
    /// a relay ACL revocation for all active peers, and returns an `ns1` `all_hosts` purge.
    pub fn observe_equivocation(
        &self,
        group_id: GroupId,
        candidate: SignedLogEntry,
    ) -> Result<(EquivocationOutcome, Option<RelayAclDelta>, Option<Ns1RevokeNotice>)> {
        let pen_arc = self
            .pens
            .get(&group_id)
            .map(|r| r.value().clone())
            .ok_or(RegistryError::PenNotFound)?;

        let candidate_cbor = candidate.to_canonical_cbor()?;
        let mut pen = pen_arc.write().expect("pen rwlock poisoned");
        if pen.state.is_frozen() {
            return Err(RegistryError::PenFrozen {
                equiv_seq: pen.state.equiv_seq(),
            });
        }
        let mut staged = pen.state.clone();
        let outcome = staged.observe_conflicting_entry_with_verifier(&candidate, &StrictV2Verifier)?;

        if matches!(outcome, EquivocationOutcome::Frozen { .. }) {
            let (delta, notice) =
                self.persist_equivocation_freeze(&mut pen, group_id, staged, &candidate_cbor)?;
            Ok((outcome, Some(delta), Some(notice)))
        } else {
            pen.state = staged;
            Ok((outcome, None, None))
        }
    }

    fn persist_equivocation_freeze(
        &self,
        pen: &mut PenRuntime,
        group_id: GroupId,
        staged: AuthorityState,
        candidate_cbor: &[u8],
    ) -> Result<(RelayAclDelta, Ns1RevokeNotice)> {
        let revoked: Vec<[u8; 32]> = staged
            .active_devices()
            .keys()
            .map(|pk| *pk.as_bytes())
            .collect();

        let relay_seq = {
            let mut conn = self.db.lock().expect("sqlite lock poisoned");
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            tx.execute(
                "UPDATE pens SET frozen = 1, equiv_entry_cbor = ?1 WHERE group_id = ?2",
                params![candidate_cbor, group_id.as_bytes().as_slice()],
            )?;
            let seq = bump_relay_acl_seq(&tx)?;
            tx.commit()?;
            seq
        };

        pen.state = staged;
        pen.watch_auth_tx
            .send_modify(|rev| *rev = rev.wrapping_add(1));

        let delta = RelayAclDelta {
            seq: relay_seq,
            group_id,
            plan_tier: pen.plan_tier,
            pinned_relay_url: pen.pinned_relay_url.clone(),
            upserts: Vec::new(),
            revocations: revoked,
            revoke_on_non_pinned_relays: false,
        };
        let notice = Ns1RevokeNotice {
            group_id: group_id.to_hex(),
            host_pubkey: None,
            grant_id: None,
            all_hosts: true,
        };
        Ok((delta, notice))
    }
}
