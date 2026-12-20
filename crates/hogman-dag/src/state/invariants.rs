use std::collections::BTreeSet;

use super::{AuthorityState, MAX_IN_MEMORY_SNAPSHOTS};
use crate::crypto::EntryHash;
use crate::log::{CertGrantScope, LogOp, SignedLogEntry};
use crate::{DagError, ROLLBACK_RETENTION_DAYS, Result};

impl AuthorityState {
    /// Verifies ALL 8 Gate 5 Quint invariants on the current live state.
    pub fn check_invariants(&self) -> Result<()> {
        // Invariant 1: Linear chain & equivocation
        if self.head_seq < 1 {
            return Err(DagError::InvalidLog("Inv1 failed: head_seq < 1".to_owned()));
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
        if !self
            .active_seqs
            .iter()
            .all(|&s| s >= 1 && s <= self.head_seq)
        {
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
            || self.genesis_hash != self.entry_hashes[&1]
            || self.genesis_pk_owner != g.pk_owner
            || self.genesis_pk_recovery != g.pk_recovery
        {
            return Err(DagError::InvalidLog(
                "Inv1 failed: seq 1 Genesis group_id or root keys invariant broken".to_owned(),
            ));
        }
        if self.prefix_chain_hash == EntryHash::ZERO {
            return Err(DagError::InvalidLog(
                "Inv1 failed: prefix_chain_hash is zero".to_owned(),
            ));
        }
        if self.entry_hashes.get(&self.last_spine_seq) != Some(&self.last_spine_hash)
            || !self
                .entries
                .get(&self.last_spine_seq)
                .is_some_and(|e| e.body.op.is_spine_op())
        {
            return Err(DagError::InvalidLog(
                "Inv1 failed: last_spine_seq/last_spine_hash invariant broken".to_owned(),
            ));
        }
        if self.last_checkpoint_seq != self.checkpoint.as_ref().map(|cp| cp.blob.seq)
            || self.last_checkpoint_hash != self.checkpoint.as_ref().map(|cp| cp.entry_hash)
        {
            return Err(DagError::InvalidLog(
                "Inv1 failed: last_checkpoint_seq/hash diverges from active checkpoint".to_owned(),
            ));
        }
        let expected_rot_len = (self.owner_epoch.saturating_sub(1))
            .saturating_add(self.recovery_epoch.saturating_sub(1));
        if self.key_rotations.len() as u64 != expected_rot_len {
            return Err(DagError::InvalidLog(
                "Inv1 failed: key_rotations length does not match active epochs".to_owned(),
            ));
        }
        if self.latest_freshness_attestation.group_id != self.group_id
            || self.latest_freshness_attestation.owner_epoch != self.owner_epoch
            || self.latest_freshness_attestation.recovery_epoch != self.recovery_epoch
        {
            return Err(DagError::InvalidLog(
                "Inv1 failed: latest_freshness_attestation does not match active group_id/epochs"
                    .to_owned(),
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
                return Err(DagError::InvalidLog("Inv1 failed: seq mismatch".to_owned()));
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
                || self
                    .equiv_seq
                    .is_none_or(|eq| eq <= self.last_owner_rot_seq))
        {
            return Err(DagError::InvalidLog(
                "Inv1 failed: invalid frozen metadata".to_owned(),
            ));
        }

        // Pending delete invariants (D-100)
        if self.pending_delete != self.pending_delete_seq.is_some()
            || self.pending_delete != self.pending_delete_requested_at_unix.is_some()
        {
            return Err(DagError::InvalidLog(
                "InvPenDelete failed: pending_delete metadata consistency broken".to_owned(),
            ));
        }
        if self.pending_delete {
            if self.pending_delete_seq != Some(self.head_seq) {
                return Err(DagError::InvalidLog(
                    "InvPenDelete failed: pending_delete_seq != head_seq".to_owned(),
                ));
            }
            if !self
                .entries
                .get(&self.head_seq)
                .is_some_and(|e| matches!(e.body.op, LogOp::DeletePen(_)))
            {
                return Err(DagError::InvalidLog(
                    "InvPenDelete failed: head entry is not DeletePen".to_owned(),
                ));
            }
            if self.pending_delete_requested_at_unix == Some(0) {
                return Err(DagError::InvalidLog(
                    "InvPenDelete failed: pending_delete_requested_at_unix must be > 0".to_owned(),
                ));
            }
            if self.effective_active_grants().next().is_some() {
                return Err(DagError::InvalidLog(
                    "InvPenDelete failed: effective_active_grants must be empty while pending deletion"
                        .to_owned(),
                ));
            }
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
            s < min_floor || self.snapshots.contains_key(&s) || self.entries.contains_key(&s)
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
                || cp.blob.genesis_hash != self.genesis_hash
                || cp.blob.last_spine_seq >= cp.blob.seq
                || cp.blob.prefix_chain_hash == EntryHash::ZERO
                || cp.blob.freshness_attestation.group_id != self.group_id
                || cp.blob.freshness_attestation.owner_epoch != cp.blob.owner_epoch
                || cp.blob.freshness_attestation.recovery_epoch != cp.blob.recovery_epoch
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
                        || cp.blob.ek_recovery != self.ek_recovery))
                || (cp.blob.owner_epoch == self.owner_epoch
                    && cp.blob.owner_ek_hash.is_some()
                    && cp.blob.owner_ek_hash != self.owner_ek_hash))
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
            if e.body.sig_alg < floor_sig || e.body.wrap_alg.is_some_and(|wa| wa < floor_wrap) {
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
            if let Some(rec) = self.active_devices.get(&g.host_pubkey) {
                if !rec.is_host {
                    return Err(DagError::InvalidLog(
                        "Inv4 failed: active non-host device holds an un-evicted CertGrant"
                            .to_owned(),
                    ));
                }
            } else if !self.revoked_pubkeys.contains(&g.host_pubkey) {
                return Err(DagError::InvalidLog(
                    "Inv4 failed: CertGrant references unknown (neither active nor revoked) device"
                        .to_owned(),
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
        for (_, g) in self.effective_active_grants() {
            if !self.is_host_active(&g.host_pubkey) {
                return Err(DagError::InvalidLog(
                    "Inv4 failed: effective active CertGrant references non-host or inactive device"
                        .to_owned(),
                ));
            }
            if let CertGrantScope::SubPen { subpen_id, .. } = &g.scope
                && !self
                    .subpen_members
                    .get(subpen_id)
                    .is_some_and(|members| members.contains(&g.host_pubkey))
            {
                return Err(DagError::InvalidLog(
                    "Inv5 failed: effective active Sub-Pen CertGrant host is not a Sub-Pen member"
                        .to_owned(),
                ));
            }
        }

        Ok(())
    }
}
