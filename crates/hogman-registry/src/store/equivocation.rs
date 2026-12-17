//! Equivocation evidence evaluation and atomic pen freeze persistence.

use hogman_dag::{
    AuthorityState, CanonicalCbor, EquivocationOutcome, GroupId, SignedLogEntry, StrictV2Verifier,
};
use rusqlite::{TransactionBehavior, params};

use super::schema::bump_relay_acl_seq;
use super::types::{Ns1RevokeNotice, RelayAclDelta};
use super::{PenRuntime, RegistryStore};
use crate::{RegistryError, Result};

impl RegistryStore {
    /// Evaluates an explicit conflicting-entry equivocation proof via `AuthorityState`.
    ///
    /// If active-epoch `pk_owner` equivocation is proven, persists `frozen = 1`, invalidates
    /// any stored out-of-log directory snapshot atomically, emits a relay ACL revocation for
    /// all active peers, and returns an `ns1` `all_hosts` purge.
    pub fn observe_equivocation(
        &self,
        group_id: GroupId,
        candidate: SignedLogEntry,
    ) -> Result<(
        EquivocationOutcome,
        Option<RelayAclDelta>,
        Option<Ns1RevokeNotice>,
    )> {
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

    pub(super) fn persist_equivocation_freeze(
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
            tx.execute(
                "DELETE FROM directory_snapshots WHERE group_id = ?1",
                params![group_id.as_bytes().as_slice()],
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
