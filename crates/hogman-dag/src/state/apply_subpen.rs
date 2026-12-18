use super::AuthorityState;
use crate::acme_proof::{
    verify_acme_root_grant, verify_acme_subpen_delegation, verify_acme_subpen_grant,
};
use crate::crypto::{EntryHash, SigAlg, WrapAlg};
use crate::log::{CertGrant, CertGrantScope, LogOp, SignedLogEntry, SubPenAdminDelegation};
use crate::{DagError, Result};

impl AuthorityState {
    pub(super) fn apply_grant_subpen_admin(
        &mut self,
        entry: SignedLogEntry,
        hash: EntryHash,
        floor_at_write: (SigAlg, WrapAlg),
    ) -> Result<()> {
        let LogOp::GrantSubPenAdmin(ref op) = entry.body.op else {
            unreachable!();
        };
        self.require_same_epochs(&entry)?;
        self.require_owner(&entry)?;
        if !self.active_devices.contains_key(&op.device_pubkey) {
            return Err(DagError::InvalidLog(
                "GrantSubPenAdmin target device is not active".to_owned(),
            ));
        }
        if let Some(existing_commit) = self.subpen_commits.get(&op.subpen_id)
            && !existing_commit.ct_eq(&op.dns_scope_commit)
        {
            return Err(DagError::InvalidLog(
                "GrantSubPenAdmin cannot alter an established Sub-Pen dns_scope_commit".to_owned(),
            ));
        }
        verify_acme_subpen_delegation(
            &self.pk_owner,
            &self.group_id,
            self.owner_epoch,
            &op.subpen_id,
            &op.device_pubkey,
            &op.dns_scope_commit,
            &op.ns1_delegation_sig,
        )?;
        self.subpen_commits
            .entry(op.subpen_id)
            .or_insert(op.dns_scope_commit);
        self.subpen_members
            .entry(op.subpen_id)
            .or_default()
            .insert(op.device_pubkey);
        self.subpen_admins
            .entry(op.subpen_id)
            .or_default()
            .insert(op.device_pubkey);
        self.subpen_admin_delegations.insert(
            (op.subpen_id, op.device_pubkey),
            SubPenAdminDelegation {
                owner_epoch: self.owner_epoch,
                ns1_delegation_sig: op.ns1_delegation_sig,
            },
        );
        self.commit_append(entry, hash, floor_at_write);
        Ok(())
    }

    pub(super) fn apply_revoke_subpen_admin(
        &mut self,
        entry: SignedLogEntry,
        hash: EntryHash,
        floor_at_write: (SigAlg, WrapAlg),
    ) -> Result<()> {
        let LogOp::RevokeSubPenAdmin(ref op) = entry.body.op else {
            unreachable!();
        };
        self.require_same_epochs(&entry)?;
        // Strictly Owner-only (Sub-Pen Admins cannot kick other Sub-Pen Admins).
        self.require_owner(&entry)?;
        let is_admin = self
            .subpen_admins
            .get(&op.subpen_id)
            .is_some_and(|set| set.contains(&op.device_pubkey));
        if !is_admin {
            return Err(DagError::InvalidLog(
                "RevokeSubPenAdmin target is not a SubPenAdmin of that Sub-Pen".to_owned(),
            ));
        }
        if let Some(set) = self.subpen_admins.get_mut(&op.subpen_id) {
            set.remove(&op.device_pubkey);
        }
        self.subpen_admin_delegations
            .remove(&(op.subpen_id, op.device_pubkey));
        self.commit_append(entry, hash, floor_at_write);
        Ok(())
    }

    pub(super) fn apply_subpen_add_member(
        &mut self,
        entry: SignedLogEntry,
        hash: EntryHash,
        floor_at_write: (SigAlg, WrapAlg),
    ) -> Result<()> {
        let LogOp::SubPenAddMember(ref op) = entry.body.op else {
            unreachable!();
        };
        self.require_same_epochs(&entry)?;
        if !self.subpen_commits.contains_key(&op.subpen_id) {
            return Err(DagError::InvalidLog(
                "SubPenAddMember references unknown Sub-Pen".to_owned(),
            ));
        }
        if !self.active_devices.contains_key(&op.device_pubkey) {
            return Err(DagError::InvalidLog(
                "SubPenAddMember target device is not an active pen device".to_owned(),
            ));
        }
        if entry.body.author != self.pk_owner
            && !self.is_subpen_admin_active(&entry.body.author, &op.subpen_id)
        {
            return Err(DagError::Unauthorized(
                "SubPenAddMember requires pk_owner or active SubPenAdmin".to_owned(),
            ));
        }
        self.subpen_members
            .entry(op.subpen_id)
            .or_default()
            .insert(op.device_pubkey);
        self.commit_append(entry, hash, floor_at_write);
        Ok(())
    }

    pub(super) fn apply_subpen_remove_member(
        &mut self,
        entry: SignedLogEntry,
        hash: EntryHash,
        floor_at_write: (SigAlg, WrapAlg),
    ) -> Result<()> {
        let LogOp::SubPenRemoveMember(ref op) = entry.body.op else {
            unreachable!();
        };
        self.require_same_epochs(&entry)?;
        if !self.subpen_commits.contains_key(&op.subpen_id) {
            return Err(DagError::InvalidLog(
                "SubPenRemoveMember references unknown Sub-Pen".to_owned(),
            ));
        }
        let is_member = self
            .subpen_members
            .get(&op.subpen_id)
            .is_some_and(|set| set.contains(&op.device_pubkey));
        if !is_member {
            return Err(DagError::InvalidLog(
                "SubPenRemoveMember target is not a member of that Sub-Pen".to_owned(),
            ));
        }
        // Quint Edge Case #2: block removing ANY active SubPenAdmin via SubPenRemoveMember!
        let target_is_admin = self
            .subpen_admins
            .get(&op.subpen_id)
            .is_some_and(|set| set.contains(&op.device_pubkey));
        if target_is_admin {
            return Err(DagError::Unauthorized(
                "SubPenRemoveMember cannot remove an active SubPenAdmin (Owner must RevokeSubPenAdmin first)"
                    .to_owned(),
            ));
        }
        if entry.body.author != self.pk_owner
            && !self.is_subpen_admin_active(&entry.body.author, &op.subpen_id)
        {
            return Err(DagError::Unauthorized(
                "SubPenRemoveMember requires pk_owner or active SubPenAdmin".to_owned(),
            ));
        }
        if let Some(set) = self.subpen_members.get_mut(&op.subpen_id) {
            set.remove(&op.device_pubkey);
        }
        self.commit_append(entry, hash, floor_at_write);
        Ok(())
    }

    pub(super) fn apply_issue_cert_grant(
        &mut self,
        entry: SignedLogEntry,
        hash: EntryHash,
        floor_at_write: (SigAlg, WrapAlg),
    ) -> Result<()> {
        let LogOp::IssueCertGrant(ref op) = entry.body.op else {
            unreachable!();
        };
        self.require_same_epochs(&entry)?;
        if self.ever_grants.contains(&op.grant_id) {
            return Err(DagError::InvalidLog(
                "CertGrant grant_id has already been used and cannot be reused".to_owned(),
            ));
        }
        if op.expires_at_unix <= 0 {
            return Err(DagError::InvalidLog(
                "IssueCertGrant expires_at_unix must be > 0".to_owned(),
            ));
        }
        if !self.is_host_active(&op.host_pubkey) {
            return Err(DagError::InvalidLog(
                "IssueCertGrant target host_pubkey is not an active compliant host".to_owned(),
            ));
        }
        match &op.scope {
            CertGrantScope::RootPen => {
                self.require_owner(&entry)?;
                verify_acme_root_grant(
                    &entry.body.author,
                    &self.group_id,
                    self.owner_epoch,
                    &op.grant_id,
                    &op.host_pubkey,
                    op.expires_at_unix,
                    &op.ns1_grant_sig,
                )?;
            }
            CertGrantScope::SubPen {
                subpen_id,
                dns_scope_commit,
            } => {
                let Some(expected_commit) = self.subpen_commits.get(subpen_id) else {
                    return Err(DagError::InvalidLog(
                        "IssueCertGrant references unknown Sub-Pen".to_owned(),
                    ));
                };
                if !expected_commit.ct_eq(dns_scope_commit) {
                    return Err(DagError::Unauthorized(
                        "IssueCertGrant dns_scope_commit does not match Sub-Pen commitment"
                            .to_owned(),
                    ));
                }
                // Note: Do NOT reject when `op.host_pubkey` is not yet in `subpen_members`
                // so `v0.2.1` logs (which could issue Sub-Pen grants prior to or without
                // `SubPenAddMember`) replay cleanly. Operational validity (`is_grant_valid`,
                // `effective_active_grants`, `verify_acme_grant_at`, `acme_grant_proof_bundle`)
                // enforces current Sub-Pen membership fail-closed.
                if entry.body.author != self.pk_owner
                    && !self.is_subpen_admin_active(&entry.body.author, subpen_id)
                {
                    return Err(DagError::Unauthorized(
                        "Sub-Pen IssueCertGrant requires pk_owner or active SubPenAdmin".to_owned(),
                    ));
                }
                verify_acme_subpen_grant(
                    &entry.body.author,
                    &self.group_id,
                    self.owner_epoch,
                    &op.grant_id,
                    &op.host_pubkey,
                    dns_scope_commit,
                    op.expires_at_unix,
                    &op.ns1_grant_sig,
                )?;
            }
        }
        let grant = CertGrant {
            grant_id: op.grant_id,
            host_pubkey: op.host_pubkey,
            scope: op.scope.clone(),
            issuer_pubkey: entry.body.author,
            owner_epoch: self.owner_epoch,
            ns1_grant_sig: op.ns1_grant_sig,
            expires_at_unix: op.expires_at_unix,
        };
        self.grants.insert(op.grant_id, grant);
        self.ever_grants.insert(op.grant_id);
        self.commit_append(entry, hash, floor_at_write);
        Ok(())
    }

    pub(super) fn apply_revoke_grant(
        &mut self,
        entry: SignedLogEntry,
        hash: EntryHash,
        floor_at_write: (SigAlg, WrapAlg),
    ) -> Result<()> {
        let LogOp::RevokeGrant(ref op) = entry.body.op else {
            unreachable!();
        };
        self.require_same_epochs(&entry)?;
        let Some(grant) = self.grants.get(&op.grant_id).cloned() else {
            return Err(DagError::InvalidLog(
                "RevokeGrant references unknown or already-revoked grant_id".to_owned(),
            ));
        };
        let authorized = if entry.body.author == self.pk_owner {
            true
        } else {
            match &grant.scope {
                CertGrantScope::RootPen => false,
                CertGrantScope::SubPen { subpen_id, .. } => {
                    self.is_subpen_admin_active(&entry.body.author, subpen_id)
                }
            }
        };
        if !authorized {
            return Err(DagError::Unauthorized(
                "RevokeGrant actor is not authorized for this grant scope".to_owned(),
            ));
        }
        self.grants.remove(&op.grant_id);
        self.revoked_grants.insert(op.grant_id);
        self.commit_append(entry, hash, floor_at_write);
        Ok(())
    }
}
