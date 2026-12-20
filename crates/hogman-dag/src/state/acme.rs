use super::{AcmeGrantCheck, AuthorityState};
use crate::acme_proof::{
    AcmeGrantProofBundle, FreshnessAttestation, PenSlugBinding, PenSlugBindingStatus,
    verify_freshness_attestation_pinned, verify_freshness_attestation_with_expiry,
    verify_pen_slug_binding, verify_pen_slug_binding_status,
};
use crate::crypto::{
    Ed25519PublicKey, EntryHash, Gmk, GrantId, HostSharesPayload, SignedHostShares,
    verify_and_decrypt_host_shares,
};
use crate::log::{CertGrant, CertGrantScope};
use crate::names::{ShareLabel, compute_dns_scope_commit};
use crate::{DagError, Result};

impl AuthorityState {
    /// Internal non-time-checked ACME grant verification helper.
    /// Public callers MUST use [`Self::verify_acme_grant_at`] with explicit `now_unix`.
    fn verify_acme_grant_inner(&self, req: &AcmeGrantCheck<'_>) -> Result<&CertGrant> {
        if self.frozen {
            return Err(DagError::Equivocation {
                owner_epoch: self.owner_epoch,
                seq: self.equiv_seq.unwrap_or(self.head_seq),
            });
        }
        if self.pending_delete {
            return Err(DagError::PenPendingDelete {
                delete_seq: self.pending_delete_seq.unwrap_or(self.head_seq),
            });
        }
        if req.group_id != self.group_id {
            return Err(DagError::Unauthorized(
                "ACME request group_id mismatch".to_owned(),
            ));
        }

        // Strict V2 URL grammar validation + bound pen_slug check.
        let parsed = ShareLabel::parse(req.share_label)?;
        if parsed.pen() != req.bound_pen_slug {
            return Err(DagError::Unauthorized(format!(
                "cross-pen ACME hijack rejected: label pen {:?} != bound pen {:?}",
                parsed.pen(),
                req.bound_pen_slug
            )));
        }

        if self.revoked_grants.contains(&req.grant_id) {
            return Err(DagError::Unauthorized(
                "ACME CertGrant has been revoked".to_owned(),
            ));
        }
        let Some(grant) = self.grants.get(&req.grant_id) else {
            return Err(DagError::Unauthorized(
                "ACME CertGrant is not active".to_owned(),
            ));
        };
        if !self.is_grant_valid(grant) {
            return Err(DagError::Unauthorized(
                "ACME CertGrant is not valid (revoked, superseded epoch, inactive/non-host, or removed from Sub-Pen)"
                    .to_owned(),
            ));
        }
        if grant.expires_at_unix <= 0 {
            return Err(DagError::Unauthorized(
                "ACME CertGrant expires_at_unix must be > 0".to_owned(),
            ));
        }
        if grant.host_pubkey != req.host_pubkey {
            return Err(DagError::Unauthorized(
                "ACME CertGrant host_pubkey mismatch".to_owned(),
            ));
        }

        let issuer_is_active_owner =
            grant.issuer_pubkey == self.pk_owner && self.owner_key_alg >= self.min_sig_alg;

        match (parsed.subpen(), &grant.scope) {
            (None, CertGrantScope::RootPen) => {
                if !issuer_is_active_owner {
                    return Err(DagError::Unauthorized(
                        "RootPen ACME CertGrant issuer_pubkey is not the active compliant pk_owner"
                            .to_owned(),
                    ));
                }
                Ok(grant)
            }
            (
                Some(subpen_slug),
                CertGrantScope::SubPen {
                    subpen_id,
                    dns_scope_commit,
                },
            ) => {
                let salt = req.scope_salt.ok_or_else(|| {
                    DagError::Unauthorized(
                        "Sub-Pen ACME request requires scope_salt matching dns_scope_commit"
                            .to_owned(),
                    )
                })?;
                let computed = compute_dns_scope_commit(&self.group_id, subpen_slug, &salt)?;
                if !computed.ct_eq(dns_scope_commit) {
                    return Err(DagError::Unauthorized(
                        "Sub-Pen dns_scope_commit mismatch".to_owned(),
                    ));
                }
                let Some(active_commit) = self.subpen_commits.get(subpen_id) else {
                    return Err(DagError::Unauthorized(
                        "Sub-Pen commitment no longer active".to_owned(),
                    ));
                };
                if !active_commit.ct_eq(dns_scope_commit) {
                    return Err(DagError::Unauthorized(
                        "Sub-Pen grant commitment does not match active Layer-0 Sub-Pen commitment"
                            .to_owned(),
                    ));
                }
                if !issuer_is_active_owner {
                    if !self.is_subpen_admin_active(&grant.issuer_pubkey, subpen_id) {
                        return Err(DagError::Unauthorized(
                            "Sub-Pen ACME CertGrant issuer_pubkey is no longer active pk_owner or active SubPenAdmin"
                                .to_owned(),
                        ));
                    }
                    let Some(del) = self
                        .subpen_admin_delegations
                        .get(&(*subpen_id, grant.issuer_pubkey))
                    else {
                        return Err(DagError::Unauthorized(
                            "Sub-Pen ACME CertGrant issuer is missing ns1 delegation attestation"
                                .to_owned(),
                        ));
                    };
                    if del.owner_epoch != self.owner_epoch {
                        return Err(DagError::Unauthorized(
                            "Sub-Pen Admin delegation was issued in a superseded owner_epoch"
                                .to_owned(),
                        ));
                    }
                }
                Ok(grant)
            }
            (None, CertGrantScope::SubPen { .. }) => Err(DagError::Unauthorized(
                "Sub-Pen CertGrant cannot authorize root-pen share".to_owned(),
            )),
            (Some(_), CertGrantScope::RootPen) => Err(DagError::Unauthorized(
                "RootPen CertGrant cannot authorize Sub-Pen share without Sub-Pen scope".to_owned(),
            )),
        }
    }

    /// Live ACME grant verification with explicit wall-clock expiry enforcement
    /// (`grant.expires_at_unix > now_unix`) (`#4324 #4`, `#4330 L`).
    pub fn verify_acme_grant_at(
        &self,
        req: &AcmeGrantCheck<'_>,
        now_unix: i64,
    ) -> Result<&CertGrant> {
        let grant = self.verify_acme_grant_inner(req)?;
        if grant.expires_at_unix <= now_unix {
            return Err(DagError::Unauthorized(format!(
                "ACME CertGrant expired at {} (now {})",
                grant.expires_at_unix, now_unix
            )));
        }
        Ok(grant)
    }

    /// Builds the Genesis-anchored zero-CBOR cryptographic `ns1` proof bundle for an active
    /// `CertGrant` (`#4322 #3`, `#4324 #4`) so `hogman-registry` can return verifiable Ed25519
    /// attestations + ordered key-rotation history to Go `challenge-dns` without any CBOR parsing.
    pub fn acme_grant_proof_bundle(&self, grant_id: &GrantId) -> Result<AcmeGrantProofBundle> {
        if self.frozen {
            return Err(DagError::Equivocation {
                owner_epoch: self.owner_epoch,
                seq: self.equiv_seq.unwrap_or(self.head_seq),
            });
        }
        if self.pending_delete {
            return Err(DagError::PenPendingDelete {
                delete_seq: self.pending_delete_seq.unwrap_or(self.head_seq),
            });
        }
        if self.revoked_grants.contains(grant_id) {
            return Err(DagError::Unauthorized(
                "ACME CertGrant has been revoked".to_owned(),
            ));
        }
        let Some(grant) = self.grants.get(grant_id) else {
            return Err(DagError::Unauthorized(
                "ACME CertGrant is not active".to_owned(),
            ));
        };
        if !self.is_grant_valid(grant) {
            return Err(DagError::Unauthorized(
                "ACME CertGrant is not valid (revoked, superseded epoch, inactive/non-host, or removed from Sub-Pen)"
                    .to_owned(),
            ));
        }
        if grant.expires_at_unix <= 0 {
            return Err(DagError::Unauthorized(
                "ACME CertGrant expires_at_unix must be > 0".to_owned(),
            ));
        }
        let issuer_is_active_owner =
            grant.issuer_pubkey == self.pk_owner && self.owner_key_alg >= self.min_sig_alg;

        let (subpen_id, delegation_sig) = match &grant.scope {
            CertGrantScope::RootPen => {
                if !issuer_is_active_owner {
                    return Err(DagError::Unauthorized(
                        "RootPen ACME CertGrant issuer_pubkey is not the active compliant pk_owner"
                            .to_owned(),
                    ));
                }
                (None, None)
            }
            CertGrantScope::SubPen {
                subpen_id,
                dns_scope_commit,
            } => {
                let Some(active_commit) = self.subpen_commits.get(subpen_id) else {
                    return Err(DagError::Unauthorized(
                        "Sub-Pen commitment no longer active".to_owned(),
                    ));
                };
                if !active_commit.ct_eq(dns_scope_commit) {
                    return Err(DagError::Unauthorized(
                        "Sub-Pen grant commitment does not match active Layer-0 Sub-Pen commitment"
                            .to_owned(),
                    ));
                }
                if issuer_is_active_owner {
                    (Some(*subpen_id), None)
                } else {
                    if !self.is_subpen_admin_active(&grant.issuer_pubkey, subpen_id) {
                        return Err(DagError::Unauthorized(
                            "Sub-Pen ACME CertGrant issuer_pubkey is no longer active pk_owner or active SubPenAdmin"
                                .to_owned(),
                        ));
                    }
                    let Some(del) = self
                        .subpen_admin_delegations
                        .get(&(*subpen_id, grant.issuer_pubkey))
                    else {
                        return Err(DagError::Unauthorized(
                            "missing ns1 delegation signature for active SubPenAdmin".to_owned(),
                        ));
                    };
                    if del.owner_epoch != self.owner_epoch {
                        return Err(DagError::Unauthorized(
                            "SubPenAdmin delegation was signed in a superseded owner_epoch"
                                .to_owned(),
                        ));
                    }
                    (Some(*subpen_id), Some(del.ns1_delegation_sig))
                }
            }
        };

        let expected_rotations = (self.owner_epoch.saturating_sub(1))
            .saturating_add(self.recovery_epoch.saturating_sub(1));
        if self.key_rotations.len() as u64 != expected_rotations {
            return Err(DagError::InvalidLog(
                "key_rotations chain length does not match active owner/recovery epochs".to_owned(),
            ));
        }

        Ok(AcmeGrantProofBundle {
            owner_epoch: self.owner_epoch,
            recovery_epoch: self.recovery_epoch,
            genesis_pk_owner: self.genesis_pk_owner,
            genesis_pk_recovery: self.genesis_pk_recovery,
            pk_owner: self.pk_owner,
            pk_recovery: self.pk_recovery,
            issuer_pubkey: grant.issuer_pubkey,
            expires_at_unix: grant.expires_at_unix,
            grant_sig: grant.ns1_grant_sig,
            subpen_id,
            delegation_sig,
            key_rotations: self.key_rotations.clone(),
            freshness_attestation: self.latest_freshness_attestation.clone(),
        })
    }

    /// Strictly verifies a recovery-signed [`FreshnessAttestation`] against this pen's
    /// Genesis-anchored authority state at `now_unix` (`M1`, enforcing `now_unix < expires_at_unix`).
    ///
    /// Rejects expired/future-skew/oversized-TTL attestations, forged signatures, wrong
    /// `group_id`, ANY epoch mismatch (`owner_epoch` or `recovery_epoch` replay/truncation),
    /// and same-epoch rollbacks or head/entry hash divergences!
    pub fn verify_freshness_attestation(
        &self,
        att: &FreshnessAttestation,
        now_unix: i64,
    ) -> Result<()> {
        self.verify_freshness_attestation_inner(att, now_unix, true, 1, 1)
    }

    /// Strictly verifies a recovery-signed [`FreshnessAttestation`] against this pen's
    /// Genesis-anchored authority state for an already-pinned verifier (`hostd`, `hogman-cli`,
    /// `hogman-mobile`, pinned `ns1`), enforcing strict `(owner_epoch, recovery_epoch)` equality,
    /// persisted monotonic high-water marks `(min_att_owner_epoch, min_att_recovery_epoch)`, and
    /// chain continuity without rejecting Day-91+ steady-state attestations.
    pub fn verify_freshness_attestation_pinned(
        &self,
        att: &FreshnessAttestation,
        now_unix: i64,
        min_att_owner_epoch: u64,
        min_att_recovery_epoch: u64,
    ) -> Result<()> {
        self.verify_freshness_attestation_inner(
            att,
            now_unix,
            false,
            min_att_owner_epoch,
            min_att_recovery_epoch,
        )
    }

    /// Strictly verifies this state's own embedded [`Self::latest_freshness_attestation`]
    /// against the Genesis-anchored rotation chain and persisted monotonic high-water marks
    /// `(min_att_owner_epoch, min_att_recovery_epoch)`.
    pub fn verify_latest_freshness_attestation_pinned(
        &self,
        now_unix: i64,
        min_att_owner_epoch: u64,
        min_att_recovery_epoch: u64,
    ) -> Result<()> {
        self.verify_freshness_attestation_pinned(
            &self.latest_freshness_attestation,
            now_unix,
            min_att_owner_epoch,
            min_att_recovery_epoch,
        )
    }

    fn verify_freshness_attestation_inner(
        &self,
        att: &FreshnessAttestation,
        now_unix: i64,
        enforce_expiry: bool,
        min_att_owner_epoch: u64,
        min_att_recovery_epoch: u64,
    ) -> Result<()> {
        if att.group_id != self.group_id {
            return Err(DagError::Unauthorized(format!(
                "freshness attestation group_id {} does not match authority state group_id {}",
                att.group_id.to_hex(),
                self.group_id.to_hex()
            )));
        }
        if enforce_expiry {
            verify_freshness_attestation_with_expiry(
                &self.genesis_pk_owner,
                &self.genesis_pk_recovery,
                &self.key_rotations,
                att,
                now_unix,
                true,
            )?;
        } else {
            verify_freshness_attestation_pinned(
                &self.genesis_pk_owner,
                &self.genesis_pk_recovery,
                &self.key_rotations,
                att,
                now_unix,
                min_att_owner_epoch,
                min_att_recovery_epoch,
            )?;
        }

        // Strict epoch equality was enforced above; now verify chain anchoring of
        // `(att.head_seq, att.head_hash)` against this AuthorityState.
        if att.head_seq == 0 {
            // Genesis-embedded attestation (validated owner_epoch=1, recovery_epoch=1, head_hash=0).
            return Ok(());
        }
        if self.head_seq < att.head_seq {
            return Err(DagError::RollbackRejected(format!(
                "authority state head_seq {} is behind recovery-attested head_seq {} at owner_epoch {}",
                self.head_seq, att.head_seq, self.owner_epoch
            )));
        }
        let att_hash = EntryHash(att.head_hash);
        if self.head_seq == att.head_seq {
            if self.head_hash() != att_hash {
                return Err(DagError::RollbackRejected(
                    "authority state head_hash diverges from recovery-signed freshness attestation"
                        .to_owned(),
                ));
            }
        } else if let Some(observed) = self.entry_hash(att.head_seq) {
            if observed != att_hash {
                return Err(DagError::RollbackRejected(format!(
                    "authority state entry_hash at seq {} diverges from recovery-signed freshness attestation",
                    att.head_seq
                )));
            }
        } else if let Some(next_entry) = self.entry(att.head_seq.saturating_add(1)) {
            // `att.head_seq` was compacted away, but its immediate successor (`att.head_seq + 1`,
            // e.g., a never-compacted spine op like `RotateOwner`/`RotateRecoveryKey` OR the
            // active `EmitCheckpoint`) is present and directly commits `prev_hash`!
            if next_entry.body.prev_hash != att_hash {
                return Err(DagError::RollbackRejected(format!(
                    "entry at seq {} prev_hash diverges from recovery-signed freshness attestation at seq {}",
                    next_entry.body.seq, att.head_seq
                )));
            }
            if let Some(cp) = self.checkpoint()
                && cp.blob.seq == next_entry.body.seq
                && cp.blob.prev_checkpoint_seq == Some(att.head_seq)
                && cp.blob.prev_checkpoint_hash != Some(att_hash)
            {
                return Err(DagError::RollbackRejected(
                    "checkpoint prev_checkpoint_hash diverges from recovery-signed freshness attestation"
                        .to_owned(),
                ));
            }
        } else {
            let Some(cp) = self.checkpoint() else {
                return Err(DagError::RollbackRejected(format!(
                    "authority state is missing recovery-attested seq {} at owner_epoch {} without a covering checkpoint",
                    att.head_seq, self.owner_epoch
                )));
            };
            if cp.blob.prev_checkpoint_seq == Some(att.head_seq) {
                if cp.blob.prev_checkpoint_hash != Some(att_hash) {
                    return Err(DagError::RollbackRejected(
                        "checkpoint prev_checkpoint_hash diverges from recovery-signed freshness attestation"
                            .to_owned(),
                    ));
                }
            } else {
                return Err(DagError::RollbackRejected(format!(
                    "authority state compacted past recovery-attested seq {} behind unlinked checkpoint seq {} at owner_epoch {}",
                    att.head_seq, cp.blob.seq, self.owner_epoch
                )));
            }
        }
        Ok(())
    }

    /// Strictly verifies an owner-signed [`PenSlugBinding`] against this pen's Genesis-anchored
    /// active `pk_owner` and `owner_epoch` (`R3-ops-2`).
    pub fn verify_pen_slug_binding(&self, binding: &PenSlugBinding) -> Result<()> {
        verify_pen_slug_binding(
            &self.genesis_pk_owner,
            &self.genesis_pk_recovery,
            &self.key_rotations,
            binding,
        )
    }

    /// Verifies an owner-signed [`PenSlugBinding`] against this pen's Genesis-anchored key
    /// rotation chain, distinguishing an active current-epoch binding from a legitimately
    /// signed stale prior-epoch binding while failing closed on any forgery, wrong `group_id`,
    /// invalid slug, or future `owner_epoch`.
    pub fn verify_pen_slug_binding_status(
        &self,
        binding: &PenSlugBinding,
    ) -> Result<PenSlugBindingStatus> {
        verify_pen_slug_binding_status(
            &self.genesis_pk_owner,
            &self.genesis_pk_recovery,
            &self.key_rotations,
            binding,
        )
    }

    /// Verifies that this pen's Layer-0 authority state matches the pinned
    /// `(expected_genesis_hash, expected_pk_owner)` from an out-of-band invite or
    /// persisted client pin (`#4322 #1`), rejecting fake-pen Genesis swaps.
    pub fn verify_genesis_pin(
        &self,
        expected_genesis_hash: &EntryHash,
        expected_pk_owner: &Ed25519PublicKey,
    ) -> Result<()> {
        if *expected_genesis_hash == EntryHash::ZERO {
            return Err(DagError::Unauthorized(
                "expected genesis_hash pin must be non-zero".to_owned(),
            ));
        }
        expected_pk_owner.validate()?;
        if self.genesis_hash() != *expected_genesis_hash {
            return Err(DagError::Unauthorized(
                "Genesis entry hash mismatch against pinned genesis_hash (possible fake-pen swap)"
                    .to_owned(),
            ));
        }
        if self.genesis_pk_owner != *expected_pk_owner && self.pk_owner != *expected_pk_owner {
            return Err(DagError::Unauthorized(
                "owner public key mismatch against pinned pk_owner (possible fake-pen swap)"
                    .to_owned(),
            ));
        }
        Ok(())
    }

    /// Strictly verifies that this pen's Layer-0 authority state matches the pinned
    /// `(expected_genesis_hash, expected_genesis_pk_owner)` AND has reached at least the
    /// client's monotonic high-water mark `min_owner_epoch` (`#4324 #3`), rejecting both
    /// fake-pen Genesis swaps and retired-owner epoch downgrades fail-closed.
    pub fn verify_genesis_and_epoch_pin(
        &self,
        expected_genesis_hash: &EntryHash,
        expected_genesis_pk_owner: &Ed25519PublicKey,
        min_owner_epoch: u64,
    ) -> Result<()> {
        if *expected_genesis_hash == EntryHash::ZERO {
            return Err(DagError::Unauthorized(
                "expected genesis_hash pin must be non-zero".to_owned(),
            ));
        }
        expected_genesis_pk_owner.validate()?;
        if self.genesis_hash() != *expected_genesis_hash {
            return Err(DagError::Unauthorized(
                "Genesis entry hash mismatch against pinned genesis_hash (possible fake-pen swap)"
                    .to_owned(),
            ));
        }
        if self.genesis_pk_owner != *expected_genesis_pk_owner {
            return Err(DagError::Unauthorized(
                "Genesis pk_owner mismatch against pinned genesis_pk_owner (possible fake-pen swap)"
                    .to_owned(),
            ));
        }
        if self.owner_epoch < min_owner_epoch {
            return Err(DagError::RollbackRejected(format!(
                "owner_epoch {} is below pinned min_owner_epoch {} (possible retired-owner fork or epoch downgrade)",
                self.owner_epoch, min_owner_epoch
            )));
        }
        Ok(())
    }

    /// Verifies that `signed.host_pubkey` is currently an active, non-revoked, compliant host
    /// (`is_host == true`) in this non-frozen Layer-0 authority state, then strictly verifies
    /// the Ed25519 envelope signature and decrypts [`HostSharesPayload`] under `gmk`.
    ///
    /// Rejects `SignedHostShares` from disabled (`SetDeviceHost(false)`), non-host, or revoked
    /// devices fail-closed (`#4665` invariant (d)).
    pub fn verify_host_shares(
        &self,
        gmk: &Gmk,
        signed: &SignedHostShares,
    ) -> Result<HostSharesPayload> {
        if self.frozen {
            return Err(DagError::Equivocation {
                owner_epoch: self.owner_epoch,
                seq: self.equiv_seq.unwrap_or(self.head_seq),
            });
        }
        if self.pending_delete {
            return Err(DagError::PenPendingDelete {
                delete_seq: self.pending_delete_seq.unwrap_or(self.head_seq),
            });
        }
        if !self.is_host_active(&signed.host_pubkey) {
            return Err(DagError::Unauthorized(
                "SignedHostShares rejected: host_pubkey is not an active compliant host".to_owned(),
            ));
        }
        verify_and_decrypt_host_shares(gmk, &self.group_id, &signed.host_pubkey, signed)
    }
}
