//! Live ACME grant verification (`ns1` internal API) and V2 billing proof persistence.

use hogman_dag::{
    CertGrantScope, DnsScopeCommit, Ed25519PublicKey, GrantId, GroupId, KeyRotationProof,
};
use rusqlite::{OptionalExtension, TransactionBehavior, params};

use super::schema::bump_relay_acl_seq;
use super::types::{
    BillingApplyOutcome, PeerRelayState, RelayAclDelta, VerifyAcmeGrantRequest,
    VerifyAcmeGrantResponse, VerifyAcmeKeyRotation,
};
use super::RegistryStore;
use crate::billing::{BillingProofKind, SetPlanTierResponse, VerifiedBillingProof};
use crate::{PlanTier, RegistryError, Result, decode_lower_hex_fixed, unix_now_secs};

impl RegistryStore {
    /// Live ACME grant verification (`POST /internal/v2/verify-acme-grant`, `ns1` role ONLY)
    /// using the current wall-clock Unix timestamp.
    /// Zero positive caching — evaluates directly against live persisted [`hogman_dag::AuthorityState`].
    pub fn verify_acme_grant_live(
        &self,
        req: &VerifyAcmeGrantRequest,
    ) -> Result<VerifyAcmeGrantResponse> {
        self.verify_acme_grant_live_at(req, unix_now_secs())
    }

    /// Live ACME grant verification at explicit wall-clock `now_unix` (`#4324 #4`), enforcing
    /// mandatory positive `expires_at_unix > now_unix` fail-closed and returning the complete
    /// Genesis-anchored zero-CBOR cryptographic proof bundle (`genesis_pk_owner`,
    /// `genesis_pk_recovery`, ordered `key_rotations`, `expires_at_unix`, `grant_sig`, etc.).
    pub fn verify_acme_grant_live_at(
        &self,
        req: &VerifyAcmeGrantRequest,
        now_unix: i64,
    ) -> Result<VerifyAcmeGrantResponse> {
        let group_id = GroupId(decode_lower_hex_fixed::<32>(&req.group_id, "group_id")?);
        let host_pubkey =
            Ed25519PublicKey(decode_lower_hex_fixed::<32>(&req.host_pubkey, "host_pubkey")?);
        let signer_pubkey = Ed25519PublicKey(decode_lower_hex_fixed::<32>(
            &req.signer_pubkey,
            "signer_pubkey",
        )?);
        let grant_id = GrantId(decode_lower_hex_fixed::<16>(&req.grant_id, "grant_id")?);

        let expected_commit = match req.scope.as_str() {
            "root" => {
                if req
                    .expected_dns_scope_commit
                    .as_deref()
                    .is_some_and(|s| !s.is_empty())
                {
                    return Err(RegistryError::BadRequest(
                        "root scope must not carry expected_dns_scope_commit".to_owned(),
                    ));
                }
                None
            }
            "subpen" => {
                let raw = req.expected_dns_scope_commit.as_deref().ok_or_else(|| {
                    RegistryError::BadRequest(
                        "subpen scope requires 64-hex expected_dns_scope_commit".to_owned(),
                    )
                })?;
                let bytes = decode_lower_hex_fixed::<32>(raw, "expected_dns_scope_commit")?;
                Some(DnsScopeCommit(bytes))
            }
            other => {
                return Err(RegistryError::BadRequest(format!(
                    "invalid scope {other:?} (want 'root' or 'subpen')"
                )));
            }
        };

        let Some(pen_arc) = self.pens.get(&group_id).map(|r| r.value().clone()) else {
            return Ok(VerifyAcmeGrantResponse::denied(
                PlanTier::Free.as_str().to_owned(),
                "unknown group_id",
            ));
        };

        let pen = pen_arc.read().expect("pen rwlock poisoned");
        let tier = pen.plan_tier.as_str().to_owned();
        let state = &pen.state;

        let deny = |reason: &str| Ok(VerifyAcmeGrantResponse::denied(tier.clone(), reason));

        if state.is_frozen() {
            return deny("pen is frozen due to equivocation");
        }
        if state.revoked_grants().contains(&grant_id) {
            return deny("grant_id has been revoked");
        }
        let Some(grant) = state.active_grants().get(&grant_id) else {
            return deny("grant_id is not active");
        };
        if grant.owner_epoch != state.owner_epoch() {
            return deny("grant_id was issued in a superseded owner_epoch");
        }
        if grant.expires_at_unix <= 0 {
            return deny("grant expires_at_unix must be positive");
        }
        if grant.expires_at_unix <= now_unix {
            return deny("grant_id has expired");
        }
        if !state.is_host_active(&host_pubkey) {
            return deny("host_pubkey is not an active compliant host");
        }
        if grant.host_pubkey != host_pubkey {
            return deny("grant host_pubkey mismatch");
        }
        if signer_pubkey != grant.issuer_pubkey {
            return deny("signer_pubkey does not match CertGrant issuer_pubkey");
        }

        let issuer_is_active_owner = grant.issuer_pubkey == state.pk_owner()
            && state.owner_key_alg() >= state.min_sig_alg();

        match (req.scope.as_str(), &grant.scope) {
            ("root", CertGrantScope::RootPen) => {
                if !issuer_is_active_owner {
                    return deny(
                        "root scope CertGrant issuer_pubkey is not active compliant pk_owner",
                    );
                }
            }
            (
                "subpen",
                CertGrantScope::SubPen {
                    subpen_id,
                    dns_scope_commit,
                },
            ) => {
                let expected = expected_commit.expect("validated above");
                if !expected.ct_eq(dns_scope_commit) {
                    return deny("expected_dns_scope_commit mismatch");
                }
                let Some(active_commit) = state.subpen_commits().get(subpen_id) else {
                    return deny("subpen commitment no longer active");
                };
                if !active_commit.ct_eq(dns_scope_commit) {
                    return deny("subpen grant commitment mismatch");
                }
                if !issuer_is_active_owner
                    && !state.is_subpen_admin_active(&grant.issuer_pubkey, subpen_id)
                {
                    return deny(
                        "subpen scope CertGrant issuer_pubkey is no longer active pk_owner or delegated SubPenAdmin",
                    );
                }
            }
            ("root", CertGrantScope::SubPen { .. }) => {
                return deny("subpen grant cannot authorize root scope");
            }
            ("subpen", CertGrantScope::RootPen) => {
                return deny("root grant cannot authorize subpen scope");
            }
            _ => return deny("invalid scope"),
        }

        let proof = match state.acme_grant_proof_bundle(&grant_id) {
            Ok(bundle) => bundle,
            Err(err) => return deny(&err.to_string()),
        };
        if let Err(err) = proof.verify(
            &group_id,
            &grant_id,
            &host_pubkey,
            expected_commit.as_ref(),
            Some(now_unix),
        ) {
            return deny(&err.to_string());
        }

        let key_rotations = proof
            .key_rotations
            .into_iter()
            .map(|step| match step {
                KeyRotationProof::Owner {
                    owner_epoch,
                    new_pk_owner,
                    recovery_sig,
                } => VerifyAcmeKeyRotation {
                    kind: "owner".to_owned(),
                    owner_epoch,
                    recovery_epoch: None,
                    new_pk_owner: Some(new_pk_owner.to_hex()),
                    recovery_sig: Some(hex::encode(recovery_sig.as_bytes())),
                    new_pk_recovery: None,
                    owner_sig: None,
                    old_recovery_sig: None,
                },
                KeyRotationProof::Recovery {
                    owner_epoch,
                    recovery_epoch,
                    new_pk_recovery,
                    owner_sig,
                    old_recovery_sig,
                } => VerifyAcmeKeyRotation {
                    kind: "recovery".to_owned(),
                    owner_epoch,
                    recovery_epoch: Some(recovery_epoch),
                    new_pk_owner: None,
                    recovery_sig: None,
                    new_pk_recovery: Some(new_pk_recovery.to_hex()),
                    owner_sig: Some(hex::encode(owner_sig.as_bytes())),
                    old_recovery_sig: Some(hex::encode(old_recovery_sig.as_bytes())),
                },
            })
            .collect();

        Ok(VerifyAcmeGrantResponse {
            allowed: true,
            tier,
            reason: None,
            owner_epoch: proof.owner_epoch,
            recovery_epoch: proof.recovery_epoch,
            genesis_pk_owner: Some(proof.genesis_pk_owner.to_hex()),
            genesis_pk_recovery: Some(proof.genesis_pk_recovery.to_hex()),
            pk_owner: Some(proof.pk_owner.to_hex()),
            pk_recovery: Some(proof.pk_recovery.to_hex()),
            issuer_pubkey: Some(proof.issuer_pubkey.to_hex()),
            expires_at_unix: Some(proof.expires_at_unix),
            grant_sig: Some(hex::encode(proof.grant_sig.as_bytes())),
            subpen_id: proof.subpen_id.map(|id| id.to_hex()),
            delegation_sig: proof.delegation_sig.map(|sig| hex::encode(sig.as_bytes())),
            key_rotations,
        })
    }

    /// Applies an already-cryptographically-verified V2 billing proof atomically to SQLite
    /// (`billing_applied_events` idempotency, `billing_replaced_subs` anti-replay, strict
    /// monotonic `billing_seq`, Paid→Free grandfathering + Free relay pin).
    pub fn apply_verified_billing_proof(
        &self,
        proof: &VerifiedBillingProof,
        now_unix: i64,
    ) -> Result<BillingApplyOutcome> {
        let pen_arc = self
            .pens
            .get(&proof.group_id)
            .map(|r| r.value().clone())
            .ok_or(RegistryError::PenNotFound)?;

        let mut pen = pen_arc.write().expect("pen rwlock poisoned");

        let (already_applied, new_tier, new_billing_seq, new_active_sub, relay_seq, downgraded_to_free) = {
            let mut conn = self.db.lock().expect("sqlite lock poisoned");
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

            // 1. Idempotency check (V1 AppliedEvents parity).
            let seen: Option<i64> = tx
                .query_row(
                    "SELECT 1 FROM billing_applied_events
                     WHERE group_id = ?1 AND event_id = ?2",
                    params![proof.group_id.as_bytes().as_slice(), &proof.event_id],
                    |r| r.get(0),
                )
                .optional()?;
            if seen.is_some() {
                return Ok(BillingApplyOutcome {
                    response: SetPlanTierResponse {
                        ok: true,
                        group_id: proof.group_id_hex.clone(),
                        tier: pen.plan_tier.as_str().to_owned(),
                        billing_seq: pen.billing_seq,
                        already_applied: true,
                    },
                    relay_delta: None,
                });
            }

            // 2. ReplacedSubs guard: reject stale cancels or renewals for a replaced subscription.
            let replaced: Option<i64> = tx
                .query_row(
                    "SELECT 1 FROM billing_replaced_subs
                     WHERE group_id = ?1 AND subscription_id = ?2",
                    params![proof.group_id.as_bytes().as_slice(), &proof.subscription_id],
                    |r| r.get(0),
                )
                .optional()?;
            if replaced.is_some() {
                return Err(RegistryError::Conflict(format!(
                    "subscription_id {} has been replaced",
                    proof.subscription_id
                )));
            }

            // 3. Monotonic billing_seq guard.
            if proof.billing_seq <= pen.billing_seq {
                return Err(RegistryError::Conflict(format!(
                    "stale billing_seq {} <= current {}",
                    proof.billing_seq, pen.billing_seq
                )));
            }

            let old_tier = pen.plan_tier;
            let (target_tier, next_active_sub) = match proof.kind {
                BillingProofKind::Payment => {
                    if let Some(ref old_sub) = pen.active_sub_id
                        && old_sub != &proof.subscription_id
                    {
                        tx.execute(
                            "INSERT OR IGNORE INTO billing_replaced_subs (
                                group_id, subscription_id, replaced_at
                             ) VALUES (?1, ?2, ?3)",
                            params![
                                proof.group_id.as_bytes().as_slice(),
                                old_sub,
                                now_unix,
                            ],
                        )?;
                    }
                    (proof.target_tier, Some(proof.subscription_id.clone()))
                }
                BillingProofKind::Cancel => {
                    if pen.active_sub_id.as_deref() != Some(proof.subscription_id.as_str()) {
                        return Err(RegistryError::Conflict(format!(
                            "cancel subscription_id {} does not match active subscription {:?}",
                            proof.subscription_id, pen.active_sub_id
                        )));
                    }
                    tx.execute(
                        "INSERT OR IGNORE INTO billing_replaced_subs (
                            group_id, subscription_id, replaced_at
                         ) VALUES (?1, ?2, ?3)",
                        params![
                            proof.group_id.as_bytes().as_slice(),
                            &proof.subscription_id,
                            now_unix,
                        ],
                    )?;
                    (PlanTier::Free, None)
                }
            };

            tx.execute(
                "UPDATE pens
                 SET plan_tier = ?1, active_sub_id = ?2, billing_seq = ?3
                 WHERE group_id = ?4",
                params![
                    target_tier.as_str(),
                    next_active_sub.as_deref(),
                    proof.billing_seq as i64,
                    proof.group_id.as_bytes().as_slice(),
                ],
            )?;

            tx.execute(
                "INSERT INTO billing_applied_events (group_id, event_id, applied_at)
                 VALUES (?1, ?2, ?3)",
                params![
                    proof.group_id.as_bytes().as_slice(),
                    &proof.event_id,
                    now_unix,
                ],
            )?;

            let downgraded = old_tier.is_paid() && !target_tier.is_paid();
            let seq = bump_relay_acl_seq(&tx)?;
            tx.commit()?;
            (
                false,
                target_tier,
                proof.billing_seq,
                next_active_sub,
                seq,
                downgraded,
            )
        };

        pen.plan_tier = new_tier;
        pen.billing_seq = new_billing_seq;
        pen.active_sub_id = new_active_sub;

        let upserts: Vec<PeerRelayState> = if pen.state.is_frozen() {
            Vec::new()
        } else {
            pen.state
                .active_devices()
                .keys()
                .map(|pk| PeerRelayState {
                    peer_id: *pk.as_bytes(),
                    group_id: proof.group_id,
                    plan_tier: new_tier,
                    pinned_relay_url: pen.pinned_relay_url.clone(),
                    active: true,
                })
                .collect()
        };

        let relay_delta = Some(RelayAclDelta {
            seq: relay_seq,
            group_id: proof.group_id,
            plan_tier: new_tier,
            pinned_relay_url: pen.pinned_relay_url.clone(),
            upserts,
            revocations: Vec::new(),
            revoke_on_non_pinned_relays: downgraded_to_free,
        });

        Ok(BillingApplyOutcome {
            response: SetPlanTierResponse {
                ok: true,
                group_id: proof.group_id_hex.clone(),
                tier: new_tier.as_str().to_owned(),
                billing_seq: new_billing_seq,
                already_applied,
            },
            relay_delta,
        })
    }
}
