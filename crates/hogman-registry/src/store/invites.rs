//! Two-step 1-key invite registration, read-only encrypted bundle serving,
//! single-use Step-2 submission enforcement, owner polling, and approval consumption.

use hogman_dag::{
    CanonicalCbor, Ed25519PublicKey, EncryptedInviteBundle, FetchToken, FetchTokenHash, GroupId,
    INVITE_BUNDLE_MAX_BYTES, InviteId, InviteSubmission, MAX_INVITE_TTL_SECS as DAG_MAX_INVITE_TTL,
    SubmitToken, SubmitTokenHash, hash_fetch_token, verify_submit_token,
};
use rusqlite::{OptionalExtension, TransactionBehavior, params};

use super::RegistryStore;
use super::types::{MAX_INVITE_TTL_SECS, PendingInviteView};
use crate::{RegistryError, Result};

impl RegistryStore {
    /// Step 1 of 2-step invites: Owner registers `(invite_id, submit_token_hash, ttl_secs)`
    /// and optionally attaches `(fetch_token_hash, enc_bundle_cbor)` for 1-key `hoginv_` joins.
    ///
    /// - Registry never receives `invite_secret`, `bind_key`, or `invite_meta_key`.
    /// - Enforces strict TTL bounds (`1..=7d`), `<= 4096` byte canonical `EncryptedInviteBundle`
    ///   envelope validation, and fail-closed cross-pen `invite_id` uniqueness (`409 Conflict`).
    #[allow(clippy::too_many_arguments)]
    pub fn register_invite(
        &self,
        group_id: GroupId,
        invite_id: InviteId,
        submit_token_hash: SubmitTokenHash,
        ttl_secs: u64,
        fetch_token_hash: Option<FetchTokenHash>,
        enc_bundle_cbor: Option<&[u8]>,
        now_unix: i64,
    ) -> Result<i64> {
        let pen_arc = self
            .pens
            .get(&group_id)
            .map(|r| r.value().clone())
            .ok_or(RegistryError::PenNotFound)?;
        {
            let pen = pen_arc.read().expect("pen rwlock poisoned");
            if pen.state.is_frozen() {
                return Err(RegistryError::PenFrozen {
                    equiv_seq: pen.state.equiv_seq(),
                });
            }
        }
        if ttl_secs == 0 || ttl_secs > MAX_INVITE_TTL_SECS {
            return Err(RegistryError::BadRequest(format!(
                "invite ttl_secs must be in 1..={MAX_INVITE_TTL_SECS}"
            )));
        }
        let expires_at = now_unix
            .checked_add(ttl_secs as i64)
            .ok_or_else(|| RegistryError::BadRequest("invite expires_at overflow".to_owned()))?;
        if now_unix >= expires_at || expires_at > now_unix.saturating_add(DAG_MAX_INVITE_TTL) {
            return Err(RegistryError::BadRequest(format!(
                "invite expires_at must satisfy now < expires_at <= now + {DAG_MAX_INVITE_TTL}"
            )));
        }

        let validated_bundle: Option<(FetchTokenHash, &[u8])> =
            match (fetch_token_hash, enc_bundle_cbor) {
                (None, None) => None,
                (Some(_), None) | (None, Some(_)) => {
                    return Err(RegistryError::BadRequest(
                        "fetch_token_hash and enc_bundle_cbor must be provided together".to_owned(),
                    ));
                }
                (Some(fth), Some(raw_bundle)) => {
                    if raw_bundle.len() > INVITE_BUNDLE_MAX_BYTES {
                        return Err(RegistryError::BadRequest(format!(
                            "enc_bundle_cbor exceeds maximum size of {INVITE_BUNDLE_MAX_BYTES} bytes"
                        )));
                    }
                    // Validate canonical CBOR AEAD envelope without seeing any plaintext.
                    let _ = EncryptedInviteBundle::from_canonical_cbor(raw_bundle)?;
                    Some((fth, raw_bundle))
                }
            };

        let mut conn = self.db.lock().expect("sqlite lock poisoned");
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        // Fail closed on colliding invite_id across ALL pens (#4369).
        let existing: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM pending_invites WHERE invite_id = ?1",
                params![invite_id.as_bytes().as_slice()],
                |r| r.get(0),
            )
            .optional()?;
        if existing.is_some() {
            return Err(RegistryError::Conflict(
                "invite_id already exists".to_owned(),
            ));
        }

        let fth_slice = validated_bundle.as_ref().map(|(h, _)| h.as_bytes().as_slice());
        let bundle_slice = validated_bundle.map(|(_, b)| b);
        tx.execute(
            "INSERT INTO pending_invites (
                group_id, invite_id, submit_token_hash, fetch_token_hash, enc_bundle_cbor,
                step2_submission_cbor, submitted_device_pubkey, consumed_at, expires_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, NULL, NULL, NULL, ?6)",
            params![
                group_id.as_bytes().as_slice(),
                invite_id.as_bytes().as_slice(),
                submit_token_hash.as_bytes().as_slice(),
                fth_slice,
                bundle_slice,
                expires_at,
            ],
        )?;
        tx.commit()?;
        Ok(expires_at)
    }

    /// Read-only lookup of an encrypted invite bundle (`POST /v2/invites/{invite_id}/bundle`).
    ///
    /// - NEVER consumes or mutates the invite.
    /// - Verifies `hash_fetch_token(fetch_token)` in constant time against stored `fetch_token_hash`.
    /// - Uniformly returns `Ok(None)` for unknown, expired, consumed, missing-bundle, frozen-pen,
    ///   or wrong-token requests so the HTTP layer can emit an identical `404` with zero oracle.
    pub fn fetch_invite_bundle(
        &self,
        invite_id: &InviteId,
        fetch_token: &FetchToken,
        now_unix: i64,
    ) -> Result<Option<Vec<u8>>> {
        type BundleRow = (Vec<u8>, Option<Vec<u8>>, Option<Vec<u8>>, Option<i64>, i64);
        let row: Option<BundleRow> = {
            let conn = self.db.lock().expect("sqlite lock poisoned");
            conn.query_row(
                "SELECT group_id, fetch_token_hash, enc_bundle_cbor, consumed_at, expires_at
                 FROM pending_invites
                 WHERE invite_id = ?1",
                params![invite_id.as_bytes().as_slice()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()?
        };

        let Some((group_id_vec, stored_fth_opt, bundle_opt, consumed_at, expires_at)) = row else {
            return Ok(None);
        };
        if consumed_at.is_some() || now_unix >= expires_at {
            return Ok(None);
        }
        let Ok(group_id_arr) = <[u8; 32]>::try_from(group_id_vec) else {
            return Ok(None);
        };
        if let Some(pen_ref) = self.pens.get(&GroupId(group_id_arr)) {
            let pen = pen_ref.value().read().expect("pen rwlock poisoned");
            if pen.state.is_frozen() {
                return Ok(None);
            }
        } else {
            return Ok(None);
        }

        let (Some(stored_fth_vec), Some(enc_bundle)) = (stored_fth_opt, bundle_opt) else {
            return Ok(None);
        };
        let Ok(stored_fth_arr) = <[u8; 32]>::try_from(stored_fth_vec) else {
            return Ok(None);
        };
        let stored_hash = FetchTokenHash::from_bytes(stored_fth_arr);
        let computed_hash = hash_fetch_token(fetch_token);
        if !computed_hash.ct_eq(&stored_hash) {
            return Ok(None);
        }

        Ok(Some(enc_bundle))
    }

    /// Step 2 of 2-step invites: Invitee submits canonical CBOR [`InviteSubmission`]
    /// authenticated strictly by `submit_token` (constant-time verified against stored
    /// `submit_token_hash`). Registry remains 100% blind to `bind_key`, `invite_meta_key`,
    /// `handle`, `device_name`, and `requested_server`.
    ///
    /// Enforces strict single-use semantics (`#4369` #3, `#4380`): any second submission
    /// (same or different device key) or submission to a consumed invite ALWAYS returns
    /// [`RegistryError::Conflict`] (`409 Conflict`).
    pub fn submit_invite(
        &self,
        group_id: GroupId,
        invite_id: InviteId,
        submit_token: &SubmitToken,
        submission: &InviteSubmission,
        now_unix: i64,
    ) -> Result<()> {
        let pen_arc = self
            .pens
            .get(&group_id)
            .map(|r| r.value().clone())
            .ok_or(RegistryError::PenNotFound)?;
        if submission.group_id != group_id || submission.invite_id != invite_id {
            return Err(RegistryError::BadRequest(
                "InviteSubmission group_id or invite_id mismatch".to_owned(),
            ));
        }
        // Verify pinned (genesis_hash, pk_owner) against this pen's Genesis state (#4322 #1).
        {
            let pen = pen_arc.read().expect("pen rwlock poisoned");
            if pen.state.is_frozen() {
                return Err(RegistryError::PenFrozen {
                    equiv_seq: pen.state.equiv_seq(),
                });
            }
            pen.state
                .verify_genesis_pin(&submission.genesis_hash, &submission.pk_owner)
                .map_err(|err| {
                    RegistryError::BadRequest(format!(
                        "InviteSubmission genesis pin verification failed: {err}"
                    ))
                })?;
        }
        // Validate invitee key material, canonical enc_meta envelope bounds, invitee PoP,
        // and Layer-0 device PoP (registry stays blind to bind_key and invite_meta_key).
        submission.verify_public_pops()?;
        let submission_cbor = submission.to_canonical_cbor()?;

        let mut conn = self.db.lock().expect("sqlite lock poisoned");
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        type SubmitRow = (Vec<u8>, Option<Vec<u8>>, Option<i64>, i64);
        let row: Option<SubmitRow> = tx
            .query_row(
                "SELECT submit_token_hash, step2_submission_cbor, consumed_at, expires_at
                 FROM pending_invites
                 WHERE group_id = ?1 AND invite_id = ?2",
                params![
                    group_id.as_bytes().as_slice(),
                    invite_id.as_bytes().as_slice(),
                ],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?;

        let Some((stored_hash_vec, existing_submission, consumed_at, expires_at)) = row else {
            return Err(RegistryError::NotFound("invite not found".to_owned()));
        };
        if now_unix >= expires_at {
            return Err(RegistryError::Unauthorized("invite has expired".to_owned()));
        }
        let stored_arr: [u8; 32] = stored_hash_vec
            .try_into()
            .map_err(|_| RegistryError::BadRequest("corrupt submit_token_hash".to_owned()))?;
        let registered_hash = SubmitTokenHash(stored_arr);
        verify_submit_token(submit_token, &registered_hash)
            .map_err(|_| RegistryError::Unauthorized("invalid invite submit_token".to_owned()))?;

        if existing_submission.is_some() || consumed_at.is_some() {
            return Err(RegistryError::Conflict(
                "invite submission already recorded; single-use invite token may have leaked"
                    .to_owned(),
            ));
        }

        let updated = tx.execute(
            "UPDATE pending_invites
             SET step2_submission_cbor = ?1,
                 submitted_device_pubkey = ?2
             WHERE group_id = ?3
               AND invite_id = ?4
               AND step2_submission_cbor IS NULL
               AND consumed_at IS NULL",
            params![
                submission_cbor.as_slice(),
                submission.device_pubkey.as_bytes().as_slice(),
                group_id.as_bytes().as_slice(),
                invite_id.as_bytes().as_slice(),
            ],
        )?;
        if updated != 1 {
            return Err(RegistryError::Conflict(
                "invite submission already recorded; single-use invite token may have leaked"
                    .to_owned(),
            ));
        }
        tx.commit()?;
        Ok(())
    }

    /// Owner fetches a registered invite (and its Step-2 `InviteSubmission` once posted).
    pub fn get_invite(&self, group_id: GroupId, invite_id: InviteId) -> Result<PendingInviteView> {
        if !self.pens.contains_key(&group_id) {
            return Err(RegistryError::PenNotFound);
        }
        let conn = self.db.lock().expect("sqlite lock poisoned");
        let row: Option<(Option<Vec<u8>>, i64)> = conn
            .query_row(
                "SELECT step2_submission_cbor, expires_at
                 FROM pending_invites
                 WHERE group_id = ?1 AND invite_id = ?2",
                params![
                    group_id.as_bytes().as_slice(),
                    invite_id.as_bytes().as_slice(),
                ],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((sub_cbor, expires_at)) = row else {
            return Err(RegistryError::NotFound("invite not found".to_owned()));
        };
        Ok(PendingInviteView {
            invite_id: hex::encode(invite_id.as_bytes()),
            expires_at,
            submitted: sub_cbor.is_some(),
            submission_cbor_hex: sub_cbor.map(hex::encode),
        })
    }

    /// Returns `true` if `pending_invites` currently stores a non-NULL `enc_bundle_cbor`
    /// or `fetch_token_hash` for `invite_id` (useful for verifying bundle deletion on approval).
    pub fn invite_has_stored_bundle(&self, invite_id: &InviteId) -> Result<bool> {
        let conn = self.db.lock().expect("sqlite lock poisoned");
        let present: Option<i64> = conn
            .query_row(
                "SELECT 1
                 FROM pending_invites
                 WHERE invite_id = ?1
                   AND (enc_bundle_cbor IS NOT NULL OR fetch_token_hash IS NOT NULL)",
                params![invite_id.as_bytes().as_slice()],
                |r| r.get(0),
            )
            .optional()?;
        Ok(present.is_some())
    }
}

/// Clears `enc_bundle_cbor` and `fetch_token_hash` and stamps `consumed_at` for any
/// pending invite whose Step-2 submission matches `device_pubkey` upon `AddDevice` / `Relink`
/// commit (`#4369` #4).
pub(super) fn consume_invite_for_device(
    tx: &rusqlite::Transaction<'_>,
    group_id: GroupId,
    device_pubkey: &Ed25519PublicKey,
    now_unix: i64,
) -> Result<usize> {
    let updated = tx.execute(
        "UPDATE pending_invites
         SET enc_bundle_cbor = NULL,
             fetch_token_hash = NULL,
             consumed_at = COALESCE(consumed_at, ?1)
         WHERE group_id = ?2
           AND submitted_device_pubkey = ?3",
        params![
            now_unix,
            group_id.as_bytes().as_slice(),
            device_pubkey.as_bytes().as_slice(),
        ],
    )?;
    Ok(updated)
}
