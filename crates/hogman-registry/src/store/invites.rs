//! Two-step `submit_token` invite registration, submission, and owner polling.

use hogman_dag::{
    CanonicalCbor, GroupId, INVITE_POP_DOMAIN, InviteId, InviteSubmission, SubmitToken,
    SubmitTokenHash, verify_device_pop, verify_submit_token,
};
use rusqlite::{OptionalExtension, TransactionBehavior, params};

use super::types::{MAX_INVITE_TTL_SECS, PendingInviteView};
use super::RegistryStore;
use crate::{RegistryError, Result};

impl RegistryStore {
    /// Step 1 of 2-step invites: Owner registers `(invite_id, submit_token_hash, ttl_secs)`.
    /// Registry never receives `invite_secret` or `bind_key`.
    pub fn register_invite(
        &self,
        group_id: GroupId,
        invite_id: InviteId,
        submit_token_hash: SubmitTokenHash,
        ttl_secs: u64,
        now_unix: i64,
    ) -> Result<i64> {
        if !self.pens.contains_key(&group_id) {
            return Err(RegistryError::PenNotFound);
        }
        if ttl_secs == 0 || ttl_secs > MAX_INVITE_TTL_SECS {
            return Err(RegistryError::BadRequest(format!(
                "invite ttl_secs must be in 1..={MAX_INVITE_TTL_SECS}"
            )));
        }
        let expires_at = now_unix.saturating_add(ttl_secs as i64);
        let conn = self.db.lock().expect("sqlite lock poisoned");
        let inserted = conn.execute(
            "INSERT OR IGNORE INTO pending_invites (
                group_id, invite_id, submit_token_hash, step2_submission_cbor, expires_at
             ) VALUES (?1, ?2, ?3, NULL, ?4)",
            params![
                group_id.as_bytes().as_slice(),
                invite_id.as_bytes().as_slice(),
                submit_token_hash.as_bytes().as_slice(),
                expires_at,
            ],
        )?;
        if inserted == 0 {
            return Err(RegistryError::Conflict(
                "invite_id already exists for this pen".to_owned(),
            ));
        }
        Ok(expires_at)
    }

    /// Step 2 of 2-step invites: Invitee submits canonical CBOR [`InviteSubmission`]
    /// authenticated strictly by `submit_token` (constant-time verified against stored
    /// `submit_token_hash`). Registry never sees `bind_key`.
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
        // Validate invitee key material, invitee PoP over pinned transcript, and device PoP
        // (registry cannot verify bind_mac because it is blind to bind_key; Owner verifies
        // bind_mac before countersigning).
        submission.pk_owner.validate()?;
        submission.device_pubkey.validate()?;
        submission.device_ek.validate()?;
        verify_invite_submission_pop(submission)?;
        verify_device_pop(
            &submission.device_pubkey,
            &submission.group_id,
            &submission.device_ek,
            &submission.device_pop,
        )?;
        let submission_cbor = submission.to_canonical_cbor()?;

        let mut conn = self.db.lock().expect("sqlite lock poisoned");
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let row: Option<(Vec<u8>, Option<Vec<u8>>, i64)> = tx
            .query_row(
                "SELECT submit_token_hash, step2_submission_cbor, expires_at
                 FROM pending_invites
                 WHERE group_id = ?1 AND invite_id = ?2",
                params![
                    group_id.as_bytes().as_slice(),
                    invite_id.as_bytes().as_slice(),
                ],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;

        let Some((stored_hash_vec, existing_submission, expires_at)) = row else {
            return Err(RegistryError::NotFound("invite not found".to_owned()));
        };
        if now_unix > expires_at {
            return Err(RegistryError::Unauthorized("invite has expired".to_owned()));
        }
        let stored_arr: [u8; 32] = stored_hash_vec
            .try_into()
            .map_err(|_| RegistryError::BadRequest("corrupt submit_token_hash".to_owned()))?;
        let registered_hash = SubmitTokenHash(stored_arr);
        verify_submit_token(submit_token, &registered_hash)
            .map_err(|_| RegistryError::Unauthorized("invalid invite submit_token".to_owned()))?;

        if existing_submission.is_some() {
            return Err(RegistryError::Conflict(
                "invite Step-2 submission already recorded".to_owned(),
            ));
        }

        tx.execute(
            "UPDATE pending_invites
             SET step2_submission_cbor = ?1
             WHERE group_id = ?2 AND invite_id = ?3",
            params![
                submission_cbor.as_slice(),
                group_id.as_bytes().as_slice(),
                invite_id.as_bytes().as_slice(),
            ],
        )?;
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
}

fn verify_invite_submission_pop(submission: &InviteSubmission) -> Result<()> {
    let mut hasher = blake3::Hasher::new();
    hasher.update(INVITE_POP_DOMAIN);
    hasher.update(submission.group_id.as_bytes());
    hasher.update(submission.genesis_hash.as_bytes());
    hasher.update(submission.pk_owner.as_bytes());
    hasher.update(submission.invite_id.as_bytes());
    hasher.update(submission.device_pubkey.as_bytes());
    hasher.update(submission.device_ek.ek_x25519.as_bytes());
    hasher.update(submission.device_ek.ek_mlkem.as_bytes());
    hasher.update(&submission.device_ek.wrap_alg.as_u16().to_be_bytes());
    let pop_digest = *hasher.finalize().as_bytes();
    submission
        .device_pubkey
        .verify_strict(&pop_digest, &submission.invitee_pop)
        .map_err(|_| {
            RegistryError::BadRequest("InviteSubmission invitee_pop verification failed".to_owned())
        })
}
