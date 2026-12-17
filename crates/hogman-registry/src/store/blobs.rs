//! Out-of-line wrap blobs, checkpoint blobs, overwritten host `RevocationAck` rows,
//! 30-day retention garbage collection, and wrap upload validation helpers.

use std::collections::BTreeSet;

use hogman_dag::{
    AuthorityState, CanonicalCbor, Ed25519PublicKey, EntryHash, GroupId, LogOp, RevocationAck,
    SignedLogEntry, WrapBlobKey, WrappedGmk,
};
use rusqlite::{ErrorCode, OptionalExtension, TransactionBehavior, params};

use super::schema::advance_state_clock;
use super::types::{GcReport, StoredRevocationAck, WrapUpload};
use super::RegistryStore;
use crate::{ROLLBACK_RETENTION_SECS, RegistryError, Result, decode_lower_hex_fixed};

impl RegistryStore {
    /// Fetches a single out-of-line `1.15 KB` `WrappedGmk` canonical CBOR blob strictly by
    /// `WrapBlobKey = (group_id, owner_epoch, gmk_epoch, device_pubkey)`.
    pub fn get_wrap_blob(&self, key: WrapBlobKey) -> Result<Vec<u8>> {
        let owner_epoch_i64 = i64::try_from(key.owner_epoch).map_err(|_| {
            RegistryError::BadRequest("owner_epoch exceeds i64::MAX".to_owned())
        })?;
        let gmk_epoch_i64 = i64::try_from(key.gmk_epoch).map_err(|_| {
            RegistryError::BadRequest("gmk_epoch exceeds i64::MAX".to_owned())
        })?;
        let conn = self.db.lock().expect("sqlite lock poisoned");
        let bytes: Option<Vec<u8>> = conn
            .query_row(
                "SELECT cbor_bytes FROM wrap_blobs
                 WHERE group_id = ?1 AND owner_epoch = ?2 AND gmk_epoch = ?3 AND device_pubkey = ?4",
                params![
                    key.group_id.as_bytes().as_slice(),
                    owner_epoch_i64,
                    gmk_epoch_i64,
                    key.device_pubkey.as_bytes().as_slice(),
                ],
                |r| r.get(0),
            )
            .optional()?;
        bytes.ok_or_else(|| RegistryError::NotFound("wrap blob not found".to_owned()))
    }

    /// Fetches an out-of-line `CheckpointBlob` canonical CBOR blob by `(group_id, blob_hash)`.
    pub fn get_checkpoint_blob(&self, group_id: GroupId, blob_hash: EntryHash) -> Result<Vec<u8>> {
        let conn = self.db.lock().expect("sqlite lock poisoned");
        let bytes: Option<Vec<u8>> = conn
            .query_row(
                "SELECT cbor_bytes FROM checkpoint_blobs
                 WHERE group_id = ?1 AND blob_hash = ?2",
                params![
                    group_id.as_bytes().as_slice(),
                    blob_hash.as_bytes().as_slice(),
                ],
                |r| r.get(0),
            )
            .optional()?;
        bytes.ok_or_else(|| RegistryError::NotFound("checkpoint blob not found".to_owned()))
    }

    /// Stores or overwrites the single signed [`RevocationAck`] row per `(group_id, host_pubkey)`,
    /// strictly outside the Layer-0 hash chain.
    pub fn put_revocation_ack(
        &self,
        group_id: GroupId,
        ack: &RevocationAck,
        now_unix: i64,
    ) -> Result<()> {
        if ack.body.group_id != group_id {
            return Err(RegistryError::BadRequest(
                "RevocationAck group_id mismatch".to_owned(),
            ));
        }
        ack.verify()?;

        let pen_arc = self
            .pens
            .get(&group_id)
            .map(|r| r.value().clone())
            .ok_or(RegistryError::PenNotFound)?;

        // Hold per-pen read lock while verifying bounds & matching log_entries row
        // (lock order: PenRuntime -> SQLite mutex).
        let pen = pen_arc.read().expect("pen rwlock poisoned");
        if !pen.state.is_host_active(&ack.body.host_pubkey) {
            return Err(RegistryError::Forbidden(
                "RevocationAck signer is not an active host of this pen".to_owned(),
            ));
        }
        let current_owner_epoch = pen.state.owner_epoch();
        let head_seq = pen.state.head_seq();
        if ack.body.owner_epoch == 0 || ack.body.owner_epoch > current_owner_epoch {
            return Err(RegistryError::BadRequest(format!(
                "RevocationAck owner_epoch {} out of bounds (1..={current_owner_epoch})",
                ack.body.owner_epoch
            )));
        }
        if ack.body.acked_seq == 0 || ack.body.acked_seq > head_seq {
            return Err(RegistryError::BadRequest(format!(
                "RevocationAck acked_seq {} out of bounds (1..={head_seq})",
                ack.body.acked_seq
            )));
        }
        let ack_owner_epoch_i64 = i64::try_from(ack.body.owner_epoch).map_err(|_| {
            RegistryError::BadRequest("RevocationAck owner_epoch exceeds i64::MAX".to_owned())
        })?;
        let ack_seq_i64 = i64::try_from(ack.body.acked_seq).map_err(|_| {
            RegistryError::BadRequest("RevocationAck acked_seq exceeds i64::MAX".to_owned())
        })?;

        let ack_cbor = ack.to_canonical_cbor()?;
        let mut conn = self.db.lock().expect("sqlite lock poisoned");
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        // Verify the acked (owner_epoch, seq, entry_hash) matches a real retained active entry.
        let stored_hash: Option<Vec<u8>> = tx
            .query_row(
                "SELECT entry_hash FROM log_entries
                 WHERE group_id = ?1 AND owner_epoch = ?2 AND seq = ?3 AND is_rolled_back = 0",
                params![
                    group_id.as_bytes().as_slice(),
                    ack_owner_epoch_i64,
                    ack_seq_i64,
                ],
                |r| r.get(0),
            )
            .optional()?;
        let Some(stored_hash_bytes) = stored_hash else {
            return Err(RegistryError::BadRequest(format!(
                "RevocationAck references unknown or pruned log entry (owner_epoch={}, seq={})",
                ack.body.owner_epoch, ack.body.acked_seq
            )));
        };
        if stored_hash_bytes.as_slice() != ack.body.acked_entry_hash.as_bytes() {
            return Err(RegistryError::BadRequest(format!(
                "RevocationAck acked_entry_hash does not match stored entry at (owner_epoch={}, seq={})",
                ack.body.owner_epoch, ack.body.acked_seq
            )));
        }

        // Reject stale ack regression within the same owner_epoch while allowing
        // higher owner_epoch (after RotateOwner rollback) or higher/equal acked_seq.
        let prev: Option<Vec<u8>> = tx
            .query_row(
                "SELECT cbor_bytes FROM revocation_acks WHERE group_id = ?1 AND host_pubkey = ?2",
                params![
                    group_id.as_bytes().as_slice(),
                    ack.body.host_pubkey.as_bytes().as_slice(),
                ],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(prev_bytes) = prev
            && let Ok(prev_ack) = RevocationAck::from_canonical_cbor(&prev_bytes)
            && (ack.body.owner_epoch < prev_ack.body.owner_epoch
                || (ack.body.owner_epoch == prev_ack.body.owner_epoch
                    && ack.body.acked_seq < prev_ack.body.acked_seq))
        {
            return Err(RegistryError::Conflict(
                "stale RevocationAck rejected (older epoch or seq)".to_owned(),
            ));
        }

        tx.execute(
            "INSERT INTO revocation_acks (group_id, host_pubkey, cbor_bytes, updated_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(group_id, host_pubkey) DO UPDATE
             SET cbor_bytes = excluded.cbor_bytes, updated_at = excluded.updated_at",
            params![
                group_id.as_bytes().as_slice(),
                ack.body.host_pubkey.as_bytes().as_slice(),
                ack_cbor.as_slice(),
                now_unix,
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Lists all overwritten host `RevocationAck` rows for `group_id`.
    pub fn list_revocation_acks(&self, group_id: GroupId) -> Result<Vec<StoredRevocationAck>> {
        if !self.pens.contains_key(&group_id) {
            return Err(RegistryError::PenNotFound);
        }
        let conn = self.db.lock().expect("sqlite lock poisoned");
        let mut stmt = conn.prepare(
            "SELECT host_pubkey, cbor_bytes, updated_at
             FROM revocation_acks
             WHERE group_id = ?1
             ORDER BY host_pubkey ASC",
        )?;
        let rows = stmt.query_map(params![group_id.as_bytes().as_slice()], |r| {
            let pk: Vec<u8> = r.get(0)?;
            let cbor: Vec<u8> = r.get(1)?;
            let updated_at: i64 = r.get(2)?;
            Ok(StoredRevocationAck {
                host_pubkey: hex::encode(pk),
                updated_at,
                ack_cbor_hex: hex::encode(cbor),
            })
        })?;
        Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
    }

    /// Garbage-collects ONLY rows where `superseded_at IS NOT NULL AND now_unix - superseded_at > 30 days`
    /// (Quint fix #2) and NEVER deletes Genesis, `RotateOwner`, or `RotateRecoveryKey` spine entries.
    /// Also removes expired `pending_invites` and advances in-memory `AuthorityState` archive GC.
    pub fn gc_expired(&self, now_unix: i64) -> Result<GcReport> {
        let report = {
            let mut conn = self.db.lock().expect("sqlite lock poisoned");
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

            let log_entries_deleted = tx.execute(
                "DELETE FROM log_entries
                 WHERE superseded_at IS NOT NULL
                   AND (?1 - superseded_at) > ?2
                   AND is_spine = 0",
                params![now_unix, ROLLBACK_RETENTION_SECS],
            )?;
            let wrap_blobs_deleted = tx.execute(
                "DELETE FROM wrap_blobs
                 WHERE superseded_at IS NOT NULL
                   AND (?1 - superseded_at) > ?2",
                params![now_unix, ROLLBACK_RETENTION_SECS],
            )?;

            // Collect candidate expired checkpoint_blobs (superseded_at IS NOT NULL AND age > 30d)
            // and NEVER delete any checkpoint_blob still referenced by a retained EmitCheckpoint
            // entry in log_entries (or any active checkpoint with superseded_at IS NULL).
            let candidate_cps: Vec<(Vec<u8>, Vec<u8>)> = {
                let mut stmt = tx.prepare(
                    "SELECT group_id, blob_hash
                     FROM checkpoint_blobs
                     WHERE superseded_at IS NOT NULL
                       AND (?1 - superseded_at) > ?2",
                )?;
                let rows = stmt.query_map(params![now_unix, ROLLBACK_RETENTION_SECS], |r| {
                    Ok((r.get(0)?, r.get(1)?))
                })?;
                rows.collect::<std::result::Result<Vec<_>, _>>()?
            };
            let mut checkpoint_blobs_deleted = 0usize;
            if !candidate_cps.is_empty() {
                let mut group_ids: BTreeSet<Vec<u8>> = BTreeSet::new();
                for (gid, _) in &candidate_cps {
                    group_ids.insert(gid.clone());
                }
                let mut protected: BTreeSet<(Vec<u8>, Vec<u8>)> = BTreeSet::new();
                {
                    let mut stmt =
                        tx.prepare("SELECT cbor_bytes FROM log_entries WHERE group_id = ?1")?;
                    for gid in &group_ids {
                        let rows =
                            stmt.query_map(params![gid.as_slice()], |r| r.get::<_, Vec<u8>>(0))?;
                        for row in rows {
                            let cbor = row?;
                            if let Ok(entry) = SignedLogEntry::from_canonical_cbor(&cbor)
                                && let LogOp::EmitCheckpoint(cp) = entry.body.op
                            {
                                protected.insert((
                                    gid.clone(),
                                    cp.checkpoint_blob_hash.as_bytes().to_vec(),
                                ));
                            }
                        }
                    }
                }
                for (gid, blob_hash) in candidate_cps {
                    if !protected.contains(&(gid.clone(), blob_hash.clone())) {
                        checkpoint_blobs_deleted += tx.execute(
                            "DELETE FROM checkpoint_blobs
                             WHERE group_id = ?1 AND blob_hash = ?2 AND superseded_at IS NOT NULL",
                            params![gid.as_slice(), blob_hash.as_slice()],
                        )?;
                    }
                }
            }
            let pending_invites_deleted = tx.execute(
                "DELETE FROM pending_invites WHERE expires_at <= ?1",
                params![now_unix],
            )?;
            tx.commit()?;

            GcReport {
                log_entries_deleted,
                wrap_blobs_deleted,
                checkpoint_blobs_deleted,
                pending_invites_deleted,
            }
        };

        // Advance logical retention clock & archive GC on every loaded AuthorityState.
        for entry in self.pens.iter() {
            let mut pen = entry.value().write().expect("pen rwlock poisoned");
            let created_at = pen.created_at;
            advance_state_clock(&mut pen.state, created_at, now_unix);
            pen.state.gc_expired_archive();
        }

        Ok(report)
    }
}

pub(super) fn op_allows_wrap_uploads(op: &LogOp) -> bool {
    matches!(
        op,
        LogOp::RevokeDevice(_)
            | LogOp::Relink(_)
            | LogOp::RotateOwner(_)
            | LogOp::RotateRecoveryKey(_)
            | LogOp::AddDevice(_)
    )
}

pub(super) fn insert_wrap_blob_strict(
    tx: &rusqlite::Transaction<'_>,
    key: &WrapBlobKey,
    wrap_bytes: &[u8],
) -> Result<()> {
    let owner_epoch_i64 = i64::try_from(key.owner_epoch)
        .map_err(|_| RegistryError::BadRequest("wrap owner_epoch exceeds i64::MAX".to_owned()))?;
    let gmk_epoch_i64 = i64::try_from(key.gmk_epoch)
        .map_err(|_| RegistryError::BadRequest("wrap gmk_epoch exceeds i64::MAX".to_owned()))?;
    match tx.execute(
        "INSERT INTO wrap_blobs (
            group_id, owner_epoch, gmk_epoch, device_pubkey, cbor_bytes, superseded_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, NULL)",
        params![
            key.group_id.as_bytes().as_slice(),
            owner_epoch_i64,
            gmk_epoch_i64,
            key.device_pubkey.as_bytes().as_slice(),
            wrap_bytes,
        ],
    ) {
        Ok(_) => Ok(()),
        Err(rusqlite::Error::SqliteFailure(err, _))
            if err.code == ErrorCode::ConstraintViolation =>
        {
            Err(RegistryError::Conflict(
                "wrap blob already exists for (group_id, owner_epoch, gmk_epoch, device_pubkey)"
                    .to_owned(),
            ))
        }
        Err(err) => Err(RegistryError::Database(err)),
    }
}

pub(super) struct ValidatedGenesis {
    pub(super) state: AuthorityState,
    pub(super) initial_dev_pk: Ed25519PublicKey,
    pub(super) initial_dev_wrap_cbor: Vec<u8>,
    pub(super) validated_wraps: Vec<(WrapBlobKey, Vec<u8>)>,
}

pub(super) fn validate_genesis_and_wraps(
    genesis_entry: &SignedLogEntry,
    extra_wraps: &[WrapUpload],
) -> Result<ValidatedGenesis> {
    let (initial_dev_pk, initial_dev_wrap_cbor) = match &genesis_entry.body.op {
        LogOp::Genesis(g) => {
            // Enforce deterministic GroupId bound to Genesis (pk_owner, pk_recovery) (#4322 #1)
            // so arbitrary/random GroupIds can never be registered.
            if genesis_entry.body.group_id != g.expected_group_id() {
                return Err(RegistryError::BadRequest(
                    "Genesis group_id must match deterministic BLAKE3(pk_owner, pk_recovery)"
                        .to_owned(),
                ));
            }
            (
                g.initial_device_pubkey,
                g.initial_device_wrap.to_canonical_cbor()?,
            )
        }
        _ => {
            return Err(RegistryError::BadRequest(
                "create_pen requires a Genesis log entry".to_owned(),
            ));
        }
    };

    let state = AuthorityState::from_genesis(genesis_entry.clone())?;
    let validated_wraps = validate_wrap_uploads(&state, extra_wraps)?;
    if validated_wraps
        .iter()
        .any(|(key, _)| key.device_pubkey == initial_dev_pk)
    {
        return Err(RegistryError::BadRequest(
            "create_pen extra_wraps must not target Genesis initial_device_pubkey".to_owned(),
        ));
    }
    Ok(ValidatedGenesis {
        state,
        initial_dev_pk,
        initial_dev_wrap_cbor,
        validated_wraps,
    })
}

pub(super) fn validate_wrap_uploads(
    state: &AuthorityState,
    uploads: &[WrapUpload],
) -> Result<Vec<(WrapBlobKey, Vec<u8>)>> {
    let mut seen_devices = BTreeSet::new();
    let mut out = Vec::with_capacity(uploads.len());
    for upload in uploads {
        if upload.owner_epoch != state.owner_epoch() || upload.gmk_epoch != state.gmk_epoch() {
            return Err(RegistryError::BadRequest(format!(
                "wrap upload epoch ({}, {}) does not match pen state ({}, {})",
                upload.owner_epoch,
                upload.gmk_epoch,
                state.owner_epoch(),
                state.gmk_epoch()
            )));
        }
        let dev_pk = Ed25519PublicKey(decode_lower_hex_fixed::<32>(
            &upload.device_pubkey_hex,
            "device_pubkey_hex",
        )?);
        let Some(dev_rec) = state.active_devices().get(&dev_pk) else {
            return Err(RegistryError::BadRequest(
                "wrap upload targets a device not active in post-entry state".to_owned(),
            ));
        };
        if !seen_devices.insert(dev_pk) {
            return Err(RegistryError::BadRequest(
                "duplicate wrap upload for the same device_pubkey".to_owned(),
            ));
        }
        let raw_cbor = hex::decode(&upload.wrapped_gmk_cbor_hex).map_err(|err| {
            RegistryError::BadRequest(format!("invalid wrapped_gmk_cbor_hex: {err}"))
        })?;
        let parsed = WrappedGmk::from_canonical_cbor(&raw_cbor)?;
        parsed.eph_x25519_pk.validate()?;
        if parsed.wrap_alg != dev_rec.ek.wrap_alg {
            return Err(RegistryError::BadRequest(
                "wrap upload wrap_alg does not match device EK wrap_alg".to_owned(),
            ));
        }
        let key = WrapBlobKey::new(state.group_id(), state.owner_epoch(), state.gmk_epoch(), dev_pk);
        out.push((key, raw_cbor));
    }
    Ok(out)
}
