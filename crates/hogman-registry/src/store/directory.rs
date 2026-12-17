//! Out-of-log owner-signed [`SignedDirectorySnapshot`] storage (`PUT/GET /v2/pens/{group_id}/directory`).
//!
//! Stores a single latest encrypted directory snapshot per pen outside the 14-op Layer-0
//! authority log, enforcing owner signature verification, strict `(owner_epoch, gmk_epoch)`
//! binding, monotonic intra-epoch `dir_seq`, and atomic invalidation on GMK rotation or freeze.

use hogman_dag::{CanonicalCbor, GroupId, SignedDirectorySnapshot};
use rusqlite::{OptionalExtension, TransactionBehavior, params};

use super::RegistryStore;
use super::types::{DirectorySnapshotMeta, DirectoryUpdateEvent, MAX_DIRECTORY_BODY_BYTES};
use crate::{RegistryError, Result, unix_now_secs};

impl RegistryStore {
    /// Verifies and atomically stores an owner-signed out-of-log [`SignedDirectorySnapshot`]
    /// using the current wall-clock Unix timestamp.
    pub fn put_directory_snapshot(
        &self,
        group_id: &GroupId,
        cbor_bytes: &[u8],
    ) -> Result<DirectorySnapshotMeta> {
        self.put_directory_snapshot_at(group_id, cbor_bytes, unix_now_secs())
    }

    /// Verifies and atomically stores an owner-signed out-of-log [`SignedDirectorySnapshot`]
    /// at explicit timestamp `now_unix`, broadcasting a [`DirectoryUpdateEvent`] to SSE watchers.
    pub fn put_directory_snapshot_at(
        &self,
        group_id: &GroupId,
        cbor_bytes: &[u8],
        now_unix: i64,
    ) -> Result<DirectorySnapshotMeta> {
        if cbor_bytes.len() > MAX_DIRECTORY_BODY_BYTES {
            return Err(RegistryError::BadRequest(format!(
                "directory snapshot exceeds maximum allowed {MAX_DIRECTORY_BODY_BYTES} bytes"
            )));
        }

        let snapshot = SignedDirectorySnapshot::from_canonical_cbor(cbor_bytes)?;
        if snapshot.body.group_id != *group_id {
            return Err(RegistryError::BadRequest(
                "SignedDirectorySnapshot group_id mismatch".to_owned(),
            ));
        }
        if snapshot.body.dir_seq == 0 {
            return Err(RegistryError::BadRequest(
                "SignedDirectorySnapshot dir_seq must be >= 1".to_owned(),
            ));
        }

        let owner_epoch_i64 = i64::try_from(snapshot.body.owner_epoch).map_err(|_| {
            RegistryError::BadRequest("directory owner_epoch exceeds i64::MAX".to_owned())
        })?;
        let gmk_epoch_i64 = i64::try_from(snapshot.body.gmk_epoch).map_err(|_| {
            RegistryError::BadRequest("directory gmk_epoch exceeds i64::MAX".to_owned())
        })?;
        let dir_seq_i64 = i64::try_from(snapshot.body.dir_seq).map_err(|_| {
            RegistryError::BadRequest("directory dir_seq exceeds i64::MAX".to_owned())
        })?;

        let pen_arc = self
            .pens
            .get(group_id)
            .map(|r| r.value().clone())
            .ok_or(RegistryError::PenNotFound)?;

        // Hold per-pen read lock across verification & SQLite commit (lock order: PenRuntime -> SQLite)
        // so concurrent GMK-rotating/freezing append_entry calls cannot race this upsert.
        let pen = pen_arc.read().expect("pen rwlock poisoned");
        if pen.state.is_frozen() {
            return Err(RegistryError::PenFrozen {
                equiv_seq: pen.state.equiv_seq(),
            });
        }

        let current_pk_owner = pen.state.pk_owner();
        if snapshot.body.author != current_pk_owner {
            return Err(RegistryError::Forbidden(
                "SignedDirectorySnapshot author does not match current pk_owner".to_owned(),
            ));
        }
        if snapshot.body.owner_epoch != pen.state.owner_epoch() {
            return Err(RegistryError::Conflict(format!(
                "SignedDirectorySnapshot owner_epoch {} does not match current owner_epoch {}",
                snapshot.body.owner_epoch,
                pen.state.owner_epoch()
            )));
        }
        if snapshot.body.gmk_epoch != pen.state.gmk_epoch() {
            return Err(RegistryError::Conflict(format!(
                "SignedDirectorySnapshot gmk_epoch {} does not match current gmk_epoch {}",
                snapshot.body.gmk_epoch,
                pen.state.gmk_epoch()
            )));
        }

        snapshot.verify_signature(&current_pk_owner)?;

        let update_event = DirectoryUpdateEvent {
            group_id: group_id.to_hex(),
            owner_epoch: snapshot.body.owner_epoch,
            gmk_epoch: snapshot.body.gmk_epoch,
            dir_seq: snapshot.body.dir_seq,
        };

        {
            let mut conn = self.db.lock().expect("sqlite lock poisoned");
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

            let existing: Option<(i64, i64, i64)> = tx
                .query_row(
                    "SELECT owner_epoch, gmk_epoch, dir_seq
                     FROM directory_snapshots
                     WHERE group_id = ?1",
                    params![group_id.as_bytes().as_slice()],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()?;

            if let Some((ex_owner, ex_gmk, ex_seq)) = existing
                && ex_owner == owner_epoch_i64
                && ex_gmk == gmk_epoch_i64
                && dir_seq_i64 <= ex_seq
            {
                return Err(RegistryError::Conflict(format!(
                    "directory dir_seq {} must strictly exceed current dir_seq {} in (owner_epoch={}, gmk_epoch={})",
                    snapshot.body.dir_seq,
                    ex_seq,
                    snapshot.body.owner_epoch,
                    snapshot.body.gmk_epoch,
                )));
            }

            tx.execute(
                "INSERT INTO directory_snapshots (
                    group_id, owner_epoch, gmk_epoch, dir_seq, cbor_bytes, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(group_id) DO UPDATE
                 SET owner_epoch = excluded.owner_epoch,
                     gmk_epoch = excluded.gmk_epoch,
                     dir_seq = excluded.dir_seq,
                     cbor_bytes = excluded.cbor_bytes,
                     updated_at = excluded.updated_at",
                params![
                    group_id.as_bytes().as_slice(),
                    owner_epoch_i64,
                    gmk_epoch_i64,
                    dir_seq_i64,
                    cbor_bytes,
                    now_unix,
                ],
            )?;
            tx.commit()?;
            // Publish coalesced watch update BEFORE releasing the DB commit lock so concurrent
            // `PUT /directory` requests can never publish out-of-order `dir_seq` notifications.
            let _ = pen.dir_watch_tx.send_replace(Some(update_event));
        }

        Ok(DirectorySnapshotMeta {
            owner_epoch: snapshot.body.owner_epoch,
            gmk_epoch: snapshot.body.gmk_epoch,
            dir_seq: snapshot.body.dir_seq,
        })
    }

    /// Returns the stored canonical CBOR bytes of the latest [`SignedDirectorySnapshot`] for
    /// `group_id` ONLY if the pen is not frozen and the snapshot matches the pen's current
    /// `(owner_epoch, gmk_epoch)`, else `None`.
    pub fn get_directory_snapshot(&self, group_id: &GroupId) -> Result<Option<Vec<u8>>> {
        let pen_arc = self
            .pens
            .get(group_id)
            .map(|r| r.value().clone())
            .ok_or(RegistryError::PenNotFound)?;

        let pen = pen_arc.read().expect("pen rwlock poisoned");
        if pen.state.is_frozen() {
            return Ok(None);
        }
        let current_owner_epoch = pen.state.owner_epoch();
        let current_gmk_epoch = pen.state.gmk_epoch();

        let conn = self.db.lock().expect("sqlite lock poisoned");
        let row: Option<(i64, i64, Vec<u8>)> = conn
            .query_row(
                "SELECT owner_epoch, gmk_epoch, cbor_bytes
                 FROM directory_snapshots
                 WHERE group_id = ?1",
                params![group_id.as_bytes().as_slice()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;

        match row {
            Some((owner_ep, gmk_ep, bytes))
                if owner_ep as u64 == current_owner_epoch && gmk_ep as u64 == current_gmk_epoch =>
            {
                Ok(Some(bytes))
            }
            _ => Ok(None),
        }
    }
}

#[cfg(test)]
mod tests {
    use hogman_dag::{
        AddDeviceOp, AuthorityState, CanonicalCbor, DirectorySnapshot, Ed25519SecretKey,
        EntryHash, EquivocationOutcome, GeneratedRecoveryBundle, GenesisOp, Gmk, HybridKemKeyPair,
        LogOp, PROTOCOL_VERSION, SigAlg, SignedDirectorySnapshot, UnsignedLogEntry, WrapAlg,
        compute_key_commit, encrypt_directory, sign_device_pop, wrap_gmk,
    };
    use rusqlite::params;

    use crate::store::{RegistryStore, StoreConfig};

    #[test]
    fn get_directory_snapshot_explicitly_checks_frozen_even_if_row_exists() {
        let cfg = StoreConfig::new(vec!["https://relay-1.example".to_owned()]).unwrap();
        let store = RegistryStore::open_in_memory(cfg).unwrap();
        let now = 1_700_000_000_i64;

        let owner_sk = Ed25519SecretKey::generate().unwrap();
        let (group_id, recovery) = GeneratedRecoveryBundle::generate_for_genesis(
            &owner_sk.public_key(),
            WrapAlg::X25519MlKem768,
        )
        .unwrap();
        let dev1_sk = Ed25519SecretKey::generate().unwrap();
        let dev1_kem = HybridKemKeyPair::generate().unwrap();
        let dev1_ek = dev1_kem.public_key().unwrap();
        let gmk = Gmk::generate().unwrap();
        let genesis = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id,
            seq: 1,
            prev_hash: EntryHash::ZERO,
            owner_epoch: 1,
            recovery_epoch: 1,
            author: owner_sk.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::Genesis(Box::new(GenesisOp {
                pk_owner: owner_sk.public_key(),
                owner_key_alg: SigAlg::Ed25519,
                pk_recovery: recovery.pk_recovery,
                recovery_key_alg: SigAlg::Ed25519,
                ek_recovery: recovery.ek_recovery.clone(),
                enc_dk_recovery: recovery.enc_dk_recovery.clone(),
                initial_device_pubkey: dev1_sk.public_key(),
                initial_device_ek: dev1_ek.clone(),
                initial_device_key_alg: SigAlg::Ed25519,
                initial_device_pop: sign_device_pop(&dev1_sk, &group_id, &dev1_ek).unwrap(),
                initial_device_is_host: true,
                key_commit: compute_key_commit(&group_id, 1, 1, &gmk),
                recovery_wrap: wrap_gmk(
                    &gmk,
                    &recovery.ek_recovery,
                    &group_id,
                    1,
                    1,
                    &recovery.pk_recovery,
                )
                .unwrap(),
                initial_device_wrap: wrap_gmk(
                    &gmk,
                    &dev1_ek,
                    &group_id,
                    1,
                    1,
                    &dev1_sk.public_key(),
                )
                .unwrap(),
                directory: encrypt_directory(
                    &gmk,
                    &group_id,
                    1,
                    1,
                    1,
                    &owner_sk.public_key(),
                    &DirectorySnapshot::default(),
                )
                .unwrap(),
                min_sig_alg: SigAlg::Ed25519,
                min_wrap_alg: WrapAlg::X25519MlKem768,
            })),
        }
        .sign(&owner_sk)
        .unwrap();

        let state = AuthorityState::from_genesis(genesis.clone()).unwrap();
        store.create_pen(genesis, &[], now).unwrap();

        // Append seq = 2, then submit conflicting seq = 2 to freeze the pen.
        let make_add = |dev_sk: &Ed25519SecretKey| {
            let kem = HybridKemKeyPair::generate().unwrap();
            let ek = kem.public_key().unwrap();
            UnsignedLogEntry {
                protocol_version: PROTOCOL_VERSION,
                group_id,
                seq: 2,
                prev_hash: state.head_hash(),
                owner_epoch: 1,
                recovery_epoch: 1,
                author: owner_sk.public_key(),
                co_signer: None,
                sig_alg: SigAlg::Ed25519,
                wrap_alg: Some(WrapAlg::X25519MlKem768),
                op: LogOp::AddDevice(Box::new(AddDeviceOp {
                    device_pubkey: dev_sk.public_key(),
                    device_ek: ek.clone(),
                    is_host: false,
                    device_key_alg: SigAlg::Ed25519,
                    device_pop: sign_device_pop(dev_sk, &group_id, &ek).unwrap(),
                    device_wrap: wrap_gmk(&gmk, &ek, &group_id, 1, 1, &dev_sk.public_key())
                        .unwrap(),
                })),
            }
            .sign(&owner_sk)
            .unwrap()
        };

        let dev2 = Ed25519SecretKey::generate().unwrap();
        let dev3 = Ed25519SecretKey::generate().unwrap();
        store
            .append_entry(group_id, make_add(&dev2), None, &[], now + 1)
            .unwrap();
        let (outcome, _, _) = store.observe_equivocation(group_id, make_add(&dev3)).unwrap();
        assert!(matches!(outcome, EquivocationOutcome::Frozen { .. }));

        // Manually seed a matching-epoch row directly into SQLite to prove `get_directory_snapshot`
        // itself fails closed on `pen.state.is_frozen()` without relying solely on freeze DELETE.
        let snap = SignedDirectorySnapshot::sign(
            &owner_sk,
            group_id,
            1,
            1,
            1,
            &gmk,
            &DirectorySnapshot::default(),
        )
        .unwrap();
        {
            let conn = store.db.lock().unwrap();
            conn.execute(
                "INSERT INTO directory_snapshots (group_id, owner_epoch, gmk_epoch, dir_seq, cbor_bytes, updated_at)
                 VALUES (?1, 1, 1, 1, ?2, ?3)",
                params![
                    group_id.as_bytes().as_slice(),
                    snap.to_canonical_cbor().unwrap(),
                    now + 2
                ],
            )
            .unwrap();
        }

        assert!(
            store.get_directory_snapshot(&group_id).unwrap().is_none(),
            "get_directory_snapshot MUST return Ok(None) when pen.state.is_frozen() even if a DB row exists"
        );
    }
}
