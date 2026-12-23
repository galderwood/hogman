//! Checkpoint/spine authority state reconstruction, inline wrap lookup, and
//! Layer-0 inline `EncryptedDirectory` decryption helpers for [`super::sync`].

use anyhow::bail;

use hogman_dag::{
    AuthorityState, CanonicalCbor, CheckpointBlob, DirectorySnapshot, Ed25519PublicKey,
    Ed25519SecretKey, Gmk, GroupId, HybridKemKeyPair, LogOp, SignedLogEntry, WrappedGmk,
    decrypt_directory, unwrap_gmk,
};

use crate::ops::{load_device_hybrid_kem, load_verified_pen_gmk, store_pen_gmk};
use crate::registry_client::{EntriesMeta, RegistryClient, StoredEntry};
use crate::state::{ClientStore, KeychainStore, PenClientRecord, PenLifecycleStatus};

/// User-facing upgrade message returned whenever syncing or decoding a pen fails with
/// `DagError::CanonicalCbor` (for example, an unknown newer Layer-0 op or field, `#4680` §1).
pub const NEWER_FORMAT_UPGRADE_MSG: &str =
    "this pen uses a newer Hogman format; run: hogman update";

/// Returns `true` when any error in `err`'s cause chain is `hogman_dag::DagError::CanonicalCbor`.
pub fn is_canonical_cbor_error(err: &anyhow::Error) -> bool {
    for cause in err.chain() {
        if let Some(dag_err) = cause.downcast_ref::<hogman_dag::DagError>()
            && matches!(dag_err, hogman_dag::DagError::CanonicalCbor(_))
        {
            return true;
        }
        if let Some(reg_err) = cause.downcast_ref::<crate::registry_client::RegistryClientError>()
            && matches!(
                reg_err,
                crate::registry_client::RegistryClientError::Dag(
                    hogman_dag::DagError::CanonicalCbor(_)
                )
            )
        {
            return true;
        }
        if let Some(cli_err) = cause.downcast_ref::<crate::CliError>()
            && matches!(
                cli_err,
                crate::CliError::Dag(hogman_dag::DagError::CanonicalCbor(_))
            )
        {
            return true;
        }
    }
    false
}

/// Maps any `DagError::CanonicalCbor` in `err`'s cause chain to [`NEWER_FORMAT_UPGRADE_MSG`]
/// while preserving the underlying error cause in the `anyhow` chain/debug representation (`#4680`).
pub fn map_canonical_cbor_upgrade_error(err: anyhow::Error) -> anyhow::Error {
    if is_canonical_cbor_error(&err) && !err.to_string().contains(NEWER_FORMAT_UPGRADE_MSG) {
        err.context(NEWER_FORMAT_UPGRADE_MSG)
    } else {
        err
    }
}

/// Syncs latest Layer-0 [`AuthorityState`] from `hogman-registry` (or loads the verified local
/// authority log when `offline == true`).
pub async fn sync_owner_log_or_local(
    store: &mut ClientStore,
    rec: &PenClientRecord,
    sk_owner: &Ed25519SecretKey,
    allow_insecure_http: bool,
    offline: bool,
) -> anyhow::Result<(AuthorityState, Option<RegistryClient>)> {
    if offline {
        let state = store
            .load_pen_authority_log(&rec.group_id)
            .map_err(|e| map_canonical_cbor_upgrade_error(e.into()))?
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "no local authority log found for pen '{}' in --offline mode",
                    rec.pen_slug
                )
            })?;
        Ok((state, None))
    } else {
        let client = RegistryClient::for_state_dir(
            store.root_dir(),
            rec.registry_url.clone(),
            allow_insecure_http,
        )?;
        let (state, _meta) =
            sync_authority_state_from_registry(store, &client, sk_owner, &rec.group_id).await?;
        Ok((state, Some(client)))
    }
}

/// Fetches paginated active Layer-0 entries and reconstructs a verified [`AuthorityState`].
pub async fn sync_authority_state_from_registry(
    store: &mut ClientStore,
    client: &RegistryClient,
    signer_sk: &Ed25519SecretKey,
    group_id: &GroupId,
) -> anyhow::Result<(AuthorityState, EntriesMeta)> {
    let (stored, meta) = client
        .fetch_entries_paginated(signer_sk, group_id, 0)
        .await
        .map_err(|e| map_canonical_cbor_upgrade_error(e.into()))?;
    let pairs = fetch_entry_checkpoint_pairs(client, signer_sk, group_id, stored)
        .await
        .map_err(map_canonical_cbor_upgrade_error)?;
    let state = reconstruct_and_persist_entries(store, group_id, pairs)
        .map_err(map_canonical_cbor_upgrade_error)?;
    Ok((state, meta))
}

pub(super) async fn fetch_entry_checkpoint_pairs(
    client: &RegistryClient,
    signer_sk: &Ed25519SecretKey,
    group_id: &GroupId,
    mut stored: Vec<StoredEntry>,
) -> anyhow::Result<Vec<(SignedLogEntry, Option<CheckpointBlob>)>> {
    if stored.is_empty() {
        bail!(
            "registry returned zero authority log entries for pen {}",
            group_id.to_hex()
        );
    }
    stored.sort_by_key(|e| e.seq);

    let mut pairs: Vec<(SignedLogEntry, Option<CheckpointBlob>)> = Vec::with_capacity(stored.len());
    for item in stored {
        let blob = if let LogOp::EmitCheckpoint(ref cp_op) = item.entry.body.op {
            Some(
                client
                    .fetch_checkpoint_blob(signer_sk, group_id, &cp_op.checkpoint_blob_hash)
                    .await?,
            )
        } else {
            None
        };
        pairs.push((item.entry, blob));
    }
    Ok(pairs)
}

pub(super) fn reconstruct_verified_state_for_record(
    rec: &PenClientRecord,
    pairs: Vec<(SignedLogEntry, Option<CheckpointBlob>)>,
) -> anyhow::Result<AuthorityState> {
    let contiguous = pairs
        .iter()
        .enumerate()
        .all(|(idx, (e, _))| e.body.seq == (idx as u64) + 1);
    let latest_cp_idx = pairs
        .iter()
        .enumerate()
        .skip(1)
        .rfind(|(_, (e, b))| matches!(e.body.op, LogOp::EmitCheckpoint(_)) && b.is_some())
        .map(|(i, _)| i);
    let min_owner_epoch = rec.min_owner_epoch.max(1);
    let reconstruct_from_cp = |cp_idx: usize| -> anyhow::Result<AuthorityState> {
        let mut full_spine = Vec::with_capacity(1 + cp_idx);
        full_spine.push(pairs[0].0.clone());
        full_spine.extend(
            pairs[1..cp_idx]
                .iter()
                .filter(|(e, _)| e.body.op.is_spine_op())
                .map(|(e, _)| e.clone()),
        );
        let (cp_entry, cp_blob_opt) = &pairs[cp_idx];
        let cp_blob = cp_blob_opt
            .as_ref()
            .expect("checkpoint blob checked present");
        let tail = &pairs[cp_idx + 1..];
        let st = AuthorityState::from_spine_and_checkpoint_with_pin(
            &full_spine,
            Some(cp_entry),
            Some(cp_blob),
            &rec.genesis_hash,
            &rec.genesis_pk_owner,
            min_owner_epoch,
            tail,
        )?;
        rec.verify_authority_state(&st)?;
        Ok(st)
    };
    if contiguous {
        let replay = || -> anyhow::Result<AuthorityState> {
            let mut iter = pairs.iter().cloned();
            let (genesis, _) = iter
                .next()
                .ok_or_else(|| anyhow::anyhow!("synced entries list is empty (missing Genesis)"))?;
            let mut st = AuthorityState::from_genesis(genesis)?;
            if st.group_id() != rec.group_id {
                bail!("synced Genesis group_id does not match pinned pen record");
            }
            st.verify_genesis_and_epoch_pin(&rec.genesis_hash, &rec.genesis_pk_owner, 1)?;
            for (entry, blob) in iter {
                st.apply_entry(entry, blob)?;
            }
            rec.verify_authority_state(&st)?;
            Ok(st)
        };
        match replay() {
            Ok(st) => Ok(st),
            Err(err)
                if latest_cp_idx.is_some()
                    && err.downcast_ref::<hogman_dag::DagError>().is_some_and(|d| {
                        matches!(d, hogman_dag::DagError::RollbackRejected(_))
                    }) =>
            {
                reconstruct_from_cp(latest_cp_idx.expect("checked Some"))
            }
            Err(err) => Err(err),
        }
    } else {
        let cp_idx = latest_cp_idx.ok_or_else(|| {
            anyhow::anyhow!("compacted registry log is missing checkpoint entry/blob")
        })?;
        reconstruct_from_cp(cp_idx)
    }
}

fn reconstruct_and_persist_entries(
    store: &mut ClientStore,
    group_id: &GroupId,
    pairs: Vec<(SignedLogEntry, Option<CheckpointBlob>)>,
) -> anyhow::Result<AuthorityState> {
    let contiguous = pairs
        .iter()
        .enumerate()
        .all(|(idx, (e, _))| e.body.seq == (idx as u64) + 1);
    let latest_cp_idx = pairs
        .iter()
        .enumerate()
        .skip(1)
        .rfind(|(_, (e, b))| matches!(e.body.op, LogOp::EmitCheckpoint(_)) && b.is_some())
        .map(|(i, _)| i);
    let reconstruct_from_cp = |store: &mut ClientStore,
                               cp_idx: usize|
     -> anyhow::Result<AuthorityState> {
        let genesis = &pairs[0].0;
        let spine: Vec<_> = pairs[1..cp_idx]
            .iter()
            .filter(|(e, _)| e.body.op.is_spine_op())
            .map(|(e, _)| e.clone())
            .collect();
        let (cp_entry, cp_blob_opt) = &pairs[cp_idx];
        let cp_blob = cp_blob_opt
            .as_ref()
            .expect("checkpoint blob checked present");
        let tail = &pairs[cp_idx + 1..];
        Ok(store
            .verify_and_load_cold_start_spine(group_id, genesis, &spine, cp_entry, cp_blob, tail)?)
    };
    if contiguous {
        match store.verify_and_sync_entries(group_id, pairs.clone()) {
            Ok(st) => Ok(st),
            Err(crate::CliError::Dag(hogman_dag::DagError::RollbackRejected(_)))
                if latest_cp_idx.is_some() =>
            {
                reconstruct_from_cp(store, latest_cp_idx.expect("checked Some"))
            }
            Err(err) => Err(err.into()),
        }
    } else {
        let cp_idx = latest_cp_idx.ok_or_else(|| {
            anyhow::anyhow!("compacted registry log is missing checkpoint entry/blob")
        })?;
        reconstruct_from_cp(store, cp_idx)
    }
}

/// Fetches (or extracts inline from `state`) `device_pubkey`'s [`WrappedGmk`] for
/// `(state.owner_epoch(), state.gmk_epoch())` and unwraps it against `state.key_commit()`.
///
/// Returns `(gmk, wrapped_gmk_cbor_bytes)`.
pub(crate) async fn fetch_and_unwrap_device_gmk(
    client: &RegistryClient,
    sk_transport: &Ed25519SecretKey,
    kem_kp: &HybridKemKeyPair,
    state: &AuthorityState,
    device_pubkey: &Ed25519PublicKey,
) -> anyhow::Result<(Gmk, usize)> {
    let group_id = state.group_id();
    let wrapped = match client
        .fetch_device_wrap(
            sk_transport,
            &group_id,
            state.owner_epoch(),
            state.gmk_epoch(),
            device_pubkey,
        )
        .await?
    {
        Some(w) => w,
        None => find_inline_wrap_for_device(state, device_pubkey).ok_or_else(|| {
            anyhow::anyhow!(
                "no WrappedGmk found for device {} at owner_epoch={}, gmk_epoch={}",
                device_pubkey.to_hex(),
                state.owner_epoch(),
                state.gmk_epoch()
            )
        })?,
    };
    let wrapped_gmk_bytes = wrapped.to_canonical_cbor()?.len();
    let gmk = unwrap_gmk(
        &wrapped,
        kem_kp,
        &group_id,
        state.owner_epoch(),
        state.gmk_epoch(),
        device_pubkey,
        &state.key_commit(),
    )?;
    Ok((gmk, wrapped_gmk_bytes))
}

/// Loads the locally persisted `GMK` matching `state.key_commit()` if already current, or fetches
/// and unwraps this device's rotated `WrappedGmk` for `(state.owner_epoch(), state.gmk_epoch())`
/// and persists it into `keychain` under `store`'s exclusive pen lock.
///
/// Fails closed if this device is revoked, inactive, or the pen is frozen / pending deletion.
pub async fn load_or_unwrap_verified_pen_gmk(
    store: &mut ClientStore,
    keychain: &dyn KeychainStore,
    client: &RegistryClient,
    sk_transport: &Ed25519SecretKey,
    state: &AuthorityState,
) -> anyhow::Result<Gmk> {
    if let Ok(gmk) = load_verified_pen_gmk(keychain, state) {
        return Ok(gmk);
    }
    let group_id = state.group_id();
    let device_pubkey = sk_transport.public_key();
    if state.revoked_pubkeys().contains(&device_pubkey) {
        bail!(
            "device {} is revoked in pen {} authority log; refusing to unwrap GMK",
            device_pubkey.to_hex(),
            group_id.to_hex()
        );
    }
    if state.is_frozen() {
        bail!(
            "pen {} is frozen pending RotateOwner; refusing to unwrap GMK",
            group_id.to_hex()
        );
    }
    if state.is_pending_delete() {
        bail!(
            "pen {} is pending deletion; refusing to unwrap GMK",
            group_id.to_hex()
        );
    }
    if !state.active_devices().contains_key(&device_pubkey) {
        bail!(
            "device {} is not active in pen {} authority log (seq={})",
            device_pubkey.to_hex(),
            group_id.to_hex(),
            state.head_seq()
        );
    }
    let kem_kp = load_device_hybrid_kem(keychain, group_id)?;
    let (gmk, _) =
        fetch_and_unwrap_device_gmk(client, sk_transport, &kem_kp, state, &device_pubkey).await?;
    let gmk_for_store = gmk.clone();
    store.mutate_pen_with_locked_post_commit(
        &group_id,
        None,
        |rec| {
            rec.verify_authority_state(state)?;
            if !matches!(rec.status, PenLifecycleStatus::Active) {
                return Err(crate::CliError::Config(format!(
                    "pen {} is not active; refusing to persist unwrapped GMK",
                    group_id.to_hex()
                )));
            }
            Ok(())
        },
        |_rec, _root_dir| {
            store_pen_gmk(keychain, group_id, &gmk_for_store)
                .map_err(|e| crate::CliError::Config(e.to_string()))
        },
    )?;
    Ok(gmk)
}

pub(super) fn find_inline_wrap_for_device(
    state: &AuthorityState,
    device_pubkey: &Ed25519PublicKey,
) -> Option<WrappedGmk> {
    let target_owner_epoch = state.owner_epoch();
    let target_gmk_epoch = state.gmk_epoch();
    let mut cur_gmk_epoch = 1u64;
    let mut found: Option<WrappedGmk> = None;
    for seq in 1..=state.head_seq() {
        let Some(entry) = state.entry(seq) else {
            continue;
        };
        if let Some((op_gmk_epoch, _, _)) = entry.body.op.recovery_wrap_info() {
            cur_gmk_epoch = op_gmk_epoch;
        }
        if entry.body.owner_epoch != target_owner_epoch || cur_gmk_epoch != target_gmk_epoch {
            continue;
        }
        match &entry.body.op {
            LogOp::Genesis(g) if g.initial_device_pubkey == *device_pubkey => {
                found = Some(g.initial_device_wrap.clone());
            }
            LogOp::AddDevice(a) if a.device_pubkey == *device_pubkey => {
                found = Some(a.device_wrap.clone());
            }
            _ => {}
        }
    }
    found
}

/// Decrypts the newest Layer-0 inline `EncryptedDirectory` matching `state`'s current
/// `(owner_epoch, gmk_epoch)` under `gmk`.
pub fn decrypt_latest_directory(state: &AuthorityState, gmk: &Gmk) -> Option<DirectorySnapshot> {
    let target_owner_epoch = state.owner_epoch();
    let target_gmk_epoch = state.gmk_epoch();
    for seq in (1..=state.head_seq()).rev() {
        let Some(entry) = state.entry(seq) else {
            continue;
        };
        let (op_gmk_epoch, enc_dir, alt_author) = match &entry.body.op {
            LogOp::Genesis(g) => (1, &g.directory, None),
            LogOp::RevokeDevice(r) => (r.gmk_epoch, &r.directory, None),
            LogOp::Relink(r) => (r.gmk_epoch, &r.directory, None),
            LogOp::RotateOwner(r) => (r.gmk_epoch, &r.directory, Some(r.pk_owner_new)),
            LogOp::RotateRecoveryKey(r) => (r.gmk_epoch, &r.directory, None),
            _ => continue,
        };
        if entry.body.owner_epoch != target_owner_epoch || op_gmk_epoch != target_gmk_epoch {
            continue;
        }
        if let Ok(snap) = decrypt_directory(
            gmk,
            &state.group_id(),
            entry.body.owner_epoch,
            op_gmk_epoch,
            entry.body.seq,
            &entry.body.author,
            enc_dir,
        ) {
            return Some(snap);
        }
        if let Some(pk) = alt_author
            && let Ok(snap) = decrypt_directory(
                gmk,
                &state.group_id(),
                entry.body.owner_epoch,
                op_gmk_epoch,
                entry.body.seq,
                &pk,
                enc_dir,
            )
        {
            return Some(snap);
        }
    }
    None
}
