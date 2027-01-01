//! Checkpoint/spine authority state reconstruction, inline wrap lookup, and
//! Layer-0 inline `EncryptedDirectory` decryption helpers for [`super::sync`].

use anyhow::bail;
use tracing::debug;

use hogman_dag::{
    AuthorityState, CanonicalCbor, CheckpointBlob, DirectorySnapshot, Ed25519PublicKey,
    Ed25519SecretKey, Gmk, GroupId, HybridKemKeyPair, LogOp, SignedLogEntry, WrappedGmk,
    decrypt_directory, unwrap_gmk,
};

use crate::ops::{load_device_hybrid_kem, load_verified_pen_gmk, store_pen_gmk};
use crate::registry_client::{EntriesMeta, RegistryClient, StoredEntry};
use crate::state::{ClientStore, HotKeychainStore, PenClientRecord, PenLifecycleStatus};

/// User-facing upgrade message returned whenever syncing or decoding a pen fails with
/// `DagError::CanonicalCbor` (for example, an unknown newer Layer-0 op or field, `#4680` §1).
pub const NEWER_FORMAT_UPGRADE_MSG: &str =
    "this pen uses a newer Hogman format; run: hogman update";

/// User-facing upgrade message returned when a Phase-A binary is asked to perform a write
/// that requires Phase-B identity writer logic on a pen already carrying Phase-B identity
/// metadata (`#6266`).
pub const PHASE_B_IDENTITY_UPGRADE_MSG: &str =
    "this pen uses a newer Hogman identity format; run: hogman update";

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

/// Fetches paginated active Layer-0 entries (using fail-closed incremental `since_seq` when
/// local verified state matches all pinned invariants, falling back to `since_seq = 0` on any
/// mismatch, gap, or verification error) and persists `logs/<group_id>.json` only when the
/// authority log changed (or is missing on disk).
pub async fn sync_authority_state_from_registry(
    store: &mut ClientStore,
    client: &RegistryClient,
    signer_sk: &Ed25519SecretKey,
    group_id: &GroupId,
) -> anyhow::Result<(AuthorityState, EntriesMeta)> {
    let local_state = store
        .load_pen_authority_log_readonly(group_id)
        .ok()
        .flatten();
    sync_authority_state_from_registry_with_local(store, client, signer_sk, group_id, local_state)
        .await
}

/// Same as [`sync_authority_state_from_registry`], reusing an already-loaded/cached local
/// verified [`AuthorityState`] when available so callers avoid reading and replaying
/// `logs/<group_id>.json` twice.
pub async fn sync_authority_state_from_registry_with_local(
    store: &mut ClientStore,
    client: &RegistryClient,
    signer_sk: &Ed25519SecretKey,
    group_id: &GroupId,
    local_state: Option<AuthorityState>,
) -> anyhow::Result<(AuthorityState, EntriesMeta)> {
    let rec = store
        .get_pen(group_id)
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("pen not found in client store"))?;
    let (state, meta, changed) =
        fetch_and_apply_incremental_or_full(client, signer_sk, &rec, local_state)
            .await
            .map_err(map_canonical_cbor_upgrade_error)?;
    rec.verify_authority_state(&state)
        .map_err(|e| map_canonical_cbor_upgrade_error(e.into()))?;
    if changed || !store.authority_log_path(group_id).exists() {
        store
            .save_pen_authority_log(&state)
            .map_err(|e| map_canonical_cbor_upgrade_error(e.into()))?;
    }
    Ok((state, meta))
}

/// Strict preconditions required before attempting an incremental `since_seq = local_state.head_seq()`
/// fetch against `hogman-registry` (`PERF-002`).
fn can_attempt_incremental_sync(rec: &PenClientRecord, local_state: &AuthorityState) -> bool {
    matches!(rec.status, PenLifecycleStatus::Active)
        && rec.head_seq > 0
        && local_state.head_seq() > 0
        && local_state.head_seq() == rec.head_seq
        && local_state.head_hash() == rec.head_hash
        && local_state.owner_epoch() == rec.owner_epoch
        && !local_state.is_frozen()
        && !local_state.is_pending_delete()
        && rec.verify_authority_state(local_state).is_ok()
}

/// Fail-closed incremental-or-full Layer-0 fetch and verification helper (`PERF-002`).
///
/// When `local_state` satisfies all strict incremental preconditions, requests
/// `since_seq = local_state.head_seq()` first:
/// - Empty response: returns `(local_state, meta, false)` ONLY if `meta` matches all 6 head/epoch/frozen
///   fields (`head_seq`, `head_hash`, `owner_epoch`, `recovery_epoch`, `gmk_epoch`, `frozen`); on ANY
///   mismatch (rollback, fork, empty-page lie, or freeze state change), falls back cleanly to
///   `since_seq = 0`.
/// - Non-empty response: verifies strict contiguity (`stored[0].seq == local_head + 1` and
///   `stored[0].prev_hash == local_head_hash`), fetches any `CheckpointBlob`s, applies every entry
///   to `local_state`, and verifies post-apply head/epoch/pin agreement; on ANY gap, mismatch, or
///   apply error, falls back cleanly to `since_seq = 0`.
///
/// Propagates HTTP / transport / canonical-CBOR errors from `fetch_entries_paginated` directly so
/// callers (e.g. HTTP 403 `sk_owner` fallback and `hogman leave`) preserve exact status handling.
pub(super) async fn fetch_and_apply_incremental_or_full(
    client: &RegistryClient,
    signer_sk: &Ed25519SecretKey,
    rec: &PenClientRecord,
    local_state: Option<AuthorityState>,
) -> anyhow::Result<(AuthorityState, EntriesMeta, bool)> {
    if let Some(local) = local_state.filter(|st| can_attempt_incremental_sync(rec, st)) {
        let since_seq = local.head_seq();
        let (mut stored, meta) = client
            .fetch_entries_paginated(signer_sk, &rec.group_id, since_seq)
            .await?;

        if stored.is_empty() {
            if meta.head_seq == local.head_seq()
                && meta.head_hash == local.head_hash()
                && meta.owner_epoch == local.owner_epoch()
                && meta.recovery_epoch == local.recovery_epoch()
                && meta.gmk_epoch == local.gmk_epoch()
                && meta.frozen == local.is_frozen()
            {
                return Ok((local, meta, false));
            }
            debug!(
                group_id = %rec.group_id.to_hex(),
                local_head_seq = local.head_seq(),
                meta_head_seq = meta.head_seq,
                meta_frozen = meta.frozen,
                "incremental empty-delta metadata mismatch; falling back to full since_seq=0 sync"
            );
        } else {
            stored.sort_by_key(|e| e.seq);
            let contiguous_head = local
                .head_seq()
                .checked_add(1)
                .is_some_and(|next_seq| stored[0].entry.body.seq == next_seq)
                && stored[0].entry.body.prev_hash == local.head_hash();
            if contiguous_head {
                match fetch_entry_checkpoint_pairs(client, signer_sk, &rec.group_id, stored).await {
                    Ok(pairs) => {
                        let mut candidate = local;
                        let mut applied_ok = true;
                        for (entry, blob) in pairs {
                            if let Err(err) = candidate.apply_entry(entry, blob) {
                                debug!(
                                    group_id = %rec.group_id.to_hex(),
                                    %err,
                                    "incremental apply_entry failed; falling back to full since_seq=0 sync"
                                );
                                applied_ok = false;
                                break;
                            }
                        }
                        if applied_ok
                            && candidate.head_seq() == meta.head_seq
                            && candidate.head_hash() == meta.head_hash
                            && candidate.owner_epoch() == meta.owner_epoch
                            && candidate.recovery_epoch() == meta.recovery_epoch
                            && candidate.gmk_epoch() == meta.gmk_epoch
                            && candidate.is_frozen() == meta.frozen
                            && rec.verify_authority_state(&candidate).is_ok()
                        {
                            return Ok((candidate, meta, true));
                        }
                        debug!(
                            group_id = %rec.group_id.to_hex(),
                            "incremental post-apply verification mismatch; falling back to full since_seq=0 sync"
                        );
                    }
                    Err(err) => {
                        if is_canonical_cbor_error(&err) {
                            return Err(err);
                        }
                        debug!(
                            group_id = %rec.group_id.to_hex(),
                            %err,
                            "incremental checkpoint fetch failed; falling back to full since_seq=0 sync"
                        );
                    }
                }
            } else {
                debug!(
                    group_id = %rec.group_id.to_hex(),
                    local_head_seq = local.head_seq(),
                    first_delta_seq = stored[0].entry.body.seq,
                    "incremental delta gap or prev_hash mismatch; falling back to full since_seq=0 sync"
                );
            }
        }
    }

    let (stored, meta) = client
        .fetch_entries_paginated(signer_sk, &rec.group_id, 0)
        .await?;
    let pairs = fetch_entry_checkpoint_pairs(client, signer_sk, &rec.group_id, stored).await?;
    let state = reconstruct_verified_state_for_record(rec, pairs)?;
    Ok((state, meta, true))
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
        let mut iter = pairs.into_iter();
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
    } else {
        let cp_idx = latest_cp_idx.ok_or_else(|| {
            anyhow::anyhow!("compacted registry log is missing checkpoint entry/blob")
        })?;
        reconstruct_from_cp(cp_idx)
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
                "no encrypted pen key found for device {} (owner epoch {}, key epoch {}); run `hogman status --sync` or ask the pen owner to re-enroll this device with `hogman open`",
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
    keychain: &dyn HotKeychainStore,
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
            "device {} has been revoked in pen {}; refusing to unlock pen encryption key (re-enroll with `hogman open` -> `hogman knock` -> `hogman inbox approve`)",
            device_pubkey.to_hex(),
            group_id.to_hex()
        );
    }
    if state.is_frozen() {
        bail!(
            "pen {} is frozen due to a security conflict; run `hogman pen recover` with your 24-word recovery phrase",
            group_id.to_hex()
        );
    }
    if state.is_pending_delete() {
        bail!(
            "pen {} is pending deletion; run `hogman pen cancel-delete` to restore it",
            group_id.to_hex()
        );
    }
    if !state.active_devices().contains_key(&device_pubkey) {
        bail!(
            "device {} is not active in pen {} (seq={}); run `hogman status --sync` or re-enroll with `hogman open`",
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
                    "pen {} is not active; refusing to save unlocked pen encryption key (run `hogman status --sync` or `hogman pen recover`)",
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
///
/// AEAD authentication failures (`DagError::Crypto`) fall back cleanly to `alt_author` (e.g.
/// `RotateOwner` encrypted with `pk_owner_new`) or earlier entries, whereas `DagError::CanonicalCbor`
/// after successful AEAD decryption propagates fail-closed via [`map_canonical_cbor_upgrade_error`]
/// so older clients receive an explicit upgrade error instead of silently dropping the directory.
pub fn decrypt_latest_directory(
    state: &AuthorityState,
    gmk: &Gmk,
) -> anyhow::Result<Option<DirectorySnapshot>> {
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
        match decrypt_directory(
            gmk,
            &state.group_id(),
            entry.body.owner_epoch,
            op_gmk_epoch,
            entry.body.seq,
            &entry.body.author,
            enc_dir,
        ) {
            Ok(snap) => return Ok(Some(snap)),
            Err(err @ hogman_dag::DagError::CanonicalCbor(_)) => {
                return Err(map_canonical_cbor_upgrade_error(err.into()));
            }
            Err(_) => {}
        }
        if let Some(pk) = alt_author {
            match decrypt_directory(
                gmk,
                &state.group_id(),
                entry.body.owner_epoch,
                op_gmk_epoch,
                entry.body.seq,
                &pk,
                enc_dir,
            ) {
                Ok(snap) => return Ok(Some(snap)),
                Err(err @ hogman_dag::DagError::CanonicalCbor(_)) => {
                    return Err(map_canonical_cbor_upgrade_error(err.into()));
                }
                Err(_) => {}
            }
        }
    }
    Ok(None)
}
