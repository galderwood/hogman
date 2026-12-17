//! Layer-0 authority log sync command handler (`hogman sync`) and shared registry
//! sync / checkpoint reconstruction / GMK wrap & directory decryption helpers.

use anyhow::bail;
use tracing::warn;
use url::Url;

use hogman_dag::names::validate_pen_slug;
use hogman_dag::{
    AuthorityState, CanonicalCbor, CheckpointBlob, DirectorySnapshot, Ed25519PublicKey,
    Ed25519SecretKey, Gmk, GroupId, LogOp, SignedLogEntry, WrappedGmk, decrypt_directory,
    derive_pen_transport_key, unwrap_gmk,
};

use crate::registry_client::{EntriesMeta, RegistryClient, StoredEntry};
use crate::state::{
    ClientStore, KeychainSlot, KeychainStore, LocalFileKeychain, PenClientRecord,
    PenLifecycleStatus, validate_control_plane_url,
};

use super::{
    CliContext, load_device_hybrid_kem, load_or_init_master_seed, load_owner_secret_key,
    load_pen_gmk, parse_and_validate_relays, store_pen_gmk,
};

pub(super) async fn run_sync(
    ctx: &CliContext,
    group_id: Option<String>,
    pen: Option<String>,
    registry: Option<Url>,
    save_registry: bool,
) -> anyhow::Result<()> {
    let mut store = ClientStore::open(ctx.state_dir.clone())?;
    let rec = resolve_pinned_pen(&store, group_id.as_deref(), pen.as_deref())?.clone();
    let target_registry = match registry {
        Some(ref url) => {
            validate_control_plane_url("registry", url, ctx.allow_insecure_http)?;
            url.clone()
        }
        None => rec.registry_url.clone(),
    };

    let keychain = LocalFileKeychain::open(ctx.state_dir.join("keys"))?;
    let master_seed = load_or_init_master_seed(&keychain)?;
    let sk_transport = derive_pen_transport_key(&master_seed, &rec.group_id);
    if sk_transport.public_key() != rec.device_pubkey {
        bail!(
            "derived local device_pubkey {} does not match pinned pen record {}",
            sk_transport.public_key().to_hex(),
            rec.device_pubkey.to_hex()
        );
    }
    let owner_sk_opt = load_owner_secret_key(&keychain, rec.group_id).ok();
    let client = RegistryClient::new(target_registry.clone(), ctx.allow_insecure_http)?;

    let fetch_res = client
        .fetch_entries_paginated(&sk_transport, &rec.group_id, 0)
        .await;

    let (stored_entries, meta, auth_sk) = match fetch_res {
        Ok((entries, meta)) => (entries, meta, &sk_transport),
        Err(err) if err.http_status() == Some(403) => {
            if let Some(ref sk_owner) = owner_sk_opt
                && let Ok((entries, meta)) = client
                    .fetch_entries_paginated(sk_owner, &rec.group_id, 0)
                    .await
            {
                (entries, meta, sk_owner)
            } else {
                let previously_active = rec.head_seq > 0
                    || rec.gmk_epoch > 0
                    || rec.is_quarantined()
                    || load_pen_gmk(&keychain, rec.group_id)?.is_some();
                if !previously_active {
                    return Err(err.into());
                }
                // NEVER wipe GMK or quarantine on a bare unsigned HTTP 403 from
                // hogman-registry (zero cloud kill-switch). Only wipe & quarantine if
                // cryptographically verified Layer-0 AuthorityState confirms revocation!
                if let Some(local_state) = store.load_pen_authority_log(&rec.group_id)? {
                    let local_revoked = local_state
                        .revoked_pubkeys()
                        .contains(&rec.device_pubkey);
                    if local_revoked {
                        keychain.delete_secret(&KeychainSlot::pen_gmk(rec.group_id))?;
                        store.quarantine_pen(
                            &rec.group_id,
                            "RevokeDevice(self) confirmed in verified Layer-0 authority log",
                            Some(local_state.head_seq()),
                        )?;
                        if ctx.json {
                            println!(
                                "{}",
                                serde_json::to_string_pretty(&serde_json::json!({
                                    "group_id": rec.group_id.to_hex(),
                                    "head_seq": local_state.head_seq(),
                                    "owner_epoch": local_state.owner_epoch(),
                                    "gmk_epoch": local_state.gmk_epoch(),
                                    "device_pubkey": rec.device_pubkey.to_hex(),
                                    "wrapped_gmk_bytes": 0,
                                    "gmk_unwrap_ok": false,
                                    "revoked": true,
                                    "layer0_revocation_confirmed": true,
                                    "registry_access_denied": true,
                                    "allowed_relay_urls": Vec::<String>::new(),
                                }))?
                            );
                        } else {
                            println!(
                                "Device {} revocation confirmed in Layer-0 at seq={} (GMK wiped; pen Quarantined).",
                                rec.device_pubkey.to_hex(),
                                local_state.head_seq()
                            );
                        }
                        return Ok(());
                    }
                    if local_state.is_frozen() {
                        keychain.delete_secret(&KeychainSlot::pen_gmk(rec.group_id))?;
                        let mut frozen_rec = store
                            .get_pen(&rec.group_id)
                            .cloned()
                            .unwrap_or_else(|| rec.clone());
                        frozen_rec.zeroize_gmk_and_caches();
                        frozen_rec.status = PenLifecycleStatus::Frozen {
                            equiv_seq: local_state
                                .equiv_seq()
                                .unwrap_or(local_state.head_seq()),
                        };
                        store.upsert_pen(frozen_rec)?;
                        if ctx.json {
                            println!(
                                "{}",
                                serde_json::to_string_pretty(&serde_json::json!({
                                    "group_id": rec.group_id.to_hex(),
                                    "head_seq": local_state.head_seq(),
                                    "owner_epoch": local_state.owner_epoch(),
                                    "gmk_epoch": local_state.gmk_epoch(),
                                    "device_pubkey": rec.device_pubkey.to_hex(),
                                    "wrapped_gmk_bytes": 0,
                                    "gmk_unwrap_ok": false,
                                    "revoked": false,
                                    "layer0_revocation_confirmed": true,
                                    "registry_access_denied": true,
                                    "allowed_relay_urls": Vec::<String>::new(),
                                }))?
                            );
                        } else {
                            println!(
                                "Pen {} frozen by verified Layer-0 equivocation at seq={} (GMK wiped pending RotateOwner).",
                                rec.group_id.to_hex(),
                                local_state.head_seq()
                            );
                        }
                        return Ok(());
                    }
                }

                warn!(
                    group_id = %rec.group_id.to_hex(),
                    device_pubkey = %rec.device_pubkey.to_hex(),
                    "hogman-registry returned HTTP 403 Forbidden without signed Layer-0 revocation proof; preserving local GMK and pen state"
                );
                let preserved_relays: Vec<String> = rec
                    .allowed_relay_urls
                    .iter()
                    .map(Url::to_string)
                    .collect();
                if ctx.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "group_id": rec.group_id.to_hex(),
                            "head_seq": rec.head_seq,
                            "owner_epoch": rec.owner_epoch,
                            "gmk_epoch": rec.gmk_epoch,
                            "device_pubkey": rec.device_pubkey.to_hex(),
                            "wrapped_gmk_bytes": 0,
                            "gmk_unwrap_ok": false,
                            "revoked": false,
                            "layer0_revocation_confirmed": false,
                            "registry_access_denied": true,
                            "allowed_relay_urls": preserved_relays,
                        }))?
                    );
                } else {
                    println!(
                        "Registry denied access (HTTP 403) for device {} in pen {} without signed Layer-0 revocation; local GMK and state preserved.",
                        rec.device_pubkey.to_hex(),
                        rec.group_id.to_hex()
                    );
                }
                return Ok(());
            }
        }
        Err(err) => return Err(err.into()),
    };

    let state = reconstruct_and_verify_entries(
        &mut store,
        &client,
        auth_sk,
        &rec.group_id,
        stored_entries,
    )
    .await?;

    let device_revoked = state.revoked_pubkeys().contains(&rec.device_pubkey);
    if device_revoked {
        keychain.delete_secret(&KeychainSlot::pen_gmk(rec.group_id))?;
        store.save_pen_authority_log(&state)?;
        store.quarantine_pen(
            &rec.group_id,
            "RevokeDevice(self) confirmed in Layer-0 authority log",
            Some(state.head_seq()),
        )?;
        if ctx.json {
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "group_id": rec.group_id.to_hex(),
                    "head_seq": state.head_seq(),
                    "owner_epoch": state.owner_epoch(),
                    "gmk_epoch": state.gmk_epoch(),
                    "device_pubkey": rec.device_pubkey.to_hex(),
                    "wrapped_gmk_bytes": 0,
                    "gmk_unwrap_ok": false,
                    "revoked": true,
                    "layer0_revocation_confirmed": true,
                    "registry_access_denied": false,
                    "allowed_relay_urls": Vec::<String>::new(),
                }))?
            );
        } else {
            println!(
                "Device {} revoked in Layer-0 at seq={} (GMK wiped; pen Quarantined).",
                rec.device_pubkey.to_hex(),
                state.head_seq()
            );
        }
        return Ok(());
    }

    if !state.active_devices().contains_key(&rec.device_pubkey) {
        bail!(
            "device {} is not active in pen {} authority log (seq={})",
            rec.device_pubkey.to_hex(),
            rec.group_id.to_hex(),
            state.head_seq()
        );
    }

    if state.is_frozen() {
        keychain.delete_secret(&KeychainSlot::pen_gmk(rec.group_id))?;
        let mut frozen_rec = store
            .get_pen(&rec.group_id)
            .cloned()
            .unwrap_or_else(|| rec.clone());
        frozen_rec.zeroize_gmk_and_caches();
        frozen_rec.status = PenLifecycleStatus::Frozen {
            equiv_seq: state.equiv_seq().unwrap_or(state.head_seq()),
        };
        store.upsert_pen(frozen_rec)?;
        store.save_pen_authority_log(&state)?;
        if ctx.json {
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "group_id": rec.group_id.to_hex(),
                    "head_seq": state.head_seq(),
                    "owner_epoch": state.owner_epoch(),
                    "gmk_epoch": state.gmk_epoch(),
                    "device_pubkey": rec.device_pubkey.to_hex(),
                    "wrapped_gmk_bytes": 0,
                    "gmk_unwrap_ok": false,
                    "revoked": false,
                    "layer0_revocation_confirmed": true,
                    "registry_access_denied": false,
                    "allowed_relay_urls": Vec::<String>::new(),
                }))?
            );
        } else {
            println!(
                "Pen {} frozen by verified Layer-0 equivocation at seq={} (GMK wiped pending RotateOwner).",
                rec.group_id.to_hex(),
                state.head_seq()
            );
        }
        return Ok(());
    }

    let wrapped = match client
        .fetch_device_wrap(
            &sk_transport,
            &rec.group_id,
            state.owner_epoch(),
            state.gmk_epoch(),
            &rec.device_pubkey,
        )
        .await?
    {
        Some(w) => w,
        None => find_inline_wrap_for_device(&state, &rec.device_pubkey).ok_or_else(|| {
            anyhow::anyhow!(
                "no WrappedGmk found for device {} at owner_epoch={}, gmk_epoch={}",
                rec.device_pubkey.to_hex(),
                state.owner_epoch(),
                state.gmk_epoch()
            )
        })?,
    };
    let wrapped_gmk_bytes = wrapped.to_canonical_cbor()?.len();
    let kem_kp = load_device_hybrid_kem(&keychain, rec.group_id)?;
    let gmk = unwrap_gmk(
        &wrapped,
        &kem_kp,
        &rec.group_id,
        state.owner_epoch(),
        state.gmk_epoch(),
        &rec.device_pubkey,
        &state.key_commit(),
    )?;
    store_pen_gmk(&keychain, rec.group_id, &gmk)?;

    let decrypted_dir = decrypt_latest_directory(&state, &gmk);
    let allowed_relays = parse_and_validate_relays(
        &meta.allowed_relay_urls,
        ctx.allow_insecure_http,
    )?;

    let mut updated_rec = store
        .get_pen(&rec.group_id)
        .cloned()
        .unwrap_or_else(|| rec.clone());
    if save_registry {
        updated_rec.registry_url = target_registry;
    }
    updated_rec.head_seq = state.head_seq();
    updated_rec.head_hash = state.head_hash();
    updated_rec.owner_epoch = state.owner_epoch();
    updated_rec.min_owner_epoch = updated_rec.min_owner_epoch.max(state.owner_epoch());
    updated_rec.recovery_epoch = state.recovery_epoch();
    updated_rec.gmk_epoch = state.gmk_epoch();
    updated_rec.pk_owner = state.pk_owner();
    updated_rec.pk_recovery = state.pk_recovery();
    if !allowed_relays.is_empty() {
        updated_rec.allowed_relay_urls = allowed_relays;
    }
    updated_rec.status = if state.is_frozen() {
        PenLifecycleStatus::Frozen {
            equiv_seq: state.equiv_seq().unwrap_or(state.head_seq()),
        }
    } else {
        PenLifecycleStatus::Active
    };
    if let Some(dir) = decrypted_dir {
        let placeholder_slug = format!("pen-{}", &rec.group_id.to_hex()[..12]);
        if updated_rec.pen_slug == placeholder_slug && validate_pen_slug(&dir.pen_slug).is_ok() {
            updated_rec.pen_slug = dir.pen_slug.clone();
        }
        updated_rec.directory = Some(dir);
    }
    store.upsert_pen(updated_rec)?;
    store.save_pen_authority_log(&state)?;

    if ctx.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "group_id": rec.group_id.to_hex(),
                "head_seq": state.head_seq(),
                "owner_epoch": state.owner_epoch(),
                "gmk_epoch": state.gmk_epoch(),
                "device_pubkey": rec.device_pubkey.to_hex(),
                "wrapped_gmk_bytes": wrapped_gmk_bytes,
                "gmk_unwrap_ok": true,
                "revoked": false,
                "layer0_revocation_confirmed": false,
                "registry_access_denied": false,
                "allowed_relay_urls": meta.allowed_relay_urls,
            }))?
        );
    } else {
        println!(
            "Synced pen {} (head_seq={}, owner_epoch={}, gmk_epoch={}, wrap={} B, GMK unwrapped OK).",
            rec.group_id.to_hex(),
            state.head_seq(),
            state.owner_epoch(),
            state.gmk_epoch(),
            wrapped_gmk_bytes,
        );
    }
    Ok(())
}

fn resolve_pinned_pen<'a>(
    store: &'a ClientStore,
    group_id: Option<&str>,
    pen: Option<&str>,
) -> anyhow::Result<&'a PenClientRecord> {
    match (group_id, pen) {
        (Some(gid_hex), Some(slug)) => {
            let gid = GroupId::from_hex(gid_hex)?;
            let by_gid = store.get_pen(&gid).ok_or_else(|| {
                anyhow::anyhow!("unpinned pen {gid_hex}; run `hogman init` or `hogman join` first")
            })?;
            if by_gid.pen_slug != slug {
                bail!(
                    "--group-id {gid_hex} refers to pen '{}', not '--pen {slug}'",
                    by_gid.pen_slug
                );
            }
            Ok(by_gid)
        }
        (Some(gid_hex), None) => {
            let gid = GroupId::from_hex(gid_hex)?;
            store.get_pen(&gid).ok_or_else(|| {
                anyhow::anyhow!("unpinned pen {gid_hex}; run `hogman init` or `hogman join` first")
            })
        }
        (None, Some(slug)) => store
            .find_by_slug(slug)
            .ok_or_else(|| anyhow::anyhow!("pen '{slug}' not found in local state")),
        (None, None) => bail!("pass either --group-id <hex64> or --pen <slug>"),
    }
}

pub(super) async fn sync_owner_log_or_local(
    store: &mut ClientStore,
    rec: &PenClientRecord,
    sk_owner: &Ed25519SecretKey,
    allow_insecure_http: bool,
    offline: bool,
) -> anyhow::Result<(AuthorityState, Option<RegistryClient>)> {
    if offline {
        let state = store
            .load_pen_authority_log(&rec.group_id)?
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "no local authority log found for pen '{}' in --offline mode",
                    rec.pen_slug
                )
            })?;
        Ok((state, None))
    } else {
        let client = RegistryClient::new(rec.registry_url.clone(), allow_insecure_http)?;
        let (state, _meta) =
            sync_authority_state_from_registry(store, &client, sk_owner, &rec.group_id).await?;
        Ok((state, Some(client)))
    }
}

pub(super) async fn sync_authority_state_from_registry(
    store: &mut ClientStore,
    client: &RegistryClient,
    signer_sk: &Ed25519SecretKey,
    group_id: &GroupId,
) -> anyhow::Result<(AuthorityState, EntriesMeta)> {
    let (stored, meta) = client
        .fetch_entries_paginated(signer_sk, group_id, 0)
        .await?;
    let state =
        reconstruct_and_verify_entries(store, client, signer_sk, group_id, stored).await?;
    Ok((state, meta))
}

async fn reconstruct_and_verify_entries(
    store: &mut ClientStore,
    client: &RegistryClient,
    signer_sk: &Ed25519SecretKey,
    group_id: &GroupId,
    mut stored: Vec<StoredEntry>,
) -> anyhow::Result<AuthorityState> {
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
    let reconstruct_from_cp =
        |store: &mut ClientStore, cp_idx: usize| -> anyhow::Result<AuthorityState> {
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
            Ok(store.verify_and_load_cold_start_spine(
                group_id, genesis, &spine, cp_entry, cp_blob, tail,
            )?)
        };
    let state = if contiguous {
        match store.verify_and_sync_entries(group_id, pairs.clone()) {
            Ok(st) => st,
            Err(crate::CliError::Dag(hogman_dag::DagError::RollbackRejected(_)))
                if latest_cp_idx.is_some() =>
            {
                // Active chain after RotateOwner rollback past a GMK-rotating op may jump over
                // rolled-back gmk_epochs; verify cleanly via spine + checkpoint.
                reconstruct_from_cp(store, latest_cp_idx.expect("checked Some"))?
            }
            Err(err) => return Err(err.into()),
        }
    } else {
        let cp_idx = latest_cp_idx.ok_or_else(|| {
            anyhow::anyhow!("compacted registry log is missing checkpoint entry/blob")
        })?;
        reconstruct_from_cp(store, cp_idx)?
    };
    Ok(state)
}

fn find_inline_wrap_for_device(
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

fn decrypt_latest_directory(state: &AuthorityState, gmk: &Gmk) -> Option<DirectorySnapshot> {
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
