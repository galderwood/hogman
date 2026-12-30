//! Best-effort legacy pre-v0.2.2 `owner_ek` commitment and directory publication on Owner sync.

use tracing::warn;

use hogman_dag::{
    AuthorityState, CommitOwnerEkOp, HybridKemKeyPair, LogOp, PROTOCOL_VERSION, SigAlg,
    UnsignedLogEntry, compute_owner_ek_hash,
};

use crate::ops::directory::{load_or_hydrate_directory, publish_directory_with_state};
use crate::ops::sync_reconstruct::sync_authority_state_from_registry;
use crate::ops::{
    delete_pending_owner_kem_keypair, load_owner_kem_keypair_opt,
    load_pending_owner_kem_keypair_opt, store_owner_kem_keypair, store_pending_owner_kem_keypair,
};
use crate::registry_client::RegistryClient;
use crate::state::{
    ClientStore, KeychainStore, OwnerCustodyKind, OwnerKeyAccess, PenLifecycleStatus,
};

use super::{PreparedPenSync, SyncPenOutcome};

/// Automatically upgrades a legacy pre-v0.2.2 pen on Owner sync when `state.owner_ek_hash()` is
/// `None` (or publishes missing `DirectorySnapshot.owner_ek` if already committed in Layer-0).
///
/// S8 safety contract:
/// - Stages new `owner_kem` ONLY in `KeychainSlot::pending_owner_kem_key(group_id)` before posting
///   `CommitOwnerEk` (reusing any already-staged key), promoting to `owner_kem_key` and deleting
///   the pending slot ONLY after registry acceptance.
/// - On HTTP 409 conflict, re-syncs the authority log and reconciles `state.owner_ek_hash()`
///   against both pending and active KEM slots.
/// - Best-effort / warn-only: ANY transient failure (402, conflict, pre-v0.2.2 registry rejecting
///   op 16, network error) logs a warning and NEVER fails `hogman sync`.
pub(super) async fn maybe_upgrade_legacy_owner_ek(
    store: &mut ClientStore,
    keychain: &dyn KeychainStore,
    prepared: &PreparedPenSync,
    outcome: &mut SyncPenOutcome,
    state: &mut AuthorityState,
) {
    if let Err(err) = Box::pin(maybe_upgrade_legacy_owner_ek_inner(
        store, keychain, prepared, outcome, state,
    ))
    .await
    {
        warn!(
            group_id = %state.group_id().to_hex(),
            pen = %outcome.pen_slug,
            %err,
            "legacy owner_ek auto-upgrade deferred; continuing sync"
        );
        if !hogman_client_core::is_tui_active() {
            eprintln!(
                "Warning: legacy owner_ek upgrade deferred for pen '{}': {err}",
                hogman_client_core::sanitize_cli_display(&outcome.pen_slug)
            );
        }
    }
}

async fn maybe_upgrade_legacy_owner_ek_inner(
    store: &mut ClientStore,
    keychain: &dyn KeychainStore,
    prepared: &PreparedPenSync,
    outcome: &mut SyncPenOutcome,
    state: &mut AuthorityState,
) -> anyhow::Result<()> {
    if outcome.revoked
        || outcome.frozen
        || outcome.pending_delete
        || outcome.registry_access_denied
        || state.is_frozen()
        || state.is_pending_delete()
    {
        return Ok(());
    }
    let group_id = state.group_id();

    if let Some(expected_hash) = state.owner_ek_hash() {
        let dir_owner_ek_matches = outcome
            .directory
            .as_ref()
            .and_then(|d| d.owner_ek.as_ref())
            .and_then(|ek| compute_owner_ek_hash(ek).ok())
            .as_ref()
            == Some(expected_hash);

        let has_sealed_pending = keychain
            .has_sealed_pending_owner_vault(group_id)
            .unwrap_or(false);
        let pending_to_promote = if has_sealed_pending {
            // Sealed pending vaults are promoted interactively via `reconcile_and_unlock_owner_vault`.
            None
        } else {
            match load_pending_owner_kem_keypair_opt(keychain, group_id)? {
                Some((_staged_epoch, pending_kem)) => {
                    let pending_ek = pending_kem.public_key()?;
                    if compute_owner_ek_hash(&pending_ek)? == *expected_hash {
                        Some((pending_kem, pending_ek))
                    } else {
                        None
                    }
                }
                None => None,
            }
        };

        // Fast-path G5 short-circuit: when Layer-0 already commits `owner_ek_hash`, the synced
        // directory matches, and no pending owner KEM awaits promotion, return without loading
        // `sk_owner` (or `owner_kem_key`).
        if dir_owner_ek_matches && pending_to_promote.is_none() {
            return Ok(());
        }

        let ek_to_publish = if dir_owner_ek_matches {
            None
        } else if let Some((_, ref pending_ek)) = pending_to_promote {
            Some(pending_ek.clone())
        } else {
            match load_owner_kem_keypair_opt(keychain, group_id) {
                Ok(Some(owner_kem)) => {
                    let owner_ek = owner_kem.public_key()?;
                    if compute_owner_ek_hash(&owner_ek)? == *expected_hash {
                        Some(owner_ek)
                    } else {
                        None
                    }
                }
                Ok(None) => None,
                Err(err)
                    if err
                        .downcast_ref::<crate::CliError>()
                        .is_some_and(|e| matches!(e, crate::CliError::OwnerVaultLocked { .. })) =>
                {
                    return Ok(());
                }
                Err(err) => return Err(err),
            }
        };

        if pending_to_promote.is_none() && ek_to_publish.is_none() {
            return Ok(());
        }

        // Load `sk_owner` strictly when promotion or directory publication is actually required.
        let sk_owner = match keychain.try_load_unattended(group_id)? {
            OwnerKeyAccess::Unlocked(keys) => keys.sk_owner,
            OwnerKeyAccess::Absent | OwnerKeyAccess::Locked(_) => return Ok(()),
        };
        if sk_owner.public_key() != state.pk_owner() {
            return Ok(());
        }

        if let Some((pending_kem, _)) = pending_to_promote {
            store.mutate_pen_with_locked_post_commit(
                &group_id,
                None,
                |r| {
                    if !matches!(r.status, PenLifecycleStatus::Active) {
                        return Err(crate::CliError::Config(format!(
                            "pen {} is not active; refusing to promote owner_kem_key",
                            group_id.to_hex()
                        )));
                    }
                    Ok(())
                },
                |_, _| {
                    store_owner_kem_keypair(keychain, group_id, &pending_kem)
                        .map_err(|e| crate::CliError::Config(e.to_string()))?;
                    delete_pending_owner_kem_keypair(keychain, group_id)
                        .map_err(|e| crate::CliError::Config(e.to_string()))?;
                    Ok(())
                },
            )?;
        }

        if let Some(owner_ek) = ek_to_publish {
            let client = RegistryClient::new_with_proxy(
                prepared.target_registry.clone(),
                prepared.allow_insecure_http,
                prepared.proxy_url.as_ref(),
            )?;
            let hydrated =
                load_or_hydrate_directory(store, keychain, state, Some(&client), &sk_owner).await?;
            let mut dir = hydrated.snapshot;
            dir.owner_ek = Some(owner_ek);
            let pub_out = publish_directory_with_state(
                store,
                keychain,
                state,
                Some(&client),
                &sk_owner,
                dir,
                hydrated.dir_seq.max(outcome.directory_seq),
            )
            .await?;
            outcome.directory_seq = pub_out.dir_seq;
            outcome.directory = store.get_pen(&group_id).and_then(|r| r.directory.clone());
        }
        return Ok(());
    }

    // Legacy pre-v0.2.2 pen (`state.owner_ek_hash().is_none()`): never downgrade a sealed
    // `HGO1` vault by staging plaintext `pending_owner_kem_key` slots; interactive sealed
    // legacy upgrade handles sealing `owner_kem` into `HGO1` directly.
    if keychain.inspect_owner_state(group_id)?.custody == OwnerCustodyKind::PasswordSealed {
        return Ok(());
    }

    // Legacy pre-v0.2.2 pen (`state.owner_ek_hash().is_none()`): load `sk_owner` to check active
    // ownership and auto-commit `CommitOwnerEk` + publish `DirectorySnapshot.owner_ek`.
    let sk_owner = match keychain.try_load_unattended(group_id)? {
        OwnerKeyAccess::Unlocked(keys) => keys.sk_owner,
        OwnerKeyAccess::Absent | OwnerKeyAccess::Locked(_) => return Ok(()),
    };
    if sk_owner.public_key() != state.pk_owner() {
        return Ok(());
    }

    let client = RegistryClient::new_with_proxy(
        prepared.target_registry.clone(),
        prepared.allow_insecure_http,
        prepared.proxy_url.as_ref(),
    )?;

    // Reuse any already-staged pending KEM keypair for this epoch, or generate and stage in
    // pending slot ONLY (deferring if a future-epoch RotateOwner KEM key is already staged).
    let owner_kem = match load_pending_owner_kem_keypair_opt(keychain, group_id)? {
        Some((staged_epoch, staged)) if staged_epoch == state.owner_epoch() => staged,
        Some((staged_epoch, _)) if staged_epoch > state.owner_epoch() => {
            return Ok(());
        }
        _ => {
            let fresh = HybridKemKeyPair::generate()?;
            let target_epoch = state.owner_epoch();
            store.mutate_pen_with_locked_post_commit(
                &group_id,
                None,
                |r| {
                    if !matches!(r.status, PenLifecycleStatus::Active) {
                        return Err(crate::CliError::Config(format!(
                            "pen {} is not active; refusing to stage pending owner_kem_key",
                            group_id.to_hex()
                        )));
                    }
                    Ok(())
                },
                |_, _| {
                    store_pending_owner_kem_keypair(keychain, group_id, target_epoch, &fresh)
                        .map_err(|e| crate::CliError::Config(e.to_string()))
                },
            )?;
            fresh
        }
    };
    let owner_ek = owner_kem.public_key()?;
    let owner_ek_hash = compute_owner_ek_hash(&owner_ek)?;

    let commit_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: state.head_seq() + 1,
        prev_hash: state.head_hash(),
        owner_epoch: state.owner_epoch(),
        recovery_epoch: state.recovery_epoch(),
        author: sk_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::CommitOwnerEk(CommitOwnerEkOp { owner_ek_hash }),
    }
    .sign(&sk_owner)?;

    let mut next_state = state.clone();
    next_state.apply_entry(commit_entry.clone(), None)?;
    store.persist_pending_op_if_pen_active(&commit_entry)?;
    match client
        .append_entry(&sk_owner, &group_id, &commit_entry, None, &[])
        .await
    {
        Ok(_) => {
            store.clear_pending_op(&group_id, commit_entry.body.seq)?;
            // Promote pending -> active, persist `logs/<gid>.json`, and commit `client_state.json`
            // atomically under ONE exclusive `.state.lock` ONLY after registry accepted CommitOwnerEk!
            *state = next_state;
            store.mutate_pen_with_locked_post_commit(
                &group_id,
                Some(state),
                |updated_rec| {
                    updated_rec.record_verified_authority_head(state);
                    Ok(())
                },
                |_, _| {
                    store_owner_kem_keypair(keychain, group_id, &owner_kem)
                        .map_err(|e| crate::CliError::Config(e.to_string()))?;
                    delete_pending_owner_kem_keypair(keychain, group_id)
                        .map_err(|e| crate::CliError::Config(e.to_string()))?;
                    Ok(())
                },
            )?;

            let hydrated =
                load_or_hydrate_directory(store, keychain, state, Some(&client), &sk_owner).await?;
            let mut dir = hydrated.snapshot;
            dir.owner_ek = Some(owner_ek);
            let pub_out = publish_directory_with_state(
                store,
                keychain,
                state,
                Some(&client),
                &sk_owner,
                dir,
                hydrated.dir_seq.max(outcome.directory_seq),
            )
            .await?;

            outcome.head_seq = state.head_seq();
            outcome.directory_seq = pub_out.dir_seq;
            outcome.committed_owner_ek = true;
            outcome.directory = store.get_pen(&group_id).and_then(|r| r.directory.clone());
        }
        Err(append_err) => {
            let _ = store.clear_pending_op(&group_id, commit_entry.body.seq);
            if append_err.http_status() == Some(409) {
                // Concurrent CLI/daemon sync may have already committed CommitOwnerEk:
                // re-sync authority log and reconcile pending/active owner_kem slots.
                let (resynced_state, _) =
                    sync_authority_state_from_registry(store, &client, &sk_owner, &group_id)
                        .await?;
                *state = resynced_state;
                outcome.head_seq = state.head_seq();
                if let Some(committed_hash) = state.owner_ek_hash() {
                    let matched_ek = if compute_owner_ek_hash(&owner_ek)? == *committed_hash {
                        store.mutate_pen_with_locked_post_commit(
                            &group_id,
                            None,
                            |_| Ok(()),
                            |_, _| {
                                store_owner_kem_keypair(keychain, group_id, &owner_kem)
                                    .map_err(|e| crate::CliError::Config(e.to_string()))?;
                                delete_pending_owner_kem_keypair(keychain, group_id)
                                    .map_err(|e| crate::CliError::Config(e.to_string()))?;
                                Ok(())
                            },
                        )?;
                        Some(owner_ek)
                    } else if let Some(active_kem) = load_owner_kem_keypair_opt(keychain, group_id)?
                    {
                        let active_ek = active_kem.public_key()?;
                        if compute_owner_ek_hash(&active_ek)? == *committed_hash {
                            store.mutate_pen_with_locked_post_commit(
                                &group_id,
                                None,
                                |_| Ok(()),
                                |_, _| {
                                    delete_pending_owner_kem_keypair(keychain, group_id)
                                        .map_err(|e| crate::CliError::Config(e.to_string()))
                                },
                            )?;
                            Some(active_ek)
                        } else {
                            None
                        }
                    } else {
                        None
                    };
                    if matched_ek.is_none() {
                        let _ = store.mutate_pen_with_locked_post_commit(
                            &group_id,
                            None,
                            |_| Ok(()),
                            |_, _| {
                                delete_pending_owner_kem_keypair(keychain, group_id)
                                    .map_err(|e| crate::CliError::Config(e.to_string()))
                            },
                        );
                        warn!(
                            group_id = %group_id.to_hex(),
                            pen = %outcome.pen_slug,
                            committed_owner_ek_hash = %hex::encode(committed_hash),
                            "Layer-0 committed owner_ek_hash matches neither local active nor pending owner_kem_key; run `hogman recover` to re-key owner_ek"
                        );
                        if !hogman_client_core::is_tui_active() {
                            eprintln!(
                                "Warning: pen '{}' already committed a Layer-0 owner_ek_hash that matches neither your active nor pending owner KEM key; run `hogman recover` to re-key owner_ek.",
                                hogman_client_core::sanitize_cli_display(&outcome.pen_slug),
                            );
                        }
                    }
                    if let Some(ek) = matched_ek
                        && outcome
                            .directory
                            .as_ref()
                            .and_then(|d| d.owner_ek.as_ref())
                            .and_then(|d_ek| compute_owner_ek_hash(d_ek).ok())
                            .as_ref()
                            != Some(committed_hash)
                    {
                        let hydrated = load_or_hydrate_directory(
                            store,
                            keychain,
                            state,
                            Some(&client),
                            &sk_owner,
                        )
                        .await?;
                        let mut dir = hydrated.snapshot;
                        dir.owner_ek = Some(ek);
                        let pub_out = publish_directory_with_state(
                            store,
                            keychain,
                            state,
                            Some(&client),
                            &sk_owner,
                            dir,
                            hydrated.dir_seq.max(outcome.directory_seq),
                        )
                        .await?;
                        outcome.directory_seq = pub_out.dir_seq;
                        outcome.directory =
                            store.get_pen(&group_id).and_then(|r| r.directory.clone());
                    }
                    return Ok(());
                }
            }
            return Err(append_err.into());
        }
    }

    Ok(())
}
