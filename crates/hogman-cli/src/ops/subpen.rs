//! High-level Sub-Pen handle membership operations (`subpen_add_handle` & `subpen_remove_handle`)
//! supporting both personal handles (all active devices) and server handles (auto-chaining
//! 90-day Sub-Pen `CertGrant`s on add and revoking all Sub-Pen grants on remove, `#4424`, `#4430`,
//! `#4433`, `#4434`).

use anyhow::bail;
use serde::Serialize;

use hogman_dag::{
    AuthorityState, CertGrantScope, Ed25519PublicKey, Ed25519SecretKey, GrantId, GroupId,
    IssueCertGrantOp, LogOp, PROTOCOL_VERSION, RevokeGrantOp, SigAlg, SubPenAddMemberOp, SubPenId,
    SubPenRemoveMemberOp, UnsignedLogEntry, derive_pen_transport_key, sign_acme_subpen_grant,
};

use crate::state::{AutoRenewGrantRecord, AutoRenewScope, ClientStore, KeychainStore};

use super::approve::AUTO_SERVER_CERT_GRANT_TTL_DAYS;
use super::directory::load_or_hydrate_directory;
use super::resolve::{
    PenTarget, ResolveDeviceOpts, ResolvedDeviceCandidate, resolve_target_devices,
    resolve_verified_subpen,
};
use super::sync::sync_owner_log_or_local;
use super::{load_or_init_master_seed, load_owner_secret_key, resolve_pen, unix_now_secs};

/// Outcome of adding a handle/device to a Sub-Pen via [`subpen_add_handle`].
#[derive(Debug, Clone, Serialize)]
pub struct SubpenAddOutcome {
    pub group_id: GroupId,
    pub pen_slug: String,
    pub subpen_id: SubPenId,
    pub subpen_slug: String,
    pub target_devices: Vec<Ed25519PublicKey>,
    pub added_devices: Vec<Ed25519PublicKey>,
    pub issued_grants: Vec<GrantId>,
    pub auto_renew_enabled: bool,
    pub head_seq: u64,
    pub registry_synced: bool,
}

/// Outcome of removing a handle/device from a Sub-Pen via [`subpen_remove_handle`].
#[derive(Debug, Clone, Serialize)]
pub struct SubpenRemoveOutcome {
    pub group_id: GroupId,
    pub pen_slug: String,
    pub subpen_id: SubPenId,
    pub subpen_slug: String,
    pub target_devices: Vec<Ed25519PublicKey>,
    pub removed_devices: Vec<Ed25519PublicKey>,
    pub revoked_grants: Vec<GrantId>,
    pub head_seq: u64,
    pub registry_synced: bool,
}

/// Loads `sk_owner` if present in local keychain, otherwise derives this device's transport key
/// (`sk_transport`) so an authorized `SubPenAdmin` can execute Sub-Pen operations without
/// possessing `sk_owner`.
pub(super) fn load_owner_or_device_signer(
    keychain: &dyn KeychainStore,
    group_id: GroupId,
    expected_device_pubkey: Ed25519PublicKey,
) -> anyhow::Result<(Ed25519SecretKey, bool)> {
    if let Ok(sk_owner) = load_owner_secret_key(keychain, group_id) {
        return Ok((sk_owner, true));
    }
    let master_seed = load_or_init_master_seed(keychain)?;
    let sk_transport = derive_pen_transport_key(&master_seed, &group_id);
    if sk_transport.public_key() != expected_device_pubkey {
        bail!(
            "derived local device_pubkey {} does not match pinned pen record {}",
            sk_transport.public_key().to_hex(),
            expected_device_pubkey.to_hex()
        );
    }
    Ok((sk_transport, false))
}

/// Verifies `signer_pk` is either `state.pk_owner()` OR an active `SubPenAdmin` for `subpen_id`.
/// Fails closed if the local key is neither (including a `SubPenAdmin` of a DIFFERENT Sub-Pen!).
pub(super) fn verify_subpen_authority(
    state: &AuthorityState,
    signer_pk: &Ed25519PublicKey,
    subpen_id: &SubPenId,
    subpen_slug: &str,
) -> anyhow::Result<()> {
    if *signer_pk == state.pk_owner() || state.is_subpen_admin_active(signer_pk, subpen_id) {
        return Ok(());
    }
    bail!(
        "local key {} is neither pen owner nor active SubPenAdmin for Sub-Pen '{subpen_slug}'",
        signer_pk.to_hex()
    );
}

/// Preview of devices affected by `hogman subpen add` / `remove` for operator confirmation
/// prompts (`#4424`, `#4433` #5).
#[derive(Debug, Clone)]
pub struct PreparedSubpenHandleTarget {
    pub pen_slug: String,
    pub pen_apex: String,
    pub subpen_slug: String,
    pub devices: Vec<ResolvedDeviceCandidate>,
    pub cert_scope_pattern: String,
}

/// Resolves `<handle|machine|64hex>` against Layer-0 verified state + directory for
/// `hogman subpen add` / `remove` interactive confirmation prompts (`#4433` #5).
pub async fn prepare_subpen_handle_targets(
    store: &mut ClientStore,
    keychain: &dyn KeychainStore,
    pen_target: &PenTarget,
    handle_or_device: &str,
    offline: bool,
    allow_insecure_http: bool,
) -> anyhow::Result<PreparedSubpenHandleTarget> {
    let subpen_slug = pen_target.subpen_slug.as_deref().ok_or_else(|| {
        anyhow::anyhow!(
            "Sub-Pen target must include '/<subpen>' (got '{}')",
            pen_target.display_target()
        )
    })?;
    let rec = resolve_pen(store, &pen_target.pen_slug)?.clone();
    let (signer_sk, _) = load_owner_or_device_signer(keychain, rec.group_id, rec.device_pubkey)?;
    let (state, client_opt) =
        sync_owner_log_or_local(store, &rec, &signer_sk, allow_insecure_http, offline).await?;
    if state.is_frozen() {
        bail!("pen '{}' is frozen pending RotateOwner", rec.pen_slug);
    }
    let hydrated =
        load_or_hydrate_directory(store, keychain, &state, client_opt.as_ref(), &signer_sk).await?;
    let (subpen_id, _, _) = resolve_verified_subpen(&state, &hydrated.snapshot, subpen_slug)?;
    verify_subpen_authority(&state, &signer_sk.public_key(), &subpen_id, subpen_slug)?;
    let devices = resolve_target_devices(
        &state,
        &hydrated.snapshot,
        handle_or_device,
        ResolveDeviceOpts::default(),
    )?
    .into_unambiguous_devices(handle_or_device)?;
    if devices.is_empty() {
        bail!("no active devices matched '{handle_or_device}'");
    }
    let cert_scope_pattern = format!("*--{subpen_slug}--{}.{}", rec.pen_slug, rec.pen_apex);
    Ok(PreparedSubpenHandleTarget {
        pen_slug: rec.pen_slug,
        pen_apex: rec.pen_apex,
        subpen_slug: subpen_slug.to_owned(),
        devices,
        cert_scope_pattern,
    })
}

/// Adds a member handle or device (`<handle|machine-name|64-hex>`) to `<pen>/<subpen>`.
///
/// - For personal handles: appends `SubPenAddMemberOp` for each active device not yet a member.
/// - For server handles (`is_host_active`): appends `SubPenAddMemberOp` (if not yet a member)
///   AND chains a 90-day Sub-Pen `IssueCertGrantOp` (auto-loading verified `scope_salt` +
///   `dns_scope_commit` from `DirectorySnapshot`), recording a local-only `0600`
///   [`AutoRenewGrantRecord`] unless `no_auto_renew == true` (`#4416`, `#4424`, `#4433`).
#[allow(clippy::too_many_arguments)]
pub async fn subpen_add_handle(
    store: &mut ClientStore,
    keychain: &dyn KeychainStore,
    pen_target: &PenTarget,
    handle_or_device: &str,
    no_auto_renew: bool,
    offline: bool,
    allow_insecure_http: bool,
) -> anyhow::Result<SubpenAddOutcome> {
    let subpen_slug = pen_target.subpen_slug.as_deref().ok_or_else(|| {
        anyhow::anyhow!(
            "Sub-Pen target must include '/<subpen>' (got '{}')",
            pen_target.display_target()
        )
    })?;
    let rec = resolve_pen(store, &pen_target.pen_slug)?.clone();
    let (signer_sk, _) = load_owner_or_device_signer(keychain, rec.group_id, rec.device_pubkey)?;

    let (mut state, client_opt) =
        sync_owner_log_or_local(store, &rec, &signer_sk, allow_insecure_http, offline).await?;
    if state.is_frozen() {
        bail!("pen '{}' is frozen pending RotateOwner", rec.pen_slug);
    }

    let hydrated =
        load_or_hydrate_directory(store, keychain, &state, client_opt.as_ref(), &signer_sk).await?;
    let (subpen_id, scope_salt, dns_scope_commit) =
        resolve_verified_subpen(&state, &hydrated.snapshot, subpen_slug)?;
    verify_subpen_authority(&state, &signer_sk.public_key(), &subpen_id, subpen_slug)?;

    let devices = resolve_target_devices(
        &state,
        &hydrated.snapshot,
        handle_or_device,
        ResolveDeviceOpts::default(),
    )?
    .into_unambiguous_devices(handle_or_device)?;
    if devices.is_empty() {
        bail!("no active devices matched '{handle_or_device}'");
    }

    let mut target_devices = Vec::with_capacity(devices.len());
    let mut added_devices = Vec::new();
    let mut issued_grants = Vec::new();
    let mut new_auto_renews = Vec::new();
    let mut registry_synced = false;

    for cand in devices {
        target_devices.push(cand.device_pubkey);
        let already_member = state
            .subpen_members()
            .get(&subpen_id)
            .is_some_and(|set| set.contains(&cand.device_pubkey));

        if !already_member {
            let entry = UnsignedLogEntry {
                protocol_version: PROTOCOL_VERSION,
                group_id: rec.group_id,
                seq: state.head_seq() + 1,
                prev_hash: state.head_hash(),
                owner_epoch: state.owner_epoch(),
                recovery_epoch: state.recovery_epoch(),
                author: signer_sk.public_key(),
                co_signer: None,
                sig_alg: SigAlg::Ed25519,
                wrap_alg: None,
                op: LogOp::SubPenAddMember(SubPenAddMemberOp {
                    subpen_id,
                    device_pubkey: cand.device_pubkey,
                }),
            }
            .sign(&signer_sk)?;
            state.apply_entry(entry.clone(), None)?;
            store.persist_pending_op(&entry)?;
            if let Some(ref client) = client_opt {
                client
                    .append_entry(&signer_sk, &rec.group_id, &entry, None, &[])
                    .await?;
                store.clear_pending_op(&rec.group_id, entry.body.seq)?;
                registry_synced = true;
            }
            added_devices.push(cand.device_pubkey);
        }

        if cand.is_host {
            let grant_id = GrantId::generate()?;
            let now_unix = unix_now_secs();
            let expires_at_unix = now_unix
                .checked_add(AUTO_SERVER_CERT_GRANT_TTL_DAYS.saturating_mul(86_400))
                .ok_or_else(|| anyhow::anyhow!("Sub-Pen CertGrant expiry overflow"))?;
            let ns1_grant_sig = sign_acme_subpen_grant(
                &signer_sk,
                &rec.group_id,
                state.owner_epoch(),
                &grant_id,
                &cand.device_pubkey,
                &dns_scope_commit,
                expires_at_unix,
            );
            let grant_entry = UnsignedLogEntry {
                protocol_version: PROTOCOL_VERSION,
                group_id: rec.group_id,
                seq: state.head_seq() + 1,
                prev_hash: state.head_hash(),
                owner_epoch: state.owner_epoch(),
                recovery_epoch: state.recovery_epoch(),
                author: signer_sk.public_key(),
                co_signer: None,
                sig_alg: SigAlg::Ed25519,
                wrap_alg: None,
                op: LogOp::IssueCertGrant(IssueCertGrantOp {
                    grant_id,
                    host_pubkey: cand.device_pubkey,
                    scope: CertGrantScope::SubPen {
                        subpen_id,
                        dns_scope_commit,
                    },
                    expires_at_unix,
                    ns1_grant_sig,
                }),
            }
            .sign(&signer_sk)?;
            state.apply_entry(grant_entry.clone(), None)?;
            store.persist_pending_op(&grant_entry)?;
            if let Some(ref client) = client_opt {
                client
                    .append_entry(&signer_sk, &rec.group_id, &grant_entry, None, &[])
                    .await?;
                store.clear_pending_op(&rec.group_id, grant_entry.body.seq)?;
                registry_synced = true;
            }
            issued_grants.push(grant_id);
            if !no_auto_renew {
                new_auto_renews.push(AutoRenewGrantRecord {
                    grant_id,
                    host_pubkey: cand.device_pubkey,
                    scope: AutoRenewScope::SubPen {
                        subpen_id,
                        subpen_slug: subpen_slug.to_owned(),
                        scope_salt,
                    },
                    ttl_days: AUTO_SERVER_CERT_GRANT_TTL_DAYS as u64,
                    last_renewed_at_unix: now_unix,
                    expires_at_unix,
                });
            }
        }
    }

    let auto_renew_enabled = !new_auto_renews.is_empty();
    let hydrated_dir = hydrated.snapshot;
    let hydrated_dir_seq = hydrated.dir_seq;
    store.mutate_pen_atomic(&rec.group_id, |updated_rec| {
        updated_rec.head_seq = state.head_seq();
        updated_rec.head_hash = state.head_hash();
        updated_rec.owner_epoch = state.owner_epoch();
        if (updated_rec.owner_epoch, updated_rec.gmk_epoch)
            == (state.owner_epoch(), state.gmk_epoch())
            && hydrated_dir_seq >= updated_rec.directory_seq
        {
            updated_rec.directory = Some(hydrated_dir);
            updated_rec.directory_seq = hydrated_dir_seq;
        }
        for ar in new_auto_renews {
            updated_rec.record_auto_renew_grant(ar);
        }
        Ok(())
    })?;
    store.save_pen_authority_log(&state)?;

    Ok(SubpenAddOutcome {
        group_id: rec.group_id,
        pen_slug: rec.pen_slug,
        subpen_id,
        subpen_slug: subpen_slug.to_owned(),
        target_devices,
        added_devices,
        issued_grants,
        auto_renew_enabled,
        head_seq: state.head_seq(),
        registry_synced,
    })
}

/// Removes a member handle or device (`<handle|machine-name|64-hex>`) from `<pen>/<subpen>`.
///
/// - For server handles (`is_host_active`): revokes ALL active Sub-Pen `CertGrant`s for that host
///   in that Sub-Pen via `RevokeGrantOp` (unloading server certs immediately on `hogman-hostd`),
///   appends `SubPenRemoveMemberOp`, and clears matching local `auto_renew_grants`.
/// - For personal handles: appends `SubPenRemoveMemberOp` for each active device of that handle
///   in that Sub-Pen. Layer-0 Sub-Pen ACL changes are enforced immediately by `hogman-hostd` via
///   SSE watch (note: `SubPenProfile` has no separate SMK; Sub-Pen profile metadata lives in the
///   GMK-encrypted `DirectorySnapshot`).
#[allow(clippy::too_many_arguments)]
pub async fn subpen_remove_handle(
    store: &mut ClientStore,
    keychain: &dyn KeychainStore,
    pen_target: &PenTarget,
    handle_or_device: &str,
    offline: bool,
    allow_insecure_http: bool,
) -> anyhow::Result<SubpenRemoveOutcome> {
    let subpen_slug = pen_target.subpen_slug.as_deref().ok_or_else(|| {
        anyhow::anyhow!(
            "Sub-Pen target must include '/<subpen>' (got '{}')",
            pen_target.display_target()
        )
    })?;
    let rec = resolve_pen(store, &pen_target.pen_slug)?.clone();
    let (signer_sk, _) = load_owner_or_device_signer(keychain, rec.group_id, rec.device_pubkey)?;

    let (mut state, client_opt) =
        sync_owner_log_or_local(store, &rec, &signer_sk, allow_insecure_http, offline).await?;
    if state.is_frozen() {
        bail!("pen '{}' is frozen pending RotateOwner", rec.pen_slug);
    }

    let hydrated =
        load_or_hydrate_directory(store, keychain, &state, client_opt.as_ref(), &signer_sk).await?;
    let (subpen_id, _salt, _commit) =
        resolve_verified_subpen(&state, &hydrated.snapshot, subpen_slug)?;
    verify_subpen_authority(&state, &signer_sk.public_key(), &subpen_id, subpen_slug)?;

    let devices = resolve_target_devices(
        &state,
        &hydrated.snapshot,
        handle_or_device,
        ResolveDeviceOpts::default(),
    )?
    .into_unambiguous_devices(handle_or_device)?;
    if devices.is_empty() {
        bail!("no active devices matched '{handle_or_device}'");
    }

    let mut target_devices = Vec::with_capacity(devices.len());
    let mut removed_devices = Vec::new();
    let mut revoked_grants = Vec::new();
    let mut registry_synced = false;

    for cand in devices {
        target_devices.push(cand.device_pubkey);

        // If this is a host (or holds any active Sub-Pen CertGrants for this Sub-Pen), revoke ALL
        // active grants in this Sub-Pen first. If 0 active grants remain (e.g. re-running after
        // a prior partial failure or manual revocation), proceed idempotently to member removal.
        let mut grants_to_revoke: Vec<GrantId> = state
            .active_grants()
            .values()
            .filter(|g| {
                g.host_pubkey == cand.device_pubkey
                    && matches!(
                        g.scope,
                        CertGrantScope::SubPen { subpen_id: g_sp, .. } if g_sp == subpen_id
                    )
            })
            .map(|g| g.grant_id)
            .collect();
        grants_to_revoke.sort();

        for grant_id in grants_to_revoke {
            let revoke_entry = UnsignedLogEntry {
                protocol_version: PROTOCOL_VERSION,
                group_id: rec.group_id,
                seq: state.head_seq() + 1,
                prev_hash: state.head_hash(),
                owner_epoch: state.owner_epoch(),
                recovery_epoch: state.recovery_epoch(),
                author: signer_sk.public_key(),
                co_signer: None,
                sig_alg: SigAlg::Ed25519,
                wrap_alg: None,
                op: LogOp::RevokeGrant(RevokeGrantOp { grant_id }),
            }
            .sign(&signer_sk)?;

            let mut next_state = state.clone();
            if let Err(err) = next_state.apply_entry(revoke_entry.clone(), None) {
                if !revoked_grants.is_empty() || !removed_devices.is_empty() {
                    let _ = persist_subpen_remove_state(
                        store,
                        &rec.group_id,
                        &subpen_id,
                        &state,
                        &removed_devices,
                        &revoked_grants,
                    );
                }
                if !revoked_grants.is_empty() {
                    bail!(
                        "revoked {} Sub-Pen grant(s), but failed to revoke grant {} ({err}); re-run command to complete removal",
                        revoked_grants.len(),
                        grant_id.to_hex(),
                    );
                }
                return Err(err.into());
            }
            store.persist_pending_op(&revoke_entry)?;
            if let Some(ref client) = client_opt {
                if let Err(err) = client
                    .append_entry(&signer_sk, &rec.group_id, &revoke_entry, None, &[])
                    .await
                {
                    let _ = store.clear_pending_op(&rec.group_id, revoke_entry.body.seq);
                    if !revoked_grants.is_empty() || !removed_devices.is_empty() {
                        let _ = persist_subpen_remove_state(
                            store,
                            &rec.group_id,
                            &subpen_id,
                            &state,
                            &removed_devices,
                            &revoked_grants,
                        );
                    }
                    if !revoked_grants.is_empty() {
                        bail!(
                            "revoked {} Sub-Pen grant(s), but failed to revoke grant {} ({err}); re-run command to complete removal",
                            revoked_grants.len(),
                            grant_id.to_hex(),
                        );
                    }
                    return Err(err.into());
                }
                store.clear_pending_op(&rec.group_id, revoke_entry.body.seq)?;
                registry_synced = true;
            }
            state = next_state;
            revoked_grants.push(grant_id);
        }

        let is_member = state
            .subpen_members()
            .get(&subpen_id)
            .is_some_and(|set| set.contains(&cand.device_pubkey));
        if is_member {
            let remove_entry = UnsignedLogEntry {
                protocol_version: PROTOCOL_VERSION,
                group_id: rec.group_id,
                seq: state.head_seq() + 1,
                prev_hash: state.head_hash(),
                owner_epoch: state.owner_epoch(),
                recovery_epoch: state.recovery_epoch(),
                author: signer_sk.public_key(),
                co_signer: None,
                sig_alg: SigAlg::Ed25519,
                wrap_alg: None,
                op: LogOp::SubPenRemoveMember(SubPenRemoveMemberOp {
                    subpen_id,
                    device_pubkey: cand.device_pubkey,
                }),
            }
            .sign(&signer_sk)?;

            let mut next_state = state.clone();
            if let Err(err) = next_state.apply_entry(remove_entry.clone(), None) {
                if !revoked_grants.is_empty() || !removed_devices.is_empty() {
                    let _ = persist_subpen_remove_state(
                        store,
                        &rec.group_id,
                        &subpen_id,
                        &state,
                        &removed_devices,
                        &revoked_grants,
                    );
                }
                if !revoked_grants.is_empty() {
                    bail!(
                        "revoked {} Sub-Pen grant(s), but failed to remove member ({}: {err}); re-run command to complete removal",
                        revoked_grants.len(),
                        cand.device_pubkey.to_hex(),
                    );
                }
                return Err(err.into());
            }
            store.persist_pending_op(&remove_entry)?;
            if let Some(ref client) = client_opt {
                if let Err(err) = client
                    .append_entry(&signer_sk, &rec.group_id, &remove_entry, None, &[])
                    .await
                {
                    let _ = store.clear_pending_op(&rec.group_id, remove_entry.body.seq);
                    if !revoked_grants.is_empty() || !removed_devices.is_empty() {
                        let _ = persist_subpen_remove_state(
                            store,
                            &rec.group_id,
                            &subpen_id,
                            &state,
                            &removed_devices,
                            &revoked_grants,
                        );
                    }
                    if !revoked_grants.is_empty() {
                        bail!(
                            "revoked {} Sub-Pen grant(s), but failed to remove member ({}: {err}); re-run command to complete removal",
                            revoked_grants.len(),
                            cand.device_pubkey.to_hex(),
                        );
                    }
                    return Err(err.into());
                }
                store.clear_pending_op(&rec.group_id, remove_entry.body.seq)?;
                registry_synced = true;
            }
            state = next_state;
            removed_devices.push(cand.device_pubkey);
        }
    }

    if removed_devices.is_empty() && revoked_grants.is_empty() {
        bail!(
            "no devices matching '{handle_or_device}' are currently members of or hold active grants in Sub-Pen '{subpen_slug}'"
        );
    }

    persist_subpen_remove_state(
        store,
        &rec.group_id,
        &subpen_id,
        &state,
        &target_devices,
        &revoked_grants,
    )?;

    Ok(SubpenRemoveOutcome {
        group_id: rec.group_id,
        pen_slug: rec.pen_slug,
        subpen_id,
        subpen_slug: subpen_slug.to_owned(),
        target_devices,
        removed_devices,
        revoked_grants,
        head_seq: state.head_seq(),
        registry_synced,
    })
}

fn persist_subpen_remove_state(
    store: &mut ClientStore,
    group_id: &GroupId,
    subpen_id: &SubPenId,
    state: &AuthorityState,
    devices_to_clear: &[Ed25519PublicKey],
    revoked_grants: &[GrantId],
) -> anyhow::Result<()> {
    store.mutate_pen_atomic(group_id, |updated_rec| {
        updated_rec.head_seq = state.head_seq();
        updated_rec.head_hash = state.head_hash();
        updated_rec.owner_epoch = state.owner_epoch();
        for dev_pk in devices_to_clear {
            updated_rec.remove_auto_renew_for_host_subpen(dev_pk, subpen_id);
        }
        for gid in revoked_grants {
            updated_rec.remove_auto_renew_for_grant(gid);
        }
        Ok(())
    })?;
    store.save_pen_authority_log(state)?;
    Ok(())
}
