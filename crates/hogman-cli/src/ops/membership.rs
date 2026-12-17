//! Reusable Layer-0 membership & invite operations (`create_invite`, `approve_invite`,
//! `kick_device`) shared between `hogman` CLI commands and `AdminUiServer`.

use std::fmt;

use anyhow::bail;
use serde::Serialize;
use zeroize::Zeroizing;

use hogman_dag::{
    AddDeviceOp, CanonicalCbor, Ed25519PublicKey, EntryHash, Gmk, GroupId, InviteId, InviteSecret,
    LogOp, MemberProfile, PROTOCOL_VERSION, RevokeDeviceOp, SigAlg, SubmitTokenHash,
    UnsignedLogEntry, compute_key_commit, encrypt_directory, wrap_gmk,
};

use crate::registry_client::{RegistryClient, WrapUpload};
use crate::state::{ClientStore, KeychainStore};

use super::directory::{load_or_hydrate_directory, publish_directory_with_state};
use super::sync::sync_authority_state_from_registry;
use super::{
    load_owner_secret_key, load_verified_pen_gmk, parse_and_validate_relays, parse_invite_id_hex,
    resolve_pen, store_pen_gmk,
};

/// Result of creating Step 1 of a domain-separated 2-step invite.
///
/// `invite_secret_oob` is wrapped in [`Zeroizing`] and redacted in [`fmt::Debug`].
#[derive(Clone)]
pub struct CreateInviteOutcome {
    pub group_id: GroupId,
    pub pen_slug: String,
    pub genesis_hash: EntryHash,
    pub pk_owner: Ed25519PublicKey,
    pub invite_id: InviteId,
    pub invite_secret_oob: Zeroizing<String>,
    pub submit_token_hash: SubmitTokenHash,
    pub ttl_secs: u64,
    pub registry_synced: bool,
}

impl fmt::Debug for CreateInviteOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreateInviteOutcome")
            .field("group_id", &self.group_id)
            .field("pen_slug", &self.pen_slug)
            .field("invite_id", &hex::encode(self.invite_id.as_bytes()))
            .field("invite_secret_oob", &"<redacted>")
            .field("ttl_secs", &self.ttl_secs)
            .field("registry_synced", &self.registry_synced)
            .finish()
    }
}

/// Result of Step-3 Owner invite approval (`AddDevice` + optional directory profile publish).
#[derive(Debug, Clone, Serialize)]
pub struct ApproveInviteOutcome {
    pub group_id: GroupId,
    pub pen_slug: String,
    pub invite_id: String,
    pub approved_device_pubkey: Ed25519PublicKey,
    pub is_host: bool,
    pub entry_seq: u64,
    pub gmk_epoch: u64,
    pub wrapped_gmk_bytes: usize,
    pub directory_seq: u64,
    pub directory_published: bool,
}

/// Result of Owner `RevokeDevice` with atomic `GMK` rotation.
#[derive(Debug, Clone, Serialize)]
pub struct KickDeviceOutcome {
    pub group_id: GroupId,
    pub pen_slug: String,
    pub revoked_device: Ed25519PublicKey,
    pub gmk_epoch: u64,
    pub gmk_rotated: bool,
    pub entry_seq: u64,
    pub registry_synced: bool,
}

/// Creates Step 1 of a 2-step invite, persisting the registry-blind `bind_key` locally and
/// registering `BLAKE3(submit_token)` on `hogman-registry` when `!offline`.
pub async fn create_invite(
    store: &ClientStore,
    keychain: &dyn KeychainStore,
    pen_slug: &str,
    ttl_secs: u64,
    offline: bool,
    allow_insecure_http: bool,
) -> anyhow::Result<CreateInviteOutcome> {
    let rec = resolve_pen(store, pen_slug)?.clone();
    let invite_id = InviteId::generate()?;
    let invite_secret = InviteSecret::generate()?;
    let submit_token = invite_secret.submit_token();
    let submit_hash = submit_token.hash();
    let bind_key = invite_secret.bind_key();

    let mut registry_synced = false;
    if !offline {
        let sk_owner = load_owner_secret_key(keychain, rec.group_id)?;
        let client = RegistryClient::new(rec.registry_url.clone(), allow_insecure_http)?;
        client
            .register_invite(&sk_owner, &rec.group_id, &invite_id, &submit_hash, ttl_secs)
            .await?;
        registry_synced = true;
    }
    store.save_pending_invite_bind_key(&rec.group_id, &invite_id, &bind_key)?;

    Ok(CreateInviteOutcome {
        group_id: rec.group_id,
        pen_slug: rec.pen_slug,
        genesis_hash: rec.genesis_hash,
        pk_owner: rec.genesis_pk_owner,
        invite_id,
        invite_secret_oob: Zeroizing::new(hex::encode(invite_secret.as_bytes())),
        submit_token_hash: submit_hash,
        ttl_secs,
        registry_synced,
    })
}

/// Owner Step 3: verifies a submitted Step-2 invite using the local registry-blind `bind_key`,
/// appends `AddDevice` with a `~1.15 KB` hybrid PQ `WrappedGmk`, deletes the one-time `bind_key`,
/// and publishes the updated `DirectorySnapshot` (when `handle` or `device_name` is supplied).
#[allow(clippy::too_many_arguments)]
pub async fn approve_invite(
    store: &mut ClientStore,
    keychain: &dyn KeychainStore,
    pen_slug: &str,
    invite_id_hex: &str,
    is_host: bool,
    handle: Option<String>,
    device_name: Option<String>,
    allow_insecure_http: bool,
) -> anyhow::Result<ApproveInviteOutcome> {
    let rec = resolve_pen(store, pen_slug)?.clone();
    let inv_id = parse_invite_id_hex(invite_id_hex)?;
    let sk_owner = load_owner_secret_key(keychain, rec.group_id)?;
    let bind_key = store
        .load_pending_invite_bind_key(&rec.group_id, &inv_id)?
        .ok_or_else(|| {
            anyhow::anyhow!(
                "pending invite bind_key not found locally for invite_id {invite_id_hex}"
            )
        })?;

    let client = RegistryClient::new(rec.registry_url.clone(), allow_insecure_http)?;
    let submission = client
        .get_invite_submission(&sk_owner, &rec.group_id, &inv_id)
        .await?;
    submission.verify(
        &bind_key,
        &rec.group_id,
        &rec.genesis_hash,
        &rec.genesis_pk_owner,
        &inv_id,
    )?;

    let (mut state, meta) =
        sync_authority_state_from_registry(store, &client, &sk_owner, &rec.group_id).await?;
    let current_gmk = load_verified_pen_gmk(keychain, &state)?;
    let device_wrap = wrap_gmk(
        &current_gmk,
        &submission.device_ek,
        &rec.group_id,
        state.owner_epoch(),
        state.gmk_epoch(),
        &submission.device_pubkey,
    )?;
    let wrapped_gmk_bytes = device_wrap.to_canonical_cbor()?.len();

    let next_seq = state.head_seq() + 1;
    let approved_pk = submission.device_pubkey;
    let add_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: rec.group_id,
        seq: next_seq,
        prev_hash: state.head_hash(),
        owner_epoch: state.owner_epoch(),
        recovery_epoch: state.recovery_epoch(),
        author: sk_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(device_wrap.wrap_alg),
        op: LogOp::AddDevice(Box::new(AddDeviceOp {
            device_pubkey: approved_pk,
            device_key_alg: submission.device_key_alg,
            device_ek: submission.device_ek,
            device_pop: submission.device_pop,
            is_host,
            device_wrap,
        })),
    }
    .sign(&sk_owner)?;

    state.apply_entry(add_entry.clone(), None)?;
    store.persist_pending_op(&add_entry)?;
    let commit = client
        .append_entry(&sk_owner, &rec.group_id, &add_entry, None, &[])
        .await?;
    store.clear_pending_op(&rec.group_id, add_entry.body.seq)?;
    store.delete_pending_invite_bind_key(&rec.group_id, &inv_id)?;

    let mut updated_rec = store
        .get_pen(&rec.group_id)
        .cloned()
        .unwrap_or_else(|| rec.clone());
    updated_rec.head_seq = state.head_seq();
    updated_rec.head_hash = state.head_hash();
    updated_rec.owner_epoch = state.owner_epoch();
    updated_rec.recovery_epoch = state.recovery_epoch();
    updated_rec.gmk_epoch = state.gmk_epoch();
    let relays = parse_and_validate_relays(&commit.allowed_relay_urls, allow_insecure_http)
        .or_else(|_| parse_and_validate_relays(&meta.allowed_relay_urls, allow_insecure_http))?;
    if !relays.is_empty() {
        updated_rec.allowed_relay_urls = relays;
    }
    let mut directory_seq = updated_rec.directory_seq;
    store.upsert_pen(updated_rec)?;
    store.save_pen_authority_log(&state)?;

    let mut directory_published = false;
    if handle.is_some() || device_name.is_some() {
        let hydrated =
            load_or_hydrate_directory(store, keychain, &state, Some(&client), &sk_owner).await?;
        let mut dir = hydrated.snapshot;
        dir.members.insert(
            approved_pk,
            MemberProfile {
                handle: handle.unwrap_or_else(|| "member".to_owned()),
                device_name: device_name.unwrap_or_else(|| {
                    if is_host {
                        "host".to_owned()
                    } else {
                        "device".to_owned()
                    }
                }),
            },
        );
        let pub_out = publish_directory_with_state(
            store,
            keychain,
            &state,
            Some(&client),
            &sk_owner,
            dir,
            hydrated.dir_seq,
        )
        .await?;
        directory_seq = pub_out.dir_seq;
        directory_published = pub_out.registry_synced;
    }

    Ok(ApproveInviteOutcome {
        group_id: rec.group_id,
        pen_slug: rec.pen_slug,
        invite_id: hex::encode(inv_id.as_bytes()),
        approved_device_pubkey: approved_pk,
        is_host,
        entry_seq: commit.seq,
        gmk_epoch: commit.gmk_epoch,
        wrapped_gmk_bytes,
        directory_seq,
        directory_published,
    })
}

/// Revokes `device_pubkey_hex` from `pen_slug`, atomically rotating `GMK` and uploading fresh
/// hybrid PQ wraps for every remaining active device.
pub async fn kick_device(
    store: &mut ClientStore,
    keychain: &dyn KeychainStore,
    pen_slug: &str,
    device_pubkey_hex: &str,
    allow_insecure_http: bool,
) -> anyhow::Result<KickDeviceOutcome> {
    let target_pk = Ed25519PublicKey::from_hex(device_pubkey_hex)?;
    let rec = resolve_pen(store, pen_slug)?.clone();
    let sk_owner = load_owner_secret_key(keychain, rec.group_id)?;

    let client = RegistryClient::new(rec.registry_url.clone(), allow_insecure_http)?;
    let (mut state, _meta) =
        sync_authority_state_from_registry(store, &client, &sk_owner, &rec.group_id).await?;

    if !state.active_devices().contains_key(&target_pk) {
        bail!(
            "device {} is not an active device in pen '{}'",
            target_pk.to_hex(),
            rec.pen_slug
        );
    }

    // Hydrate the latest verified directory using the pre-kick AuthorityState,
    // current GMK, and registry client BEFORE rotating GMK so kicking on a device
    // whose local `rec.directory` is stale or `None` never wipes shares or Sub-Pens.
    let mut dir_snap =
        load_or_hydrate_directory(store, keychain, &state, Some(&client), &sk_owner)
            .await?
            .snapshot;
    dir_snap.members.remove(&target_pk);

    let new_gmk = Gmk::generate()?;
    let owner_epoch = state.owner_epoch();
    let next_gmk_epoch = state.max_seen_gmk_epoch() + 1;
    let next_seq = state.head_seq() + 1;
    let key_commit = compute_key_commit(&rec.group_id, owner_epoch, next_gmk_epoch, &new_gmk);
    let recovery_wrap = wrap_gmk(
        &new_gmk,
        state.ek_recovery(),
        &rec.group_id,
        owner_epoch,
        next_gmk_epoch,
        &state.pk_recovery(),
    )?;

    let enc_dir = encrypt_directory(
        &new_gmk,
        &rec.group_id,
        owner_epoch,
        next_gmk_epoch,
        next_seq,
        &sk_owner.public_key(),
        &dir_snap,
    )?;

    let revoke_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: rec.group_id,
        seq: next_seq,
        prev_hash: state.head_hash(),
        owner_epoch,
        recovery_epoch: state.recovery_epoch(),
        author: sk_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(state.ek_recovery().wrap_alg),
        op: LogOp::RevokeDevice(Box::new(RevokeDeviceOp {
            device_pubkey: target_pk,
            gmk_epoch: next_gmk_epoch,
            key_commit,
            recovery_wrap,
            directory: enc_dir,
        })),
    }
    .sign(&sk_owner)?;

    state.apply_entry(revoke_entry.clone(), None)?;

    let mut wraps = Vec::with_capacity(state.active_devices().len());
    for (dev_pk, dev_rec) in state.active_devices() {
        let wrapped = wrap_gmk(
            &new_gmk,
            &dev_rec.ek,
            &rec.group_id,
            owner_epoch,
            next_gmk_epoch,
            dev_pk,
        )?;
        wraps.push(WrapUpload::from_wrapped_gmk(
            owner_epoch,
            next_gmk_epoch,
            dev_pk,
            &wrapped,
        )?);
    }

    store.persist_pending_op(&revoke_entry)?;
    client
        .append_entry(&sk_owner, &rec.group_id, &revoke_entry, None, &wraps)
        .await?;
    store.clear_pending_op(&rec.group_id, revoke_entry.body.seq)?;

    store_pen_gmk(keychain, rec.group_id, &new_gmk)?;
    let mut updated_rec = store
        .get_pen(&rec.group_id)
        .cloned()
        .unwrap_or_else(|| rec.clone());
    updated_rec.head_seq = state.head_seq();
    updated_rec.head_hash = state.head_hash();
    updated_rec.gmk_epoch = state.gmk_epoch();
    updated_rec.directory_seq = 0;
    updated_rec.directory = Some(dir_snap);
    store.upsert_pen(updated_rec)?;
    store.save_pen_authority_log(&state)?;

    Ok(KickDeviceOutcome {
        group_id: rec.group_id,
        pen_slug: rec.pen_slug,
        revoked_device: target_pk,
        gmk_epoch: next_gmk_epoch,
        gmk_rotated: true,
        entry_seq: revoke_entry.body.seq,
        registry_synced: true,
    })
}
