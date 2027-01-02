//! High-level pen admin workflows shared between `hogman` CLI and `hogman vt100`:
//! - Password-sealed `HGO1` owner vault unlock & crash-recovery pending promotion
//! - Fail-closed pen mutability guards
//! - Device / whole-member kick orchestration
//! - Local share publish / remove orchestration
//! - PO Box DM send, `#pen` shout send, and full direct+shout inbox sync

use std::path::Path;
use std::sync::Arc;

use anyhow::bail;
use hogman_dag::pobox::{POBOX_APP_DM, POBOX_APP_SHOUT};
use hogman_dag::{
    AuthorityState, Ed25519PublicKey, Ed25519SecretKey, GroupId, derive_pen_transport_key,
};

use crate::CliError;
use crate::ops::directory::load_or_hydrate_directory;
use crate::ops::membership::{KickDeviceOutcome, kick_devices, kick_devices_checked};
use crate::ops::pobox::{
    RecipientTarget, SendDirectOutcome, SendShoutOutcome, send_direct_envelope,
    send_shout_envelope, sync_direct_inbox, sync_shouts, sync_shouts_with_options,
};
use crate::ops::pobox_door::sweep_expired_doors;
use crate::ops::resolve::resolve_pen_peer_selector;
use crate::ops::sync::{load_or_unwrap_verified_pen_gmk, sync_authority_state_from_registry};
use crate::ops::{
    load_device_hybrid_kem, load_master_seed_readonly, resolve_pen, unix_now_secs,
};
use crate::registry_client::RegistryClient;
use crate::state::{
    ClientStore, HotKeychain, OwnerCustodyKind, OwnerKeyVaultStore, OwnerUnlockCache,
    PenClientRecord, PenLifecycleStatus, PoboxEnvelopeStore, SentEnvelopeMeta, UnlockedOwnerKeys,
    open_hot_keychain, open_owner_vault_with_cache, seal_active_hgo1_bundle,
    unseal_active_hgo1_bundle,
};

/// Typed error returned by [`unlock_owner_vault_into_cache`].
#[derive(Debug, thiserror::Error)]
pub enum OwnerVaultUnlockError {
    #[error("wrong owner password")]
    WrongPassword,
    #[error("{0}")]
    Other(#[from] anyhow::Error),
}

impl From<CliError> for OwnerVaultUnlockError {
    fn from(err: CliError) -> Self {
        match err {
            CliError::WrongOwnerPassword => Self::WrongPassword,
            other => Self::Other(other.into()),
        }
    }
}

/// Unlocks a password-sealed `HGO1` owner vault (or promotes a matching crash-recovery sealed
/// `pending-owner-vault`) and caches the unlocked bundle in `owner_unlock_cache`.
pub fn unlock_owner_vault_into_cache(
    state_dir: &Path,
    group_id: GroupId,
    pen_slug_hint: &str,
    password: &str,
    owner_unlock_cache: &Arc<OwnerUnlockCache>,
) -> Result<String, OwnerVaultUnlockError> {
    let mut store = ClientStore::open(state_dir.to_path_buf())?;
    let vault = open_owner_vault_with_cache(state_dir, Arc::clone(owner_unlock_cache))?;
    let rec = store
        .get_pen(&group_id)
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("Pen '{pen_slug_hint}' not found in local store."))?;
    let effective_pk_owner = store
        .load_pen_authority_log_readonly(&group_id)
        .ok()
        .flatten()
        .map_or(rec.pk_owner, |st| st.pk_owner());

    let info = vault.inspect_owner_state(group_id)?;
    info.verify_custody_consistency(&rec.pen_slug, rec.owner_vault_sealed)?;

    let pending_matches_pk = info
        .staged_sk
        .as_ref()
        .is_some_and(|s| s.sealed && s.pending_pk_owner == Some(effective_pk_owner));
    if pending_matches_pk {
        let pending = vault
            .unlock_pending_vault(group_id, password)?
            .ok_or_else(|| anyhow::anyhow!("Pending owner vault vanished while unlocking."))?;
        let sk_owner = pending
            .pending_sk_owner
            .ok_or_else(|| anyhow::anyhow!("Pending owner vault missing signing key."))?;
        if sk_owner.public_key() != effective_pk_owner {
            return Err(OwnerVaultUnlockError::Other(anyhow::anyhow!(
                "Pending owner vault key does not match verified Layer-0 owner key."
            )));
        }
        let owner_kem = pending.pending_owner_kem;
        let active_sealed =
            seal_active_hgo1_bundle(group_id, &sk_owner, owner_kem.as_ref(), password)?;
        let _ = unseal_active_hgo1_bundle(group_id, &active_sealed, password)?;
        store.mutate_pen_with_locked_post_commit(
            &group_id,
            None,
            |r| {
                r.owner_vault_sealed = true;
                Ok(())
            },
            |_, _| {
                vault.write_sealed_active_owner_vault(group_id, &active_sealed)?;
                vault.delete_sealed_pending_owner_vault(group_id)?;
                let _ = vault.wipe_legacy_plaintext_owner_files(group_id)?;
                Ok(())
            },
        )?;
        owner_unlock_cache.insert_unlocked(
            group_id,
            UnlockedOwnerKeys {
                sk_owner,
                owner_kem,
            },
        );
        return Ok(rec.pen_slug);
    }

    if info.custody != OwnerCustodyKind::PasswordSealed {
        return Ok(rec.pen_slug);
    }
    let unlocked = vault
        .unlock_active_vault(group_id, password)?
        .ok_or_else(|| anyhow::anyhow!("Sealed owner vault not found on disk."))?;
    owner_unlock_cache.insert_unlocked(group_id, unlocked);
    Ok(rec.pen_slug)
}

/// Fail-closed lifecycle guard against local [`PenClientRecord`] state before mutating a pen.
pub fn check_pen_record_mutable(rec: &PenClientRecord) -> Result<(), String> {
    let slug = &rec.pen_slug;
    if rec.is_pending_delete() {
        return Err(format!(
            "Pen '{slug}' is pending deletion — cancel with `hogman pen cancel-delete {slug}` first."
        ));
    }
    if rec.is_quarantined() {
        return Err(format!(
            "Pen '{slug}' is quarantined — recover with `hogman pen recover --pen {slug}` before mutating."
        ));
    }
    if matches!(rec.status, PenLifecycleStatus::Frozen { .. }) {
        return Err(format!(
            "Pen '{slug}' is frozen — recover with `hogman pen recover --pen {slug}` before mutating."
        ));
    }
    if rec.head_seq == 0 {
        return Err(format!(
            "Pen '{slug}' is pending initial approval (seq=0) — wait for approval and sync first."
        ));
    }
    Ok(())
}

/// Fail-closed lifecycle guard against synced Layer-0 [`AuthorityState`] before mutating a pen.
pub fn check_authority_state_mutable(pen_slug: &str, state: &AuthorityState) -> Result<(), String> {
    if state.is_pending_delete() {
        return Err(format!(
            "Pen '{pen_slug}' is pending deletion — cancel with `hogman pen cancel-delete {pen_slug}` first."
        ));
    }
    if state.is_frozen() {
        return Err(format!(
            "Pen '{pen_slug}' is frozen — recover with `hogman pen recover --pen {pen_slug}` before mutating."
        ));
    }
    Ok(())
}

async fn kick_pen_devices_impl(
    state_dir: &Path,
    pen_slug: &str,
    expected_pks: &[Ed25519PublicKey],
    checked_handle: Option<&str>,
    allow_insecure_http: bool,
    owner_unlock_cache: &Arc<OwnerUnlockCache>,
) -> anyhow::Result<KickDeviceOutcome> {
    if expected_pks.is_empty() {
        bail!("No active devices to revoke.");
    }
    let mut store = ClientStore::open(state_dir.to_path_buf())?;
    let hot = open_hot_keychain(state_dir)?;
    let owner = open_owner_vault_with_cache(state_dir, Arc::clone(owner_unlock_cache))?;
    let rec = resolve_pen(&store, pen_slug)?.clone();
    if expected_pks.contains(&rec.device_pubkey) {
        bail!("Cannot kick this active owner device — use hogman pen recover");
    }
    match checked_handle {
        Some(handle) => {
            kick_devices_checked(
                &mut store,
                &hot,
                &owner,
                pen_slug,
                expected_pks,
                Some(handle),
                allow_insecure_http,
            )
            .await
        }
        None => {
            kick_devices(
                &mut store,
                &hot,
                &owner,
                pen_slug,
                expected_pks,
                allow_insecure_http,
            )
            .await
        }
    }
}

/// Revokes a single device in `pen_slug`, refusing to kick the active local owner device.
pub async fn kick_device_for_pen(
    state_dir: &Path,
    pen_slug: &str,
    device_pk: Ed25519PublicKey,
    allow_insecure_http: bool,
    owner_unlock_cache: &Arc<OwnerUnlockCache>,
) -> anyhow::Result<KickDeviceOutcome> {
    kick_pen_devices_impl(
        state_dir,
        pen_slug,
        &[device_pk],
        None,
        allow_insecure_http,
        owner_unlock_cache,
    )
    .await
}

/// Atomically revokes all `expected_pks` for `handle` in `pen_slug` with commit-time TOCTOU
/// device-set and owner-handle verification.
pub async fn kick_member_for_pen(
    state_dir: &Path,
    pen_slug: &str,
    handle: &str,
    expected_pks: &[Ed25519PublicKey],
    allow_insecure_http: bool,
    owner_unlock_cache: &Arc<OwnerUnlockCache>,
) -> anyhow::Result<KickDeviceOutcome> {
    kick_pen_devices_impl(
        state_dir,
        pen_slug,
        expected_pks,
        Some(handle),
        allow_insecure_http,
        owner_unlock_cache,
    )
    .await
}

struct PenPoboxCtx {
    store: ClientStore,
    hot: HotKeychain,
    rec: PenClientRecord,
    sk_device: Ed25519SecretKey,
    client: RegistryClient,
    now_unix: i64,
}

async fn open_synced_pen_pobox(
    state_dir: &Path,
    pen_slug: &str,
    allow_insecure_http: bool,
    require_mutable: bool,
    sweep_doors: bool,
) -> anyhow::Result<(PenPoboxCtx, AuthorityState)> {
    let mut store = ClientStore::open(state_dir.to_path_buf())?;
    let hot = open_hot_keychain(state_dir)?;
    let rec = resolve_pen(&store, pen_slug)?.clone();
    if require_mutable {
        check_pen_record_mutable(&rec).map_err(anyhow::Error::msg)?;
    }
    if sweep_doors && let Err(err) = sweep_expired_doors(&store, &hot) {
        tracing::warn!(pen = %rec.pen_slug, %err, "failed sweeping expired PO Box doors");
    }
    let master_seed = load_master_seed_readonly(&hot)?;
    let sk_device = derive_pen_transport_key(&master_seed, &rec.group_id);
    let client = RegistryClient::for_state_dir(
        store.root_dir(),
        rec.registry_url.clone(),
        allow_insecure_http,
    )?;
    let (state, _) =
        sync_authority_state_from_registry(&mut store, &client, &sk_device, &rec.group_id).await?;
    if require_mutable {
        check_authority_state_mutable(&rec.pen_slug, &state).map_err(anyhow::Error::msg)?;
    }
    Ok((
        PenPoboxCtx {
            store,
            hot,
            rec,
            sk_device,
            client,
            now_unix: unix_now_secs(),
        },
        state,
    ))
}

/// Target for [`send_direct_for_pen`].
#[derive(Debug, Clone)]
pub enum DirectSendTarget {
    Handle(String),
    PeerSelector(String),
    Device(Ed25519PublicKey),
}

/// Outcome of sending a direct PO Box envelope via [`send_direct_for_pen`] or [`send_dm_for_pen`].
#[derive(Debug, Clone)]
pub struct SendDmForPenOutcome {
    pub pen_slug: String,
    pub recipient: String,
    pub app: String,
    pub outcome: SendDirectOutcome,
    pub sent_echo_error: Option<String>,
}

pub type SendDirectForPenOutcome = SendDmForPenOutcome;

#[allow(clippy::too_many_arguments)]
async fn send_direct_for_pen_inner(
    state_dir: &Path,
    pen_slug: &str,
    target: DirectSendTarget,
    app: &str,
    payload: Vec<u8>,
    allow_insecure_http: bool,
    persist_sent_echo: bool,
    require_mutable: bool,
) -> anyhow::Result<SendDirectForPenOutcome> {
    let (mut ctx, state) =
        open_synced_pen_pobox(state_dir, pen_slug, allow_insecure_http, require_mutable, true)
            .await?;
    let _gmk = load_or_unwrap_verified_pen_gmk(
        &mut ctx.store,
        &ctx.hot,
        &ctx.client,
        &ctx.sk_device,
        &state,
    )
    .await?;
    let dir = load_or_hydrate_directory(
        &ctx.store,
        &ctx.hot,
        &state,
        Some(&ctx.client),
        &ctx.sk_device,
    )
    .await?;

    let (recipient, recipient_target) = match target {
        DirectSendTarget::Handle(h) => (h.clone(), RecipientTarget::Handle(h)),
        DirectSendTarget::PeerSelector(sel) => {
            let resolved = resolve_pen_peer_selector(&state, Some(&dir.snapshot), &sel, false)?;
            (resolved.peer_id.to_hex(), RecipientTarget::Device(resolved.peer_id))
        }
        DirectSendTarget::Device(pk) => (pk.to_hex(), RecipientTarget::Device(pk)),
    };

    let sent_body = persist_sent_echo
        .then(|| String::from_utf8(payload.clone()).ok())
        .flatten();
    let outcome = send_direct_envelope(
        &ctx.client,
        &ctx.sk_device,
        &state,
        Some(&dir.snapshot),
        recipient_target,
        app,
        payload,
        ctx.now_unix,
    )
    .await?;

    let mut sent_echo_error = None;
    let accepted = outcome.accepted_msg_ids.len();
    if let Some(body_text) = sent_body
        && accepted > 0
        && let Some(first_msg_id) = outcome.accepted_msg_ids.first()
        && let Err(err) = PoboxEnvelopeStore::for_store(&ctx.store, ctx.rec.group_id).append_sent(
            SentEnvelopeMeta {
                msg_id_hex: hex::encode(first_msg_id),
                app: app.to_owned(),
                recipient: recipient.clone(),
                sent_at_unix: ctx.now_unix,
                body_text,
                delivered_devices: accepted,
            },
        )
    {
        sent_echo_error = Some(err.to_string());
    }

    Ok(SendDirectForPenOutcome {
        pen_slug: ctx.rec.pen_slug,
        recipient,
        app: app.to_owned(),
        outcome,
        sent_echo_error,
    })
}

/// Seals and sends a direct PO Box envelope (`app` namespace, `Handle` / `PeerSelector` / `Device`
/// target) in `pen_slug`.
pub async fn send_direct_for_pen(
    state_dir: &Path,
    pen_slug: &str,
    target: DirectSendTarget,
    app: &str,
    payload: Vec<u8>,
    allow_insecure_http: bool,
    persist_sent_echo: bool,
) -> anyhow::Result<SendDirectForPenOutcome> {
    send_direct_for_pen_inner(state_dir, pen_slug, target, app, payload, allow_insecure_http, persist_sent_echo, false).await
}

/// Seals and sends a Direct Message (`app = "dm"`) to `recipient_handle` in `pen_slug`.
pub async fn send_dm_for_pen(
    state_dir: &Path,
    pen_slug: &str,
    recipient_handle: &str,
    body_text: String,
    allow_insecure_http: bool,
    persist_sent_echo: bool,
) -> anyhow::Result<SendDmForPenOutcome> {
    let recipient = recipient_handle.trim().trim_start_matches('@').to_owned();
    if recipient.is_empty() {
        bail!("Recipient @handle is required");
    }
    if body_text.trim().is_empty() {
        bail!("Message cannot be empty");
    }
    send_direct_for_pen_inner(state_dir, pen_slug, DirectSendTarget::Handle(recipient), POBOX_APP_DM, body_text.into_bytes(), allow_insecure_http, persist_sent_echo, true).await
}

/// Outcome of posting a `#pen` shout via [`send_shout_for_pen`] or [`send_shout_app_for_pen`].
#[derive(Debug, Clone)]
pub struct SendShoutForPenOutcome {
    pub pen_slug: String,
    pub app: String,
    pub outcome: SendShoutOutcome,
}

async fn send_shout_for_pen_inner(
    state_dir: &Path,
    pen_slug: &str,
    app: &str,
    payload: Vec<u8>,
    allow_insecure_http: bool,
    sync_shouts_after: bool,
    require_mutable: bool,
) -> anyhow::Result<SendShoutForPenOutcome> {
    let (mut ctx, state) =
        open_synced_pen_pobox(state_dir, pen_slug, allow_insecure_http, require_mutable, true)
            .await?;
    let gmk = load_or_unwrap_verified_pen_gmk(
        &mut ctx.store,
        &ctx.hot,
        &ctx.client,
        &ctx.sk_device,
        &state,
    )
    .await?;
    let outcome = send_shout_envelope(
        &ctx.client,
        &ctx.sk_device,
        &state,
        &gmk,
        app,
        payload,
        false,
        ctx.now_unix,
    )
    .await?;
    if sync_shouts_after
        && let Err(err) = sync_shouts(&ctx.client, &ctx.store, &state, &gmk, &ctx.sk_device, ctx.now_unix).await
    {
        tracing::warn!(
            pen = %ctx.rec.pen_slug,
            %err,
            "failed syncing shouts back into local inbox immediately after posting shout"
        );
    }
    Ok(SendShoutForPenOutcome {
        pen_slug: ctx.rec.pen_slug,
        app: app.to_owned(),
        outcome,
    })
}

/// Seals and sends a broadcast `#pen` envelope under custom `app` namespace.
pub async fn send_shout_app_for_pen(
    state_dir: &Path,
    pen_slug: &str,
    app: &str,
    payload: Vec<u8>,
    allow_insecure_http: bool,
    sync_shouts_after: bool,
) -> anyhow::Result<SendShoutForPenOutcome> {
    send_shout_for_pen_inner(state_dir, pen_slug, app, payload, allow_insecure_http, sync_shouts_after, false).await
}

/// Seals and sends a `#pen` shout (`app = "shout"`).
pub async fn send_shout_for_pen(
    state_dir: &Path,
    pen_slug: &str,
    body_text: String,
    allow_insecure_http: bool,
    sync_shouts_after: bool,
) -> anyhow::Result<SendShoutForPenOutcome> {
    if body_text.trim().is_empty() {
        bail!("Shout text cannot be empty");
    }
    send_shout_for_pen_inner(state_dir, pen_slug, POBOX_APP_SHOUT, body_text.into_bytes(), allow_insecure_http, sync_shouts_after, true).await
}

/// Structured result of syncing a pen's direct inbox and `#pen` shouts.
#[derive(Debug)]
pub struct PenInboxSyncOutcome {
    pub pen_slug: String,
    pub direct_accepted: usize,
    pub shouts_accepted: usize,
    pub warnings: Vec<String>,
    pub state: AuthorityState,
}

/// Syncs direct PO Box inbox + `#pen` shouts (including automatic Layer-0 resync & retry when a
/// shout references a newer GMK epoch) against an already-opened store/client/state.
pub async fn sync_pen_inbox_envelopes(
    store: &mut ClientStore,
    hot: &HotKeychain,
    rec: &PenClientRecord,
    client: &RegistryClient,
    sk_device: &Ed25519SecretKey,
    mut state: AuthorityState,
    now_unix: i64,
) -> PenInboxSyncOutcome {
    let mut warnings = Vec::new();
    let mut direct_accepted = 0usize;
    let mut shouts_accepted = 0usize;

    match load_device_hybrid_kem(hot, rec.group_id) {
        Ok(device_kp) => {
            match sync_direct_inbox(client, store, &state, sk_device, &device_kp, now_unix).await {
                Ok(out) => direct_accepted = out.accepted,
                Err(err) => warnings.push(format!("Direct inbox sync failed: {err}")),
            }
        }
        Err(err) => warnings.push(format!("Device encryption key unavailable for direct inbox: {err}")),
    }

    match load_or_unwrap_verified_pen_gmk(store, hot, client, sk_device, &state).await {
        Ok(gmk) => match sync_shouts(client, store, &state, &gmk, sk_device, now_unix).await {
            Ok(out) if out.needs_layer0_resync => {
                shouts_accepted += out.accepted;
                match sync_authority_state_from_registry(store, client, sk_device, &rec.group_id)
                    .await
                {
                    Ok((resynced, _)) => {
                        state = resynced;
                        match load_or_unwrap_verified_pen_gmk(store, hot, client, sk_device, &state)
                            .await
                        {
                            Ok(new_gmk) => match sync_shouts_with_options(
                                client,
                                store,
                                &state,
                                &new_gmk,
                                sk_device,
                                now_unix,
                                &out.future_epoch_seqs,
                            )
                            .await
                            {
                                Ok(retry) => shouts_accepted += retry.accepted,
                                Err(err) => warnings.push(format!("Shout retry sync failed: {err}")),
                            },
                            Err(err) => {
                                warnings.push(format!("Pen GMK unwrap failed after Layer-0 resync: {err}"))
                            }
                        }
                    }
                    Err(err) => warnings.push(format!("Layer-0 resync failed for shout epoch: {err}")),
                }
            }
            Ok(out) => shouts_accepted = out.accepted,
            Err(err) => warnings.push(format!("Shout sync failed: {err}")),
        },
        Err(err) => warnings.push(format!("GMK unavailable for shout sync: {err}")),
    }
    for w in &warnings {
        tracing::warn!(pen = %rec.pen_slug, warning = %w, "inbox sync warning");
    }

    PenInboxSyncOutcome {
        pen_slug: rec.pen_slug.clone(),
        direct_accepted,
        shouts_accepted,
        warnings,
        state,
    }
}

/// Standalone pen inbox sync opening store, keychain, registry client, and authority state.
pub async fn sync_pen_inbox(
    state_dir: &Path,
    pen_slug: &str,
    allow_insecure_http: bool,
) -> anyhow::Result<PenInboxSyncOutcome> {
    let (mut ctx, state) =
        open_synced_pen_pobox(state_dir, pen_slug, allow_insecure_http, false, false).await?;
    Ok(sync_pen_inbox_envelopes(
        &mut ctx.store,
        &ctx.hot,
        &ctx.rec,
        &ctx.client,
        &ctx.sk_device,
        state,
        ctx.now_unix,
    )
    .await)
}
