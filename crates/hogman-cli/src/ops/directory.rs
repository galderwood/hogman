//! Out-of-log encrypted directory publishing and share catalog CRUD operations
//! (`publish_directory`, `add_share`, `remove_share`, `list_shares`).

use anyhow::bail;
use serde::Serialize;
use url::Url;

use hogman_dag::names::{ShareLabel, validate_subpen_slug};
use hogman_dag::{
    AuthorityState, CanonicalCbor, DirectorySnapshot, Ed25519PublicKey, Ed25519SecretKey, GrantId,
    GroupId, LogOp, ShareDefinition, SignedDirectorySnapshot, SubPenId, compute_dns_scope_commit,
    normalize_member_handle, sign_pen_slug_binding, validate_directory_display_str,
};

use crate::registry_client::RegistryClient;
use crate::state::{ClientStore, KeychainStore};

use super::hostd_config::refresh_hostd_config_pen_slug_binding;
use super::sync::{decrypt_latest_directory, sync_owner_log_or_local};
use super::{
    collect_directory_relay_urls, load_owner_secret_key, load_verified_pen_gmk,
    parse_and_validate_relays, resolve_pen, unix_now_secs,
};

/// Result of signing and publishing an out-of-log [`SignedDirectorySnapshot`].
#[derive(Debug, Clone, Serialize)]
pub struct PublishDirectoryOutcome {
    pub group_id: GroupId,
    pub pen_slug: String,
    pub owner_epoch: u64,
    pub gmk_epoch: u64,
    pub dir_seq: u64,
    pub registry_synced: bool,
}

/// Result of updating and signing a pen's owner-authoritative relay URL allowlist (`L4`).
#[derive(Debug, Clone, Serialize)]
pub struct SetPenRelaysOutcome {
    pub group_id: GroupId,
    pub pen_slug: String,
    pub owner_signed_relay_urls: Vec<String>,
    pub owner_epoch: u64,
    pub gmk_epoch: u64,
    pub dir_seq: u64,
    pub registry_synced: bool,
}

/// Result of adding a share definition to a pen's encrypted directory.
#[derive(Debug, Clone, Serialize)]
pub struct AddShareOutcome {
    pub group_id: GroupId,
    pub pen_slug: String,
    pub share_key: String,
    pub fqdn: String,
    pub url: String,
    pub share_slug: String,
    pub display_name: String,
    pub subpen_id: Option<SubPenId>,
    pub subpen_slug: Option<String>,
    pub host_pubkey: Ed25519PublicKey,
    pub grant_id: Option<GrantId>,
    pub owner_epoch: u64,
    pub gmk_epoch: u64,
    pub dir_seq: u64,
    pub registry_synced: bool,
}

/// Result of removing a share definition from a pen's encrypted directory.
#[derive(Debug, Clone, Serialize)]
pub struct RemoveShareOutcome {
    pub group_id: GroupId,
    pub pen_slug: String,
    pub share_key: String,
    pub fqdn: String,
    pub owner_epoch: u64,
    pub gmk_epoch: u64,
    pub dir_seq: u64,
    pub registry_synced: bool,
}

/// Single listed share view derived from a pen's decrypted [`DirectorySnapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ListedShare {
    pub share_key: String,
    pub fqdn: String,
    pub url: String,
    pub share_slug: String,
    pub display_name: String,
    pub subpen_id: Option<SubPenId>,
    pub subpen_slug: Option<String>,
    pub host_pubkey: Ed25519PublicKey,
    pub grant_id: Option<GrantId>,
}

/// Publishes `snapshot` as an owner-signed out-of-log [`SignedDirectorySnapshot`] under the
/// pen's current verified `(owner_epoch, gmk_epoch)` and `GMK`, PUTting to `hogman-registry`
/// when `!offline` and persisting updated `directory` & `directory_seq` locally.
pub async fn publish_directory(
    store: &mut ClientStore,
    keychain: &dyn KeychainStore,
    pen_slug: &str,
    snapshot: DirectorySnapshot,
    offline: bool,
    allow_insecure_http: bool,
) -> anyhow::Result<PublishDirectoryOutcome> {
    let rec = resolve_pen(store, pen_slug)?.clone();
    let sk_owner = load_owner_secret_key(keychain, rec.group_id)?;
    let (state, client_opt) =
        sync_owner_log_or_local(store, &rec, &sk_owner, allow_insecure_http, offline).await?;
    publish_directory_with_state(
        store,
        keychain,
        &state,
        client_opt.as_ref(),
        &sk_owner,
        snapshot,
        0,
    )
    .await
}

/// Strictly validates `relays` (zero silent drops or truncation), updates the pen's
/// owner-signed `DirectorySnapshot.allowed_relay_urls` (or clears it when `relays` is empty),
/// signs and publishes the updated `SignedDirectorySnapshot`, and persists `owner_signed_relay_urls`.
pub async fn set_pen_relays(
    store: &mut ClientStore,
    keychain: &dyn KeychainStore,
    pen_slug: &str,
    relays: &[Url],
    offline: bool,
    allow_insecure_http: bool,
) -> anyhow::Result<SetPenRelaysOutcome> {
    let dir_relay_urls = collect_directory_relay_urls(relays)?;
    let rec = resolve_pen(store, pen_slug)?.clone();
    let sk_owner = load_owner_secret_key(keychain, rec.group_id)?;
    let (state, client_opt) =
        sync_owner_log_or_local(store, &rec, &sk_owner, allow_insecure_http, offline).await?;
    let hydrated =
        load_or_hydrate_directory(store, keychain, &state, client_opt.as_ref(), &sk_owner).await?;
    let mut dir = hydrated.snapshot;
    dir.allowed_relay_urls = dir_relay_urls.clone();
    let published = publish_directory_with_state_inner(
        store,
        keychain,
        &state,
        client_opt.as_ref(),
        &sk_owner,
        dir,
        hydrated.dir_seq,
        true,
    )
    .await?;

    Ok(SetPenRelaysOutcome {
        group_id: published.group_id,
        pen_slug: published.pen_slug,
        owner_signed_relay_urls: dir_relay_urls,
        owner_epoch: published.owner_epoch,
        gmk_epoch: published.gmk_epoch,
        dir_seq: published.dir_seq,
        registry_synced: published.registry_synced,
    })
}

pub(super) async fn publish_directory_with_state(
    store: &mut ClientStore,
    keychain: &dyn KeychainStore,
    state: &AuthorityState,
    client_opt: Option<&RegistryClient>,
    sk_owner: &Ed25519SecretKey,
    snapshot: DirectorySnapshot,
    min_base_dir_seq: u64,
) -> anyhow::Result<PublishDirectoryOutcome> {
    publish_directory_with_state_inner(
        store,
        keychain,
        state,
        client_opt,
        sk_owner,
        snapshot,
        min_base_dir_seq,
        false,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn publish_directory_with_state_inner(
    store: &mut ClientStore,
    keychain: &dyn KeychainStore,
    state: &AuthorityState,
    client_opt: Option<&RegistryClient>,
    sk_owner: &Ed25519SecretKey,
    mut snapshot: DirectorySnapshot,
    min_base_dir_seq: u64,
    explicit_relay_update: bool,
) -> anyhow::Result<PublishDirectoryOutcome> {
    if state.is_frozen() {
        bail!("cannot publish directory while pen is frozen pending RotateOwner");
    }
    if sk_owner.public_key() != state.pk_owner() {
        bail!("local sk_owner does not match active Layer-0 pk_owner");
    }

    let gmk = load_verified_pen_gmk(keychain, state)?;
    let group_id = state.group_id();
    store.reload()?;
    let rec = store
        .get_pen(&group_id)
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("pen {} not found in client store", group_id.to_hex()))?;

    // R3-ops-2: Ensure every owner-published DirectorySnapshot carries a valid current-epoch
    // owner-signed PenSlugBinding for `(group_id, owner_epoch, pen_slug)`.
    let effective_slug = if snapshot.pen_slug.is_empty() {
        rec.pen_slug.clone()
    } else {
        snapshot.pen_slug.clone()
    };
    let binding_valid = snapshot.pen_slug_binding.as_ref().is_some_and(|b| {
        b.pen_slug == effective_slug
            && b.owner_epoch == state.owner_epoch()
            && state.verify_pen_slug_binding(b).is_ok()
    });
    if !binding_valid && hogman_dag::names::validate_pen_slug(&effective_slug).is_ok() {
        let fresh_binding =
            sign_pen_slug_binding(sk_owner, group_id, state.owner_epoch(), &effective_slug)?;
        snapshot.pen_slug_binding = Some(fresh_binding);
    }

    // L4 (B3): Sign ONLY explicitly owner-authenticated `rec.owner_signed_relay_urls` — NEVER
    // fall back to unsigned registry `rec.allowed_relay_urls` (prevents relay laundering).
    if !explicit_relay_update
        && snapshot.allowed_relay_urls.is_empty()
        && !rec.owner_signed_relay_urls.is_empty()
    {
        snapshot.allowed_relay_urls = collect_directory_relay_urls(&rec.owner_signed_relay_urls)?;
    }

    // #4680 §2: Always preserve or populate Owner's `owner_ek` matching Layer-0 `owner_ek_hash`.
    super::ensure_owner_ek_on_directory(keychain, state, &mut snapshot, rec.directory.as_ref())?;

    let local_seq = if (rec.owner_epoch, rec.gmk_epoch) == (state.owner_epoch(), state.gmk_epoch())
    {
        rec.directory_seq
    } else {
        0
    };
    let base_seq = local_seq.max(min_base_dir_seq);
    let next_dir_seq = base_seq.saturating_add(1).max(1);

    let signed = SignedDirectorySnapshot::sign(
        sk_owner,
        group_id,
        state.owner_epoch(),
        state.gmk_epoch(),
        next_dir_seq,
        &gmk,
        &snapshot,
    )?;
    let cbor_bytes = signed.to_canonical_cbor()?;

    let mut registry_synced = false;
    if let Some(client) = client_opt {
        client
            .put_directory(&group_id, sk_owner, &cbor_bytes)
            .await?;
        registry_synced = true;
    }

    let owner_signed_relays = if snapshot.allowed_relay_urls.is_empty() {
        Vec::new()
    } else {
        parse_and_validate_relays(&snapshot.allowed_relay_urls, false)?
    };
    let published_binding = snapshot.pen_slug_binding.clone();
    let persisted = store.mutate_pen_atomic(&group_id, |updated_rec| {
        if state.owner_epoch() > updated_rec.owner_epoch
            || (state.owner_epoch() == updated_rec.owner_epoch
                && state.head_seq() >= updated_rec.head_seq)
        {
            updated_rec.record_verified_authority_head(state);
        }
        updated_rec.owner_epoch = state.owner_epoch();
        updated_rec.min_owner_epoch = updated_rec.min_owner_epoch.max(state.owner_epoch());
        updated_rec.recovery_epoch = state.recovery_epoch();
        updated_rec.gmk_epoch = state.gmk_epoch();
        updated_rec.pk_owner = state.pk_owner();
        updated_rec.pk_recovery = state.pk_recovery();
        if let Some(ref b) = published_binding {
            updated_rec.pen_slug_binding = Some(b.clone());
        }
        if explicit_relay_update {
            updated_rec.owner_signed_relay_urls = owner_signed_relays.clone();
            if !owner_signed_relays.is_empty() {
                updated_rec.allowed_relay_urls = owner_signed_relays;
            }
        } else if !owner_signed_relays.is_empty() {
            updated_rec.owner_signed_relay_urls = owner_signed_relays.clone();
            updated_rec.allowed_relay_urls = owner_signed_relays;
        }
        updated_rec.directory = Some(snapshot);
        updated_rec.directory_seq = next_dir_seq;
        Ok(())
    })?;
    if let Some(ref binding) = published_binding {
        if let Some(ref cfg_path) = persisted.hostd_config_path {
            let _ = refresh_hostd_config_pen_slug_binding(cfg_path, &group_id, binding);
        }
        let default_hostd_cfg = store.root_dir().join("hostd.json");
        if persisted.hostd_config_path.as_ref() != Some(&default_hostd_cfg) {
            let _ = refresh_hostd_config_pen_slug_binding(&default_hostd_cfg, &group_id, binding);
        }
    }
    let pen_slug = persisted.pen_slug;
    if state.owner_epoch() > persisted.owner_epoch
        || (state.owner_epoch() == persisted.owner_epoch && state.head_seq() >= persisted.head_seq)
    {
        store.save_pen_authority_log(state)?;
    }

    Ok(PublishDirectoryOutcome {
        group_id,
        pen_slug,
        owner_epoch: state.owner_epoch(),
        gmk_epoch: state.gmk_epoch(),
        dir_seq: next_dir_seq,
        registry_synced,
    })
}

pub(super) struct HydratedDirectory {
    pub snapshot: DirectorySnapshot,
    pub dir_seq: u64,
}

fn is_directory_snapshot_empty(dir: &DirectorySnapshot) -> bool {
    dir.pen_name.is_empty()
        && dir.pen_slug.is_empty()
        && dir.members.is_empty()
        && dir.subpens.is_empty()
        && dir.shares.is_empty()
}

fn state_has_inline_directory(state: &AuthorityState) -> bool {
    for seq in 1..=state.head_seq() {
        if let Some(entry) = state.entry(seq)
            && matches!(
                entry.body.op,
                LogOp::Genesis(_)
                    | LogOp::RevokeDevice(_)
                    | LogOp::Relink(_)
                    | LogOp::RotateOwner(_)
                    | LogOp::RotateRecoveryKey(_)
            )
        {
            return true;
        }
    }
    false
}

pub(super) async fn load_or_hydrate_directory(
    store: &ClientStore,
    keychain: &dyn KeychainStore,
    state: &AuthorityState,
    client_opt: Option<&RegistryClient>,
    sk_owner: &Ed25519SecretKey,
) -> anyhow::Result<HydratedDirectory> {
    let group_id = state.group_id();
    let rec = store
        .get_pen(&group_id)
        .ok_or_else(|| anyhow::anyhow!("pen {} not found in client store", group_id.to_hex()))?;
    let same_epoch = (state.owner_epoch(), state.gmk_epoch()) == (rec.owner_epoch, rec.gmk_epoch);
    let pinned_dir_seq = if same_epoch { rec.directory_seq } else { 0 };
    let local_non_empty = rec
        .directory
        .as_ref()
        .filter(|d| !is_directory_snapshot_empty(d));
    let mut registry_returned_404 = false;

    match load_verified_pen_gmk(keychain, state) {
        Ok(gmk) => {
            if let Some(client) = client_opt {
                if let Some(cbor) = client.get_directory(&group_id, sk_owner).await? {
                    let signed = SignedDirectorySnapshot::from_canonical_cbor(&cbor)?;
                    let snap = signed.verify_and_decrypt(
                        &group_id,
                        &state.pk_owner(),
                        state.owner_epoch(),
                        state.gmk_epoch(),
                        &gmk,
                    )?;
                    if signed.body.dir_seq < pinned_dir_seq {
                        bail!(
                            "directory rollback detected: registry returned dir_seq {} < pinned directory_seq {} in (owner_epoch={}, gmk_epoch={})",
                            signed.body.dir_seq,
                            pinned_dir_seq,
                            state.owner_epoch(),
                            state.gmk_epoch()
                        );
                    }
                    return Ok(HydratedDirectory {
                        snapshot: snap,
                        dir_seq: signed.body.dir_seq,
                    });
                }
                registry_returned_404 = true;
            }
            if same_epoch && let Some(existing) = local_non_empty {
                return Ok(HydratedDirectory {
                    snapshot: existing.clone(),
                    dir_seq: pinned_dir_seq,
                });
            }
            if registry_returned_404 && pinned_dir_seq > 0 {
                bail!("directory unavailable; refusing to overwrite existing directory");
            }
            if let Some(inline) = decrypt_latest_directory(state, &gmk) {
                return Ok(HydratedDirectory {
                    snapshot: inline,
                    dir_seq: pinned_dir_seq,
                });
            }
        }
        Err(gmk_err) => {
            if same_epoch && let Some(existing) = local_non_empty {
                return Ok(HydratedDirectory {
                    snapshot: existing.clone(),
                    dir_seq: pinned_dir_seq,
                });
            }
            if client_opt.is_some() {
                return Err(gmk_err);
            }
        }
    }

    if !same_epoch && let Some(existing) = local_non_empty {
        let mut filtered = existing.clone();
        filtered
            .shares
            .retain(|_, def| state.is_host_active(&def.host_pubkey));
        return Ok(HydratedDirectory {
            snapshot: filtered,
            dir_seq: pinned_dir_seq,
        });
    }

    if rec.directory_seq > 0 || state_has_inline_directory(state) {
        bail!("directory unavailable; refusing to overwrite existing directory");
    }

    Ok(HydratedDirectory {
        snapshot: DirectorySnapshot {
            pen_name: rec.pen_slug.clone(),
            pen_slug: rec.pen_slug.clone(),
            ..Default::default()
        },
        dir_seq: pinned_dir_seq,
    })
}

/// Adds or updates a share definition in `pen_slug`'s GMK-encrypted directory and publishes it.
#[allow(clippy::too_many_arguments)]
pub async fn add_share(
    store: &mut ClientStore,
    keychain: &dyn KeychainStore,
    pen_slug: &str,
    share_slug: &str,
    host_pubkey_hex: &str,
    display_name: Option<String>,
    subpen_slug: Option<String>,
    grant_id_hex: Option<String>,
    offline: bool,
    allow_insecure_http: bool,
) -> anyhow::Result<AddShareOutcome> {
    let rec = resolve_pen(store, pen_slug)?.clone();
    let label = ShareLabel::new(share_slug, subpen_slug.as_deref(), &rec.pen_slug)?;
    let fqdn = label.to_fqdn(&rec.pen_apex)?;
    let effective_display = display_name.unwrap_or_else(|| share_slug.to_owned());
    validate_directory_display_str("display_name", &effective_display)?;

    let host_pk = Ed25519PublicKey::from_hex(host_pubkey_hex)?;
    host_pk.validate()?;
    let grant_id = match grant_id_hex {
        Some(ref hex_id) => Some(GrantId::from_hex(hex_id)?),
        None => None,
    };

    let sk_owner = load_owner_secret_key(keychain, rec.group_id)?;
    let (state, client_opt) =
        sync_owner_log_or_local(store, &rec, &sk_owner, allow_insecure_http, offline).await?;

    if !state.is_host_active(&host_pk) {
        bail!(
            "device {} is not an active host (is_host=true) in pen '{}'",
            host_pk.to_hex(),
            rec.pen_slug
        );
    }

    let hydrated =
        load_or_hydrate_directory(store, keychain, &state, client_opt.as_ref(), &sk_owner).await?;
    let mut dir = hydrated.snapshot;

    let subpen_id = match subpen_slug {
        Some(ref sp_slug) => {
            validate_subpen_slug(sp_slug)?;
            let found = dir
                .subpens
                .iter()
                .find(|(_, profile)| profile.slug == *sp_slug)
                .map(|(id, profile)| (*id, profile.scope_salt));
            let Some((sp_id, salt)) = found else {
                bail!(
                    "Sub-Pen '{sp_slug}' not found in pen '{}' directory (create it first with `hogman subpen create`)",
                    rec.pen_slug
                );
            };
            let expected_commit = compute_dns_scope_commit(&rec.group_id, sp_slug, &salt)?;
            match state.subpen_commits().get(&sp_id) {
                Some(commit) if commit.ct_eq(&expected_commit) => Some(sp_id),
                _ => bail!(
                    "Sub-Pen '{sp_slug}' (id={}) is not active in Layer-0 authority state",
                    sp_id.to_hex()
                ),
            }
        }
        None => None,
    };

    let share_key = label.as_label();
    dir.shares.insert(
        share_key.clone(),
        ShareDefinition {
            share_slug: share_slug.to_owned(),
            display_name: effective_display.clone(),
            subpen_id,
            host_pubkey: host_pk,
            grant_id,
        },
    );

    let published = publish_directory_with_state(
        store,
        keychain,
        &state,
        client_opt.as_ref(),
        &sk_owner,
        dir,
        hydrated.dir_seq,
    )
    .await?;

    Ok(AddShareOutcome {
        group_id: published.group_id,
        pen_slug: published.pen_slug,
        share_key,
        url: format!("https://{fqdn}/"),
        fqdn,
        share_slug: share_slug.to_owned(),
        display_name: effective_display,
        subpen_id,
        subpen_slug,
        host_pubkey: host_pk,
        grant_id,
        owner_epoch: published.owner_epoch,
        gmk_epoch: published.gmk_epoch,
        dir_seq: published.dir_seq,
        registry_synced: published.registry_synced,
    })
}

/// Removes a share definition from `pen_slug`'s GMK-encrypted directory and publishes it.
pub async fn remove_share(
    store: &mut ClientStore,
    keychain: &dyn KeychainStore,
    pen_slug: &str,
    share_slug: &str,
    subpen_slug: Option<String>,
    offline: bool,
    allow_insecure_http: bool,
) -> anyhow::Result<RemoveShareOutcome> {
    let rec = resolve_pen(store, pen_slug)?.clone();
    let label = ShareLabel::new(share_slug, subpen_slug.as_deref(), &rec.pen_slug)?;
    let fqdn = label.to_fqdn(&rec.pen_apex)?;
    let share_key = label.as_label();

    let sk_owner = load_owner_secret_key(keychain, rec.group_id)?;
    let (state, client_opt) =
        sync_owner_log_or_local(store, &rec, &sk_owner, allow_insecure_http, offline).await?;

    let hydrated =
        load_or_hydrate_directory(store, keychain, &state, client_opt.as_ref(), &sk_owner).await?;
    let mut dir = hydrated.snapshot;
    if dir.shares.remove(&share_key).is_none() {
        bail!("share '{share_key}' not found in pen '{}'", rec.pen_slug);
    }

    let published = publish_directory_with_state(
        store,
        keychain,
        &state,
        client_opt.as_ref(),
        &sk_owner,
        dir,
        hydrated.dir_seq,
    )
    .await?;

    Ok(RemoveShareOutcome {
        group_id: published.group_id,
        pen_slug: published.pen_slug,
        share_key,
        fqdn,
        owner_epoch: published.owner_epoch,
        gmk_epoch: published.gmk_epoch,
        dir_seq: published.dir_seq,
        registry_synced: published.registry_synced,
    })
}

/// Result of renaming a member handle across all active devices in a pen's encrypted directory (`#4649`).
#[derive(Debug, Clone, Serialize)]
pub struct RenameMemberOutcome {
    pub group_id: GroupId,
    pub pen_slug: String,
    pub old_handle: String,
    pub new_handle: String,
    pub updated_device_count: usize,
    pub owner_epoch: u64,
    pub gmk_epoch: u64,
    pub dir_seq: u64,
    pub registry_synced: bool,
}

/// Owner-only member handle rename (`hogman member rename <old> <new>`, `#4649`):
/// - Normalizes & validates `<old>` and `<new>` with `normalize_member_handle`
/// - Rejects no-op (`old == new`), missing `<old>`, collision on `<new>`, or any open local
///   pending invite targeting `<old>`
/// - Updates `dir.members[pk].handle = new_norm` for ALL Layer-0-active devices carrying `<old>`
/// - Publishes `dir_seq + 1` Owner-signed `SignedDirectorySnapshot` to registry (or local-only if
///   `offline == true`) and persists updated `rec.directory` + `rec.directory_seq`.
pub async fn rename_member(
    store: &mut ClientStore,
    keychain: &dyn KeychainStore,
    pen_slug: &str,
    old_handle: &str,
    new_handle: &str,
    offline: bool,
    allow_insecure_http: bool,
) -> anyhow::Result<RenameMemberOutcome> {
    let old_norm = normalize_member_handle(old_handle)?;
    let new_norm = normalize_member_handle(new_handle)?;
    if old_norm == new_norm {
        bail!("cannot rename member '{old_norm}' to the same handle");
    }

    let rec = resolve_pen(store, pen_slug)?.clone();
    let sk_owner = load_owner_secret_key(keychain, rec.group_id)?;
    let (state, client_opt) =
        sync_owner_log_or_local(store, &rec, &sk_owner, allow_insecure_http, offline).await?;

    if state.is_frozen() {
        bail!(
            "cannot rename member while pen '{}' is frozen pending RotateOwner",
            rec.pen_slug
        );
    }
    if sk_owner.public_key() != state.pk_owner() {
        bail!(
            "member rename is an Owner-only operation (local sk_owner does not match active pk_owner for pen '{}')",
            rec.pen_slug
        );
    }

    // Reject if any open (unexpired) local pending invite targets `<old>`.
    let now_unix = unix_now_secs();
    for (_inv_id, inv_rec) in store.list_pending_invites(&rec.group_id)? {
        let is_open = inv_rec.expires_at_unix == 0 || inv_rec.expires_at_unix > now_unix;
        let targets_old = inv_rec
            .pinned_handle
            .as_deref()
            .and_then(|h| normalize_member_handle(h).ok())
            .as_deref()
            == Some(old_norm.as_str());
        if is_open && targets_old {
            bail!(
                "cannot rename '{old_norm}': an open pending invite targets '{old_norm}' (approve or wait for it to expire before renaming)"
            );
        }
    }

    let hydrated =
        load_or_hydrate_directory(store, keychain, &state, client_opt.as_ref(), &sk_owner).await?;
    let mut dir = hydrated.snapshot;

    let mut matching_pks: Vec<Ed25519PublicKey> = Vec::new();
    let mut new_handle_taken = false;
    for pk in state.active_devices().keys() {
        if let Some(profile) = dir.members.get(pk)
            && let Ok(h_norm) = normalize_member_handle(&profile.handle)
        {
            if h_norm == old_norm {
                matching_pks.push(*pk);
            } else if h_norm == new_norm {
                new_handle_taken = true;
            }
        }
    }

    if matching_pks.is_empty() {
        bail!(
            "member handle '{old_norm}' not found among active devices in pen '{}'",
            rec.pen_slug
        );
    }
    if new_handle_taken {
        bail!(
            "member handle '{new_norm}' is already taken by an active device in pen '{}'",
            rec.pen_slug
        );
    }

    for pk in &matching_pks {
        if let Some(profile) = dir.members.get_mut(pk) {
            profile.handle = new_norm.clone();
        }
    }

    let published = publish_directory_with_state(
        store,
        keychain,
        &state,
        client_opt.as_ref(),
        &sk_owner,
        dir,
        hydrated.dir_seq,
    )
    .await?;

    Ok(RenameMemberOutcome {
        group_id: published.group_id,
        pen_slug: published.pen_slug,
        old_handle: old_norm,
        new_handle: new_norm,
        updated_device_count: matching_pks.len(),
        owner_epoch: published.owner_epoch,
        gmk_epoch: published.gmk_epoch,
        dir_seq: published.dir_seq,
        registry_synced: published.registry_synced,
    })
}

/// Lists all shares currently present in `pen_or_group_id`'s locally decrypted directory.
pub fn list_shares(store: &ClientStore, pen_or_group_id: &str) -> anyhow::Result<Vec<ListedShare>> {
    let rec = resolve_pen(store, pen_or_group_id)?;
    let Some(ref dir) = rec.directory else {
        return Ok(Vec::new());
    };
    let mut out = Vec::with_capacity(dir.shares.len());
    for (share_key, def) in &dir.shares {
        let subpen_slug = match def.subpen_id {
            Some(id) => match dir.subpens.get(&id) {
                Some(sp) => Some(sp.slug.clone()),
                None => continue,
            },
            None => None,
        };
        let Ok(label) = ShareLabel::new(&def.share_slug, subpen_slug.as_deref(), &rec.pen_slug)
        else {
            continue;
        };
        if share_key.as_str() != label.as_label().as_str() {
            continue;
        }
        let Ok(fqdn) = label.to_fqdn(&rec.pen_apex) else {
            continue;
        };
        out.push(ListedShare {
            share_key: share_key.clone(),
            url: format!("https://{fqdn}/"),
            fqdn,
            share_slug: def.share_slug.clone(),
            display_name: def.display_name.clone(),
            subpen_id: def.subpen_id,
            subpen_slug,
            host_pubkey: def.host_pubkey,
            grant_id: def.grant_id,
        });
    }
    Ok(out)
}
