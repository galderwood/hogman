//! Out-of-log encrypted directory publishing and share catalog CRUD operations
//! (`publish_directory`, `add_share`, `remove_share`, `list_shares`).

use std::collections::{BTreeMap, BTreeSet};

use anyhow::bail;
use serde::Serialize;
use url::Url;

use hogman_dag::crypto::random_bytes;
use hogman_dag::names::ShareLabel;
use hogman_dag::{
    AuthorityState, CanonicalCbor, DirectorySnapshot, Ed25519PublicKey, Ed25519SecretKey, GrantId,
    GroupId, LogOp, MAX_RETIRED_HANDLES, MEMBER_ID_LEN, ShareDefinition, SignedDirectorySnapshot,
    normalize_member_handle, normalize_member_handle_for_write, sign_pen_slug_binding,
    validate_directory_display_str,
};

use crate::registry_client::RegistryClient;
use crate::state::{
    ClientStore, HotKeychainStore, KeychainStore, PENDING_MEMBER_RESTORE_TTL_SECS,
    PendingMemberRestore, canonical_share_scope_key,
};

use super::hostd_config::refresh_hostd_config_pen_slug_binding_locked;
use super::resolve::resolve_host_device_selector;
use super::share_resolve::active_cert_grant_expiry_for_scope;
use super::sync::{
    decrypt_latest_directory, map_canonical_cbor_upgrade_error, sync_owner_log_or_local,
};
use super::{
    collect_directory_relay_urls, load_owner_secret_key, load_verified_pen_gmk,
    parse_and_validate_relays, resolve_pen, unix_now_secs,
};

/// Generates a fresh non-zero 128-bit CSPRNG Layer-1 `member_id`.
pub fn generate_nonzero_member_id() -> anyhow::Result<[u8; MEMBER_ID_LEN]> {
    for _ in 0..64 {
        let candidate: [u8; MEMBER_ID_LEN] = random_bytes()?;
        if candidate != [0u8; MEMBER_ID_LEN] {
            return Ok(candidate);
        }
    }
    bail!("CSPRNG failed generating non-zero member_id");
}

/// Generates a fresh non-zero 128-bit CSPRNG Layer-1 `member_id` guaranteed unused across
/// both `dir.members` and `dir.retired_handles`.
pub fn generate_unique_member_id(dir: &DirectorySnapshot) -> anyhow::Result<[u8; MEMBER_ID_LEN]> {
    let mut used: BTreeSet<[u8; MEMBER_ID_LEN]> = dir
        .members
        .values()
        .filter_map(|m| m.member_id)
        .chain(dir.retired_handles.values().copied())
        .collect();
    used.insert([0u8; MEMBER_ID_LEN]);
    for _ in 0..64 {
        let candidate: [u8; MEMBER_ID_LEN] = random_bytes()?;
        if !used.contains(&candidate) {
            return Ok(candidate);
        }
    }
    bail!("CSPRNG failed generating unique non-zero member_id");
}

/// Reconciles `dir.members` against `state.revoked_pubkeys()`, removing revoked/self-revoked
/// device pubkeys and — on Phase-B snapshots — retiring last-device handles into
/// `dir.retired_handles` (latching `handles_exhausted_at_unix` at 512 without failing).
pub fn reconcile_retired_handles_with_state(
    state: &AuthorityState,
    dir: &mut DirectorySnapshot,
    now_unix: i64,
) -> usize {
    let revoked_in_dir: Vec<Ed25519PublicKey> = dir
        .members
        .keys()
        .copied()
        .filter(|pk| state.revoked_pubkeys().contains(pk))
        .collect();
    if revoked_in_dir.is_empty() {
        return 0;
    }
    let count = revoked_in_dir.len();
    dir.remove_devices_and_retire_phase_b_handles(&revoked_in_dir, now_unix);
    count
}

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

/// Result of assigning (or reassigning) a share slug to an active server via an Owner-signed
/// [`SignedDirectorySnapshot`].
#[derive(Debug, Clone, Serialize)]
pub struct AssignShareOutcome {
    pub group_id: GroupId,
    pub pen_slug: String,
    pub share_key: String,
    pub fqdn: String,
    pub url: String,
    pub share_slug: String,
    pub display_name: String,
    pub host_pubkey: Ed25519PublicKey,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_handle: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_device_name: Option<String>,
    pub was_orphaned: bool,
    pub has_active_cert_grant: bool,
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

pub(crate) async fn publish_directory_with_state(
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
    let pen_slug_hint = if !snapshot.pen_slug.is_empty() {
        Some(snapshot.pen_slug.as_str())
    } else {
        store
            .get_pen(&state.group_id())
            .map(|r| r.pen_slug.as_str())
    };
    if state.is_frozen() {
        match pen_slug_hint {
            Some(slug) => bail!(
                "cannot publish directory while pen '{slug}' is frozen due to a security conflict; run `hogman recover --pen {slug}` with your 24-word recovery phrase"
            ),
            None => bail!(
                "cannot publish directory while pen is frozen due to a security conflict; run `hogman recover` with your 24-word recovery phrase"
            ),
        }
    }
    if state.is_pending_delete() {
        bail!("cannot publish directory while pen is pending deletion");
    }
    if sk_owner.public_key() != state.pk_owner() {
        match pen_slug_hint {
            Some(slug) => bail!(
                "this is an owner-only action for pen '{slug}'; run this command on your owner device (or recover ownership with `hogman recover --pen {slug}`)"
            ),
            None => bail!(
                "this is an owner-only action; run this command on your owner device (or recover ownership with `hogman recover`)"
            ),
        }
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

    // Phase-B self-revoke reconciliation: prune any revoked/self-revoked device pubkeys from
    // `snapshot.members` and retire last-device handles into `snapshot.retired_handles`
    // (latching `handles_exhausted_at_unix` on 512-cap overflow without ever failing).
    reconcile_retired_handles_with_state(state, &mut snapshot, unix_now_secs());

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
    let (persisted, ()) = store.mutate_pen_with_log_if_current_and_locked_post_commit(
        &group_id,
        state,
        |updated_rec| {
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
            updated_rec.reconcile_share_pins_with_state(state);
            Ok(())
        },
        |validated_rec, root_dir| {
            if let Some(ref binding) = published_binding {
                if let Some(ref cfg_path) = validated_rec.hostd_config_path
                    && let Err(err) =
                        refresh_hostd_config_pen_slug_binding_locked(cfg_path, &group_id, binding)
                {
                    tracing::warn!(
                        group_id = %group_id.to_hex(),
                        "failed refreshing pen_slug_binding in hostd config '{}': {err}",
                        cfg_path.display()
                    );
                }
                let default_hostd_cfg = root_dir.join("hostd.json");
                if validated_rec.hostd_config_path.as_ref() != Some(&default_hostd_cfg)
                    && let Err(err) = refresh_hostd_config_pen_slug_binding_locked(
                        &default_hostd_cfg,
                        &group_id,
                        binding,
                    )
                {
                    tracing::warn!(
                        group_id = %group_id.to_hex(),
                        "failed refreshing pen_slug_binding in default hostd.json: {err}"
                    );
                }
            }
            Ok(())
        },
    )?;
    let pen_slug = persisted.pen_slug;

    Ok(PublishDirectoryOutcome {
        group_id,
        pen_slug,
        owner_epoch: state.owner_epoch(),
        gmk_epoch: state.gmk_epoch(),
        dir_seq: next_dir_seq,
        registry_synced,
    })
}

#[derive(Debug)]
pub(crate) struct HydratedDirectory {
    pub snapshot: DirectorySnapshot,
    pub dir_seq: u64,
}

fn is_directory_snapshot_empty(dir: &DirectorySnapshot) -> bool {
    dir.pen_name.is_empty()
        && dir.pen_slug.is_empty()
        && dir.members.is_empty()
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

pub(crate) async fn load_or_hydrate_directory(
    store: &ClientStore,
    keychain: &dyn HotKeychainStore,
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
                    let signed = SignedDirectorySnapshot::from_canonical_cbor(&cbor)
                        .map_err(|e| map_canonical_cbor_upgrade_error(e.into()))?;
                    let snap = signed
                        .verify_and_decrypt(
                            &group_id,
                            &state.pk_owner(),
                            state.owner_epoch(),
                            state.gmk_epoch(),
                            &gmk,
                        )
                        .map_err(|e| map_canonical_cbor_upgrade_error(e.into()))?;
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
            if let Some(inline) = decrypt_latest_directory(state, &gmk)? {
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

/// Owner-only share assignment (`hogman share assign <slug> --device <selector>`):
/// resolves `device_selector` strictly against verified active Layer-0 `is_host=true` devices,
/// binds `share_slug -> host_pubkey` in the pen's Owner-signed [`SignedDirectorySnapshot`],
/// and reconciles local `pinned_share_hosts` / `orphaned_share_slugs`.
#[allow(clippy::too_many_arguments)]
pub async fn assign_share(
    store: &mut ClientStore,
    keychain: &dyn KeychainStore,
    pen_slug: &str,
    share_slug: &str,
    device_selector: &str,
    display_name: Option<String>,
    offline: bool,
    allow_insecure_http: bool,
) -> anyhow::Result<AssignShareOutcome> {
    let rec = resolve_pen(store, pen_slug)?.clone();
    let label = ShareLabel::new(share_slug, &rec.pen_slug)?;
    let fqdn = label.to_fqdn(&rec.pen_apex)?;
    if let Some(ref dn) = display_name {
        validate_directory_display_str("display_name", dn)?;
    }

    let sk_owner = load_owner_secret_key(keychain, rec.group_id)?;
    let (state, client_opt) =
        sync_owner_log_or_local(store, &rec, &sk_owner, allow_insecure_http, offline).await?;
    if state.is_frozen() {
        bail!(
            "cannot assign share while pen '{}' is frozen due to a security conflict; run `hogman recover --pen {}` with your 24-word recovery phrase",
            rec.pen_slug,
            rec.pen_slug
        );
    }
    if state.is_pending_delete() {
        bail!(
            "cannot assign share while pen '{}' is pending deletion",
            rec.pen_slug
        );
    }
    if sk_owner.public_key() != state.pk_owner() {
        bail!(
            "share assign is an owner-only action for pen '{}'; run this command on your owner device (or recover ownership with `hogman recover --pen {}`)",
            rec.pen_slug,
            rec.pen_slug
        );
    }

    let hydrated =
        load_or_hydrate_directory(store, keychain, &state, client_opt.as_ref(), &sk_owner).await?;
    let mut dir = hydrated.snapshot;

    let target = resolve_host_device_selector(&state, &dir, device_selector)?;
    if !state.is_host_active(&target.device_pubkey) {
        bail!(
            "device {} is not an active host (is_host=true) in pen '{}'",
            target.device_pubkey.to_hex(),
            rec.pen_slug
        );
    }

    let share_key = label.as_label();
    let effective_display = match display_name {
        Some(dn) => dn,
        None => dir
            .shares
            .get(&share_key)
            .map(|existing| existing.display_name.clone())
            .filter(|dn| validate_directory_display_str("display_name", dn).is_ok())
            .unwrap_or_else(|| share_slug.to_owned()),
    };
    validate_directory_display_str("display_name", &effective_display)?;

    let scope_key = canonical_share_scope_key(share_slug);
    let was_orphaned = store
        .get_pen(&rec.group_id)
        .is_some_and(|r| r.orphaned_share_slugs.contains(&scope_key));
    let has_active_cert_grant =
        active_cert_grant_expiry_for_scope(&state, &target.device_pubkey, unix_now_secs())
            .is_some();

    let published = upsert_directory_share_with_state(
        store,
        keychain,
        &state,
        client_opt.as_ref(),
        &sk_owner,
        &mut dir,
        hydrated.dir_seq,
        &share_key,
        share_slug,
        &effective_display,
        target.device_pubkey,
        None,
    )
    .await?;

    Ok(AssignShareOutcome {
        group_id: published.group_id,
        pen_slug: published.pen_slug,
        share_key,
        url: format!("https://{fqdn}/"),
        fqdn,
        share_slug: share_slug.to_owned(),
        display_name: effective_display,
        host_pubkey: target.device_pubkey,
        host_handle: target.handle,
        host_device_name: target.device_name,
        was_orphaned,
        has_active_cert_grant,
        owner_epoch: published.owner_epoch,
        gmk_epoch: published.gmk_epoch,
        dir_seq: published.dir_seq,
        registry_synced: published.registry_synced,
    })
}

#[allow(clippy::too_many_arguments)]
async fn upsert_directory_share_with_state(
    store: &mut ClientStore,
    keychain: &dyn KeychainStore,
    state: &AuthorityState,
    client_opt: Option<&RegistryClient>,
    sk_owner: &Ed25519SecretKey,
    dir: &mut DirectorySnapshot,
    base_dir_seq: u64,
    share_key: &str,
    share_slug: &str,
    display_name: &str,
    host_pk: Ed25519PublicKey,
    grant_id: Option<GrantId>,
) -> anyhow::Result<PublishDirectoryOutcome> {
    dir.shares.insert(
        share_key.to_owned(),
        ShareDefinition {
            share_slug: share_slug.to_owned(),
            display_name: display_name.to_owned(),
            host_pubkey: host_pk,
            grant_id,
        },
    );
    publish_directory_with_state(
        store,
        keychain,
        state,
        client_opt,
        sk_owner,
        dir.clone(),
        base_dir_seq,
    )
    .await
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
    grant_id_hex: Option<String>,
    offline: bool,
    allow_insecure_http: bool,
) -> anyhow::Result<AddShareOutcome> {
    let rec = resolve_pen(store, pen_slug)?.clone();
    let label = ShareLabel::new(share_slug, &rec.pen_slug)?;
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

    let share_key = label.as_label();
    let published = upsert_directory_share_with_state(
        store,
        keychain,
        &state,
        client_opt.as_ref(),
        &sk_owner,
        &mut dir,
        hydrated.dir_seq,
        &share_key,
        share_slug,
        &effective_display,
        host_pk,
        grant_id,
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
    offline: bool,
    allow_insecure_http: bool,
) -> anyhow::Result<RemoveShareOutcome> {
    let rec = resolve_pen(store, pen_slug)?.clone();
    let label = ShareLabel::new(share_slug, &rec.pen_slug)?;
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
    let new_norm = normalize_member_handle_for_write(new_handle)?;
    if old_norm == new_norm {
        bail!("cannot rename member '{old_norm}' to the same handle");
    }

    let rec = resolve_pen(store, pen_slug)?.clone();
    let sk_owner = load_owner_secret_key(keychain, rec.group_id)?;
    let (state, client_opt) =
        sync_owner_log_or_local(store, &rec, &sk_owner, allow_insecure_http, offline).await?;

    if state.is_frozen() {
        bail!(
            "cannot rename member while pen '{}' is frozen due to a security conflict; run `hogman recover --pen {}` with your 24-word recovery phrase",
            rec.pen_slug,
            rec.pen_slug
        );
    }
    if sk_owner.public_key() != state.pk_owner() {
        bail!(
            "member rename is an owner-only action for pen '{}'; run this command on your owner device (or recover ownership with `hogman recover --pen {}`)",
            rec.pen_slug,
            rec.pen_slug
        );
    }

    let hydrated =
        load_or_hydrate_directory(store, keychain, &state, client_opt.as_ref(), &sk_owner).await?;
    let mut dir = hydrated.snapshot;
    reconcile_retired_handles_with_state(&state, &mut dir, unix_now_secs());

    let is_phase_b = dir.uses_phase_b_identity();
    if is_phase_b {
        if dir.handles_exhausted() {
            bail!(
                "cannot rename member in pen '{}': retired handles reached the {} limit (handles_exhausted); resolve with `hogman recover --pen {} --clear-retired-handles`",
                rec.pen_slug,
                MAX_RETIRED_HANDLES,
                rec.pen_slug
            );
        }
        if dir.retired_handles.contains_key(&new_norm) {
            bail!(
                "Handle '@{new_norm}' was previously retired in pen '{}' and cannot be reused (prevents account-takeover collisions in apps using X-Hogman-Handle). Choose a different handle.",
                rec.pen_slug
            );
        }
        if rec
            .pending_restored_member_ids
            .get(&new_norm)
            .is_some_and(|p| p.is_active_at(unix_now_secs()))
        {
            bail!(
                "Handle '@{new_norm}' is reserved for a pending `hogman member restore` in pen '{}'; choose a different handle.",
                rec.pen_slug
            );
        }
        if dir.retired_handles.len() >= MAX_RETIRED_HANDLES {
            bail!(
                "cannot rename member in pen '{}': retired handles reached the {} limit; resolve with `hogman recover --pen {} --clear-retired-handles`",
                rec.pen_slug,
                MAX_RETIRED_HANDLES,
                rec.pen_slug
            );
        }
    }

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

    let preserved_member_id = if is_phase_b {
        let mut group_id: Option<[u8; MEMBER_ID_LEN]> = None;
        for pk in &matching_pks {
            let Some(mid) = dir.members.get(pk).and_then(|p| p.member_id) else {
                bail!(
                    "directory inconsistency in pen '{}': active member '{old_norm}' is missing member_id on Phase-B pen",
                    rec.pen_slug
                );
            };
            if let Some(prev) = group_id
                && prev != mid
            {
                bail!(
                    "directory inconsistency in pen '{}': devices for '{old_norm}' have mismatched member_id values",
                    rec.pen_slug
                );
            }
            group_id = Some(mid);
        }
        group_id
    } else {
        None
    };

    for pk in &matching_pks {
        if let Some(profile) = dir.members.get_mut(pk) {
            profile.handle = new_norm.clone();
        }
    }
    if let Some(mid) = preserved_member_id {
        dir.retired_handles.insert(old_norm.clone(), mid);
        dir.validate_identity_invariants()?;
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

/// Summary of an existing active non-owner host returned by [`set_pen_members_can_host`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ExistingMemberHostSummary {
    pub handle: String,
    pub device_name: String,
    pub device_pubkey: Ed25519PublicKey,
}

/// Result of updating `DirectorySnapshot.members_can_host` (`hogman pen policy`).
#[derive(Debug, Clone, Serialize)]
pub struct SetPenPolicyOutcome {
    pub group_id: GroupId,
    pub pen_slug: String,
    pub members_can_host: bool,
    pub existing_non_owner_hosts: Vec<ExistingMemberHostSummary>,
    pub owner_epoch: u64,
    pub gmk_epoch: u64,
    pub dir_seq: u64,
    pub registry_synced: bool,
}

/// Owner-only: updates `DirectorySnapshot.members_can_host` (CBOR key `10`) and publishes a new
/// owner-signed `SignedDirectorySnapshot`. Does NOT demote existing hosts; returns the list of
/// existing non-owner hosts so the CLI can remind the owner of `hogman server disable`.
pub async fn set_pen_members_can_host(
    store: &mut ClientStore,
    keychain: &dyn KeychainStore,
    pen_slug: &str,
    members_can_host: bool,
    offline: bool,
    allow_insecure_http: bool,
) -> anyhow::Result<SetPenPolicyOutcome> {
    let rec = resolve_pen(store, pen_slug)?.clone();
    let sk_owner = load_owner_secret_key(keychain, rec.group_id)?;
    let (state, client_opt) =
        sync_owner_log_or_local(store, &rec, &sk_owner, allow_insecure_http, offline).await?;
    let hydrated =
        load_or_hydrate_directory(store, keychain, &state, client_opt.as_ref(), &sk_owner).await?;
    let mut dir = hydrated.snapshot;
    dir.members_can_host = members_can_host;

    let owner_handle = dir
        .members
        .get(&rec.device_pubkey)
        .and_then(|p| normalize_member_handle(&p.handle).ok());
    let mut existing_non_owner_hosts = Vec::new();
    for (pk, dev) in state.active_devices() {
        if !dev.is_host || !state.is_host_active(pk) || *pk == rec.device_pubkey {
            continue;
        }
        let profile = dir.members.get(pk);
        let handle = profile
            .map(|p| p.handle.clone())
            .unwrap_or_else(|| pk.to_hex()[..12].to_owned());
        if owner_handle.is_some()
            && normalize_member_handle(&handle).ok().as_deref() == owner_handle.as_deref()
        {
            continue;
        }
        let device_name = profile
            .map(|p| p.device_name.clone())
            .unwrap_or_else(|| "device".to_owned());
        existing_non_owner_hosts.push(ExistingMemberHostSummary {
            handle,
            device_name,
            device_pubkey: *pk,
        });
    }
    existing_non_owner_hosts.sort_by(|a, b| {
        a.handle
            .cmp(&b.handle)
            .then_with(|| a.device_name.cmp(&b.device_name))
            .then_with(|| a.device_pubkey.cmp(&b.device_pubkey))
    });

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

    Ok(SetPenPolicyOutcome {
        group_id: published.group_id,
        pen_slug: published.pen_slug,
        members_can_host,
        existing_non_owner_hosts,
        owner_epoch: published.owner_epoch,
        gmk_epoch: published.gmk_epoch,
        dir_seq: published.dir_seq,
        registry_synced: published.registry_synced,
    })
}

/// Preview entry for one active member group during `hogman pen upgrade-format`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UpgradeFormatMemberGroup {
    pub handle: String,
    pub device_count: usize,
}

/// Read-only preview returned by [`plan_upgrade_pen_format`].
#[derive(Debug, Clone, Serialize)]
pub struct UpgradePenFormatPlan {
    pub group_id: GroupId,
    pub pen_slug: String,
    pub already_active: bool,
    pub member_groups: Vec<UpgradeFormatMemberGroup>,
    pub stale_revoked_to_prune: usize,
}

/// Outcome returned by [`upgrade_pen_format`].
#[derive(Debug, Clone, Serialize)]
pub struct UpgradePenFormatOutcome {
    pub group_id: GroupId,
    pub pen_slug: String,
    pub already_active: bool,
    pub upgraded_member_count: usize,
    pub upgraded_device_count: usize,
    pub assigned_member_ids: BTreeMap<String, String>,
    pub owner_epoch: u64,
    pub gmk_epoch: u64,
    pub dir_seq: u64,
    pub registry_synced: bool,
}

/// Plans `hogman pen upgrade-format` without mutating state.
pub async fn plan_upgrade_pen_format(
    store: &mut ClientStore,
    keychain: &dyn KeychainStore,
    pen_slug: &str,
    offline: bool,
    allow_insecure_http: bool,
) -> anyhow::Result<UpgradePenFormatPlan> {
    let rec = resolve_pen(store, pen_slug)?.clone();
    let sk_owner = load_owner_secret_key(keychain, rec.group_id)?;
    let (state, client_opt) =
        sync_owner_log_or_local(store, &rec, &sk_owner, allow_insecure_http, offline).await?;
    if state.is_frozen() {
        bail!(
            "cannot upgrade pen '{}' directory format while pen is frozen; run `hogman recover --pen {}` with your 24-word recovery phrase",
            rec.pen_slug,
            rec.pen_slug
        );
    }
    if sk_owner.public_key() != state.pk_owner() {
        bail!(
            "upgrading pen format is an owner-only action for pen '{}'",
            rec.pen_slug
        );
    }
    let hydrated =
        load_or_hydrate_directory(store, keychain, &state, client_opt.as_ref(), &sk_owner).await?;
    let dir = hydrated.snapshot;

    if dir.is_phase_b_identity_active() {
        return Ok(UpgradePenFormatPlan {
            group_id: rec.group_id,
            pen_slug: rec.pen_slug,
            already_active: true,
            member_groups: Vec::new(),
            stale_revoked_to_prune: 0,
        });
    }

    let stale_revoked_to_prune = dir
        .members
        .keys()
        .filter(|pk| state.revoked_pubkeys().contains(pk))
        .count();
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for (pk, profile) in &dir.members {
        if state.revoked_pubkeys().contains(pk) {
            continue;
        }
        let norm = normalize_member_handle(&profile.handle)?;
        *counts.entry(norm).or_insert(0) += 1;
    }
    let member_groups = counts
        .into_iter()
        .map(|(handle, device_count)| UpgradeFormatMemberGroup {
            handle,
            device_count,
        })
        .collect();

    Ok(UpgradePenFormatPlan {
        group_id: rec.group_id,
        pen_slug: rec.pen_slug,
        already_active: false,
        member_groups,
        stale_revoked_to_prune,
    })
}

/// Owner-only: explicitly upgrades a pre-Phase-B pen directory to Layer-1 Phase-B format,
/// assigning one unique CSPRNG non-zero 16-byte `member_id` per distinct active normalized
/// member handle across all devices of that member, pruning stale revoked devices, validating
/// all 6 identity invariants, and publishing `SignedDirectorySnapshot`. Idempotent if already
/// Phase-B active.
pub async fn upgrade_pen_format(
    store: &mut ClientStore,
    keychain: &dyn KeychainStore,
    pen_slug: &str,
    offline: bool,
    allow_insecure_http: bool,
) -> anyhow::Result<UpgradePenFormatOutcome> {
    let rec = resolve_pen(store, pen_slug)?.clone();
    let sk_owner = load_owner_secret_key(keychain, rec.group_id)?;
    let (state, client_opt) =
        sync_owner_log_or_local(store, &rec, &sk_owner, allow_insecure_http, offline).await?;
    let hydrated =
        load_or_hydrate_directory(store, keychain, &state, client_opt.as_ref(), &sk_owner).await?;
    let mut dir = hydrated.snapshot;

    if dir.is_phase_b_identity_active() {
        let mut assigned_member_ids = BTreeMap::new();
        for profile in dir.members.values() {
            if let (Ok(h), Some(mid)) = (normalize_member_handle(&profile.handle), profile.member_id)
            {
                assigned_member_ids.insert(h, hex::encode(mid));
            }
        }
        return Ok(UpgradePenFormatOutcome {
            group_id: rec.group_id,
            pen_slug: rec.pen_slug,
            already_active: true,
            upgraded_member_count: assigned_member_ids.len(),
            upgraded_device_count: dir.members.len(),
            assigned_member_ids,
            owner_epoch: state.owner_epoch(),
            gmk_epoch: state.gmk_epoch(),
            dir_seq: hydrated.dir_seq,
            registry_synced: !offline,
        });
    }

    reconcile_retired_handles_with_state(&state, &mut dir, unix_now_secs());
    if dir.members.is_empty() {
        bail!(
            "cannot upgrade pen '{}' directory format: no active members found in directory",
            rec.pen_slug
        );
    }

    let mut handle_to_mid: BTreeMap<String, [u8; MEMBER_ID_LEN]> = BTreeMap::new();
    let mut used_mids: BTreeSet<[u8; MEMBER_ID_LEN]> =
        dir.retired_handles.values().copied().collect();
    used_mids.insert([0u8; MEMBER_ID_LEN]);

    let pks: Vec<Ed25519PublicKey> = dir.members.keys().copied().collect();
    for pk in pks {
        let norm = {
            let profile = dir.members.get(&pk).expect("pk present");
            normalize_member_handle(&profile.handle)?
        };
        let mid = match handle_to_mid.get(&norm) {
            Some(&existing) => existing,
            None => {
                let mut minted = None;
                for _ in 0..64 {
                    let candidate: [u8; MEMBER_ID_LEN] = random_bytes()?;
                    if !used_mids.contains(&candidate) {
                        used_mids.insert(candidate);
                        minted = Some(candidate);
                        break;
                    }
                }
                let m = minted
                    .ok_or_else(|| anyhow::anyhow!("CSPRNG failed generating unique member_id"))?;
                handle_to_mid.insert(norm, m);
                m
            }
        };
        if let Some(profile) = dir.members.get_mut(&pk) {
            profile.member_id = Some(mid);
        }
    }

    dir.validate_identity_invariants()?;
    let upgraded_device_count = dir.members.len();
    let assigned_member_ids: BTreeMap<String, String> = handle_to_mid
        .into_iter()
        .map(|(h, mid)| (h, hex::encode(mid)))
        .collect();
    let upgraded_member_count = assigned_member_ids.len();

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

    Ok(UpgradePenFormatOutcome {
        group_id: published.group_id,
        pen_slug: published.pen_slug,
        already_active: false,
        upgraded_member_count,
        upgraded_device_count,
        assigned_member_ids,
        owner_epoch: published.owner_epoch,
        gmk_epoch: published.gmk_epoch,
        dir_seq: published.dir_seq,
        registry_synced: published.registry_synced,
    })
}

/// Preview returned by [`plan_restore_member`] for `hogman member restore <handle>`.
#[derive(Debug, Clone, Serialize)]
pub struct RestoreMemberPlan {
    pub group_id: GroupId,
    pub pen_slug: String,
    pub handle: String,
    pub original_member_id: String,
    pub handles_exhausted: bool,
    pub ttl_secs: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub existing_pending_expires_at_unix: Option<i64>,
}

/// Result returned by [`restore_member`] for `hogman member restore <handle>`.
#[derive(Debug, Clone, Serialize)]
pub struct RestoreMemberOutcome {
    pub group_id: GroupId,
    pub pen_slug: String,
    pub handle: String,
    pub original_member_id: String,
    pub created_at_unix: i64,
    pub expires_at_unix: i64,
}

/// Result returned by [`cancel_restore_member`] for `hogman member restore <handle> --cancel`.
#[derive(Debug, Clone, Serialize)]
pub struct CancelRestoreMemberOutcome {
    pub group_id: GroupId,
    pub pen_slug: String,
    pub handle: String,
    pub original_member_id: String,
}

/// Validates and previews `hogman member restore <handle>` without mutating state:
/// - Confirms `<handle>` exists in `dir.retired_handles`
/// - Verifies `original_member_id` is NOT currently active under another handle in `dir.members`
///   (blocking split-ID conflicts on renamed aliases).
pub async fn plan_restore_member(
    store: &mut ClientStore,
    keychain: &dyn KeychainStore,
    pen_slug: &str,
    handle: &str,
    offline: bool,
    allow_insecure_http: bool,
) -> anyhow::Result<RestoreMemberPlan> {
    let norm_handle = normalize_member_handle_for_write(handle)?;
    let rec = resolve_pen(store, pen_slug)?.clone();
    let sk_owner = load_owner_secret_key(keychain, rec.group_id)?;
    let (state, client_opt) =
        sync_owner_log_or_local(store, &rec, &sk_owner, allow_insecure_http, offline).await?;
    if state.is_frozen() {
        bail!(
            "cannot restore member while pen '{}' is frozen; run `hogman recover --pen {}` with your 24-word recovery phrase",
            rec.pen_slug,
            rec.pen_slug
        );
    }
    if sk_owner.public_key() != state.pk_owner() {
        bail!(
            "member restore is an owner-only action for pen '{}'",
            rec.pen_slug
        );
    }
    let hydrated =
        load_or_hydrate_directory(store, keychain, &state, client_opt.as_ref(), &sk_owner).await?;
    let mut dir = hydrated.snapshot;
    let now_unix = unix_now_secs();
    reconcile_retired_handles_with_state(&state, &mut dir, now_unix);

    if !dir.uses_phase_b_identity() {
        bail!(
            "pen '{}' is not using Layer-1 Phase-B identity format; there are no retired handles to restore",
            rec.pen_slug
        );
    }
    let Some(&original_mid) = dir.retired_handles.get(&norm_handle) else {
        bail!(
            "handle '@{norm_handle}' is not in retired_handles for pen '{}'",
            rec.pen_slug
        );
    };
    for (pk, profile) in &dir.members {
        if state.active_devices().contains_key(pk) && profile.member_id == Some(original_mid) {
            bail!(
                "cannot restore '@{norm_handle}' in pen '{}': original member_id {} is currently active under handle '@{}' (restoring a renamed alias would cause a split-ID conflict)",
                rec.pen_slug,
                hex::encode(original_mid),
                profile.handle
            );
        }
    }

    let existing_pending_expires_at_unix = store
        .get_pen(&rec.group_id)
        .and_then(|r| r.pending_restored_member_ids.get(&norm_handle))
        .filter(|p| p.is_active_at(now_unix) && p.member_id == original_mid)
        .map(|p| p.expires_at_unix);

    Ok(RestoreMemberPlan {
        group_id: rec.group_id,
        pen_slug: rec.pen_slug,
        handle: norm_handle,
        original_member_id: hex::encode(original_mid),
        handles_exhausted: dir.handles_exhausted(),
        ttl_secs: PENDING_MEMBER_RESTORE_TTL_SECS,
        existing_pending_expires_at_unix,
    })
}

/// Owner-only: records a bounded 7-day owner-local [`PendingMemberRestore`] in `PenClientRecord`
/// while keeping `handle` safely inside `dir.retired_handles` (`#6460`).
///
/// The handle is ONLY removed from `dir.retired_handles` atomically inside `hogman approve` after
/// explicit handle confirmation before expiry; if the restore expires or is cancelled via
/// [`cancel_restore_member`], `handle` remains safely retired with zero directory mutations.
pub async fn restore_member(
    store: &mut ClientStore,
    keychain: &dyn KeychainStore,
    pen_slug: &str,
    handle: &str,
    offline: bool,
    allow_insecure_http: bool,
) -> anyhow::Result<RestoreMemberOutcome> {
    let norm_handle = normalize_member_handle_for_write(handle)?;
    let rec = resolve_pen(store, pen_slug)?.clone();
    let sk_owner = load_owner_secret_key(keychain, rec.group_id)?;
    let (state, client_opt) =
        sync_owner_log_or_local(store, &rec, &sk_owner, allow_insecure_http, offline).await?;
    if state.is_frozen() {
        bail!(
            "cannot restore member while pen '{}' is frozen; run `hogman recover --pen {}` with your 24-word recovery phrase",
            rec.pen_slug,
            rec.pen_slug
        );
    }
    if sk_owner.public_key() != state.pk_owner() {
        bail!(
            "member restore is an owner-only action for pen '{}'",
            rec.pen_slug
        );
    }
    let hydrated =
        load_or_hydrate_directory(store, keychain, &state, client_opt.as_ref(), &sk_owner).await?;
    let mut dir = hydrated.snapshot;
    let now_unix = unix_now_secs();
    reconcile_retired_handles_with_state(&state, &mut dir, now_unix);

    if !dir.uses_phase_b_identity() {
        bail!(
            "pen '{}' is not using Layer-1 Phase-B identity format; there are no retired handles to restore",
            rec.pen_slug
        );
    }
    let Some(&original_mid) = dir.retired_handles.get(&norm_handle) else {
        bail!(
            "handle '@{norm_handle}' is not in retired_handles for pen '{}'",
            rec.pen_slug
        );
    };
    for (pk, profile) in &dir.members {
        if state.active_devices().contains_key(pk) && profile.member_id == Some(original_mid) {
            bail!(
                "cannot restore '@{norm_handle}' in pen '{}': original member_id {} is currently active under handle '@{}' (restoring a renamed alias would cause a split-ID conflict)",
                rec.pen_slug,
                hex::encode(original_mid),
                profile.handle
            );
        }
    }

    let expires_at_unix = now_unix
        .checked_add(PENDING_MEMBER_RESTORE_TTL_SECS)
        .ok_or_else(|| anyhow::anyhow!("pending member restore expiry timestamp overflow"))?;
    let pending = PendingMemberRestore {
        member_id: original_mid,
        created_at_unix: now_unix,
        expires_at_unix,
    };
    let handle_key = norm_handle.clone();
    store.mutate_pen_atomic(&rec.group_id, |updated_rec| {
        updated_rec.prune_expired_pending_restores(now_unix);
        updated_rec
            .pending_restored_member_ids
            .insert(handle_key, pending);
        Ok(())
    })?;

    Ok(RestoreMemberOutcome {
        group_id: rec.group_id,
        pen_slug: rec.pen_slug,
        handle: norm_handle,
        original_member_id: hex::encode(original_mid),
        created_at_unix: now_unix,
        expires_at_unix,
    })
}

/// Owner-only: cancels an active pending `hogman member restore <handle>` authorization, leaving
/// `<handle>` safely retired in `dir.retired_handles` (`#6460`).
///
/// Prunes expired pending restores fail-closed and returns a clear error if no active pending
/// restore exists for `<handle>`. Uses metadata-only owner custody inspection so cancelling does
/// not require unlocking a sealed owner vault.
pub fn cancel_restore_member(
    store: &mut ClientStore,
    keychain: &dyn KeychainStore,
    pen_slug: &str,
    handle: &str,
) -> anyhow::Result<CancelRestoreMemberOutcome> {
    let norm_handle = normalize_member_handle_for_write(handle)?;
    let rec = resolve_pen(store, pen_slug)?.clone();
    let expected_pk_owner = store
        .load_pen_authority_log_readonly(&rec.group_id)?
        .map_or(rec.pk_owner, |st| st.pk_owner());
    let owner_info = keychain.inspect_owner_state(rec.group_id)?;
    if owner_info.active_pk_owner != Some(expected_pk_owner) {
        bail!(
            "member restore is an owner-only action for pen '{}'",
            rec.pen_slug
        );
    }

    let now_unix = unix_now_secs();
    let existing = rec.pending_restored_member_ids.get(&norm_handle).copied();
    let has_any_expired = rec
        .pending_restored_member_ids
        .values()
        .any(|p| !p.is_active_at(now_unix));

    match existing {
        Some(entry) if entry.is_active_at(now_unix) => {
            let key = norm_handle.clone();
            store.mutate_pen_atomic(&rec.group_id, |updated_rec| {
                updated_rec.prune_expired_pending_restores(now_unix);
                updated_rec.pending_restored_member_ids.remove(&key);
                Ok(())
            })?;
            Ok(CancelRestoreMemberOutcome {
                group_id: rec.group_id,
                pen_slug: rec.pen_slug,
                handle: norm_handle,
                original_member_id: hex::encode(entry.member_id),
            })
        }
        Some(_) => {
            // Entry existed but already expired: prune fail-closed and report clearly.
            store.mutate_pen_atomic(&rec.group_id, |updated_rec| {
                updated_rec.prune_expired_pending_restores(now_unix);
                Ok(())
            })?;
            bail!(
                "no active pending restore exists for '@{norm_handle}' in pen '{}' (previous restore window already expired and was removed; '@{norm_handle}' remains retired)",
                rec.pen_slug
            );
        }
        None => {
            if has_any_expired {
                store.mutate_pen_atomic(&rec.group_id, |updated_rec| {
                    updated_rec.prune_expired_pending_restores(now_unix);
                    Ok(())
                })?;
            }
            bail!(
                "no pending restore exists for '@{norm_handle}' in pen '{}'",
                rec.pen_slug
            );
        }
    }
}

/// Lists all shares currently present in `pen_or_group_id`'s locally decrypted directory.
pub fn list_shares(store: &ClientStore, pen_or_group_id: &str) -> anyhow::Result<Vec<ListedShare>> {
    let rec = resolve_pen(store, pen_or_group_id)?;
    let Some(ref dir) = rec.directory else {
        return Ok(Vec::new());
    };
    let mut out = Vec::with_capacity(dir.shares.len());
    for (share_key, def) in &dir.shares {
        let Ok(label) = ShareLabel::new(&def.share_slug, &rec.pen_slug) else {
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
            host_pubkey: def.host_pubkey,
            grant_id: def.grant_id,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use hogman_dag::{
        AddDeviceOp, AuthorityState, DirectorySnapshot, Ed25519SecretKey, EntryHash,
        GeneratedRecoveryBundle, GenesisOp, Gmk, HybridKemKeyPair, LogOp, MemberProfile,
        PROTOCOL_VERSION, RevokeDeviceOp, SigAlg, UnsignedLogEntry, WrapAlg, compute_key_commit,
        encrypt_directory, sign_device_pop, sign_genesis_freshness_attestation, wrap_gmk,
    };

    use crate::ops::resolve_host_device_selector;

    #[test]
    fn share_assign_device_resolution_handles_names_handles_prefixes_ambiguity_nonhosts_and_revoked()
     {
        let sk_owner = Ed25519SecretKey::generate().unwrap();
        let (group_id, rb) = GeneratedRecoveryBundle::generate_for_genesis(
            &sk_owner.public_key(),
            WrapAlg::X25519MlKem768,
        )
        .unwrap();
        let gmk = Gmk::generate().unwrap();
        let now = crate::ops::unix_now_secs();

        // Owner personal device (non-host)
        let owner_dev = Ed25519SecretKey::generate().unwrap();
        let owner_kem = HybridKemKeyPair::generate().unwrap();
        let owner_ek = owner_kem.public_key().unwrap();

        let genesis = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id,
            seq: 1,
            prev_hash: EntryHash::ZERO,
            owner_epoch: 1,
            recovery_epoch: 1,
            author: sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::Genesis(Box::new(GenesisOp {
                pk_owner: sk_owner.public_key(),
                owner_key_alg: SigAlg::Ed25519,
                pk_recovery: rb.pk_recovery,
                recovery_key_alg: SigAlg::Ed25519,
                ek_recovery: rb.ek_recovery.clone(),
                enc_dk_recovery: rb.enc_dk_recovery,
                initial_device_pubkey: owner_dev.public_key(),
                initial_device_key_alg: SigAlg::Ed25519,
                initial_device_ek: owner_ek.clone(),
                initial_device_pop: sign_device_pop(&owner_dev, &group_id, &owner_ek).unwrap(),
                initial_device_is_host: false,
                initial_device_wrap: wrap_gmk(
                    &gmk,
                    &owner_ek,
                    &group_id,
                    1,
                    1,
                    &owner_dev.public_key(),
                )
                .unwrap(),
                recovery_wrap: wrap_gmk(&gmk, &rb.ek_recovery, &group_id, 1, 1, &rb.pk_recovery)
                    .unwrap(),
                key_commit: compute_key_commit(&group_id, 1, 1, &gmk),
                directory: encrypt_directory(
                    &gmk,
                    &group_id,
                    1,
                    1,
                    1,
                    &sk_owner.public_key(),
                    &DirectorySnapshot::default(),
                )
                .unwrap(),
                min_sig_alg: SigAlg::Ed25519,
                min_wrap_alg: WrapAlg::X25519MlKem768,
                freshness_attestation: sign_genesis_freshness_attestation(
                    &rb.sk_recovery,
                    group_id,
                    now - 60,
                )
                .unwrap(),
                owner_ek_hash: None,
            })),
        }
        .sign(&sk_owner)
        .unwrap();
        let mut state = AuthorityState::from_genesis(genesis).unwrap();

        let mut add_dev = |is_host: bool| -> Ed25519SecretKey {
            let sk = Ed25519SecretKey::generate().unwrap();
            let kem = HybridKemKeyPair::generate().unwrap();
            let ek = kem.public_key().unwrap();
            let entry = UnsignedLogEntry {
                protocol_version: PROTOCOL_VERSION,
                group_id,
                seq: state.head_seq() + 1,
                prev_hash: state.head_hash(),
                owner_epoch: 1,
                recovery_epoch: 1,
                author: sk_owner.public_key(),
                co_signer: None,
                sig_alg: SigAlg::Ed25519,
                wrap_alg: Some(WrapAlg::X25519MlKem768),
                op: LogOp::AddDevice(Box::new(AddDeviceOp {
                    device_pubkey: sk.public_key(),
                    device_key_alg: SigAlg::Ed25519,
                    device_ek: ek.clone(),
                    device_pop: sign_device_pop(&sk, &group_id, &ek).unwrap(),
                    is_host,
                    device_wrap: wrap_gmk(&gmk, &ek, &group_id, 1, 1, &sk.public_key()).unwrap(),
                })),
            }
            .sign(&sk_owner)
            .unwrap();
            state.apply_entry(entry, None).unwrap();
            sk
        };

        // Alice: 1 active host (`alice-nas`) + 1 personal device (`alice-laptop`).
        let alice_host = add_dev(true);
        let alice_laptop = add_dev(false);
        // Bob: 2 active hosts (`bob-box`, `shared-nas`) -> ambiguous handle!
        let bob_host_1 = add_dev(true);
        let bob_host_2 = add_dev(true);
        // Carol: 1 active host ALSO named `shared-nas` -> ambiguous device name!
        let carol_host = add_dev(true);
        // Dave: 1 personal device only (non-host).
        let dave_phone = add_dev(false);
        // Revoked host (`old-nas`).
        let revoked_host = add_dev(true);

        let gmk2 = Gmk::generate().unwrap();
        let revoke_entry = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id,
            seq: state.head_seq() + 1,
            prev_hash: state.head_hash(),
            owner_epoch: 1,
            recovery_epoch: 1,
            author: sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::RevokeDevice(Box::new(RevokeDeviceOp {
                device_pubkey: revoked_host.public_key(),
                additional_device_pubkeys: BTreeSet::new(),
                gmk_epoch: 2,
                key_commit: compute_key_commit(&group_id, 1, 2, &gmk2),
                recovery_wrap: wrap_gmk(&gmk2, &rb.ek_recovery, &group_id, 1, 2, &rb.pk_recovery)
                    .unwrap(),
                directory: encrypt_directory(
                    &gmk2,
                    &group_id,
                    1,
                    2,
                    state.head_seq() + 1,
                    &sk_owner.public_key(),
                    &DirectorySnapshot::default(),
                )
                .unwrap(),
            })),
        }
        .sign(&sk_owner)
        .unwrap();
        state.apply_entry(revoke_entry, None).unwrap();

        let mut dir = DirectorySnapshot {
            pen_name: "Test Pen".to_owned(),
            pen_slug: "testpen".to_owned(),
            ..Default::default()
        };
        dir.members.insert(
            owner_dev.public_key(),
            MemberProfile {
                handle: "owner".to_owned(),
                device_name: "owner-mac".to_owned(),
                member_id: None,
            },
        );
        dir.members.insert(
            alice_host.public_key(),
            MemberProfile {
                handle: "alice".to_owned(),
                device_name: "alice-nas".to_owned(),
                member_id: None,
            },
        );
        dir.members.insert(
            alice_laptop.public_key(),
            MemberProfile {
                handle: "alice".to_owned(),
                device_name: "alice-laptop".to_owned(),
                member_id: None,
            },
        );
        dir.members.insert(
            bob_host_1.public_key(),
            MemberProfile {
                handle: "bob".to_owned(),
                device_name: "bob-box".to_owned(),
                member_id: None,
            },
        );
        dir.members.insert(
            bob_host_2.public_key(),
            MemberProfile {
                handle: "bob".to_owned(),
                device_name: "shared-nas".to_owned(),
                member_id: None,
            },
        );
        dir.members.insert(
            carol_host.public_key(),
            MemberProfile {
                handle: "carol".to_owned(),
                device_name: "shared-nas".to_owned(),
                member_id: None,
            },
        );
        dir.members.insert(
            dave_phone.public_key(),
            MemberProfile {
                handle: "dave".to_owned(),
                device_name: "dave-phone".to_owned(),
                member_id: None,
            },
        );
        // Intentionally leave stale revoked entry in dir to confirm Layer-0 enforcement.
        dir.members.insert(
            revoked_host.public_key(),
            MemberProfile {
                handle: "retired".to_owned(),
                device_name: "old-nas".to_owned(),
                member_id: None,
            },
        );

        // 1. Exact device name (case-insensitive) -> succeeds.
        let by_name = resolve_host_device_selector(&state, &dir, "ALICE-NAS").unwrap();
        assert_eq!(by_name.device_pubkey, alice_host.public_key());

        // 2. Unambiguous handle with 1 active host (+ 1 personal device) -> succeeds.
        let by_handle = resolve_host_device_selector(&state, &dir, "alice").unwrap();
        assert_eq!(by_handle.device_pubkey, alice_host.public_key());

        // 3. Ambiguous handle with 2 active hosts -> rejected.
        let err_ambig_handle = resolve_host_device_selector(&state, &dir, "bob").unwrap_err();
        assert!(
            err_ambig_handle.to_string().contains("ambiguous"),
            "unexpected error: {err_ambig_handle}"
        );

        // 4. Ambiguous device name shared by 2 active hosts -> rejected.
        let err_ambig_name = resolve_host_device_selector(&state, &dir, "shared-nas").unwrap_err();
        assert!(
            err_ambig_name.to_string().contains("ambiguous"),
            "unexpected error: {err_ambig_name}"
        );

        // 5. Non-host rejected by device name, handle, short hex prefix, and full 64-hex pubkey.
        for bad in [
            "dave-phone".to_owned(),
            "dave".to_owned(),
            dave_phone.public_key().to_hex()[..12].to_owned(),
            dave_phone.public_key().to_hex(),
            "alice-laptop".to_owned(),
        ] {
            let err = resolve_host_device_selector(&state, &dir, &bad).unwrap_err();
            assert!(
                err.to_string().contains("is_host=true"),
                "non-host '{bad}' must fail closed with clear is_host=true message: {err}"
            );
        }

        // 6. Revoked host rejected by full 64-hex pubkey, short hex prefix, and stale dir name.
        for bad in [
            revoked_host.public_key().to_hex(),
            revoked_host.public_key().to_hex()[..12].to_owned(),
            "old-nas".to_owned(),
        ] {
            let err = resolve_host_device_selector(&state, &dir, &bad).unwrap_err();
            assert!(
                err.to_string().contains("revoked"),
                "revoked host '{bad}' must fail closed with clear revoked message: {err}"
            );
        }

        // 7. Short hex prefix & dash-separated fingerprint prefix -> resolves uniquely.
        let bob_hex = bob_host_1.public_key().to_hex();
        let by_prefix = resolve_host_device_selector(&state, &dir, &bob_hex[..12]).unwrap();
        assert_eq!(by_prefix.device_pubkey, bob_host_1.public_key());

        let fp_prefix = format!(
            "{}-{}",
            &bob_hex[0..4].to_ascii_uppercase(),
            &bob_hex[4..8].to_ascii_uppercase()
        );
        let by_fp = resolve_host_device_selector(&state, &dir, &fp_prefix).unwrap();
        assert_eq!(by_fp.device_pubkey, bob_host_1.public_key());

        // 8. Full 64-hex pubkey -> resolves cleanly even when device_name is ambiguous.
        let by_full =
            resolve_host_device_selector(&state, &dir, &carol_host.public_key().to_hex()).unwrap();
        assert_eq!(by_full.device_pubkey, carol_host.public_key());
    }
}
