//! Shared Unified PO Box door inspection, drop classification, approval commit, liveness,
//! and close workflows consumed by both `hogman` CLI and `hogman vt100`.
//!
//! Security invariants:
//! - Delegates all cryptography and wire verification to [`super`] (`approve`, `knock`, `open`).
//! - Never logs `hgd1.` door keys or raw secret material.
//! - Never silently auto-backfills an `AddOwnDevice` directory entry without verified 6-digit SAS.
//! - Only executes recovery writes (directory backfill / auto-ack) when `auto_handle_recovery`
//!   is explicitly `true`.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, bail};
use hogman_dag::pobox::{DoorKind, DoorOpenPayload, POBOX_ID_LEN};
use hogman_dag::{
    AuthorityState, CanonicalCbor, DirectorySnapshot, Ed25519PublicKey, Ed25519SecretKey, GroupId,
    derive_pen_transport_key, normalize_member_handle, normalize_member_handle_for_write,
};

use crate::CliError;
use crate::ops::directory::{load_or_hydrate_directory, reconcile_retired_handles_with_state};
use crate::ops::sync::sync_authority_state_from_registry;
use crate::ops::{
    load_or_init_master_seed, load_owner_secret_key_opt, resolve_pen, unix_now_secs,
};
use crate::registry_client::{RegistryClient, RegistryClientError};
use crate::state::{
    ClientStore, HotKeychain, HotKeychainStore, OwnerKeyVault, OwnerKeyVaultStore,
    OwnerUnlockCache, PenClientRecord, delete_door_secret, list_door_index, load_door_secret,
    open_hot_keychain, open_owner_vault_with_cache,
};

use super::{
    ForwardedDeviceAdd, OpenedPoboxDoor, OwnerRequestAction, PendingRestoreStatus,
    PoboxApprovedDevice, VerifiedOwnerDeviceAdd, VerifiedPoboxDrop, ack_pobox_door_drops,
    approve_pobox_join_drop, approve_pobox_owner_own_device_drop,
    backfill_join_drop_directory_if_missing, backfill_owner_own_device_directory_if_missing,
    close_pobox_door, fetch_and_verify_door_drops, forward_device_add_to_owner,
    inspect_pending_restore_for_handle, list_pobox_owner_requests, parse_door_id_hex,
    process_pobox_owner_request, reconstruct_persisted_door, resolve_door_opener_key,
    sweep_expired_doors, verify_typed_sas,
};

/// Human-readable short label for a [`DoorKind`].
pub const fn door_kind_label(kind: DoorKind) -> &'static str {
    match kind {
        DoorKind::JoinPen => "JoinPen",
        DoorKind::AddOwnDevice => "AddOwnDevice",
    }
}

/// Returns `true` iff `err` wraps a typed HTTP 404 [`RegistryClientError`] indicating a closed or
/// expired PO Box door.
pub fn is_door_closed_error(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        cause
            .downcast_ref::<RegistryClientError>()
            .is_some_and(|rc_err| rc_err.http_status() == Some(404))
    })
}

/// Returns `true` iff `err` wraps [`CliError::OwnerVaultLocked`].
pub fn is_owner_vault_locked_error(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        matches!(
            cause.downcast_ref::<CliError>(),
            Some(CliError::OwnerVaultLocked { .. })
        )
    })
}

fn expected_pen_pk_owner(store: &ClientStore, group_id: GroupId) -> Option<Ed25519PublicKey> {
    store
        .load_pen_authority_log_readonly(&group_id)
        .ok()
        .flatten()
        .map(|st| st.pk_owner())
        .or_else(|| store.get_pen(&group_id).map(|r| r.pk_owner))
}

/// Metadata-only check returning `true` when this device holds active owner custody for
/// `group_id` (NEVER decrypts `HGO1` password-sealed owner vaults).
pub fn is_local_pen_owner(
    store: &ClientStore,
    owner: &dyn OwnerKeyVaultStore,
    group_id: GroupId,
) -> bool {
    let Some(expected) = expected_pen_pk_owner(store, group_id) else {
        return false;
    };
    owner
        .inspect_owner_state(group_id)
        .ok()
        .and_then(|info| info.active_pk_owner)
        == Some(expected)
}

/// Metadata-only check returning `true` when this device holds either active owner custody or a
/// crash-recovery staged pending owner key matching the pen's current `pk_owner` (NEVER decrypts
/// `HGO1` password-sealed owner vaults).
pub fn has_local_active_or_pending_owner_key(
    store: &ClientStore,
    owner: &dyn OwnerKeyVaultStore,
    group_id: GroupId,
) -> bool {
    let Some(expected) = expected_pen_pk_owner(store, group_id) else {
        return false;
    };
    let Ok(info) = owner.inspect_owner_state(group_id) else {
        return false;
    };
    info.active_pk_owner == Some(expected)
        || info
            .staged_sk
            .as_ref()
            .is_some_and(|s| s.pending_pk_owner == Some(expected))
}

/// Returns `true` iff closing `door_id` may need the local pen owner's signing key
/// (`false` when the stored `DoorOpenPayload.opener_pubkey` already matches `sk_member`).
pub fn door_close_may_need_owner_key(
    hot: &dyn HotKeychainStore,
    group_id: GroupId,
    door_id: &[u8; POBOX_ID_LEN],
) -> bool {
    let Ok(master_seed) = load_or_init_master_seed(hot) else {
        return true;
    };
    let sk_member = derive_pen_transport_key(&master_seed, &group_id);
    let stored_opener = load_door_secret(hot, door_id)
        .ok()
        .flatten()
        .and_then(|s| DoorOpenPayload::from_canonical_cbor(&s.door_open_payload_cbor).ok())
        .map(|p| p.opener_pubkey);
    stored_opener != Some(sk_member.public_key())
}

/// Lists all locally indexed door IDs belonging to `group_id`.
pub fn list_pen_open_door_ids(
    store: &ClientStore,
    group_id: GroupId,
) -> anyhow::Result<Vec<[u8; POBOX_ID_LEN]>> {
    let gid_hex = group_id.to_hex();
    Ok(list_door_index(store)?
        .into_iter()
        .filter(|e| e.group_id_hex == gid_hex)
        .filter_map(|e| parse_door_id_hex(&e.door_id_hex).ok())
        .collect())
}

/// Locally tracked unexpired open doors grouped by pen slug (`hogman close`).
#[derive(Debug, Clone)]
pub struct OpenPenDoorsGroup {
    pub pen_slug: String,
    pub group_id: GroupId,
    pub doors: Vec<([u8; POBOX_ID_LEN], i64)>,
}

/// Lists all locally indexed unexpired open PO Box doors grouped by pen slug.
pub fn list_open_doors_grouped_by_pen(
    store: &ClientStore,
    now_unix: i64,
) -> anyhow::Result<BTreeMap<String, OpenPenDoorsGroup>> {
    let mut open_by_pen: BTreeMap<String, OpenPenDoorsGroup> = BTreeMap::new();
    for entry in list_door_index(store)? {
        if entry.expires_at_unix <= now_unix {
            continue;
        }
        let (Ok(door_id), Ok(gid)) = (
            parse_door_id_hex(&entry.door_id_hex),
            GroupId::from_hex(&entry.group_id_hex),
        ) else {
            continue;
        };
        let slug = store
            .get_pen(&gid)
            .map(|r| r.pen_slug.clone())
            .unwrap_or_else(|| entry.group_id_hex.clone());
        open_by_pen
            .entry(slug.clone())
            .or_insert_with(|| OpenPenDoorsGroup {
                pen_slug: slug,
                group_id: gid,
                doors: Vec::new(),
            })
            .doors
            .push((door_id, entry.expires_at_unix));
    }
    Ok(open_by_pen)
}

/// Outcome of scanning a pen's locally tracked doors to find a live open door (`open --show`).
#[derive(Debug)]
pub enum LivePenDoorLookup {
    Live(OpenedPoboxDoor),
    LiveUnverified {
        door: OpenedPoboxDoor,
        error: anyhow::Error,
    },
    MissingLocalSecret,
    CleanedRemoteClosed,
    None,
}

/// Finds the newest unexpired locally tracked open door for `group_id` and verifies its liveness
/// against `client`, wiping any door that has closed or expired remotely.
pub async fn find_live_open_door_for_pen(
    store: &ClientStore,
    hot: &dyn HotKeychainStore,
    client: &RegistryClient,
    group_id: GroupId,
    now_unix: i64,
) -> anyhow::Result<LivePenDoorLookup> {
    let target_gid_hex = group_id.to_hex();
    let mut entries: Vec<_> = list_door_index(store)?
        .into_iter()
        .filter(|e| e.group_id_hex == target_gid_hex && e.expires_at_unix > now_unix)
        .collect();
    entries.sort_by(|a, b| {
        b.expires_at_unix
            .cmp(&a.expires_at_unix)
            .then_with(|| a.door_id_hex.cmp(&b.door_id_hex))
    });

    let mut saw_missing_secret = false;
    let mut cleaned_remote_closed = false;

    for entry in entries {
        let Ok(door_id) = parse_door_id_hex(&entry.door_id_hex) else {
            continue;
        };
        match check_persisted_door_liveness(store, hot, client, group_id, &door_id).await? {
            PersistedDoorLiveness::MissingLocalSecret => saw_missing_secret = true,
            PersistedDoorLiveness::RemoteClosedOrExpired => cleaned_remote_closed = true,
            PersistedDoorLiveness::Live(reconstructed) => {
                return Ok(LivePenDoorLookup::Live(reconstructed));
            }
            PersistedDoorLiveness::LiveUnverified { door, error } => {
                return Ok(LivePenDoorLookup::LiveUnverified { door, error });
            }
        }
    }

    if saw_missing_secret {
        Ok(LivePenDoorLookup::MissingLocalSecret)
    } else if cleaned_remote_closed {
        Ok(LivePenDoorLookup::CleanedRemoteClosed)
    } else {
        Ok(LivePenDoorLookup::None)
    }
}

/// Liveness check result for a locally persisted PO Box door.
#[derive(Debug)]
pub enum PersistedDoorLiveness {
    Live(OpenedPoboxDoor),
    LiveUnverified {
        door: OpenedPoboxDoor,
        error: anyhow::Error,
    },
    MissingLocalSecret,
    RemoteClosedOrExpired,
}

/// Reconstructs `door_id` from local storage and verifies its liveness against the registry,
/// wiping the local secret if it has expired or returned 404 remotely.
pub async fn check_persisted_door_liveness(
    store: &ClientStore,
    hot: &dyn HotKeychainStore,
    client: &RegistryClient,
    group_id: GroupId,
    door_id: &[u8; POBOX_ID_LEN],
) -> anyhow::Result<PersistedDoorLiveness> {
    let Some(reconstructed) = reconstruct_persisted_door(store, hot, group_id, door_id)? else {
        return Ok(PersistedDoorLiveness::MissingLocalSecret);
    };
    if reconstructed.expires_at_unix <= unix_now_secs() {
        let _ = delete_door_secret(store, hot, door_id);
        return Ok(PersistedDoorLiveness::RemoteClosedOrExpired);
    }
    match client.pobox_get_door_payload(door_id).await {
        Ok(None) => {
            let _ = delete_door_secret(store, hot, door_id);
            Ok(PersistedDoorLiveness::RemoteClosedOrExpired)
        }
        Ok(Some(_)) => Ok(PersistedDoorLiveness::Live(reconstructed)),
        Err(err) => Ok(PersistedDoorLiveness::LiveUnverified {
            door: reconstructed,
            error: err.into(),
        }),
    }
}

/// Closes a single PO Box door for `group_id` and wipes its local door secret.
pub async fn close_single_door_for_pen(
    state_dir: &Path,
    allow_insecure_http: bool,
    store: &mut ClientStore,
    hot: &HotKeychain,
    owner: &OwnerKeyVault,
    group_id: GroupId,
    door_id: &[u8; POBOX_ID_LEN],
) -> anyhow::Result<(String, bool)> {
    let rec = store
        .get_pen(&group_id)
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("pen {} not found in local store", group_id.to_hex()))?;
    let client =
        RegistryClient::for_state_dir(state_dir, rec.registry_url.clone(), allow_insecure_http)?;
    let sk_opener = resolve_door_opener_key(hot, owner, rec.group_id, door_id)?;
    let closed =
        close_pobox_door(store, hot, &client, &sk_opener, &rec.group_id, door_id).await?;
    Ok((rec.pen_slug, closed))
}

/// Classification of a normalized join handle against Phase-B retired-handle state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RetiredHandleInspection {
    NotRetired,
    ActiveRestore { member_id_hex: String },
    Expired,
    Stale,
    MissingRestore,
}

impl RetiredHandleInspection {
    pub fn inspect(
        rec: &PenClientRecord,
        dir: &DirectorySnapshot,
        state: &AuthorityState,
        norm_handle: &str,
        now_unix: i64,
    ) -> Self {
        if !(dir.uses_phase_b_identity() && dir.retired_handles.contains_key(norm_handle)) {
            return Self::NotRetired;
        }
        match inspect_pending_restore_for_handle(rec, dir, state, norm_handle, now_unix) {
            PendingRestoreStatus::Active(pending) => Self::ActiveRestore {
                member_id_hex: hex::encode(pending.member_id),
            },
            PendingRestoreStatus::Expired => Self::Expired,
            PendingRestoreStatus::Stale => Self::Stale,
            PendingRestoreStatus::None => Self::MissingRestore,
        }
    }

    pub fn active_member_id_hex(&self) -> Option<&str> {
        match self {
            Self::ActiveRestore { member_id_hex } => Some(member_id_hex.as_str()),
            _ => None,
        }
    }

    pub fn is_retired(&self) -> bool {
        !matches!(self, Self::NotRetired)
    }

    pub fn tui_warning(&self, norm_handle: &str) -> Option<String> {
        match self {
            Self::NotRetired => None,
            Self::ActiveRestore { member_id_hex } => Some(format!(
                "WARNING: RESTORES @{norm_handle}'s original identity (member_id {member_id_hex}) — they will inherit all app accounts keyed to @{norm_handle}."
            )),
            Self::Expired => Some(format!(
                "Retired handle '@{norm_handle}': 7-day restore window expired (approval will fail closed)."
            )),
            Self::Stale | Self::MissingRestore => Some(format!(
                "Retired handle '@{norm_handle}': cannot reuse without `hogman pen restore {norm_handle}` (approval will fail closed)."
            )),
        }
    }

    pub fn cli_block_error(&self, norm_handle: &str, pen_slug: &str) -> Option<String> {
        match self {
            Self::NotRetired | Self::ActiveRestore { .. } => None,
            Self::Expired => Some(format!(
                "Handle '@{norm_handle}' was previously retired in pen '{pen_slug}' and its 7-day `hogman pen restore` window expired; refusing to approve. Run `hogman pen restore {norm_handle} --pen {pen_slug}` again if you still intend to restore the returning member, or have them choose a different handle."
            )),
            Self::Stale | Self::MissingRestore => Some(format!(
                "Handle '@{norm_handle}' was previously retired in pen '{pen_slug}' and cannot be reused (prevents account-takeover collisions in apps using X-Hogman-Handle). Choose a different handle, or run `hogman pen restore {norm_handle} --pen {pen_slug}` to deliberately restore the returning member."
            )),
        }
    }
}

/// Unified classification of a single verified PO Box door drop against current Layer-0 authority
/// state and hydrated directory.
#[derive(Debug, Clone)]
pub enum DropClassification {
    Ignore,
    AlreadyRevoked,
    AlreadyActiveInDirectory,
    RejectAddOwnWantsHost,
    RejectInvalidHandle(String),
    JoinBackfill {
        normalized_handle: String,
        is_owner_handle_collision: bool,
        retired: RetiredHandleInspection,
    },
    JoinPending {
        normalized_handle: String,
        is_owner_handle_collision: bool,
        retired: RetiredHandleInspection,
    },
    AddOwnBackfill {
        handle: String,
    },
    AddOwnPending {
        handle: String,
    },
}

/// Classifies a single [`VerifiedPoboxDrop`] consistently for CLI `approve`, TUI passive
/// inspection, and TUI live door polling.
#[allow(clippy::too_many_arguments)]
pub fn classify_door_drop(
    drop: &VerifiedPoboxDrop,
    rec: &PenClientRecord,
    state: &AuthorityState,
    dir: &DirectorySnapshot,
    is_owner_device: bool,
    owner_can_approve_join: bool,
    own_handle: Option<&str>,
    owner_handle_norm: Option<&str>,
    member_sk_pk: Option<Ed25519PublicKey>,
    now_unix: i64,
) -> DropClassification {
    match drop.door_kind {
        DoorKind::JoinPen => {
            if !owner_can_approve_join {
                return DropClassification::Ignore;
            }
            if state.revoked_pubkeys().contains(&drop.knock.pk_device) {
                return DropClassification::AlreadyRevoked;
            }
            let normalized_handle = match normalize_member_handle_for_write(&drop.knock.handle) {
                Ok(h) => h,
                Err(err) => return DropClassification::RejectInvalidHandle(err.to_string()),
            };
            let is_owner_handle_collision = owner_handle_norm == Some(normalized_handle.as_str());
            let retired =
                RetiredHandleInspection::inspect(rec, dir, state, &normalized_handle, now_unix);
            if state.active_devices().contains_key(&drop.knock.pk_device) {
                if dir.members.contains_key(&drop.knock.pk_device) {
                    return DropClassification::AlreadyActiveInDirectory;
                }
                DropClassification::JoinBackfill {
                    normalized_handle,
                    is_owner_handle_collision,
                    retired,
                }
            } else {
                DropClassification::JoinPending {
                    normalized_handle,
                    is_owner_handle_collision,
                    retired,
                }
            }
        }
        DoorKind::AddOwnDevice => {
            if let Some(member_pk) = member_sk_pk {
                if drop.door.opener_pubkey != rec.device_pubkey
                    || drop.door.opener_pubkey != member_pk
                    || drop.knock.opener_pubkey != member_pk
                {
                    return DropClassification::Ignore;
                }
            } else if is_owner_device && drop.door.opener_pubkey != rec.device_pubkey {
                return DropClassification::Ignore;
            }
            if drop.knock.wants_host {
                return DropClassification::RejectAddOwnWantsHost;
            }
            if state.revoked_pubkeys().contains(&drop.knock.pk_device) {
                return DropClassification::AlreadyRevoked;
            }
            let handle = own_handle
                .map(str::to_owned)
                .unwrap_or_else(|| drop.knock.handle.clone());
            if state.active_devices().contains_key(&drop.knock.pk_device) {
                if is_owner_device
                    && drop.door.opener_pubkey == rec.device_pubkey
                    && !dir.members.contains_key(&drop.knock.pk_device)
                {
                    return DropClassification::AddOwnBackfill { handle };
                }
                return DropClassification::AlreadyActiveInDirectory;
            }
            DropClassification::AddOwnPending { handle }
        }
    }
}

/// One classified drop returned by [`poll_active_door_drops`].
#[derive(Debug, Clone)]
pub struct PolledDoorKnock {
    pub knock_id: String,
    pub drop: VerifiedPoboxDrop,
    pub display_handle: String,
    pub is_owner_handle_collision: bool,
    pub pending_restore_member_id: Option<String>,
    pub warning: Option<String>,
}

/// Result of a single live door poll tick against a specific open PO Box door.
#[derive(Debug, Clone)]
pub struct PolledDoorDrops {
    pub pending_buf_count: usize,
    pub knocks: Vec<PolledDoorKnock>,
    pub pending_drops_by_id: HashMap<String, VerifiedPoboxDrop>,
}

struct SyncedPenDirectory {
    state: AuthorityState,
    hydrated: crate::ops::directory::HydratedDirectory,
    own_handle: Option<String>,
    owner_handle_norm: Option<String>,
}

async fn sync_pen_state_and_directory(
    store: &mut ClientStore,
    hot: &HotKeychain,
    client: &RegistryClient,
    sk_sync: &Ed25519SecretKey,
    rec: &PenClientRecord,
    reconcile_retired: bool,
    now_unix: i64,
) -> anyhow::Result<SyncedPenDirectory> {
    let (state, _) =
        sync_authority_state_from_registry(store, client, sk_sync, &rec.group_id).await?;
    let mut hydrated =
        load_or_hydrate_directory(store, hot, &state, Some(client), sk_sync).await?;
    if reconcile_retired {
        reconcile_retired_handles_with_state(&state, &mut hydrated.snapshot, now_unix);
    }
    let own_handle = hydrated
        .snapshot
        .members
        .get(&rec.device_pubkey)
        .map(|m| m.handle.clone());
    let owner_handle_norm = own_handle
        .as_deref()
        .and_then(|h| normalize_member_handle(h).ok());
    Ok(SyncedPenDirectory {
        state,
        hydrated,
        own_handle,
        owner_handle_norm,
    })
}

/// Polls one live PO Box door, classifies drops using [`classify_door_drop`], auto-acks
/// invalid/stale drops, and returns the live pending knocks. Returns `Ok(None)` if the pen,
/// local door secret, or remote door no longer exists.
#[allow(clippy::too_many_arguments)]
pub async fn poll_active_door_drops(
    state_dir: &Path,
    allow_insecure_http: bool,
    owner_unlock_cache: &Arc<OwnerUnlockCache>,
    group_id: GroupId,
    door_id: &[u8; POBOX_ID_LEN],
    expected_door_kind: DoorKind,
    dismissed_knocks: &HashSet<String>,
    now_unix: i64,
) -> anyhow::Result<Option<PolledDoorDrops>> {
    let mut store = ClientStore::open(state_dir.to_path_buf())?;
    let hot = open_hot_keychain(state_dir)?;
    let owner = open_owner_vault_with_cache(state_dir, Arc::clone(owner_unlock_cache))?;
    let Some(rec) = store.get_pen(&group_id).cloned() else {
        return Ok(None);
    };
    if load_door_secret(&hot, door_id)?.is_none() {
        return Ok(None);
    }
    let client =
        RegistryClient::for_state_dir(state_dir, rec.registry_url.clone(), allow_insecure_http)?;
    let sk_opener = resolve_door_opener_key(&hot, &owner, group_id, door_id)?;
    let batch = match fetch_and_verify_door_drops(&hot, &client, &sk_opener, door_id).await {
        Ok(b) => b,
        Err(err) if is_door_closed_error(&err) => return Ok(None),
        Err(err) => return Err(err),
    };

    let mut stale_or_invalid_ids: Vec<[u8; 32]> = batch.invalid_drop_ids.clone();
    let mut next_pending: HashMap<String, VerifiedPoboxDrop> = HashMap::new();
    let mut knocks: Vec<PolledDoorKnock> = Vec::new();

    if !batch.drops.is_empty() {
        let synced = sync_pen_state_and_directory(
            &mut store,
            &hot,
            &client,
            &sk_opener,
            &rec,
            expected_door_kind == DoorKind::JoinPen,
            now_unix,
        )
        .await?;
        let is_owner_device = owner
            .inspect_owner_state(group_id)
            .ok()
            .and_then(|i| i.active_pk_owner)
            == Some(synced.state.pk_owner());

        for drop in batch.drops {
            if drop.door_kind != expected_door_kind {
                continue;
            }
            let knock_id = hex::encode(drop.drop_id);
            match classify_door_drop(
                &drop,
                &rec,
                &synced.state,
                &synced.hydrated.snapshot,
                is_owner_device,
                expected_door_kind == DoorKind::JoinPen,
                synced.own_handle.as_deref(),
                synced.owner_handle_norm.as_deref(),
                None,
                now_unix,
            ) {
                DropClassification::AlreadyRevoked
                | DropClassification::AlreadyActiveInDirectory
                | DropClassification::RejectAddOwnWantsHost
                | DropClassification::RejectInvalidHandle(_) => {
                    stale_or_invalid_ids.push(drop.drop_id);
                }
                DropClassification::Ignore
                | DropClassification::JoinBackfill { .. }
                | DropClassification::AddOwnBackfill { .. } => {}
                DropClassification::JoinPending {
                    normalized_handle,
                    is_owner_handle_collision,
                    retired,
                } => {
                    if dismissed_knocks.contains(&knock_id) || next_pending.contains_key(&knock_id)
                    {
                        continue;
                    }
                    let warning = retired.tui_warning(&normalized_handle).or_else(|| {
                        if is_owner_handle_collision {
                            Some(
                                "WARNING: knock uses the owner's handle; host/server role forced OFF (requires OWNER-HANDLE after SAS)."
                                    .to_owned(),
                            )
                        } else if drop.knock.wants_host && !synced.hydrated.snapshot.members_can_host {
                            Some(
                                "Pen policy members_can_host=off: will approve as client-only."
                                    .to_owned(),
                            )
                        } else {
                            None
                        }
                    });
                    knocks.push(PolledDoorKnock {
                        knock_id: knock_id.clone(),
                        display_handle: drop.knock.handle.clone(),
                        drop: drop.clone(),
                        is_owner_handle_collision,
                        pending_restore_member_id: retired
                            .active_member_id_hex()
                            .map(str::to_owned),
                        warning,
                    });
                    next_pending.insert(knock_id, drop);
                }
                DropClassification::AddOwnPending { handle } => {
                    if dismissed_knocks.contains(&knock_id) || next_pending.contains_key(&knock_id)
                    {
                        continue;
                    }
                    knocks.push(PolledDoorKnock {
                        knock_id: knock_id.clone(),
                        display_handle: handle,
                        drop: drop.clone(),
                        is_owner_handle_collision: false,
                        pending_restore_member_id: None,
                        warning: None,
                    });
                    next_pending.insert(knock_id, drop);
                }
            }
        }
    }

    let mut pending_buf_count = batch.total_raw_drops;
    if !stale_or_invalid_ids.is_empty()
        && let Ok(deleted) =
            ack_pobox_door_drops(&client, &sk_opener, &group_id, door_id, &stale_or_invalid_ids)
                .await
    {
        pending_buf_count = pending_buf_count.saturating_sub(deleted as usize);
    }

    Ok(Some(PolledDoorDrops {
        pending_buf_count,
        knocks,
        pending_drops_by_id: next_pending,
    }))
}

/// Inspected pending `JoinPen` drop (either new join or directory backfill).
#[derive(Debug, Clone)]
pub struct InspectedJoinDrop {
    pub door_id_hex: String,
    pub knock_id: String,
    pub drop: VerifiedPoboxDrop,
    pub is_owner_handle_collision: bool,
    pub pending_restore_member_id: Option<String>,
    pub needs_backfill_only: bool,
}

/// Inspected pending `AddOwnDevice` drop (either new add-own or SAS-gated owner backfill).
#[derive(Debug, Clone)]
pub struct InspectedAddOwnDrop {
    pub door_id_hex: String,
    pub knock_id: String,
    pub handle: String,
    pub drop: VerifiedPoboxDrop,
    pub needs_backfill_only: bool,
}

/// Complete snapshot of all 4 PO Box approval request types for a pen.
#[derive(Debug, Clone)]
pub struct PendingApprovalsSnapshot {
    pub pen_slug: String,
    pub join_drops: Vec<InspectedJoinDrop>,
    pub add_own_drops: Vec<InspectedAddOwnDrop>,
    pub owner_requests: Vec<VerifiedOwnerDeviceAdd>,
    pub auto_handled_notes: Vec<String>,
    pub invalid_owner_requests: usize,
    pub vault_locked: bool,
}

/// Inspects all open PO Box door drops (for both owners and non-owners) and (for owners) pending
/// owner-lane `DeviceAddRequest`s for `pen_slug`.
///
/// Only runs recovery writes when `auto_handle_recovery == true`, NEVER during passive listing.
pub async fn inspect_pen_pending_approvals(
    state_dir: &Path,
    allow_insecure_http: bool,
    pen_slug: &str,
    auto_handle_recovery: bool,
    owner_unlock_cache: &Arc<OwnerUnlockCache>,
) -> anyhow::Result<PendingApprovalsSnapshot> {
    let mut store = ClientStore::open(state_dir.to_path_buf())?;
    let hot = open_hot_keychain(state_dir)?;
    let owner = open_owner_vault_with_cache(state_dir, Arc::clone(owner_unlock_cache))?;
    let _ = sweep_expired_doors(&store, &hot)?;
    let rec = resolve_pen(&store, pen_slug)?.clone();
    let client =
        RegistryClient::for_state_dir(state_dir, rec.registry_url.clone(), allow_insecure_http)?;

    let master_seed = load_or_init_master_seed(&hot)?;
    let sk_member = derive_pen_transport_key(&master_seed, &rec.group_id);
    let mut vault_locked = false;
    let owner_sk_opt = match load_owner_secret_key_opt(&owner, rec.group_id) {
        Ok(opt) => opt,
        Err(err) if is_owner_vault_locked_error(&err) => {
            vault_locked = true;
            None
        }
        Err(err) => return Err(err),
    };
    let sync_sk = owner_sk_opt.as_ref().unwrap_or(&sk_member);
    let now_unix = unix_now_secs();
    let mut synced = sync_pen_state_and_directory(
        &mut store,
        &hot,
        &client,
        sync_sk,
        &rec,
        owner_sk_opt.is_some(),
        now_unix,
    )
    .await?;
    let is_owner_device = owner.inspect_owner_state(rec.group_id)?.active_pk_owner
        == Some(synced.state.pk_owner());
    let is_owner = owner_sk_opt
        .as_ref()
        .is_some_and(|sk| sk.public_key() == synced.state.pk_owner());
    let state = &synced.state;
    let own_handle = &synced.own_handle;
    let owner_handle_norm = &synced.owner_handle_norm;
    let hydrated = &mut synced.hydrated;

    let mut join_drops = Vec::new();
    let mut add_own_drops = Vec::new();
    let mut auto_handled_notes = Vec::new();

    for door_id in list_pen_open_door_ids(&store, rec.group_id)? {
        if load_door_secret(&hot, &door_id)?.is_none() {
            continue;
        }
        let door_id_hex = hex::encode(door_id);
        let sk_opener = match resolve_door_opener_key(&hot, &owner, rec.group_id, &door_id) {
            Ok(sk) => sk,
            Err(err) if is_owner_vault_locked_error(&err) => {
                vault_locked = true;
                continue;
            }
            Err(err) => return Err(err),
        };
        let batch = match fetch_and_verify_door_drops(&hot, &client, &sk_opener, &door_id).await {
            Ok(b) => b,
            Err(err) if is_door_closed_error(&err) => continue,
            Err(err) => return Err(err),
        };

        let mut ack_drop_ids: Vec<[u8; 32]> = Vec::new();
        let can_ack_door = (is_owner && batch.door_kind == DoorKind::JoinPen)
            || batch.door_kind == DoorKind::AddOwnDevice;
        if auto_handle_recovery && can_ack_door {
            ack_drop_ids.extend_from_slice(&batch.invalid_drop_ids);
        }

        for drop in batch.drops {
            let knock_id = hex::encode(drop.drop_id);
            match classify_door_drop(
                &drop,
                &rec,
                state,
                &hydrated.snapshot,
                is_owner_device,
                is_owner,
                own_handle.as_deref(),
                owner_handle_norm.as_deref(),
                None,
                now_unix,
            ) {
                DropClassification::Ignore => {}
                DropClassification::AlreadyRevoked
                | DropClassification::AlreadyActiveInDirectory
                | DropClassification::RejectInvalidHandle(_) => {
                    if auto_handle_recovery && can_ack_door {
                        ack_drop_ids.push(drop.drop_id);
                    }
                }
                DropClassification::RejectAddOwnWantsHost => {
                    if auto_handle_recovery {
                        ack_drop_ids.push(drop.drop_id);
                    }
                    auto_handled_notes.push(format!(
                        "Rejected AddOwnDevice drop for '{}': server/host role is forbidden.",
                        drop.knock.device_name
                    ));
                }
                DropClassification::JoinBackfill {
                    normalized_handle,
                    is_owner_handle_collision,
                    retired,
                } => {
                    if auto_handle_recovery
                        && !is_owner_handle_collision
                        && !retired.is_retired()
                        && let Some(sk_owner) = owner_sk_opt.as_ref()
                        && let Ok(Some(_)) = backfill_join_drop_directory_if_missing(
                            &mut store,
                            &hot,
                            &owner,
                            &client,
                            sk_owner,
                            state,
                            hydrated,
                            &rec.device_pubkey,
                            &drop.knock.pk_device,
                            normalized_handle.clone(),
                            drop.knock.device_name.clone(),
                            false,
                            None,
                        )
                        .await
                    {
                        ack_drop_ids.push(drop.drop_id);
                        auto_handled_notes.push(format!(
                            "Backfilled missing directory entry for '{}' ({}).",
                            normalized_handle, drop.knock.device_name
                        ));
                        continue;
                    }
                    join_drops.push(InspectedJoinDrop {
                        door_id_hex: door_id_hex.clone(),
                        knock_id,
                        drop,
                        is_owner_handle_collision,
                        pending_restore_member_id: retired
                            .active_member_id_hex()
                            .map(str::to_owned),
                        needs_backfill_only: true,
                    });
                }
                DropClassification::JoinPending {
                    is_owner_handle_collision,
                    retired,
                    ..
                } => {
                    join_drops.push(InspectedJoinDrop {
                        door_id_hex: door_id_hex.clone(),
                        knock_id,
                        drop,
                        is_owner_handle_collision,
                        pending_restore_member_id: retired
                            .active_member_id_hex()
                            .map(str::to_owned),
                        needs_backfill_only: false,
                    });
                }
                DropClassification::AddOwnBackfill { handle } => {
                    add_own_drops.push(InspectedAddOwnDrop {
                        door_id_hex: door_id_hex.clone(),
                        knock_id,
                        handle,
                        drop,
                        needs_backfill_only: true,
                    });
                }
                DropClassification::AddOwnPending { handle } => {
                    add_own_drops.push(InspectedAddOwnDrop {
                        door_id_hex: door_id_hex.clone(),
                        knock_id,
                        handle,
                        drop,
                        needs_backfill_only: false,
                    });
                }
            }
        }

        if auto_handle_recovery && !ack_drop_ids.is_empty() {
            let _ =
                ack_pobox_door_drops(&client, &sk_opener, &rec.group_id, &door_id, &ack_drop_ids)
                    .await;
        }
    }

    let mut owner_requests = Vec::new();
    let mut invalid_owner_requests = 0usize;
    if is_owner && let Some(ref sk_owner) = owner_sk_opt {
        let req_batch =
            list_pobox_owner_requests(&mut store, &hot, &owner, &client, sk_owner, &rec.group_id)
                .await?;
        invalid_owner_requests = req_batch.invalid_count;
        for req in req_batch.requests {
            if req.already_active || req.already_revoked {
                if auto_handle_recovery {
                    let action = process_pobox_owner_request(
                        &mut store, &hot, &owner, &client, sk_owner, &req, false,
                    )
                    .await?;
                    if let OwnerRequestAction::BackfilledDirectoryAndAcked {
                        handle,
                        device_name,
                        ..
                    } = action
                    {
                        auto_handled_notes.push(format!(
                            "Backfilled directory entry for '{}' ({}) and acknowledged.",
                            handle, device_name
                        ));
                    }
                }
            } else {
                owner_requests.push(req);
            }
        }
    }

    Ok(PendingApprovalsSnapshot {
        pen_slug: rec.pen_slug,
        join_drops,
        add_own_drops,
        owner_requests,
        auto_handled_notes,
        invalid_owner_requests,
        vault_locked,
    })
}

/// Unified commit action covering all 6 PO Box door/request commit & decline workflows.
#[derive(Debug, Clone)]
pub enum ApprovalAction {
    JoinApproval {
        pen_slug: String,
        door_id_hex: String,
        knock_id: String,
        client_only: bool,
        confirm_owner_handle: bool,
        confirm_restore_handle: Option<String>,
    },
    JoinBackfill {
        pen_slug: String,
        door_id_hex: String,
        knock_id: String,
        confirm_owner_handle: bool,
        confirm_restore_handle: Option<String>,
    },
    AddOwnForward {
        pen_slug: String,
        door_id_hex: String,
        knock_id: String,
        client_only: bool,
    },
    AddOwnBackfill {
        pen_slug: String,
        door_id_hex: String,
        knock_id: String,
        typed_sas: String,
    },
    OwnerDeviceAdd {
        pen_slug: String,
        msg_id_hex: String,
        client_only: bool,
    },
    DeclineDrop {
        pen_slug: String,
        door_id_hex: String,
        knock_id: String,
    },
}

/// Structured outcome returned by [`commit_approval`] and [`approve_verified_door_drop`].
#[derive(Debug, Clone)]
pub enum ApprovalOutcome {
    ApprovedJoin(Box<PoboxApprovedDevice>),
    ApprovedOwnerOwnDevice(Box<PoboxApprovedDevice>),
    ForwardedToOwner(ForwardedDeviceAdd),
    BackfilledDirectory {
        handle: String,
        device_name: String,
        dir_seq: u64,
    },
    DirectoryAlreadyUpToDate,
    OwnerRequest(OwnerRequestAction),
    DeclinedDrop {
        deleted: bool,
    },
}

fn require_owner_sk(
    owner: &dyn OwnerKeyVaultStore,
    group_id: GroupId,
    pen_slug: &str,
) -> anyhow::Result<Ed25519SecretKey> {
    load_owner_secret_key_opt(owner, group_id)?
        .ok_or_else(|| anyhow::anyhow!("owner signing key not found for pen '{pen_slug}'"))
}

/// Approves or forwards an already-verified [`VerifiedPoboxDrop`] (used by both live door
/// sessions and [`commit_approval`]).
#[allow(clippy::too_many_arguments)]
pub async fn approve_verified_door_drop(
    store: &mut ClientStore,
    hot: &HotKeychain,
    owner: &OwnerKeyVault,
    client: &RegistryClient,
    rec: &PenClientRecord,
    drop: &VerifiedPoboxDrop,
    door_max_drops: u8,
    client_only: bool,
    confirm_owner_handle: bool,
    confirm_restore_handle: Option<&str>,
) -> anyhow::Result<ApprovalOutcome> {
    match drop.door_kind {
        DoorKind::JoinPen => {
            let sk_owner = require_owner_sk(owner, rec.group_id, &rec.pen_slug)?;
            let approved = Box::pin(approve_pobox_join_drop(
                store,
                hot,
                owner,
                client,
                &sk_owner,
                drop,
                true,
                client_only,
                None,
                confirm_owner_handle,
                confirm_restore_handle,
                door_max_drops == 1,
            ))
            .await?;
            Ok(ApprovalOutcome::ApprovedJoin(Box::new(approved)))
        }
        DoorKind::AddOwnDevice => {
            let master_seed = load_or_init_master_seed(hot)?;
            let sk_member = derive_pen_transport_key(&master_seed, &rec.group_id);
            if is_local_pen_owner(store, owner, rec.group_id)
                && drop.door.opener_pubkey == rec.device_pubkey
            {
                let sk_owner = require_owner_sk(owner, rec.group_id, &rec.pen_slug)?;
                let approved = Box::pin(approve_pobox_owner_own_device_drop(
                    store,
                    hot,
                    owner,
                    client,
                    &sk_owner,
                    &sk_member,
                    drop,
                    true,
                    client_only,
                ))
                .await?;
                Ok(ApprovalOutcome::ApprovedOwnerOwnDevice(Box::new(approved)))
            } else {
                let forwarded =
                    Box::pin(forward_device_add_to_owner(store, hot, client, &sk_member, drop, true))
                        .await?;
                Ok(ApprovalOutcome::ForwardedToOwner(forwarded))
            }
        }
    }
}

async fn fetch_target_door_drop(
    hot: &HotKeychain,
    client: &RegistryClient,
    sk_fetch: &Ed25519SecretKey,
    door_id: &[u8; POBOX_ID_LEN],
    door_id_hex: &str,
    knock_id: &str,
    expected_kind: DoorKind,
) -> anyhow::Result<(VerifiedPoboxDrop, u8)> {
    let batch = fetch_and_verify_door_drops(hot, client, sk_fetch, door_id).await?;
    let drop = batch
        .drops
        .into_iter()
        .find(|d| d.door_kind == expected_kind && hex::encode(d.drop_id) == knock_id)
        .ok_or_else(|| {
            anyhow::anyhow!("door drop {knock_id} is no longer present on door {door_id_hex}")
        })?;
    Ok((drop, batch.max_drops))
}

/// Executes any of the 6 PO Box approval/backfill/decline actions end-to-end against `state_dir`.
///
/// Each variant runs inside a boxed future so callers do not stack-allocate the union of all six
/// async state machines (important on Windows' 1 MiB default thread stack).
pub async fn commit_approval(
    state_dir: &Path,
    allow_insecure_http: bool,
    owner_unlock_cache: &Arc<OwnerUnlockCache>,
    action: ApprovalAction,
) -> anyhow::Result<ApprovalOutcome> {
    let state_dir = state_dir.to_path_buf();
    let owner_unlock_cache = Arc::clone(owner_unlock_cache);
    Box::pin(async move {
        let mut store = ClientStore::open(state_dir.clone())?;
        let hot = open_hot_keychain(&state_dir)?;
        let owner = open_owner_vault_with_cache(&state_dir, owner_unlock_cache)?;
        let pen_slug = match &action {
            ApprovalAction::JoinApproval { pen_slug, .. }
            | ApprovalAction::JoinBackfill { pen_slug, .. }
            | ApprovalAction::AddOwnForward { pen_slug, .. }
            | ApprovalAction::AddOwnBackfill { pen_slug, .. }
            | ApprovalAction::OwnerDeviceAdd { pen_slug, .. }
            | ApprovalAction::DeclineDrop { pen_slug, .. } => pen_slug.clone(),
        };
        let rec = resolve_pen(&store, &pen_slug)?.clone();
        let client =
            RegistryClient::for_state_dir(&state_dir, rec.registry_url.clone(), allow_insecure_http)?;

        match action {
            ApprovalAction::JoinApproval {
                door_id_hex,
                knock_id,
                client_only,
                confirm_owner_handle,
                confirm_restore_handle,
                ..
            } => Box::pin(async move {
                let door_id = parse_door_id_hex(&door_id_hex)?;
                let sk_owner = require_owner_sk(&owner, rec.group_id, &pen_slug)?;
                let (drop, max_drops) = fetch_target_door_drop(
                    &hot,
                    &client,
                    &sk_owner,
                    &door_id,
                    &door_id_hex,
                    &knock_id,
                    DoorKind::JoinPen,
                )
                .await?;
                approve_verified_door_drop(
                    &mut store,
                    &hot,
                    &owner,
                    &client,
                    &rec,
                    &drop,
                    max_drops,
                    client_only,
                    confirm_owner_handle,
                    confirm_restore_handle.as_deref(),
                )
                .await
            })
            .await,
            ApprovalAction::JoinBackfill {
                door_id_hex,
                knock_id,
                confirm_owner_handle,
                confirm_restore_handle,
                ..
            } => Box::pin(async move {
                let door_id = parse_door_id_hex(&door_id_hex)?;
                let sk_owner = require_owner_sk(&owner, rec.group_id, &pen_slug)?;
                let (drop, _) = fetch_target_door_drop(
                    &hot,
                    &client,
                    &sk_owner,
                    &door_id,
                    &door_id_hex,
                    &knock_id,
                    DoorKind::JoinPen,
                )
                .await?;
                let (state, _) =
                    sync_authority_state_from_registry(&mut store, &client, &sk_owner, &rec.group_id)
                        .await?;
                let mut hydrated =
                    load_or_hydrate_directory(&store, &hot, &state, Some(&client), &sk_owner)
                        .await?;
                let norm_handle = normalize_member_handle_for_write(&drop.knock.handle)?;
                let res = backfill_join_drop_directory_if_missing(
                    &mut store,
                    &hot,
                    &owner,
                    &client,
                    &sk_owner,
                    &state,
                    &mut hydrated,
                    &rec.device_pubkey,
                    &drop.knock.pk_device,
                    norm_handle.clone(),
                    drop.knock.device_name.clone(),
                    confirm_owner_handle,
                    confirm_restore_handle.as_deref(),
                )
                .await?;
                if res.is_some()
                    || hydrated
                        .snapshot
                        .members
                        .contains_key(&drop.knock.pk_device)
                {
                    let _ = ack_pobox_door_drops(
                        &client,
                        &sk_owner,
                        &rec.group_id,
                        &door_id,
                        &[drop.drop_id],
                    )
                    .await;
                }
                Ok(match res {
                    Some(dir_seq) => ApprovalOutcome::BackfilledDirectory {
                        handle: norm_handle,
                        device_name: drop.knock.device_name,
                        dir_seq,
                    },
                    None => ApprovalOutcome::DirectoryAlreadyUpToDate,
                })
            })
            .await,
            ApprovalAction::AddOwnForward {
                door_id_hex,
                knock_id,
                client_only,
                ..
            } => Box::pin(async move {
                let door_id = parse_door_id_hex(&door_id_hex)?;
                let master_seed = load_or_init_master_seed(&hot)?;
                let sk_member = derive_pen_transport_key(&master_seed, &rec.group_id);
                let (drop, max_drops) = fetch_target_door_drop(
                    &hot,
                    &client,
                    &sk_member,
                    &door_id,
                    &door_id_hex,
                    &knock_id,
                    DoorKind::AddOwnDevice,
                )
                .await?;
                approve_verified_door_drop(
                    &mut store,
                    &hot,
                    &owner,
                    &client,
                    &rec,
                    &drop,
                    max_drops,
                    client_only,
                    false,
                    None,
                )
                .await
            })
            .await,
            ApprovalAction::AddOwnBackfill {
                door_id_hex,
                knock_id,
                typed_sas,
                ..
            } => Box::pin(async move {
                let door_id = parse_door_id_hex(&door_id_hex)?;
                let master_seed = load_or_init_master_seed(&hot)?;
                let sk_opener = derive_pen_transport_key(&master_seed, &rec.group_id);
                let (drop, _) = fetch_target_door_drop(
                    &hot,
                    &client,
                    &sk_opener,
                    &door_id,
                    &door_id_hex,
                    &knock_id,
                    DoorKind::AddOwnDevice,
                )
                .await?;
                if drop.door.opener_pubkey != rec.device_pubkey {
                    bail!(
                        "AddOwnDevice door opener_pubkey does not match this owner device key in pen '{pen_slug}'"
                    );
                }
                if !verify_typed_sas(&drop.sas, &typed_sas) {
                    bail!("verification code mismatch; refusing own-device directory backfill");
                }
                let sk_owner = require_owner_sk(&owner, rec.group_id, &pen_slug)?;
                let (state, _) =
                    sync_authority_state_from_registry(&mut store, &client, &sk_owner, &rec.group_id)
                        .await?;
                let mut hydrated =
                    load_or_hydrate_directory(&store, &hot, &state, Some(&client), &sk_owner)
                        .await?;
                let res = backfill_owner_own_device_directory_if_missing(
                    &mut store,
                    &hot,
                    &owner,
                    &client,
                    &sk_owner,
                    &state,
                    &mut hydrated,
                    &rec.device_pubkey,
                    &drop.knock.pk_device,
                    drop.knock.device_name.clone(),
                    true,
                )
                .await?;
                if res.is_some()
                    || hydrated
                        .snapshot
                        .members
                        .contains_key(&drop.knock.pk_device)
                {
                    let _ = ack_pobox_door_drops(
                        &client,
                        &sk_opener,
                        &rec.group_id,
                        &door_id,
                        &[drop.drop_id],
                    )
                    .await;
                }
                Ok(match res {
                    Some((handle, dir_seq)) => ApprovalOutcome::BackfilledDirectory {
                        handle,
                        device_name: drop.knock.device_name,
                        dir_seq,
                    },
                    None => ApprovalOutcome::DirectoryAlreadyUpToDate,
                })
            })
            .await,
            ApprovalAction::OwnerDeviceAdd {
                msg_id_hex,
                client_only,
                ..
            } => Box::pin(async move {
                let msg_id_bytes = hex::decode(msg_id_hex.trim())
                    .with_context(|| format!("invalid msg_id '{msg_id_hex}'"))?;
                let msg_id: [u8; POBOX_ID_LEN] = msg_id_bytes
                    .try_into()
                    .map_err(|_| anyhow::anyhow!("msg_id must be 16 bytes (32 hex chars)"))?;
                let sk_owner = require_owner_sk(&owner, rec.group_id, &pen_slug)?;
                let req_batch = list_pobox_owner_requests(
                    &mut store,
                    &hot,
                    &owner,
                    &client,
                    &sk_owner,
                    &rec.group_id,
                )
                .await?;
                let req = req_batch
                    .requests
                    .iter()
                    .find(|r| r.msg_id == msg_id)
                    .ok_or_else(|| {
                        anyhow::anyhow!("owner device-add request {msg_id_hex} is no longer pending")
                    })?;
                Ok(ApprovalOutcome::OwnerRequest(
                    process_pobox_owner_request(
                        &mut store,
                        &hot,
                        &owner,
                        &client,
                        &sk_owner,
                        req,
                        client_only,
                    )
                    .await?,
                ))
            })
            .await,
            ApprovalAction::DeclineDrop {
                door_id_hex,
                knock_id,
                ..
            } => Box::pin(async move {
                let door_id = parse_door_id_hex(&door_id_hex)?;
                if load_door_secret(&hot, &door_id)?.is_none() {
                    return Ok(ApprovalOutcome::DeclinedDrop { deleted: false });
                }
                let sk_opener = resolve_door_opener_key(&hot, &owner, rec.group_id, &door_id)?;
                let batch =
                    match fetch_and_verify_door_drops(&hot, &client, &sk_opener, &door_id).await {
                        Ok(b) => b,
                        Err(err) if is_door_closed_error(&err) => {
                            return Ok(ApprovalOutcome::DeclinedDrop { deleted: false });
                        }
                        Err(err) => return Err(err),
                    };
                let Some(drop) = batch
                    .drops
                    .iter()
                    .find(|d| hex::encode(d.drop_id) == knock_id)
                else {
                    return Ok(ApprovalOutcome::DeclinedDrop { deleted: false });
                };
                let deleted = ack_pobox_door_drops(
                    &client,
                    &sk_opener,
                    &rec.group_id,
                    &door_id,
                    &[drop.drop_id],
                )
                .await?;
                Ok(ApprovalOutcome::DeclinedDrop {
                    deleted: deleted > 0,
                })
            })
            .await,
        }
    })
    .await
}

#[cfg(test)]
mod unit_tests {
    use super::is_door_closed_error;
    use crate::registry_client::RegistryClientError;

    #[test]
    fn is_door_closed_error_matches_typed_404_only() {
        let http_404: anyhow::Error = RegistryClientError::HttpStatus {
            status: 404,
            code: None,
            message: "door not found".to_owned(),
        }
        .into();
        assert!(is_door_closed_error(&http_404));

        // Wrapped with anyhow context must still downcast through the error chain.
        let wrapped_404 = http_404.context("polling active door");
        assert!(is_door_closed_error(&wrapped_404));

        // Non-404 HTTP status containing "404" or "closed" in body text must NOT falsely match.
        let http_500: anyhow::Error = RegistryClientError::HttpStatus {
            status: 500,
            code: None,
            message: "upstream proxy 404 closed expired not found".to_owned(),
        }
        .into();
        assert!(!is_door_closed_error(&http_500));

        // Arbitrary transport/anyhow errors mentioning "404" or "not found" must NOT match.
        let transport_err: anyhow::Error =
            RegistryClientError::Transport("connection closed after 404ms".to_owned()).into();
        assert!(!is_door_closed_error(&transport_err));

        let plain_err = anyhow::anyhow!("something 404 closed expired not found");
        assert!(!is_door_closed_error(&plain_err));
    }
}
