//! PO Box `AddOwnDevice` forwarding, `JoinPen` drop approval, and owner-lane
//! `DeviceAddRequest` processing.

use std::collections::BTreeSet;

use anyhow::bail;
use hogman_dag::crypto::random_bytes;
use hogman_dag::pobox::{
    DeviceAddBody, DoorKind, KnockPayload, MailBody, MailScope, OwnerEnvelope, POBOX_ID_LEN,
    POBOX_VERSION, SignedMailPayload, open_owner_mail, seal_owner_mail,
};
use hogman_dag::{
    AddDeviceOp, AuthorityState, CanonicalCbor, DirectorySnapshot, Ed25519PublicKey,
    Ed25519SecretKey, Ed25519Signature, GrantId, GroupId, HybridKemPublicKey, IssueCertGrantOp,
    LogOp, MEMBER_ID_LEN, MemberProfile, PROTOCOL_VERSION, SigAlg, UnsignedLogEntry,
    normalize_and_validate_device_name, normalize_member_handle, normalize_member_handle_for_write,
    sign_acme_root_grant, wrap_gmk,
};
use serde::Serialize;

use crate::ops::cert_grants::AUTO_SERVER_CERT_GRANT_TTL_DAYS;
use crate::ops::directory::{
    HydratedDirectory, generate_unique_member_id, load_or_hydrate_directory,
    publish_directory_with_state, reconcile_retired_handles_with_state,
};
use crate::ops::membership::format_device_fingerprint;
use crate::ops::sync::{
    load_or_unwrap_verified_pen_gmk, sync_authority_state_from_registry,
};
use crate::ops::{load_owner_kem_keypair, load_verified_pen_gmk, unix_now_secs};
use crate::registry_client::RegistryClient;
use crate::state::{
    AutoRenewGrantRecord, AutoRenewScope, ClientStore, HotKeychainStore, OwnerKeyVaultStore,
    PenClientRecord, PendingMemberRestore, delete_door_secret,
};

use super::POBOX_MAX_ACK_BATCH;
use super::knock::VerifiedPoboxDrop;
use super::verify_directory_owner_ek;

/// Acknowledges processed, declined, stale, or invalid door drops by `compute_door_drop_id`
/// digest in chunks of [`POBOX_MAX_ACK_BATCH`] (`256`), freeing pending buffer slots on an open
/// door. Returns `Ok(0)` on an empty slice or HTTP `404` (door already closed/expired), and
/// propagates all other errors.
pub async fn ack_pobox_door_drops(
    client: &RegistryClient,
    sk_opener: &Ed25519SecretKey,
    group_id: &GroupId,
    door_id: &[u8; POBOX_ID_LEN],
    drop_ids: &[[u8; 32]],
) -> anyhow::Result<u64> {
    if drop_ids.is_empty() {
        return Ok(0);
    }
    let mut total = 0u64;
    for chunk in drop_ids.chunks(POBOX_MAX_ACK_BATCH) {
        match client
            .pobox_ack_door_drops(sk_opener, group_id, door_id, chunk)
            .await
        {
            Ok(deleted) => total = total.saturating_add(deleted),
            Err(err) if err.http_status() == Some(404) => return Ok(total),
            Err(err) => return Err(err.into()),
        }
    }
    Ok(total)
}

// ---------------------------------------------------------------------------
// Shared Layer-0 AddDevice commit helper
// ---------------------------------------------------------------------------

fn collect_active_member_handles(
    dir: &DirectorySnapshot,
    state: &AuthorityState,
) -> BTreeSet<String> {
    let mut handles = BTreeSet::new();
    for (pk, profile) in &dir.members {
        if !state.active_devices().contains_key(pk) {
            continue;
        }
        if let Ok(norm) = normalize_member_handle(&profile.handle) {
            handles.insert(norm);
        }
    }
    handles
}

fn member_has_device_name_collision(
    state: &AuthorityState,
    dir: &DirectorySnapshot,
    norm_handle: &str,
    candidate_device_name: &str,
) -> bool {
    let cand_norm = normalize_and_validate_device_name(candidate_device_name).ok();
    for (pk, profile) in &dir.members {
        if !state.active_devices().contains_key(pk) {
            continue;
        }
        if normalize_member_handle(&profile.handle).ok().as_deref() != Some(norm_handle) {
            continue;
        }
        if let (Some(cn), Ok(en)) = (
            cand_norm.as_deref(),
            normalize_and_validate_device_name(&profile.device_name),
        ) && cn == en
        {
            return true;
        }
    }
    false
}

/// Summary of an approved PO Box device enrollment committed to Layer-0 and directory.
#[derive(Debug, Clone, Serialize)]
pub struct PoboxApprovedDevice {
    pub group_id: GroupId,
    pub pen_slug: String,
    pub approved_device_pubkey: Ed25519PublicKey,
    pub handle: String,
    pub device_name: String,
    pub is_host: bool,
    pub entry_seq: u64,
    pub gmk_epoch: u64,
    pub directory_seq: u64,
    pub auto_cert_grant_id: Option<GrantId>,
    pub auto_cert_grant_seq: Option<u64>,
    pub auto_cert_expires_at_unix: Option<i64>,
    pub auto_renew_enabled: bool,
    /// 6-digit verification SAS displayed to the approver for `JoinPen` door approvals.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sas: Option<String>,
    /// Whether the single-use `JoinPen` door was closed (or already closed/404) after approval.
    #[serde(default)]
    pub door_closed: bool,
}

#[allow(clippy::too_many_arguments)]
async fn commit_pobox_add_device(
    store: &mut ClientStore,
    hot: &dyn HotKeychainStore,
    owner: &dyn OwnerKeyVaultStore,
    client: &RegistryClient,
    sk_owner: &Ed25519SecretKey,
    state: &mut AuthorityState,
    hydrated: HydratedDirectory,
    device_pubkey: Ed25519PublicKey,
    device_key_alg: SigAlg,
    device_ek: HybridKemPublicKey,
    device_pop: hogman_dag::DeviceKeyPop,
    handle: String,
    member_id: Option<[u8; MEMBER_ID_LEN]>,
    remove_retired_handle: Option<&str>,
    device_name: String,
    is_host: bool,
    no_auto_renew: bool,
) -> anyhow::Result<PoboxApprovedDevice> {
    let group_id = state.group_id();
    let current_gmk = load_verified_pen_gmk(hot, state)?;
    let device_wrap = wrap_gmk(
        &current_gmk,
        &device_ek,
        &group_id,
        state.owner_epoch(),
        state.gmk_epoch(),
        &device_pubkey,
    )?;
    let add_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: state.head_seq() + 1,
        prev_hash: state.head_hash(),
        owner_epoch: state.owner_epoch(),
        recovery_epoch: state.recovery_epoch(),
        author: sk_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(device_wrap.wrap_alg),
        op: LogOp::AddDevice(Box::new(AddDeviceOp {
            device_pubkey,
            device_key_alg,
            device_ek,
            device_pop,
            is_host,
            device_wrap,
        })),
    }
    .sign(sk_owner)?;

    state.apply_entry(add_entry.clone(), None)?;
    store.persist_pending_op_if_pen_exists(&add_entry)?;
    let commit = client
        .append_entry(sk_owner, &group_id, &add_entry, None, &[])
        .await?;
    store.clear_pending_op(&group_id, add_entry.body.seq)?;

    let mut auto_cert_grant_id = None;
    let mut auto_cert_grant_seq = None;
    let mut auto_cert_expires_at_unix = None;
    let mut auto_renew_record: Option<AutoRenewGrantRecord> = None;

    if is_host {
        let grant_id = GrantId::generate()?;
        let now_unix = unix_now_secs();
        let expires_at_unix = now_unix
            .checked_add(AUTO_SERVER_CERT_GRANT_TTL_DAYS.saturating_mul(86_400))
            .ok_or_else(|| anyhow::anyhow!("host certificate grant expiry timestamp overflow"))?;
        let ns1_grant_sig = sign_acme_root_grant(
            sk_owner,
            &group_id,
            state.owner_epoch(),
            &grant_id,
            &device_pubkey,
            expires_at_unix,
        );
        let grant_entry = UnsignedLogEntry {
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
            op: LogOp::IssueCertGrant(IssueCertGrantOp {
                grant_id,
                host_pubkey: device_pubkey,
                expires_at_unix,
                ns1_grant_sig,
            }),
        }
        .sign(sk_owner)?;

        state.apply_entry(grant_entry.clone(), None)?;
        store.persist_pending_op_if_pen_exists(&grant_entry)?;
        let grant_commit = client
            .append_entry(sk_owner, &group_id, &grant_entry, None, &[])
            .await?;
        store.clear_pending_op(&group_id, grant_entry.body.seq)?;

        auto_cert_grant_id = Some(grant_id);
        auto_cert_grant_seq = Some(grant_commit.seq);
        auto_cert_expires_at_unix = Some(expires_at_unix);
        if !no_auto_renew {
            auto_renew_record = Some(AutoRenewGrantRecord {
                grant_id,
                host_pubkey: device_pubkey,
                scope: AutoRenewScope::RootPen,
                ttl_days: AUTO_SERVER_CERT_GRANT_TTL_DAYS as u64,
                last_renewed_at_unix: now_unix,
                expires_at_unix,
            });
        }
    }

    let auto_renew_enabled = auto_renew_record.is_some();
    store.mutate_pen_with_locked_post_commit(
        &group_id,
        Some(state),
        |updated_rec| {
            updated_rec.record_verified_authority_head(state);
            updated_rec.owner_epoch = state.owner_epoch();
            updated_rec.recovery_epoch = state.recovery_epoch();
            updated_rec.gmk_epoch = state.gmk_epoch();
            if let Some(ar) = auto_renew_record {
                updated_rec.record_auto_renew_grant(ar);
            }
            Ok(())
        },
        |_, _| Ok(()),
    )?;

    let mut dir = hydrated.snapshot;
    if let Some(retired_h) = remove_retired_handle {
        dir.retired_handles.remove(retired_h);
    }
    dir.members.insert(
        device_pubkey,
        MemberProfile {
            handle: handle.clone(),
            device_name: device_name.clone(),
            member_id,
        },
    );
    dir.validate_identity_invariants()?;
    let pub_out = publish_directory_with_state(
        store,
        hot,
        owner,
        state,
        Some(client),
        sk_owner,
        dir,
        hydrated.dir_seq,
    )
    .await?;

    Ok(PoboxApprovedDevice {
        group_id,
        pen_slug: pub_out.pen_slug,
        approved_device_pubkey: device_pubkey,
        handle,
        device_name,
        is_host,
        entry_seq: commit.seq,
        gmk_epoch: commit.gmk_epoch,
        directory_seq: pub_out.dir_seq,
        auto_cert_grant_id,
        auto_cert_grant_seq,
        auto_cert_expires_at_unix,
        auto_renew_enabled,
        sas: None,
        door_closed: false,
    })
}

// ---------------------------------------------------------------------------
// Forward AddOwnDevice to owner lane (non-owner `hogman approve`)
// ---------------------------------------------------------------------------

/// Result of forwarding a SAS-verified `AddOwnDevice` drop to `pobox/owner`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForwardedDeviceAdd {
    pub group_id: GroupId,
    pub door_id: [u8; POBOX_ID_LEN],
    pub msg_id: [u8; POBOX_ID_LEN],
    pub device_pubkey: Ed25519PublicKey,
    pub device_name: String,
    pub inserted: bool,
    pub door_closed: bool,
}

/// Verifies an `AddOwnDevice` drop after operator SAS confirmation, re-syncs Layer-0 + directory,
/// re-verifies `compute_owner_ek_hash(dir.owner_ek) == state.owner_ek_hash()`, seals a
/// `DeviceAddRequest` into the owner lane, and closes/deletes the door ONLY AFTER
/// `pobox_send_owner` succeeds.
pub async fn forward_device_add_to_owner(
    store: &mut ClientStore,
    hot: &dyn HotKeychainStore,
    client: &RegistryClient,
    sk_member: &Ed25519SecretKey,
    drop: &VerifiedPoboxDrop,
    sas_confirmed: bool,
) -> anyhow::Result<ForwardedDeviceAdd> {
    if drop.door_kind != DoorKind::AddOwnDevice {
        bail!("expected an AddOwnDevice door drop");
    }
    if drop.knock.wants_host {
        bail!("AddOwnDevice request cannot request server/host role");
    }
    if !sas_confirmed {
        bail!("verification code not confirmed; refusing to forward device-add request");
    }
    drop.door.verify()?;
    drop.knock.verify_for_door(&drop.door)?;
    if drop.door.opener_pubkey != sk_member.public_key()
        || drop.knock.opener_pubkey != sk_member.public_key()
    {
        bail!("AddOwnDevice door opener_pubkey does not match this device key");
    }
    if let Some(rec) = store.get_pen(&drop.group_id)
        && rec.device_pubkey != sk_member.public_key()
    {
        bail!("AddOwnDevice door opener_pubkey does not match local pen device key");
    }

    let (state, _) =
        sync_authority_state_from_registry(store, client, sk_member, &drop.group_id).await?;
    if state.is_frozen() {
        bail!(
            "pen '{}' is frozen due to a security conflict; run `hogman recover --pen {}` with your 24-word recovery phrase",
            drop.pen_slug,
            drop.pen_slug
        );
    }
    if state.revoked_pubkeys().contains(&sk_member.public_key())
        || !state.active_devices().contains_key(&sk_member.public_key())
    {
        bail!(
            "this device is not an active member of pen '{}'",
            drop.pen_slug
        );
    }
    if state.active_devices().contains_key(&drop.knock.pk_device) {
        bail!("device {} is already active", drop.knock.pk_device.to_hex());
    }
    if state.revoked_pubkeys().contains(&drop.knock.pk_device) {
        bail!(
            "device {} was previously revoked",
            drop.knock.pk_device.to_hex()
        );
    }

    let _gmk = load_or_unwrap_verified_pen_gmk(store, hot, client, sk_member, &state).await?;
    let hydrated = load_or_hydrate_directory(store, hot, &state, Some(client), sk_member).await?;
    let requester_profile = hydrated
        .snapshot
        .members
        .get(&sk_member.public_key())
        .ok_or_else(|| {
            anyhow::anyhow!(
                "this device is missing from pen '{}' directory",
                drop.pen_slug
            )
        })?;
    let requester_handle = normalize_member_handle(&requester_profile.handle)?;
    if hydrated.snapshot.uses_phase_b_identity()
        && (requester_profile.member_id.is_none()
            || hydrated
                .snapshot
                .retired_handles
                .contains_key(&requester_handle))
    {
        bail!(
            "refusing device-add forwarding: directory identity state for '@{requester_handle}' is inconsistent in pen '{}'",
            drop.pen_slug
        );
    }
    let (owner_ek, expected_owner_ek_hash) =
        verify_directory_owner_ek(&state, &hydrated.snapshot, &drop.pen_slug)?;

    let body = DeviceAddBody {
        knock_payload: drop.knock.clone(),
    };
    body.validate()?;

    let msg_id: [u8; POBOX_ID_LEN] = random_bytes()?;
    let mut mail = SignedMailPayload {
        version: POBOX_VERSION,
        group_id: drop.group_id,
        msg_id,
        sent_at_unix: unix_now_secs(),
        sender_pubkey: sk_member.public_key(),
        scope: MailScope::Owner {
            owner_epoch: state.owner_epoch(),
        },
        body: MailBody::DeviceAddRequest(Box::new(body)),
        sig: Ed25519Signature([0u8; 64]),
    };
    mail.sign(sk_member)?;

    let env = seal_owner_mail(owner_ek, expected_owner_ek_hash, &mail)?;
    let inserted = client
        .pobox_send_owner(sk_member, &drop.group_id, &env)
        .await?;

    // Close door and delete local secret strictly AFTER `pobox_send_owner` succeeds.
    // Keep the local door secret if closing failed with a non-404 error so `hogman close` can retry.
    let door_closed = match client
        .pobox_close_door(sk_member, &drop.group_id, &drop.door_id)
        .await
    {
        Ok(_) => {
            delete_door_secret(store, hot, &drop.door_id)?;
            true
        }
        Err(err) if err.http_status() == Some(404) => {
            delete_door_secret(store, hot, &drop.door_id)?;
            true
        }
        Err(err) => {
            tracing::warn!(
                group_id = %drop.group_id.to_hex(),
                door_id = %hex::encode(drop.door_id),
                %err,
                "failed closing AddOwnDevice PO Box door after forwarding request; keeping local door secret so `hogman close` can retry"
            );
            false
        }
    };

    Ok(ForwardedDeviceAdd {
        group_id: drop.group_id,
        door_id: drop.door_id,
        msg_id,
        device_pubkey: drop.knock.pk_device,
        device_name: drop.knock.device_name.clone(),
        inserted,
        door_closed,
    })
}

// ---------------------------------------------------------------------------
// Owner approve: JoinPen door drop
// ---------------------------------------------------------------------------

/// Inspection status of a retired handle against owner-local `pending_restored_member_ids` (`#6460`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PendingRestoreStatus {
    /// No pending restore entry exists for this handle.
    None,
    /// An active, unexpired pending restore matches `dir.retired_handles[handle]` and its
    /// `member_id` is not currently active under any other handle.
    Active(PendingMemberRestore),
    /// A pending restore entry existed for this handle but expired (`now_unix >= expires_at_unix`).
    Expired,
    /// A pending restore entry existed for this handle, but either `dir.retired_handles[handle]`
    /// no longer matches its `member_id` or `member_id` is active under another handle.
    Stale,
}

/// Checks owner-local `pending_restored_member_ids` for `norm_handle` against `dir` and `state`
/// at `now_unix` (`#6460`).
pub fn inspect_pending_restore_for_handle(
    rec: &PenClientRecord,
    dir: &DirectorySnapshot,
    state: &AuthorityState,
    norm_handle: &str,
    now_unix: i64,
) -> PendingRestoreStatus {
    let Some(&pending) = rec.pending_restored_member_ids.get(norm_handle) else {
        return PendingRestoreStatus::None;
    };
    if !pending.is_active_at(now_unix) {
        return PendingRestoreStatus::Expired;
    }
    if dir.retired_handles.get(norm_handle) != Some(&pending.member_id) {
        return PendingRestoreStatus::Stale;
    }
    let active_conflict = dir.members.iter().any(|(pk, p)| {
        state.active_devices().contains_key(pk) && p.member_id == Some(pending.member_id)
    });
    if active_conflict {
        return PendingRestoreStatus::Stale;
    }
    PendingRestoreStatus::Active(pending)
}

/// Crash-recovery helper for `JoinPen` approvals: if `device_pubkey` is already active in
/// Layer-0 `state` but missing from `hydrated.snapshot.members`, inserts its profile and calls
/// `publish_directory_with_state`, updating `hydrated` in place and returning `Ok(Some(dir_seq))`.
#[allow(clippy::too_many_arguments)]
pub async fn backfill_join_drop_directory_if_missing(
    store: &mut ClientStore,
    hot: &dyn HotKeychainStore,
    owner: &dyn OwnerKeyVaultStore,
    client: &RegistryClient,
    sk_owner: &Ed25519SecretKey,
    state: &AuthorityState,
    hydrated: &mut HydratedDirectory,
    owner_device_pubkey: &Ed25519PublicKey,
    device_pubkey: &Ed25519PublicKey,
    normalized_handle: String,
    device_name: String,
    confirm_owner_handle: bool,
    confirmed_restore_handle: Option<&str>,
) -> anyhow::Result<Option<u64>> {
    if !state.active_devices().contains_key(device_pubkey)
        || hydrated.snapshot.members.contains_key(device_pubkey)
    {
        return Ok(None);
    }
    let now_unix = unix_now_secs();
    reconcile_retired_handles_with_state(state, &mut hydrated.snapshot, now_unix);
    let norm_handle = normalize_member_handle_for_write(&normalized_handle)?;
    let norm_device_name = normalize_and_validate_device_name(&device_name)?;
    let pen_slug = hydrated.snapshot.pen_slug.clone();
    let active_handles = collect_active_member_handles(&hydrated.snapshot, state);
    let owner_profile = hydrated.snapshot.members.get(owner_device_pubkey);
    let owner_handle = owner_profile.and_then(|m| normalize_member_handle(&m.handle).ok());
    let is_owner_handle_collision = owner_handle.as_deref() == Some(norm_handle.as_str());
    if is_owner_handle_collision {
        if !confirm_owner_handle {
            bail!(
                "refusing directory backfill: handle '{norm_handle}' collides with the owner's handle in pen '{pen_slug}'"
            );
        }
        if state
            .active_devices()
            .get(device_pubkey)
            .is_some_and(|d| d.is_host)
        {
            bail!(
                "refusing directory backfill: owner-handle device must not have host/server role in pen '{pen_slug}'"
            );
        }
    } else if active_handles.contains(&norm_handle) {
        bail!(
            "refusing directory backfill: handle '{norm_handle}' is already taken in pen '{pen_slug}'"
        );
    }
    if member_has_device_name_collision(state, &hydrated.snapshot, &norm_handle, &norm_device_name)
    {
        bail!(
            "refusing directory backfill: member '{norm_handle}' already has an active device named '{norm_device_name}' in pen '{pen_slug}'"
        );
    }

    let restore_status = store.get_pen(&state.group_id()).map_or(
        PendingRestoreStatus::None,
        |rec| inspect_pending_restore_for_handle(rec, &hydrated.snapshot, state, &norm_handle, now_unix),
    );
    let has_any_expired = store.get_pen(&state.group_id()).is_some_and(|r| {
        r.pending_restored_member_ids
            .values()
            .any(|p| !p.is_active_at(now_unix))
    });
    if has_any_expired || matches!(restore_status, PendingRestoreStatus::Stale) {
        let fh = norm_handle.clone();
        store.mutate_pen_atomic(&state.group_id(), |updated_rec| {
            updated_rec.prune_expired_pending_restores(now_unix);
            if matches!(restore_status, PendingRestoreStatus::Stale) {
                updated_rec.pending_restored_member_ids.remove(&fh);
            }
            Ok(())
        })?;
    }

    let mut consumed_restore = false;
    let member_id = if hydrated.snapshot.uses_phase_b_identity() {
        if hydrated.snapshot.retired_handles.contains_key(&norm_handle) {
            match restore_status {
                PendingRestoreStatus::Active(pending) => {
                    let confirmed_ok = confirmed_restore_handle
                        .and_then(|h| normalize_member_handle_for_write(h).ok())
                        .as_deref()
                        == Some(norm_handle.as_str());
                    if !confirmed_ok {
                        bail!(
                            "refusing directory backfill restoring retired handle '@{norm_handle}' (member_id {}) in pen '{pen_slug}' without explicit handle confirmation",
                            hex::encode(pending.member_id)
                        );
                    }
                    consumed_restore = true;
                    Some(pending.member_id)
                }
                PendingRestoreStatus::Expired => {
                    bail!(
                        "Handle '@{norm_handle}' was previously retired in pen '{pen_slug}' and its 7-day `hogman member restore` window expired; refusing to approve. Run `hogman member restore {norm_handle} --pen {pen_slug}` again if you still intend to restore the returning member, or have them choose a different handle."
                    );
                }
                PendingRestoreStatus::None | PendingRestoreStatus::Stale => {
                    bail!(
                        "Handle '@{norm_handle}' was previously retired in pen '{pen_slug}' and cannot be reused (prevents account-takeover collisions in apps using X-Hogman-Handle). Choose a different handle, or run `hogman member restore {norm_handle} --pen {pen_slug}` to deliberately restore the returning member."
                    );
                }
            }
        } else if is_owner_handle_collision {
            let Some(mid) = owner_profile.and_then(|p| p.member_id) else {
                bail!(
                    "refusing directory backfill: owner device is missing member_id on Phase-B pen '{pen_slug}'"
                );
            };
            Some(mid)
        } else {
            if hydrated.snapshot.handles_exhausted() {
                bail!(
                    "refusing directory backfill for new handle '@{norm_handle}' in pen '{pen_slug}': retired handles reached the 512-entry limit (handles_exhausted); resolve with `hogman recover --pen {pen_slug} --clear-retired-handles`"
                );
            }
            Some(generate_unique_member_id(&hydrated.snapshot)?)
        }
    } else {
        None
    };

    let mut dir = hydrated.snapshot.clone();
    if consumed_restore {
        dir.retired_handles.remove(&norm_handle);
    }
    dir.members.insert(
        *device_pubkey,
        MemberProfile {
            handle: norm_handle.clone(),
            device_name: norm_device_name,
            member_id,
        },
    );
    dir.validate_identity_invariants()?;
    let pub_out = publish_directory_with_state(
        store,
        hot,
        owner,
        state,
        Some(client),
        sk_owner,
        dir.clone(),
        hydrated.dir_seq,
    )
    .await?;
    if consumed_restore {
        let key = norm_handle;
        store.mutate_pen_atomic(&state.group_id(), |updated_rec| {
            updated_rec.pending_restored_member_ids.remove(&key);
            Ok(())
        })?;
    }
    hydrated.snapshot = dir;
    hydrated.dir_seq = pub_out.dir_seq;
    Ok(Some(pub_out.dir_seq))
}

/// Approves a `JoinPen` door drop after operator SAS confirmation, owner-handle collision
/// protection (forcing `is_host=false` and requiring `confirm_owner_handle`), explicit handle
/// confirmation when consuming a pending `hogman member restore` (`confirmed_restore_handle`),
/// and default-on desktop hosting policy (`effective_is_host = drop.knock.wants_host && !client_only && dir.members_can_host`).
#[allow(clippy::too_many_arguments)]
pub async fn approve_pobox_join_drop(
    store: &mut ClientStore,
    hot: &dyn HotKeychainStore,
    owner: &dyn OwnerKeyVaultStore,
    client: &RegistryClient,
    sk_owner: &Ed25519SecretKey,
    drop: &VerifiedPoboxDrop,
    sas_confirmed: bool,
    client_only: bool,
    handle_override: Option<&str>,
    confirm_owner_handle: bool,
    confirmed_restore_handle: Option<&str>,
    close_door_after: bool,
    no_auto_renew: bool,
) -> anyhow::Result<PoboxApprovedDevice> {
    if drop.door_kind != DoorKind::JoinPen {
        bail!("expected a JoinPen door drop");
    }
    if !sas_confirmed {
        bail!("verification code not confirmed; refusing to approve join drop");
    }
    drop.door.verify()?;
    drop.knock.verify_for_door(&drop.door)?;

    let (mut state, _) =
        sync_authority_state_from_registry(store, client, sk_owner, &drop.group_id).await?;
    if state.is_frozen() {
        bail!(
            "pen '{}' is frozen due to a security conflict; run `hogman recover --pen {}` with your 24-word recovery phrase",
            drop.pen_slug,
            drop.pen_slug
        );
    }
    if sk_owner.public_key() != state.pk_owner() {
        bail!(
            "this is an owner-only action for pen '{}'; run this command on your owner device (or recover ownership with `hogman recover --pen {}`)",
            drop.pen_slug,
            drop.pen_slug
        );
    }
    if state.active_devices().contains_key(&drop.knock.pk_device) {
        bail!(
            "device {} is already active in pen '{}'",
            drop.knock.pk_device.to_hex(),
            drop.pen_slug
        );
    }
    if state.revoked_pubkeys().contains(&drop.knock.pk_device) {
        bail!(
            "device {} was previously revoked in pen '{}'",
            drop.knock.pk_device.to_hex(),
            drop.pen_slug
        );
    }

    let mut hydrated =
        load_or_hydrate_directory(store, hot, &state, Some(client), sk_owner).await?;
    let now_unix = unix_now_secs();
    reconcile_retired_handles_with_state(&state, &mut hydrated.snapshot, now_unix);

    let final_handle = match handle_override {
        Some(raw) => normalize_member_handle_for_write(raw)?,
        None => normalize_member_handle_for_write(&drop.knock.handle)?,
    };
    let active_handles = collect_active_member_handles(&hydrated.snapshot, &state);
    let owner_profile = store
        .get_pen(&drop.group_id)
        .and_then(|rec| hydrated.snapshot.members.get(&rec.device_pubkey));
    let owner_handle = owner_profile.and_then(|m| normalize_member_handle(&m.handle).ok());
    let is_owner_handle_collision = owner_handle.as_deref() == Some(final_handle.as_str());
    let effective_is_host = if is_owner_handle_collision {
        if !confirm_owner_handle {
            bail!(
                "handle '{}' collides with the owner's handle in pen '{}'; refusing without explicit owner-handle confirmation",
                final_handle,
                drop.pen_slug
            );
        }
        false
    } else {
        drop.knock.wants_host && !client_only && hydrated.snapshot.members_can_host
    };
    if handle_override.is_some()
        && active_handles.contains(&final_handle)
        && !is_owner_handle_collision
    {
        bail!(
            "handle '{}' is already taken in pen '{}'",
            final_handle,
            drop.pen_slug
        );
    }
    if active_handles.contains(&final_handle) && !is_owner_handle_collision {
        bail!(
            "handle '{}' is already taken in pen '{}'; choose a distinct handle or have them run `hogman open --own-device --pen {}` on an existing device",
            final_handle,
            drop.pen_slug,
            drop.pen_slug
        );
    }
    if member_has_device_name_collision(
        &state,
        &hydrated.snapshot,
        &final_handle,
        &drop.knock.device_name,
    ) {
        bail!(
            "member '{}' already has an active device named '{}' in pen '{}'",
            final_handle,
            drop.knock.device_name,
            drop.pen_slug
        );
    }

    let restore_status = store.get_pen(&drop.group_id).map_or(
        PendingRestoreStatus::None,
        |rec| inspect_pending_restore_for_handle(rec, &hydrated.snapshot, &state, &final_handle, now_unix),
    );
    let has_any_expired = store.get_pen(&drop.group_id).is_some_and(|r| {
        r.pending_restored_member_ids
            .values()
            .any(|p| !p.is_active_at(now_unix))
    });
    if has_any_expired || matches!(restore_status, PendingRestoreStatus::Stale) {
        let fh = final_handle.clone();
        store.mutate_pen_atomic(&drop.group_id, |updated_rec| {
            updated_rec.prune_expired_pending_restores(now_unix);
            if matches!(restore_status, PendingRestoreStatus::Stale) {
                updated_rec.pending_restored_member_ids.remove(&fh);
            }
            Ok(())
        })?;
    }

    let mut consumed_restore = false;
    let member_id = if hydrated.snapshot.uses_phase_b_identity() {
        if hydrated.snapshot.retired_handles.contains_key(&final_handle) {
            match restore_status {
                PendingRestoreStatus::Active(pending) => {
                    let confirmed_ok = confirmed_restore_handle
                        .and_then(|h| normalize_member_handle_for_write(h).ok())
                        .as_deref()
                        == Some(final_handle.as_str());
                    if !confirmed_ok {
                        bail!(
                            "refusing to restore retired handle '@{final_handle}' (member_id {}) in pen '{}' without explicit handle confirmation",
                            hex::encode(pending.member_id),
                            drop.pen_slug
                        );
                    }
                    consumed_restore = true;
                    Some(pending.member_id)
                }
                PendingRestoreStatus::Expired => {
                    bail!(
                        "Handle '@{final_handle}' was previously retired in pen '{}' and its 7-day `hogman member restore` window expired; refusing to approve. Run `hogman member restore {final_handle} --pen {}` again if you still intend to restore the returning member, or have them choose a different handle.",
                        drop.pen_slug,
                        drop.pen_slug
                    );
                }
                PendingRestoreStatus::None | PendingRestoreStatus::Stale => {
                    bail!(
                        "Handle '@{final_handle}' was previously retired in pen '{}' and cannot be reused (prevents account-takeover collisions in apps using X-Hogman-Handle). Choose a different handle, or run `hogman member restore {final_handle} --pen {}` to deliberately restore the returning member.",
                        drop.pen_slug,
                        drop.pen_slug
                    );
                }
            }
        } else if is_owner_handle_collision {
            let Some(mid) = owner_profile.and_then(|p| p.member_id) else {
                bail!(
                    "refusing join approval: owner device is missing member_id on Phase-B pen '{}'",
                    drop.pen_slug
                );
            };
            Some(mid)
        } else {
            if hydrated.snapshot.handles_exhausted() {
                bail!(
                    "cannot approve new handle '@{final_handle}' in pen '{}': retired handles reached the 512-entry limit (handles_exhausted); resolve with `hogman recover --pen {} --clear-retired-handles`",
                    drop.pen_slug,
                    drop.pen_slug
                );
            }
            Some(generate_unique_member_id(&hydrated.snapshot)?)
        }
    } else {
        None
    };

    let mut approved = commit_pobox_add_device(
        store,
        hot,
        owner,
        client,
        sk_owner,
        &mut state,
        hydrated,
        drop.knock.pk_device,
        drop.knock.device_key_alg,
        drop.knock.ek_device.clone(),
        drop.knock.device_pop,
        final_handle.clone(),
        member_id,
        consumed_restore.then_some(final_handle.as_str()),
        drop.knock.device_name.clone(),
        effective_is_host,
        no_auto_renew,
    )
    .await?;
    if consumed_restore {
        store.mutate_pen_atomic(&drop.group_id, |updated_rec| {
            updated_rec.pending_restored_member_ids.remove(&final_handle);
            Ok(())
        })?;
    }
    approved.sas = Some(drop.sas.clone());

    if close_door_after {
        match client
            .pobox_close_door(sk_owner, &drop.group_id, &drop.door_id)
            .await
        {
            Ok(_) => {
                delete_door_secret(store, hot, &drop.door_id)?;
                approved.door_closed = true;
            }
            Err(err) if err.http_status() == Some(404) => {
                delete_door_secret(store, hot, &drop.door_id)?;
                approved.door_closed = true;
            }
            Err(err) => {
                tracing::warn!(
                    group_id = %drop.group_id.to_hex(),
                    door_id = %hex::encode(drop.door_id),
                    %err,
                    "failed closing JoinPen PO Box door after approval; keeping local door secret so `hogman close` can retry"
                );
                approved.door_closed = false;
            }
        }
    } else {
        // Best-effort per-drop ack after Layer-0 + directory commit so the pending buffer slot is
        // freed immediately; transient errors are logged and subsequent approve passes will
        // auto-ack the already-active drop.
        if let Err(err) = ack_pobox_door_drops(
            client,
            sk_owner,
            &drop.group_id,
            &drop.door_id,
            &[drop.drop_id],
        )
        .await
        {
            tracing::warn!(
                group_id = %drop.group_id.to_hex(),
                door_id = %hex::encode(drop.door_id),
                %err,
                "failed acknowledging approved JoinPen door drop"
            );
        }
    }

    Ok(approved)
}

// ---------------------------------------------------------------------------
// Owner approve: Owner-opened AddOwnDevice door drop (single-step, #6111)
// ---------------------------------------------------------------------------

/// Crash-recovery helper for owner-opened `AddOwnDevice` doors: if `device_pubkey` is already
/// active in Layer-0 `state` (with `is_host == false`) but missing from
/// `hydrated.snapshot.members`, inherits the owner's handle (and `member_id` if present),
/// checks defense-in-depth against `retired_handles`, and publishes `PUT /directory`.
#[allow(clippy::too_many_arguments)]
pub async fn backfill_owner_own_device_directory_if_missing(
    store: &mut ClientStore,
    hot: &dyn HotKeychainStore,
    owner: &dyn OwnerKeyVaultStore,
    client: &RegistryClient,
    sk_owner: &Ed25519SecretKey,
    state: &AuthorityState,
    hydrated: &mut HydratedDirectory,
    owner_device_pubkey: &Ed25519PublicKey,
    device_pubkey: &Ed25519PublicKey,
    device_name: String,
    sas_confirmed: bool,
) -> anyhow::Result<Option<(String, u64)>> {
    if !sas_confirmed {
        bail!("verification code not confirmed; refusing own-device directory backfill");
    }
    if !state.active_devices().contains_key(device_pubkey)
        || hydrated.snapshot.members.contains_key(device_pubkey)
    {
        return Ok(None);
    }
    let pen_slug = hydrated.snapshot.pen_slug.clone();
    let owner_profile = hydrated
        .snapshot
        .members
        .get(owner_device_pubkey)
        .ok_or_else(|| {
            anyhow::anyhow!(
                "refusing own-device directory backfill: owner device is missing from directory in pen '{pen_slug}'"
            )
        })?;
    let authoritative_handle = normalize_member_handle(&owner_profile.handle)?;
    let inherited_member_id = owner_profile.member_id;
    if hydrated
        .snapshot
        .retired_handles
        .contains_key(&authoritative_handle)
    {
        bail!(
            "refusing own-device directory backfill: inherited handle '{authoritative_handle}' is marked retired in pen '{pen_slug}' directory"
        );
    }
    if hydrated.snapshot.uses_phase_b_identity() && inherited_member_id.is_none() {
        bail!(
            "refusing own-device directory backfill: owner device is missing member_id on Phase-B pen '{pen_slug}'"
        );
    }
    let norm_device_name = normalize_and_validate_device_name(&device_name)?;
    if member_has_device_name_collision(
        state,
        &hydrated.snapshot,
        &authoritative_handle,
        &norm_device_name,
    ) {
        bail!(
            "refusing own-device directory backfill: member '{authoritative_handle}' already has an active device named '{norm_device_name}' in pen '{pen_slug}'"
        );
    }
    let mut dir = hydrated.snapshot.clone();
    dir.members.insert(
        *device_pubkey,
        MemberProfile {
            handle: authoritative_handle.clone(),
            device_name: norm_device_name,
            member_id: inherited_member_id,
        },
    );
    let pub_out = publish_directory_with_state(
        store,
        hot,
        owner,
        state,
        Some(client),
        sk_owner,
        dir.clone(),
        hydrated.dir_seq,
    )
    .await?;
    hydrated.snapshot = dir;
    hydrated.dir_seq = pub_out.dir_seq;
    Ok(Some((authoritative_handle, pub_out.dir_seq)))
}

/// Approves an owner-opened `AddOwnDevice` door drop directly in a single step without forwarding
/// through `pobox/owner` (`#6111`).
///
/// Security invariants:
/// - Verifies `drop.door_kind == DoorKind::AddOwnDevice`, `drop.door.opener_pubkey == rec.device_pubkey`,
///   `sk_opener.public_key() == rec.device_pubkey`, `drop.knock.wants_host == false` (preserving
///   `v0.2.14` wire compat), `sas_confirmed == true`, and `sk_owner.public_key() == state.pk_owner()`.
/// - Inherits `authoritative_handle` and `member_id` strictly from
///   `DirectorySnapshot.members[rec.device_pubkey]` (NEVER from `drop.knock.handle`).
/// - Defense in depth: asserts `authoritative_handle` is NOT in `hydrated.snapshot.retired_handles`.
/// - Default-on desktop hosting (`v0.2.15` §3.1): commits `AddDevice(is_host: !client_only)` +
///   90-day `CertGrant` (when `!client_only`) + `PUT /directory` signed by `sk_owner`.
/// - Closes the single-use `AddOwnDevice` door using `sk_opener` (`sk_transport`) and wipes its
///   local `StoredDoorSecret`.
#[allow(clippy::too_many_arguments)]
pub async fn approve_pobox_owner_own_device_drop(
    store: &mut ClientStore,
    hot: &dyn HotKeychainStore,
    owner: &dyn OwnerKeyVaultStore,
    client: &RegistryClient,
    sk_owner: &Ed25519SecretKey,
    sk_opener: &Ed25519SecretKey,
    drop: &VerifiedPoboxDrop,
    sas_confirmed: bool,
    client_only: bool,
    no_auto_renew: bool,
) -> anyhow::Result<PoboxApprovedDevice> {
    if drop.door_kind != DoorKind::AddOwnDevice {
        bail!("expected an AddOwnDevice door drop");
    }
    if drop.knock.wants_host {
        bail!("AddOwnDevice door drop cannot request server/host role");
    }
    if !sas_confirmed {
        bail!("verification code not confirmed; refusing to approve own-device drop");
    }
    drop.door.verify()?;
    drop.knock.verify_for_door(&drop.door)?;

    let rec = store
        .get_pen(&drop.group_id)
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("pen '{}' not found in client store", drop.pen_slug))?;
    if drop.door.opener_pubkey != rec.device_pubkey || sk_opener.public_key() != rec.device_pubkey {
        bail!(
            "AddOwnDevice door opener_pubkey does not match this owner device key in pen '{}'",
            drop.pen_slug
        );
    }

    let (mut state, _) =
        sync_authority_state_from_registry(store, client, sk_owner, &drop.group_id).await?;
    if state.is_frozen() {
        bail!(
            "pen '{}' is frozen due to a security conflict; run `hogman recover --pen {}` with your 24-word recovery phrase",
            drop.pen_slug,
            drop.pen_slug
        );
    }
    if state.is_pending_delete() {
        bail!(
            "pen '{}' is pending deletion; cancel deletion before approving devices",
            drop.pen_slug
        );
    }
    if sk_owner.public_key() != state.pk_owner() {
        bail!(
            "this is an owner-only action for pen '{}'; run this command on your owner device (or recover ownership with `hogman recover --pen {}`)",
            drop.pen_slug,
            drop.pen_slug
        );
    }
    if !state.active_devices().contains_key(&rec.device_pubkey) {
        bail!(
            "this owner device is not an active device in pen '{}'",
            drop.pen_slug
        );
    }
    if state.active_devices().contains_key(&drop.knock.pk_device) {
        bail!(
            "device {} is already active in pen '{}'",
            drop.knock.pk_device.to_hex(),
            drop.pen_slug
        );
    }
    if state.revoked_pubkeys().contains(&drop.knock.pk_device) {
        bail!(
            "device {} was previously revoked in pen '{}'",
            drop.knock.pk_device.to_hex(),
            drop.pen_slug
        );
    }

    let hydrated =
        load_or_hydrate_directory(store, hot, &state, Some(client), sk_owner).await?;
    let owner_profile = hydrated
        .snapshot
        .members
        .get(&rec.device_pubkey)
        .ok_or_else(|| {
            anyhow::anyhow!(
                "owner device is missing from directory for pen '{}'",
                drop.pen_slug
            )
        })?;
    let authoritative_handle = normalize_member_handle(&owner_profile.handle)?;
    let inherited_member_id = owner_profile.member_id;
    if hydrated
        .snapshot
        .retired_handles
        .contains_key(&authoritative_handle)
    {
        bail!(
            "refusing own-device approval: inherited handle '{}' is marked retired in pen '{}' directory",
            authoritative_handle,
            drop.pen_slug
        );
    }
    if hydrated.snapshot.uses_phase_b_identity() && inherited_member_id.is_none() {
        bail!(
            "refusing own-device approval: owner device is missing member_id on Phase-B pen '{}'",
            drop.pen_slug
        );
    }
    if member_has_device_name_collision(
        &state,
        &hydrated.snapshot,
        &authoritative_handle,
        &drop.knock.device_name,
    ) {
        bail!(
            "member '{}' already has an active device named '{}' in pen '{}'",
            authoritative_handle,
            drop.knock.device_name,
            drop.pen_slug
        );
    }

    let effective_is_host = !client_only;
    let mut approved = commit_pobox_add_device(
        store,
        hot,
        owner,
        client,
        sk_owner,
        &mut state,
        hydrated,
        drop.knock.pk_device,
        drop.knock.device_key_alg,
        drop.knock.ek_device.clone(),
        drop.knock.device_pop,
        authoritative_handle,
        inherited_member_id,
        None,
        drop.knock.device_name.clone(),
        effective_is_host,
        no_auto_renew,
    )
    .await?;
    approved.sas = Some(drop.sas.clone());

    // Close the single-use AddOwnDevice door using `sk_opener` (`sk_transport`), matching
    // `door.opener_pubkey` on hogman-registry.
    match client
        .pobox_close_door(sk_opener, &drop.group_id, &drop.door_id)
        .await
    {
        Ok(_) => {
            delete_door_secret(store, hot, &drop.door_id)?;
            approved.door_closed = true;
        }
        Err(err) if err.http_status() == Some(404) => {
            delete_door_secret(store, hot, &drop.door_id)?;
            approved.door_closed = true;
        }
        Err(err) => {
            tracing::warn!(
                group_id = %drop.group_id.to_hex(),
                door_id = %hex::encode(drop.door_id),
                %err,
                "failed closing AddOwnDevice PO Box door after owner approval; keeping local door secret so `hogman close` can retry"
            );
            approved.door_closed = false;
        }
    }

    Ok(approved)
}

// ---------------------------------------------------------------------------
// Owner approve: DeviceAddRequest owner-lane envelopes
// ---------------------------------------------------------------------------

/// Verified owner-lane `DeviceAddRequest` resolved against Layer-0 + directory state.
#[derive(Debug, Clone)]
pub struct VerifiedOwnerDeviceAdd {
    pub msg_id: [u8; POBOX_ID_LEN],
    pub group_id: GroupId,
    /// Authenticated `owner_epoch` under which the `OwnerEnvelope` was opened; verified unchanged
    /// in [`process_pobox_owner_request`].
    pub owner_epoch: u64,
    pub sender_device_pubkey: Ed25519PublicKey,
    /// Strictly resolved from `DirectorySnapshot.members[sender_device_pubkey]`.
    pub authoritative_handle: String,
    pub requester_device_name: String,
    pub knock: KnockPayload,
    pub fingerprint: String,
    pub already_active: bool,
    pub missing_from_directory: bool,
    pub already_revoked: bool,
}

/// Outcome of processing one owner-lane `DeviceAddRequest`.
#[derive(Debug, Clone)]
pub enum OwnerRequestAction {
    ApprovedAndAcked(Box<PoboxApprovedDevice>),
    BackfilledDirectoryAndAcked {
        msg_id: [u8; POBOX_ID_LEN],
        device_pubkey: Ed25519PublicKey,
        handle: String,
        device_name: String,
        directory_seq: u64,
    },
    AutoAckedAlreadyPresent {
        msg_id: [u8; POBOX_ID_LEN],
        device_pubkey: Ed25519PublicKey,
    },
    AutoAckedRevoked {
        msg_id: [u8; POBOX_ID_LEN],
        device_pubkey: Ed25519PublicKey,
    },
}

/// Result batch returned by [`list_pobox_owner_requests`].
#[derive(Debug, Clone)]
pub struct OwnerRequestsBatch {
    pub requests: Vec<VerifiedOwnerDeviceAdd>,
    pub invalid_count: usize,
}

/// Lists and verifies pending owner-lane `DeviceAddRequest` envelopes from `pobox/owner`.
///
/// Resolves `authoritative_handle` strictly from `DirectorySnapshot.members[outer.sender_device_pubkey]`
/// (never from `knock.handle`) and skips/counts envelopes that fail decryption, sender activity,
/// or `wants_host == false`.
///
/// Envelopes that fail `DagError::Freshness` are intentionally left unacked so a local clock
/// skewed behind cannot delete a valid `DeviceAddRequest`; they remain queued until their
/// 7-day TTL and count against the owner-lane caps (3/sender, 20/pen).
pub async fn list_pobox_owner_requests(
    store: &mut ClientStore,
    hot: &dyn HotKeychainStore,
    owner: &dyn OwnerKeyVaultStore,
    client: &RegistryClient,
    sk_owner: &Ed25519SecretKey,
    group_id: &GroupId,
) -> anyhow::Result<OwnerRequestsBatch> {
    let owner_kp = load_owner_kem_keypair(owner, *group_id)?;
    let (state, _) = sync_authority_state_from_registry(store, client, sk_owner, group_id).await?;
    let hydrated =
        load_or_hydrate_directory(store, hot, &state, Some(client), sk_owner).await?;
    let raw_items = client.pobox_list_owner(sk_owner, group_id).await?;
    let now_unix = unix_now_secs();

    let mut requests = Vec::new();
    let mut invalid_msg_ids = Vec::new();
    let mut invalid_count = 0usize;
    for raw in raw_items {
        let Ok(env) = OwnerEnvelope::from_canonical_cbor(&raw) else {
            invalid_count += 1;
            continue;
        };
        let payload =
            match open_owner_mail(&owner_kp, group_id, state.owner_epoch(), &env, now_unix) {
                Ok(p) => p,
                Err(hogman_dag::DagError::Freshness(_)) => {
                    // Leave freshness-failed envelopes unacked so a clock skewed >120 s behind
                    // cannot permanently delete a valid DeviceAddRequest.
                    invalid_count += 1;
                    continue;
                }
                Err(_) => {
                    invalid_count += 1;
                    invalid_msg_ids.push(env.msg_id);
                    continue;
                }
            };
        let MailBody::DeviceAddRequest(ref body) = payload.body else {
            invalid_count += 1;
            invalid_msg_ids.push(env.msg_id);
            continue;
        };
        let knock = body.knock_payload.clone();
        drop(payload);
        if knock.wants_host {
            invalid_count += 1;
            invalid_msg_ids.push(env.msg_id);
            continue;
        }
        if knock.opener_pubkey != env.sender_device_pubkey {
            invalid_count += 1;
            invalid_msg_ids.push(env.msg_id);
            continue;
        }
        if state
            .revoked_pubkeys()
            .contains(&env.sender_device_pubkey)
            || !state
                .active_devices()
                .contains_key(&env.sender_device_pubkey)
        {
            invalid_count += 1;
            invalid_msg_ids.push(env.msg_id);
            continue;
        }
        let Some(requester_profile) = hydrated.snapshot.members.get(&env.sender_device_pubkey)
        else {
            invalid_count += 1;
            invalid_msg_ids.push(env.msg_id);
            continue;
        };
        let Ok(authoritative_handle) = normalize_member_handle(&requester_profile.handle) else {
            invalid_count += 1;
            invalid_msg_ids.push(env.msg_id);
            continue;
        };

        let pk_device = knock.pk_device;
        let already_active = state.active_devices().contains_key(&pk_device);
        let missing_from_directory =
            already_active && !hydrated.snapshot.members.contains_key(&pk_device);
        let already_revoked = state.revoked_pubkeys().contains(&pk_device);
        let fingerprint = format_device_fingerprint(&pk_device);

        requests.push(VerifiedOwnerDeviceAdd {
            msg_id: env.msg_id,
            group_id: *group_id,
            owner_epoch: state.owner_epoch(),
            sender_device_pubkey: env.sender_device_pubkey,
            authoritative_handle,
            requester_device_name: requester_profile.device_name.clone(),
            knock,
            fingerprint,
            already_active,
            missing_from_directory,
            already_revoked,
        });
    }

    for chunk in invalid_msg_ids.chunks(POBOX_MAX_ACK_BATCH) {
        if let Err(err) = client.pobox_ack_owner(sk_owner, group_id, chunk).await {
            tracing::warn!(
                group_id = %group_id.to_hex(),
                batch_len = chunk.len(),
                %err,
                "failed acknowledging invalid owner-lane PO Box envelopes"
            );
        }
    }

    Ok(OwnerRequestsBatch {
        requests,
        invalid_count,
    })
}

/// Processes a single verified owner-lane `DeviceAddRequest`:
/// - Auto-acks if `pk_device` is already revoked or already active+present in directory.
/// - Crash-recovery backfills `(authoritative_handle, device_name)` + `PUT /directory` BEFORE
///   acking if `pk_device` is active in Layer-0 but missing from directory.
/// - Otherwise commits `AddDevice(is_host)` + optional 90-day `CertGrant` + `PUT /directory`
///   BEFORE acking, respecting `client_only` and `dir.members_can_host` (`v0.2.15` §3.1).
#[allow(clippy::too_many_arguments)]
pub async fn process_pobox_owner_request(
    store: &mut ClientStore,
    hot: &dyn HotKeychainStore,
    owner: &dyn OwnerKeyVaultStore,
    client: &RegistryClient,
    sk_owner: &Ed25519SecretKey,
    req: &VerifiedOwnerDeviceAdd,
    client_only: bool,
    no_auto_renew: bool,
) -> anyhow::Result<OwnerRequestAction> {
    if req.knock.wants_host {
        bail!("DeviceAddRequest cannot request host/server role");
    }

    let (mut state, _) =
        sync_authority_state_from_registry(store, client, sk_owner, &req.group_id).await?;
    let pen_label = store
        .get_pen(&req.group_id)
        .map(|r| r.pen_slug.clone())
        .unwrap_or_else(|| req.group_id.to_hex());
    if state.is_frozen() {
        bail!(
            "pen '{pen_label}' is frozen due to a security conflict; run `hogman recover --pen {pen_label}` with your 24-word recovery phrase"
        );
    }
    if sk_owner.public_key() != state.pk_owner() {
        bail!(
            "this is an owner-only action for pen '{pen_label}'; run this command on your owner device (or recover ownership with `hogman recover --pen {pen_label}`)"
        );
    }
    if state.owner_epoch() != req.owner_epoch {
        bail!(
            "pen '{pen_label}' owner_epoch changed ({} -> {}); re-list pending requests before approving",
            req.owner_epoch,
            state.owner_epoch()
        );
    }
    if req.knock.opener_pubkey != req.sender_device_pubkey {
        bail!(
            "DeviceAddRequest opener_pubkey does not match requesting device {}",
            req.sender_device_pubkey.to_hex()
        );
    }
    if state.revoked_pubkeys().contains(&req.sender_device_pubkey) {
        bail!(
            "requesting device {} has been revoked in pen '{pen_label}'",
            req.sender_device_pubkey.to_hex()
        );
    }
    if !state
        .active_devices()
        .contains_key(&req.sender_device_pubkey)
    {
        bail!(
            "requesting device {} is no longer an active device in pen '{pen_label}'",
            req.sender_device_pubkey.to_hex()
        );
    }

    let hydrated =
        load_or_hydrate_directory(store, hot, &state, Some(client), sk_owner).await?;
    let requester_profile = hydrated
        .snapshot
        .members
        .get(&req.sender_device_pubkey)
        .ok_or_else(|| anyhow::anyhow!("requesting device is missing from directory"))?;
    let authoritative_handle = normalize_member_handle(&requester_profile.handle)?;
    let inherited_member_id = requester_profile.member_id;

    let pk_device = req.knock.pk_device;
    if state.revoked_pubkeys().contains(&pk_device) {
        client
            .pobox_ack_owner(sk_owner, &req.group_id, &[req.msg_id])
            .await?;
        return Ok(OwnerRequestAction::AutoAckedRevoked {
            msg_id: req.msg_id,
            device_pubkey: pk_device,
        });
    }

    if state.active_devices().contains_key(&pk_device) {
        if hydrated.snapshot.members.contains_key(&pk_device) {
            client
                .pobox_ack_owner(sk_owner, &req.group_id, &[req.msg_id])
                .await?;
            return Ok(OwnerRequestAction::AutoAckedAlreadyPresent {
                msg_id: req.msg_id,
                device_pubkey: pk_device,
            });
        }
        if hydrated.snapshot.uses_phase_b_identity()
            && (inherited_member_id.is_none()
                || hydrated
                    .snapshot
                    .retired_handles
                    .contains_key(&authoritative_handle))
        {
            bail!(
                "refusing device-add backfill: directory identity state for '@{authoritative_handle}' is inconsistent in pen '{pen_label}'"
            );
        }
        // Crash-recovery backfill: PUT /directory strictly BEFORE pobox_ack_owner.
        let mut dir = hydrated.snapshot;
        dir.members.insert(
            pk_device,
            MemberProfile {
                handle: authoritative_handle.clone(),
                device_name: req.knock.device_name.clone(),
                member_id: inherited_member_id,
            },
        );
        let pub_out = publish_directory_with_state(
            store,
            hot,
            owner,
            &state,
            Some(client),
            sk_owner,
            dir,
            hydrated.dir_seq,
        )
        .await?;
        client
            .pobox_ack_owner(sk_owner, &req.group_id, &[req.msg_id])
            .await?;
        return Ok(OwnerRequestAction::BackfilledDirectoryAndAcked {
            msg_id: req.msg_id,
            device_pubkey: pk_device,
            handle: authoritative_handle,
            device_name: req.knock.device_name.clone(),
            directory_seq: pub_out.dir_seq,
        });
    }

    if hydrated.snapshot.uses_phase_b_identity()
        && (inherited_member_id.is_none()
            || hydrated
                .snapshot
                .retired_handles
                .contains_key(&authoritative_handle))
    {
        bail!(
            "refusing device-add approval: directory identity state for '@{authoritative_handle}' is inconsistent in pen '{pen_label}'"
        );
    }

    if member_has_device_name_collision(
        &state,
        &hydrated.snapshot,
        &authoritative_handle,
        &req.knock.device_name,
    ) {
        bail!(
            "member '{}' already has an active device named '{}'",
            authoritative_handle,
            req.knock.device_name
        );
    }

    // Default-on desktop hosting (`v0.2.15` §3.1): wire `req.knock.wants_host` stays `false`
    // for `v0.2.14` wire compat; owner locally decides `is_host` using `dir.members_can_host`
    // (or always allowed for owner's own handle) unless `--client-only`.
    let owner_handle = store
        .get_pen(&req.group_id)
        .and_then(|rec| hydrated.snapshot.members.get(&rec.device_pubkey))
        .and_then(|m| normalize_member_handle(&m.handle).ok());
    let is_owner_handle = owner_handle.as_deref() == Some(authoritative_handle.as_str());
    let effective_is_host =
        !client_only && (hydrated.snapshot.members_can_host || is_owner_handle);
    let approved = commit_pobox_add_device(
        store,
        hot,
        owner,
        client,
        sk_owner,
        &mut state,
        hydrated,
        pk_device,
        req.knock.device_key_alg,
        req.knock.ek_device.clone(),
        req.knock.device_pop,
        authoritative_handle,
        inherited_member_id,
        None,
        req.knock.device_name.clone(),
        effective_is_host,
        no_auto_renew,
    )
    .await?;

    // Ack strictly AFTER `AddDevice` and `PUT /directory` succeed.
    client
        .pobox_ack_owner(sk_owner, &req.group_id, &[req.msg_id])
        .await?;
    Ok(OwnerRequestAction::ApprovedAndAcked(Box::new(approved)))
}

/// Lists and approves pending owner-lane `DeviceAddRequest` envelopes for `group_id`.
///
/// When `approve_new` is `false`, only auto-ack and crash-recovery backfill items are processed
/// and unapproved new requests are left pending on the registry.
pub async fn approve_pobox_owner_requests(
    store: &mut ClientStore,
    hot: &dyn HotKeychainStore,
    owner: &dyn OwnerKeyVaultStore,
    client: &RegistryClient,
    sk_owner: &Ed25519SecretKey,
    group_id: &GroupId,
    approve_new: bool,
) -> anyhow::Result<(Vec<OwnerRequestAction>, usize)> {
    let batch = list_pobox_owner_requests(store, hot, owner, client, sk_owner, group_id).await?;
    let mut actions = Vec::new();
    for req in &batch.requests {
        let is_recovery_or_dup = req.already_active || req.already_revoked;
        if !approve_new && !is_recovery_or_dup {
            continue;
        }
        let action = process_pobox_owner_request(
            store, hot, owner, client, sk_owner, req, false, false,
        )
        .await?;
        actions.push(action);
    }
    Ok((actions, batch.invalid_count))
}
