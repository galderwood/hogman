//! Reusable 6-digit verify-code verification, owner-side handle collision resolution
//! (`#4391`, `#4395`), and Step-3 Owner approval (`#4367`, `#4375`, `#4385`).

use std::collections::BTreeSet;

use anyhow::bail;
use serde::Serialize;
use tracing::warn;

use hogman_dag::{
    AddDeviceOp, CanonicalCbor, Ed25519PublicKey, GroupId, InviteId, LogOp, MemberProfile,
    PROTOCOL_VERSION, SigAlg, UnsignedLogEntry, derive_invite_verify_code, format_verify_code,
    normalize_member_handle, wrap_gmk,
};

use crate::registry_client::RegistryClient;
use crate::state::{ClientStore, KeychainStore, PendingInviteRecord};

use super::directory::{load_or_hydrate_directory, publish_directory_with_state};
use super::invite::collect_active_member_handles;
use super::membership::format_device_fingerprint;
use super::sync::sync_authority_state_from_registry;
use super::{
    load_owner_secret_key, load_verified_pen_gmk, parse_and_validate_relays, parse_invite_id_hex,
    resolve_pen, unix_now_secs,
};

/// Verified Step-2 invite submission ready for operator confirmation and Step-3 signing.
#[derive(Debug, Clone)]
pub struct PreparedApproveInvite {
    pub group_id: GroupId,
    pub pen_slug: String,
    pub invite_id: InviteId,
    pub invite_id_hex: String,
    pub submitter_device_pubkey: Ed25519PublicKey,
    pub submitter_fingerprint: String,
    /// Handle submitted inside the joiner's encrypted `InviteSubmissionMeta` (bound into `verify_code`).
    pub submitted_handle: String,
    /// Authoritative handle to be recorded in `DirectorySnapshot` on approval:
    /// - For `--for <pinned>`: ALWAYS `pinned` (ignoring whatever handle the joiner sent, `#4395`).
    /// - For new-member invites: owner's `--handle <override>` if supplied, else `submitted_handle`.
    pub handle: String,
    pub device_name: String,
    pub requested_server: bool,
    pub approved_is_host: bool,
    pub pinned_handle: Option<String>,
    pub is_additional_device: bool,
    pub verify_code: u32,
    pub verify_code_formatted: String,
    /// True iff this is a new-member invite whose `handle` collides with an active member handle.
    pub handle_collision: bool,
    /// Active normalized member handles in the pen's live decrypted `DirectorySnapshot`.
    pub active_handles: BTreeSet<String>,
}

impl PreparedApproveInvite {
    /// Applies an owner-chosen alternate `--handle <override>` to resolve a new-member handle
    /// collision cleanly without burning the pending invite (`#4395`).
    pub fn apply_handle_override(&mut self, raw_override: &str) -> anyhow::Result<()> {
        let norm = normalize_member_handle(raw_override)?;
        if let Some(ref pinned) = self.pinned_handle {
            if norm != *pinned {
                bail!(
                    "cannot override pinned --for handle '{pinned}' with '--handle {norm}'"
                );
            }
            self.handle = pinned.clone();
            self.handle_collision = false;
            return Ok(());
        }
        if self.active_handles.contains(&norm) {
            bail!(
                "handle '{norm}' is already taken in pen '{}'; choose a different --handle (submission remains pending)",
                self.pen_slug
            );
        }
        self.handle = norm;
        self.handle_collision = false;
        Ok(())
    }

    /// Formats the human-readable membership label for confirmation prompts (`#4395`).
    pub fn membership_label(&self) -> String {
        if let Some(ref pinned) = self.pinned_handle {
            format!("ADDITIONAL device for '{pinned}'")
        } else {
            "NEW MEMBER".to_owned()
        }
    }
}

/// Result of Step-3 Owner invite approval (`AddDevice` + mandatory directory profile publish).
#[derive(Debug, Clone, Serialize)]
pub struct ApproveInviteOutcome {
    pub group_id: GroupId,
    pub pen_slug: String,
    pub invite_id: String,
    pub approved_device_pubkey: Ed25519PublicKey,
    pub handle: String,
    pub device_name: String,
    pub requested_server: bool,
    pub is_host: bool,
    pub is_additional_device: bool,
    pub verify_code: String,
    pub entry_seq: u64,
    pub gmk_epoch: u64,
    pub wrapped_gmk_bytes: usize,
    pub directory_seq: u64,
    pub directory_published: bool,
}

fn resolve_owner_assigned_handle(
    pen_slug: &str,
    pending: &PendingInviteRecord,
    submitted_handle: &str,
    override_handle: Option<&str>,
    active_handles: &BTreeSet<String>,
) -> anyhow::Result<(String, bool)> {
    if let Some(ref pinned) = pending.pinned_handle {
        // #4395: for `--for <handle>`, ALWAYS use `pinned` and ignore whatever handle the joiner sent!
        if let Some(raw_override) = override_handle {
            let norm = normalize_member_handle(raw_override)?;
            if norm != *pinned {
                bail!("cannot override pinned --for handle '{pinned}' with '--handle {norm}'");
            }
        }
        if !active_handles.contains(pinned) {
            bail!(
                "pinned --for handle '{pinned}' is no longer an active member in pen '{pen_slug}'"
            );
        }
        return Ok((pinned.clone(), false));
    }

    if let Some(raw_override) = override_handle {
        let norm = normalize_member_handle(raw_override)?;
        if active_handles.contains(&norm) {
            bail!(
                "handle '{norm}' is already taken in pen '{pen_slug}'; choose a different --handle (submission remains pending)"
            );
        }
        return Ok((norm, false));
    }

    let collision = active_handles.contains(submitted_handle);
    Ok((submitted_handle.to_owned(), collision))
}

/// Verifies a single pending invite submission by `invite_id_hex`, decrypting its
/// [`hogman_dag::InviteSubmissionMeta`], applying `--for` pinning or optional `override_handle`,
/// and computing its 6-digit verify code.
///
/// When `allow_unresolved_collision == false`, fails closed if a new-member handle collides
/// with an existing active member (leaving the submission pending so the invite key isn't wasted).
/// Effective `approved_is_host = verified_meta.requested_server && !downgrade_to_personal`
/// (a caller may ONLY downgrade `SERVER` -> `PERSONAL DEVICE`, NEVER upgrade).
#[allow(clippy::too_many_arguments)]
pub async fn prepare_approve_invite_with_options(
    store: &mut ClientStore,
    keychain: &dyn KeychainStore,
    pen_slug: &str,
    invite_id_hex: &str,
    override_handle: Option<&str>,
    downgrade_to_personal: bool,
    allow_unresolved_collision: bool,
    allow_insecure_http: bool,
) -> anyhow::Result<PreparedApproveInvite> {
    let rec = resolve_pen(store, pen_slug)?.clone();
    let inv_id = parse_invite_id_hex(invite_id_hex)?;
    let sk_owner = load_owner_secret_key(keychain, rec.group_id)?;
    let pending = store
        .load_pending_invite(&rec.group_id, &inv_id)?
        .ok_or_else(|| {
            anyhow::anyhow!("pending invite record not found locally for invite_id {invite_id_hex}")
        })?;
    if unix_now_secs() >= pending.expires_at_unix {
        bail!("pending invite {invite_id_hex} has expired");
    }

    let client = RegistryClient::new(rec.registry_url.clone(), allow_insecure_http)?;
    let submission = client
        .get_invite_submission(&sk_owner, &rec.group_id, &inv_id)
        .await?;
    submission.verify(
        &pending.bind_key,
        &rec.group_id,
        &rec.genesis_hash,
        &rec.genesis_pk_owner,
        &inv_id,
    )?;
    let meta = submission.decrypt_meta(&pending.invite_meta_key)?;

    let (state, _meta) =
        sync_authority_state_from_registry(store, &client, &sk_owner, &rec.group_id).await?;
    if state.active_devices().contains_key(&submission.device_pubkey) {
        bail!(
            "device {} is already an active device in pen '{}'",
            submission.device_pubkey.to_hex(),
            rec.pen_slug
        );
    }
    if state.revoked_pubkeys().contains(&submission.device_pubkey) {
        bail!(
            "device {} was previously revoked in pen '{}'",
            submission.device_pubkey.to_hex(),
            rec.pen_slug
        );
    }

    let hydrated =
        load_or_hydrate_directory(store, keychain, &state, Some(&client), &sk_owner).await?;
    let active_handles = collect_active_member_handles(&hydrated.snapshot, Some(&state));
    let (assigned_handle, handle_collision) = resolve_owner_assigned_handle(
        &rec.pen_slug,
        &pending,
        &meta.handle,
        override_handle,
        &active_handles,
    )?;
    if handle_collision && !allow_unresolved_collision {
        bail!(
            "handle '{}' is already taken in pen '{}'; re-run with --handle <new-handle> (or supply override_handle) to assign an alternate handle (submission remains pending)",
            meta.handle,
            rec.pen_slug
        );
    }

    // SAS code ALWAYS commits to the joiner's submitted meta.handle so it matches their screen.
    let verify_code = derive_invite_verify_code(
        &pending.bind_key,
        &submission.device_pubkey,
        &meta.handle,
        meta.requested_server,
    );
    let approved_is_host = meta.requested_server && !downgrade_to_personal;

    Ok(PreparedApproveInvite {
        group_id: rec.group_id,
        pen_slug: rec.pen_slug,
        invite_id: inv_id,
        invite_id_hex: inv_id.to_hex(),
        submitter_device_pubkey: submission.device_pubkey,
        submitter_fingerprint: format_device_fingerprint(&submission.device_pubkey),
        submitted_handle: meta.handle,
        handle: assigned_handle,
        device_name: meta.device_name,
        requested_server: meta.requested_server,
        approved_is_host,
        is_additional_device: pending.pinned_handle.is_some(),
        pinned_handle: pending.pinned_handle.clone(),
        verify_code,
        verify_code_formatted: format_verify_code(verify_code),
        handle_collision,
        active_handles,
    })
}

/// Fail-closed wrapper around [`prepare_approve_invite_with_options`] (rejects unresolved
/// handle collisions cleanly without wiping the pending invite).
pub async fn prepare_approve_invite(
    store: &mut ClientStore,
    keychain: &dyn KeychainStore,
    pen_slug: &str,
    invite_id_hex: &str,
    override_handle: Option<&str>,
    downgrade_to_personal: bool,
    allow_insecure_http: bool,
) -> anyhow::Result<PreparedApproveInvite> {
    prepare_approve_invite_with_options(
        store,
        keychain,
        pen_slug,
        invite_id_hex,
        override_handle,
        downgrade_to_personal,
        false,
        allow_insecure_http,
    )
    .await
}

/// Scans all local `0600` pending invites for `pen_slug`, fetches submitted Step-2 payloads
/// from `hogman-registry`, cryptographically verifies `bind_mac` + PoP, decrypts
/// `InviteSubmissionMeta`, applies `--for` pinning (ignoring joiner handle per `#4395`),
/// and computes each candidate's 6-digit verify code.
pub async fn list_verified_pending_approvals(
    store: &mut ClientStore,
    keychain: &dyn KeychainStore,
    pen_slug: &str,
    allow_insecure_http: bool,
) -> anyhow::Result<Vec<PreparedApproveInvite>> {
    let rec = resolve_pen(store, pen_slug)?.clone();
    let sk_owner = load_owner_secret_key(keychain, rec.group_id)?;
    let pending_list = store.list_pending_invites(&rec.group_id)?;
    if pending_list.is_empty() {
        return Ok(Vec::new());
    }

    let client = RegistryClient::new(rec.registry_url.clone(), allow_insecure_http)?;
    let (state, _meta) =
        sync_authority_state_from_registry(store, &client, &sk_owner, &rec.group_id).await?;
    let hydrated =
        load_or_hydrate_directory(store, keychain, &state, Some(&client), &sk_owner).await?;
    let active_handles = collect_active_member_handles(&hydrated.snapshot, Some(&state));

    let now_unix = unix_now_secs();
    let mut candidates = Vec::new();
    for (inv_id, pending) in pending_list {
        if now_unix >= pending.expires_at_unix {
            continue;
        }
        let submission = match client
            .get_invite_submission_opt(&sk_owner, &rec.group_id, &inv_id)
            .await
        {
            Ok(Some(sub)) => sub,
            Ok(None) => continue,
            Err(err) if err.http_status() == Some(404) => continue,
            Err(err) => return Err(err.into()),
        };

        if let Err(err) = submission.verify(
            &pending.bind_key,
            &rec.group_id,
            &rec.genesis_hash,
            &rec.genesis_pk_owner,
            &inv_id,
        ) {
            warn!(
                invite_id = %inv_id.to_hex(),
                %err,
                "skipping pending invite submission that failed cryptographic verification"
            );
            continue;
        }
        let meta = match submission.decrypt_meta(&pending.invite_meta_key) {
            Ok(m) => m,
            Err(err) => {
                warn!(
                    invite_id = %inv_id.to_hex(),
                    %err,
                    "skipping pending invite submission whose metadata failed AEAD decryption"
                );
                continue;
            }
        };
        if state.active_devices().contains_key(&submission.device_pubkey)
            || state.revoked_pubkeys().contains(&submission.device_pubkey)
        {
            continue;
        }

        let (assigned_handle, handle_collision) = match resolve_owner_assigned_handle(
            &rec.pen_slug,
            &pending,
            &meta.handle,
            None,
            &active_handles,
        ) {
            Ok(pair) => pair,
            Err(err) => {
                warn!(
                    invite_id = %inv_id.to_hex(),
                    %err,
                    "skipping pending invite submission with ineligible pinned handle"
                );
                continue;
            }
        };

        let verify_code = derive_invite_verify_code(
            &pending.bind_key,
            &submission.device_pubkey,
            &meta.handle,
            meta.requested_server,
        );

        candidates.push(PreparedApproveInvite {
            group_id: rec.group_id,
            pen_slug: rec.pen_slug.clone(),
            invite_id: inv_id,
            invite_id_hex: inv_id.to_hex(),
            submitter_device_pubkey: submission.device_pubkey,
            submitter_fingerprint: format_device_fingerprint(&submission.device_pubkey),
            submitted_handle: meta.handle,
            handle: assigned_handle,
            device_name: meta.device_name,
            requested_server: meta.requested_server,
            approved_is_host: meta.requested_server,
            is_additional_device: pending.pinned_handle.is_some(),
            pinned_handle: pending.pinned_handle.clone(),
            verify_code,
            verify_code_formatted: format_verify_code(verify_code),
            handle_collision,
            active_handles: active_handles.clone(),
        });
    }

    Ok(candidates)
}

/// Owner Step 3 (commit/sign phase): re-verifies the pending Step-2 `InviteSubmission` against
/// the local `0600` [`PendingInviteRecord`], enforces device-key & metadata pinning and live
/// handle uniqueness (`#4391`, `#4395`), appends `AddDevice { is_host }`, wipes the local
/// `PendingInviteRecord`, and publishes the updated GMK-encrypted `DirectorySnapshot`.
pub async fn commit_approve_invite(
    store: &mut ClientStore,
    keychain: &dyn KeychainStore,
    prepared: &PreparedApproveInvite,
    allow_insecure_http: bool,
) -> anyhow::Result<ApproveInviteOutcome> {
    if prepared.handle_collision {
        bail!(
            "handle '{}' is already taken in pen '{}'; re-run with --handle <new-handle> (submission remains pending)",
            prepared.handle,
            prepared.pen_slug
        );
    }

    let rec = resolve_pen(store, &prepared.pen_slug)?.clone();
    let inv_id = prepared.invite_id;
    let sk_owner = load_owner_secret_key(keychain, rec.group_id)?;
    let pending = store
        .load_pending_invite(&rec.group_id, &inv_id)?
        .ok_or_else(|| {
            anyhow::anyhow!(
                "pending invite record not found locally for invite_id {}",
                prepared.invite_id_hex
            )
        })?;
    if unix_now_secs() >= pending.expires_at_unix {
        bail!("pending invite {} has expired", prepared.invite_id_hex);
    }

    let client = RegistryClient::new(rec.registry_url.clone(), allow_insecure_http)?;
    let submission = client
        .get_invite_submission(&sk_owner, &rec.group_id, &inv_id)
        .await?;
    submission.verify(
        &pending.bind_key,
        &rec.group_id,
        &rec.genesis_hash,
        &rec.genesis_pk_owner,
        &inv_id,
    )?;
    if submission.device_pubkey != prepared.submitter_device_pubkey {
        bail!(
            "pending invite submission device_pubkey changed during confirmation (expected {}, got {})",
            prepared.submitter_device_pubkey.to_hex(),
            submission.device_pubkey.to_hex()
        );
    }

    let meta = submission.decrypt_meta(&pending.invite_meta_key)?;
    if meta.handle != prepared.submitted_handle
        || meta.device_name != prepared.device_name
        || meta.requested_server != prepared.requested_server
    {
        bail!("pending invite submission metadata changed during confirmation");
    }

    // Defense in depth: NEVER upgrade a PERSONAL DEVICE request into SERVER.
    let approved_is_host = meta.requested_server && prepared.approved_is_host;

    let (mut state, entries_meta) =
        sync_authority_state_from_registry(store, &client, &sk_owner, &rec.group_id).await?;
    if state.active_devices().contains_key(&submission.device_pubkey) {
        bail!(
            "device {} is already an active device in pen '{}'",
            submission.device_pubkey.to_hex(),
            rec.pen_slug
        );
    }
    if state.revoked_pubkeys().contains(&submission.device_pubkey) {
        bail!(
            "device {} was previously revoked in pen '{}'",
            submission.device_pubkey.to_hex(),
            rec.pen_slug
        );
    }

    let hydrated =
        load_or_hydrate_directory(store, keychain, &state, Some(&client), &sk_owner).await?;
    let active_handles = collect_active_member_handles(&hydrated.snapshot, Some(&state));
    let (final_handle, live_collision) = resolve_owner_assigned_handle(
        &rec.pen_slug,
        &pending,
        &meta.handle,
        (prepared.handle != meta.handle).then_some(prepared.handle.as_str()),
        &active_handles,
    )?;
    if live_collision {
        bail!(
            "handle '{}' is already taken in pen '{}'; re-run with --handle <new-handle> (submission remains pending)",
            final_handle,
            rec.pen_slug
        );
    }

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
            is_host: approved_is_host,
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
    store.delete_pending_invite(&rec.group_id, &inv_id)?;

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
        .or_else(|_| {
            parse_and_validate_relays(&entries_meta.allowed_relay_urls, allow_insecure_http)
        })?;
    if !relays.is_empty() {
        updated_rec.allowed_relay_urls = relays;
    }
    store.upsert_pen(updated_rec)?;
    store.save_pen_authority_log(&state)?;

    let mut dir = hydrated.snapshot;
    dir.members.insert(
        approved_pk,
        MemberProfile {
            handle: final_handle.clone(),
            device_name: meta.device_name.clone(),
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

    Ok(ApproveInviteOutcome {
        group_id: rec.group_id,
        pen_slug: rec.pen_slug,
        invite_id: inv_id.to_hex(),
        approved_device_pubkey: approved_pk,
        handle: final_handle,
        device_name: meta.device_name,
        requested_server: meta.requested_server,
        is_host: approved_is_host,
        is_additional_device: pending.pinned_handle.is_some(),
        verify_code: prepared.verify_code_formatted.clone(),
        entry_seq: commit.seq,
        gmk_epoch: commit.gmk_epoch,
        wrapped_gmk_bytes,
        directory_seq: pub_out.dir_seq,
        directory_published: pub_out.registry_synced,
    })
}

/// Convenience one-shot approval by `invite_id_hex` (prepares + commits).
pub async fn approve_invite(
    store: &mut ClientStore,
    keychain: &dyn KeychainStore,
    pen_slug: &str,
    invite_id_hex: &str,
    override_handle: Option<&str>,
    downgrade_to_personal: bool,
    allow_insecure_http: bool,
) -> anyhow::Result<ApproveInviteOutcome> {
    let prepared = prepare_approve_invite(
        store,
        keychain,
        pen_slug,
        invite_id_hex,
        override_handle,
        downgrade_to_personal,
        allow_insecure_http,
    )
    .await?;
    commit_approve_invite(store, keychain, &prepared, allow_insecure_http).await
}
