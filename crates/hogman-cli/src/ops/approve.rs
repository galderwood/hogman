//! Reusable 6-digit verify-code verification, owner-side handle collision resolution
//! (`#4391`, `#4395`), and Step-3 Owner approval (`#4367`, `#4375`, `#4385`).

use std::collections::{BTreeMap, BTreeSet};

use anyhow::bail;
use serde::Serialize;
use tracing::warn;

use hogman_dag::{
    AuthorityState, DirectorySnapshot, Ed25519PublicKey, GrantId, GroupId, InviteId, SubPenId,
    derive_invite_verify_code, format_verify_code, normalize_member_handle,
};

use crate::registry_client::RegistryClient;
use crate::state::{ClientStore, KeychainStore, PendingInviteRecord};

use super::directory::load_or_hydrate_directory;
use super::invite::collect_active_member_handles;
use super::membership::format_device_fingerprint;
use super::resolve::active_devices_for_handle;
use super::sync::sync_authority_state_from_registry;
use super::{load_owner_secret_key, parse_invite_id_hex, resolve_pen, unix_now_secs};

/// Automatic Root-Pen ACME `CertGrant` validity issued on `--server` approval (`#4393`, `#4402`).
pub const AUTO_SERVER_CERT_GRANT_TTL_DAYS: i64 = 90;

/// Verified Step-2 invite submission ready for operator confirmation and Step-3 signing.
#[derive(Debug, Clone)]
pub struct PreparedApproveInvite {
    pub group_id: GroupId,
    pub pen_slug: String,
    pub pen_apex: String,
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
    /// Sub-Pens where existing devices of `handle` are currently members (populated only for
    /// `--for <handle>` additional devices; NEVER inherited implicitly per `#4433` #2).
    pub existing_handle_subpens: Vec<(SubPenId, String)>,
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

/// Options controlling Step-3 Owner invite approval commit behavior (`#4416`, `#4433`).
#[derive(Debug, Clone, Default)]
pub struct ApproveCommitOptions {
    /// Explicit Sub-Pen IDs confirmed by the owner to add an additional device (`--for`) into.
    /// NEVER inherited implicitly (`#4433` #2).
    pub add_to_subpens: Vec<SubPenId>,
    /// Disable local `0600` automatic 90-day CertGrant renewal for `--server` approvals.
    /// MUST be `true` when invoked via the Local Admin UI (`#4416`).
    pub no_auto_renew: bool,
}

/// Result of Step-3 Owner invite approval (`AddDevice` + optional auto 90-day `IssueCertGrant`
/// + optional explicit `SubPenAddMember`s + mandatory directory profile publish).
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_cert_grant_id: Option<GrantId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_cert_grant_seq: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_cert_expires_at_unix: Option<i64>,
    pub auto_renew_enabled: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub added_to_subpens: Vec<SubPenId>,
}

pub(super) fn enforce_handle_role_consistency(
    pen_slug: &str,
    state: &AuthorityState,
    dir: &DirectorySnapshot,
    pending: &PendingInviteRecord,
    requested_server: bool,
    effective_handle: &str,
    approved_is_host: bool,
) -> anyhow::Result<()> {
    if pending.pinned_handle.is_some() && requested_server {
        bail!(
            "cannot approve a --server join request on a --for pinned invite in pen '{pen_slug}' (one role per handle; servers must use a separate invite)"
        );
    }
    let existing = active_devices_for_handle(state, dir, effective_handle);
    if !existing.is_empty() && existing.iter().any(|(_, dev_host)| *dev_host != approved_is_host) {
        let existing_role = if existing.iter().any(|(_, dev_host)| *dev_host) {
            "SERVER"
        } else {
            "PERSONAL DEVICE"
        };
        let incoming_role = if approved_is_host {
            "SERVER"
        } else {
            "PERSONAL DEVICE"
        };
        bail!(
            "handle '{effective_handle}' in pen '{pen_slug}' already has active {existing_role} device(s) and cannot also add a {incoming_role} (one role per handle)"
        );
    }
    Ok(())
}

fn collect_handle_subpens(
    state: &AuthorityState,
    dir: &DirectorySnapshot,
    norm_handle: &str,
) -> Vec<(SubPenId, String)> {
    let dev_pks: BTreeSet<Ed25519PublicKey> = active_devices_for_handle(state, dir, norm_handle)
        .into_iter()
        .map(|(pk, _)| pk)
        .collect();
    if dev_pks.is_empty() {
        return Vec::new();
    }
    let mut found: BTreeMap<SubPenId, String> = BTreeMap::new();
    for (sp_id, members) in state.subpen_members() {
        if !state.subpen_commits().contains_key(sp_id) {
            continue;
        }
        if members.iter().any(|pk| dev_pks.contains(pk)) {
            let slug = dir
                .subpens
                .get(sp_id)
                .map(|p| p.slug.clone())
                .unwrap_or_else(|| sp_id.to_hex()[..12].to_owned());
            found.insert(*sp_id, slug);
        }
    }
    let mut out: Vec<(SubPenId, String)> = found.into_iter().collect();
    out.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
    out
}

pub(super) fn resolve_owner_assigned_handle(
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

    let approved_is_host = meta.requested_server && !downgrade_to_personal;
    if !handle_collision {
        enforce_handle_role_consistency(
            &rec.pen_slug,
            &state,
            &hydrated.snapshot,
            &pending,
            meta.requested_server,
            &assigned_handle,
            approved_is_host,
        )?;
    } else if pending.pinned_handle.is_some() && meta.requested_server {
        bail!(
            "cannot approve a --server join request on a --for pinned invite in pen '{}' (one role per handle)",
            rec.pen_slug
        );
    }
    let existing_handle_subpens = if pending.pinned_handle.is_some() {
        collect_handle_subpens(&state, &hydrated.snapshot, &assigned_handle)
    } else {
        Vec::new()
    };

    // SAS code ALWAYS commits to the joiner's submitted meta.handle so it matches their screen.
    let verify_code = derive_invite_verify_code(
        &pending.bind_key,
        &submission.device_pubkey,
        &meta.handle,
        meta.requested_server,
    );

    Ok(PreparedApproveInvite {
        group_id: rec.group_id,
        pen_slug: rec.pen_slug,
        pen_apex: rec.pen_apex,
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
        existing_handle_subpens,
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

        if let Err(err) = enforce_handle_role_consistency(
            &rec.pen_slug,
            &state,
            &hydrated.snapshot,
            &pending,
            meta.requested_server,
            &assigned_handle,
            meta.requested_server,
        ) && (!handle_collision || (pending.pinned_handle.is_some() && meta.requested_server))
        {
            warn!(
                invite_id = %inv_id.to_hex(),
                %err,
                "skipping pending invite submission that violates one-role-per-handle confinement"
            );
            continue;
        }
        let existing_handle_subpens = if pending.pinned_handle.is_some() {
            collect_handle_subpens(&state, &hydrated.snapshot, &assigned_handle)
        } else {
            Vec::new()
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
            pen_apex: rec.pen_apex.clone(),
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
            existing_handle_subpens,
        });
    }

    Ok(candidates)
}
