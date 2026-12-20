//! Reusable 6-digit verify-code verification, owner-side handle collision refusal
//! (`#4391`, `#4395`, `#4665` §5), member-initiated `device add` discovery and verification
//! (`#4664`, `#4665` §2, `#4675`), and Step-3 Owner approval (`#4367`, `#4375`, `#4385`).

use std::collections::BTreeSet;

use anyhow::bail;
use serde::Serialize;
use subtle::ConstantTimeEq;
use tracing::warn;

use hogman_dag::{
    AuthorityState, BindKey, CanonicalCbor, DEVICE_ADD_ENVELOPE_VERSION_V2, DeviceKeyPop,
    DirectorySnapshot, Ed25519PublicKey, GrantId, GroupId, HybridKemKeyPair, HybridKemPublicKey,
    InviteId, InviteSubmission, InviteSubmissionMeta, MAX_INVITE_TTL_SECS, SealedDeviceAddEnvelope,
    SigAlg, SubPenId, derive_invite_verify_code, format_device_name_for_render, format_verify_code,
    normalize_and_validate_device_name, normalize_member_handle, sanitize_device_name_for_render,
    verify_device_pop,
};

use crate::registry_client::{PendingDeviceAddInviteItem, RegistryClient};
use crate::state::{ClientStore, KeychainStore, PenClientRecord, PendingInviteRecord};

use super::directory::load_or_hydrate_directory;
use super::invite::collect_active_member_handles;
use super::membership::format_device_fingerprint;
use super::sync::sync_authority_state_from_registry;
use super::{
    load_owner_kem_keypair_opt, load_owner_secret_key, parse_invite_id_hex, resolve_pen,
    unix_now_secs,
};

/// Automatic Root-Pen ACME `CertGrant` validity issued on `--server` approval (`#4393`, `#4402`).
pub const AUTO_SERVER_CERT_GRANT_TTL_DAYS: i64 = 90;

/// Reason attached to visible-but-non-approvable legacy `v0.2.1` submissions with non-canonical
/// device names in [`list_verified_pending_approvals`].
pub const LEGACY_DEVICE_NAME_UNAPPROVABLE_REASON: &str = "invalid legacy device name — ask them to upgrade to v0.2.2 or re-join with --device-name <name>";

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
    /// - For member-initiated `device add`: STRICTLY resolved from Owner's live verified
    ///   `DirectorySnapshot` for `requester_device_pubkey` (ignoring joiner input).
    /// - For legacy `--for <pinned>`: ALWAYS `pinned`.
    /// - For new-member invites: owner's `--handle <override>` if supplied, else `submitted_handle`.
    pub handle: String,
    pub device_name: String,
    pub requested_server: bool,
    pub approved_is_host: bool,
    pub pinned_handle: Option<String>,
    pub is_additional_device: bool,
    /// True iff this approval originates from a member-initiated `hogman device add` sealed envelope.
    pub is_device_add: bool,
    /// True iff this device-add originates from a member-opened Timed Door (`SealedDeviceAddEnvelope` v2)
    /// where the member device already completed commit-then-reveal 6-digit SAS pairing (`D-98`, `#4795`).
    pub is_door_vouched: bool,
    /// Active member device pubkey that initiated a `device add` request (`is_device_add == true`).
    pub requester_device_pubkey: Option<Ed25519PublicKey>,
    /// Sanitized display name of the requesting member device (`dir.members[requester_device_pubkey]`).
    pub requester_device_name: Option<String>,
    pub verify_code: u32,
    pub verify_code_formatted: String,
    /// True iff this is a new-member invite whose `handle` collides with an active member handle.
    pub handle_collision: bool,
    /// True iff `device_name` collides with an active device already belonging to `handle` (`#4675`).
    pub device_name_collision: bool,
    /// Active normalized member handles in the pen's live decrypted `DirectorySnapshot`.
    pub active_handles: BTreeSet<String>,
    /// Sub-Pens where existing devices of `handle` are currently members (always empty for
    /// `device add` per `#4665` §4 — never auto-join Sub-Pens).
    pub existing_handle_subpens: Vec<(SubPenId, String)>,
    /// If `Some(reason)`, this verified submission is shown in pending listings for visibility
    /// (e.g. a legacy `v0.2.1` joiner with a non-canonical device name) but MUST be refused if
    /// targeted for approval.
    pub unapprovable_reason: Option<String>,
}

impl PreparedApproveInvite {
    /// Applies an owner-chosen alternate `--handle <override>` to resolve a new-member handle
    /// collision cleanly without burning the pending invite (`#4395`, `#4665` §5).
    pub fn apply_handle_override(&mut self, raw_override: &str) -> anyhow::Result<()> {
        let norm = normalize_member_handle(raw_override)?;
        if self.is_device_add {
            if norm != self.handle {
                bail!(
                    "cannot override member handle '{}' on a device-add request with '--handle {norm}'",
                    self.handle
                );
            }
            return Ok(());
        }
        if let Some(ref pinned) = self.pinned_handle {
            if norm != *pinned {
                bail!("cannot override pinned handle '{pinned}' with '--handle {norm}'");
            }
            self.handle = pinned.clone();
            self.handle_collision = false;
            return Ok(());
        }
        if self.active_handles.contains(&norm) {
            bail!(
                "handle '{norm}' is already taken in pen '{}'; choose a distinct --handle <name>, or have '{norm}' run `hogman device add` to add another device (submission remains pending)",
                self.pen_slug
            );
        }
        self.handle = norm;
        self.handle_collision = false;
        Ok(())
    }

    /// Formats the human-readable membership label for confirmation prompts (`#4395`, `#4665` §2).
    pub fn membership_label(&self) -> String {
        if self.is_device_add {
            let req = match (
                self.requester_device_name.as_deref(),
                self.requester_device_pubkey.as_ref(),
            ) {
                (Some(raw), Some(pk)) => format_device_name_for_render(raw, pk),
                (Some(raw), None) => sanitize_device_name_for_render(raw),
                _ => "existing device".to_owned(),
            };
            format!(
                "ADDITIONAL device for '{}' (requested via '{}')",
                sanitize_device_name_for_render(&self.handle),
                req
            )
        } else if let Some(ref pinned) = self.pinned_handle {
            format!(
                "ADDITIONAL device for '{}'",
                sanitize_device_name_for_render(pinned)
            )
        } else {
            "NEW MEMBER".to_owned()
        }
    }

    /// Returns the mandatory `#4665` §2 stolen-device warning for member-initiated `device add`
    /// approvals, formatting untrusted device names via `format_device_name_for_render`.
    pub fn stolen_device_warning(&self) -> Option<String> {
        if !self.is_device_add {
            return None;
        }
        let handle = sanitize_device_name_for_render(&self.handle);
        let req_dev = match (
            self.requester_device_name.as_deref(),
            self.requester_device_pubkey.as_ref(),
        ) {
            (Some(raw), Some(pk)) => format_device_name_for_render(raw, pk),
            (Some(raw), None) => sanitize_device_name_for_render(raw),
            _ => "device".to_owned(),
        };
        let target_dev =
            format_device_name_for_render(&self.device_name, &self.submitter_device_pubkey);
        Some(format!(
            "{handle}'s {req_dev} is requesting a NEW device \"{target_dev}\". Confirm with {handle} directly before approving."
        ))
    }
}

/// Options controlling Step-3 Owner invite approval commit behavior (`#4416`, `#4433`).
#[derive(Debug, Clone, Default)]
pub struct ApproveCommitOptions {
    /// Explicit Sub-Pen IDs confirmed by the owner to add an additional device into.
    /// NEVER inherited implicitly (`#4433` #2, `#4665` §4).
    pub add_to_subpens: Vec<SubPenId>,
    /// Disable local `0600` automatic 90-day CertGrant renewal for `--server` approvals.
    /// Defaults to `false` for interactive local owner approvals, including `hogman vt100`
    /// (which requires exact `SERVER` confirmation before committing; `#4416`).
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
    pub is_device_add: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requester_device_pubkey: Option<Ed25519PublicKey>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stolen_device_warning: Option<String>,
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

/// Validates an incoming join submission's `device_name` fail-closed on owner ingestion (`#4675`).
pub(super) fn validate_owner_ingested_device_name(raw: &str) -> anyhow::Result<String> {
    let safe_display = sanitize_device_name_for_render(raw);
    let canonical = normalize_and_validate_device_name(raw).map_err(|_| {
        anyhow::anyhow!(
            "submitted device name '{safe_display}' does not meet v0.2.2 naming rules (lowercase letters, digits, hyphens, max 32 chars); ask them to upgrade Hogman or re-join with --device-name <name>"
        )
    })?;
    if canonical != raw {
        bail!(
            "submitted device name '{safe_display}' does not meet v0.2.2 naming rules (lowercase letters, digits, hyphens, max 32 chars); ask them to upgrade Hogman or re-join with --device-name <name>"
        );
    }
    Ok(canonical)
}

/// Returns `true` iff any active device currently belonging to normalized `norm_handle`
/// already uses the same canonical normalized device name (never comparing truncated render
/// strings, `#4675`).
pub(super) fn member_has_device_name_collision(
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
        match (
            cand_norm.as_deref(),
            normalize_and_validate_device_name(&profile.device_name).ok(),
        ) {
            (Some(cn), Some(en)) if cn == en => return true,
            _ => {
                if profile
                    .device_name
                    .eq_ignore_ascii_case(candidate_device_name)
                {
                    return true;
                }
            }
        }
    }
    false
}

pub(super) fn resolve_owner_assigned_handle(
    pen_slug: &str,
    pending: &PendingInviteRecord,
    submitted_handle: &str,
    override_handle: Option<&str>,
    active_handles: &BTreeSet<String>,
) -> anyhow::Result<(String, bool)> {
    if let Some(ref pinned) = pending.pinned_handle {
        if let Some(raw_override) = override_handle {
            let norm = normalize_member_handle(raw_override)?;
            if norm != *pinned {
                bail!("cannot override pinned handle '{pinned}' with '--handle {norm}'");
            }
        }
        if !active_handles.contains(pinned) {
            bail!("pinned handle '{pinned}' is no longer an active member in pen '{pen_slug}'");
        }
        return Ok((pinned.clone(), false));
    }

    if let Some(raw_override) = override_handle {
        let norm = normalize_member_handle(raw_override)?;
        if active_handles.contains(&norm) {
            bail!(
                "handle '{norm}' is already taken in pen '{pen_slug}'; choose a distinct --handle <name>, or have '{norm}' run `hogman device add` to add another device (submission remains pending)"
            );
        }
        return Ok((norm, false));
    }

    let collision = active_handles.contains(submitted_handle);
    Ok((submitted_handle.to_owned(), collision))
}

/// Verified remote `device add` item decrypted using the Owner's local `owner_dk` and
/// bound strictly to live Layer-0 state and Owner's live verified `DirectorySnapshot`.
pub(super) struct VerifiedDeviceAddSubmission {
    pub requester_device_pubkey: Ed25519PublicKey,
    pub requester_device_name: String,
    pub authoritative_handle: String,
    pub bind_key: Option<BindKey>,
    pub is_door_vouched: bool,
    pub device_pubkey: Ed25519PublicKey,
    pub device_key_alg: SigAlg,
    pub device_ek: HybridKemPublicKey,
    pub device_pop: DeviceKeyPop,
    pub meta: InviteSubmissionMeta,
}

pub(super) fn verify_device_add_item(
    rec: &PenClientRecord,
    state: &AuthorityState,
    dir: &DirectorySnapshot,
    owner_kem: &HybridKemKeyPair,
    item: &PendingDeviceAddInviteItem,
    now_unix: i64,
) -> anyhow::Result<VerifiedDeviceAddSubmission> {
    if now_unix >= item.expires_at_unix {
        bail!("device-add invite {} has expired", item.invite_id.to_hex());
    }

    let envelope =
        SealedDeviceAddEnvelope::from_canonical_cbor(&item.sealed_device_add_envelope_cbor)?;
    envelope.verify_device_add_envelope_sig()?;
    if envelope.group_id != rec.group_id || envelope.invite_id != item.invite_id {
        bail!("SealedDeviceAddEnvelope group_id or invite_id mismatch");
    }
    if envelope.requester_device_pubkey != item.requester_device_pubkey {
        bail!("SealedDeviceAddEnvelope requester_device_pubkey does not match wire metadata");
    }
    if envelope.expires_at_unix <= now_unix {
        bail!(
            "SealedDeviceAddEnvelope for invite {} has expired",
            item.invite_id.to_hex()
        );
    }
    if envelope.expires_at_unix.saturating_sub(now_unix) > MAX_INVITE_TTL_SECS {
        bail!(
            "SealedDeviceAddEnvelope for invite {} exceeds maximum TTL of {MAX_INVITE_TTL_SECS} seconds",
            item.invite_id.to_hex()
        );
    }

    // 1. Re-check requester against live Layer-0 state (fail closed if revoked or inactive).
    let req_pk = envelope.requester_device_pubkey;
    if state.revoked_pubkeys().contains(&req_pk) || !state.active_devices().contains_key(&req_pk) {
        bail!(
            "device-add requester {} is no longer an active device in pen '{}'",
            req_pk.to_hex(),
            rec.pen_slug
        );
    }

    // 2. Check owner_epoch and Layer-0 owner_ek_hash commitment.
    if envelope.owner_epoch != state.owner_epoch() {
        bail!(
            "SealedDeviceAddEnvelope owner_epoch {} does not match current owner_epoch {}",
            envelope.owner_epoch,
            state.owner_epoch()
        );
    }
    let Some(expected_ek_hash) = state.owner_ek_hash() else {
        bail!(
            "pen '{}' has no Layer-0 committed owner_ek_hash for owner_epoch {}",
            rec.pen_slug,
            state.owner_epoch()
        );
    };
    if !bool::from(envelope.owner_ek_hash.ct_eq(expected_ek_hash)) {
        bail!("SealedDeviceAddEnvelope owner_ek_hash does not match Layer-0 owner_ek_hash");
    }

    // 3. Resolve handle AND requester device name STRICTLY from Owner's live verified directory.
    let Some(req_profile) = dir.members.get(&req_pk) else {
        bail!(
            "device-add requester {} has no member profile in pen '{}' directory",
            req_pk.to_hex(),
            rec.pen_slug
        );
    };
    let authoritative_handle = normalize_member_handle(&req_profile.handle)?;
    let requester_device_name = format_device_name_for_render(&req_profile.device_name, &req_pk);

    // 4. Branch on envelope version: v2 (member-opened Timed Door) vs v1 (`hogman device add`).
    if envelope.version == DEVICE_ADD_ENVELOPE_VERSION_V2 {
        let payload = envelope.open_door_device_add_envelope(
            owner_kem,
            &rec.group_id,
            state.owner_epoch(),
            &item.invite_id,
        )?;
        verify_device_pop(
            &payload.pk_new_device,
            &rec.group_id,
            &payload.new_kem_pub,
            &payload.device_pop,
        )?;
        if state.active_devices().contains_key(&payload.pk_new_device) {
            bail!(
                "device {} is already an active device in pen '{}'",
                payload.pk_new_device.to_hex(),
                rec.pen_slug
            );
        }
        if state.revoked_pubkeys().contains(&payload.pk_new_device) {
            bail!(
                "device {} was previously revoked in pen '{}'",
                payload.pk_new_device.to_hex(),
                rec.pen_slug
            );
        }
        validate_owner_ingested_device_name(&payload.device_name)?;
        return Ok(VerifiedDeviceAddSubmission {
            requester_device_pubkey: req_pk,
            requester_device_name,
            authoritative_handle: authoritative_handle.clone(),
            bind_key: None,
            is_door_vouched: true,
            device_pubkey: payload.pk_new_device,
            device_key_alg: SigAlg::Ed25519,
            device_ek: payload.new_kem_pub,
            device_pop: payload.device_pop,
            meta: InviteSubmissionMeta {
                handle: authoritative_handle,
                device_name: payload.device_name,
                requested_server: false,
            },
        });
    }

    let Some(ref sub_cbor) = item.step2_submission_cbor else {
        bail!(
            "device-add invite {} has not been submitted by the joining device yet",
            item.invite_id.to_hex()
        );
    };

    // Open (bind_key, invite_meta_key) strictly with Owner's local owner_dk.
    let secrets = envelope.open_device_add_envelope(
        owner_kem,
        &rec.group_id,
        state.owner_epoch(),
        &item.invite_id,
    )?;
    let bind_key = BindKey::from_bytes(secrets.bind_key);

    // 5. Verify Step-2 InviteSubmission and decrypt InviteSubmissionMeta.
    let submission = InviteSubmission::from_canonical_cbor(sub_cbor)?;
    submission.verify(
        &bind_key,
        &rec.group_id,
        &rec.genesis_hash,
        &rec.genesis_pk_owner,
        &item.invite_id,
    )?;
    if state
        .active_devices()
        .contains_key(&submission.device_pubkey)
    {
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
    let meta = submission.decrypt_meta(&secrets.invite_meta_key)?;
    validate_owner_ingested_device_name(&meta.device_name)?;

    // 6. #4665 §2 [MUST]: FAIL CLOSED if `meta.requested_server == true` on a device-add invite.
    if meta.requested_server {
        bail!(
            "device-add invite cannot request server authority in pen '{}'; approve a personal device first, then run `hogman server enable {} <device>`",
            rec.pen_slug,
            authoritative_handle
        );
    }

    Ok(VerifiedDeviceAddSubmission {
        requester_device_pubkey: req_pk,
        requester_device_name,
        authoritative_handle,
        bind_key: Some(bind_key),
        is_door_vouched: false,
        device_pubkey: submission.device_pubkey,
        device_key_alg: submission.device_key_alg,
        device_ek: submission.device_ek,
        device_pop: submission.device_pop,
        meta,
    })
}

/// Verifies a single pending invite submission by `invite_id_hex` (checking both local
/// owner-created invites and remote member-initiated `device add` invites), decrypting its
/// [`hogman_dag::InviteSubmissionMeta`], checking handle/device-name collision rules, and
/// computing its 6-digit verify code.
///
/// When `allow_unresolved_collision == false`, fails closed if a new-member handle collides
/// with an existing active member (leaving the submission pending so the invite key isn't wasted).
/// Effective `approved_is_host = verified_meta.requested_server && !downgrade_to_personal`
/// (a caller may ONLY downgrade `SERVER` -> `PERSONAL DEVICE`, NEVER upgrade; device-add
/// invites ALWAYS reject `requested_server == true`).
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
    let client = RegistryClient::for_state_dir(
        store.root_dir(),
        rec.registry_url.clone(),
        allow_insecure_http,
    )?;

    if let Some(pending) = store.load_pending_invite(&rec.group_id, &inv_id)? {
        if unix_now_secs() >= pending.expires_at_unix {
            bail!("pending invite {invite_id_hex} has expired");
        }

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
        validate_owner_ingested_device_name(&meta.device_name)?;

        let (state, _meta) = Box::pin(sync_authority_state_from_registry(
            store,
            &client,
            &sk_owner,
            &rec.group_id,
        ))
        .await?;
        if state
            .active_devices()
            .contains_key(&submission.device_pubkey)
        {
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

        let hydrated = Box::pin(load_or_hydrate_directory(
            store,
            keychain,
            &state,
            Some(&client),
            &sk_owner,
        ))
        .await?;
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
                "handle '{}' is already taken in pen '{}'; re-run with --handle <distinct> to assign an alternate handle, or have '{}' run `hogman device add` to add another device (submission remains pending)",
                meta.handle,
                rec.pen_slug,
                meta.handle
            );
        }

        let approved_is_host = meta.requested_server && !downgrade_to_personal;
        let device_name_collision = !handle_collision
            && member_has_device_name_collision(
                &state,
                &hydrated.snapshot,
                &assigned_handle,
                &meta.device_name,
            );
        if device_name_collision {
            bail!(
                "member '{}' already has an active device named '{}' in pen '{}'; choose a distinct device name",
                assigned_handle,
                format_device_name_for_render(&meta.device_name, &submission.device_pubkey),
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

        return Ok(PreparedApproveInvite {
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
            is_device_add: false,
            is_door_vouched: false,
            requester_device_pubkey: None,
            requester_device_name: None,
            verify_code,
            verify_code_formatted: format_verify_code(verify_code),
            handle_collision,
            device_name_collision: false,
            active_handles,
            existing_handle_subpens: Vec::new(),
            unapprovable_reason: None,
        });
    }

    // Not found in local owner invites -> check remote member-initiated `device add` invites.
    let remote_items = client
        .list_pending_device_add_invites(&sk_owner, &rec.group_id)
        .await?;
    let item = remote_items
        .into_iter()
        .find(|it| it.invite_id == inv_id)
        .ok_or_else(|| {
            anyhow::anyhow!(
                "pending invite record not found locally or in remote device-add invites for invite_id {invite_id_hex}"
            )
        })?;

    let owner_kem = load_owner_kem_keypair_opt(keychain, rec.group_id)?.ok_or_else(|| {
        anyhow::anyhow!(
            "owner hybrid PQ KEM keypair (owner_dk) not found locally for pen '{}'; cannot open device-add invite",
            rec.pen_slug
        )
    })?;
    let (state, _meta) =
        sync_authority_state_from_registry(store, &client, &sk_owner, &rec.group_id).await?;
    let hydrated =
        load_or_hydrate_directory(store, keychain, &state, Some(&client), &sk_owner).await?;
    let active_handles = collect_active_member_handles(&hydrated.snapshot, Some(&state));

    let verified = verify_device_add_item(
        &rec,
        &state,
        &hydrated.snapshot,
        &owner_kem,
        &item,
        unix_now_secs(),
    )?;

    if let Some(raw_override) = override_handle {
        let norm = normalize_member_handle(raw_override)?;
        if norm != verified.authoritative_handle {
            bail!(
                "cannot override member handle '{}' on a device-add request with '--handle {norm}'",
                verified.authoritative_handle
            );
        }
    }

    if member_has_device_name_collision(
        &state,
        &hydrated.snapshot,
        &verified.authoritative_handle,
        &verified.meta.device_name,
    ) {
        bail!(
            "member '{}' already has an active device named '{}' in pen '{}'; choose a distinct device name",
            verified.authoritative_handle,
            format_device_name_for_render(&verified.meta.device_name, &verified.device_pubkey),
            rec.pen_slug
        );
    }

    let (verify_code, verify_code_formatted) = match verified.bind_key.as_ref() {
        Some(bk) => {
            let vc = derive_invite_verify_code(
                bk,
                &verified.device_pubkey,
                &verified.meta.handle,
                verified.meta.requested_server,
            );
            (vc, format_verify_code(vc))
        }
        None => (0, "DOOR-VOUCHED".to_owned()),
    };

    Ok(PreparedApproveInvite {
        group_id: rec.group_id,
        pen_slug: rec.pen_slug,
        pen_apex: rec.pen_apex,
        invite_id: inv_id,
        invite_id_hex: inv_id.to_hex(),
        submitter_device_pubkey: verified.device_pubkey,
        submitter_fingerprint: format_device_fingerprint(&verified.device_pubkey),
        submitted_handle: verified.meta.handle,
        handle: verified.authoritative_handle,
        device_name: verified.meta.device_name,
        requested_server: false,
        approved_is_host: false,
        pinned_handle: None,
        is_additional_device: true,
        is_device_add: true,
        is_door_vouched: verified.is_door_vouched,
        requester_device_pubkey: Some(verified.requester_device_pubkey),
        requester_device_name: Some(verified.requester_device_name),
        verify_code,
        verify_code_formatted,
        handle_collision: false,
        device_name_collision: false,
        active_handles,
        existing_handle_subpens: Vec::new(),
        unapprovable_reason: None,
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

/// Scans BOTH local `0600` owner-created pending invites AND remote member-initiated
/// `device add` invites (`GET /v2/pens/{group_id}/invites`) for `pen_slug`, cryptographically
/// verifies every submitted Step-2 payload, decrypts `InviteSubmissionMeta`, and computes
/// each candidate's 6-digit verify code.
pub async fn list_verified_pending_approvals(
    store: &mut ClientStore,
    keychain: &dyn KeychainStore,
    pen_slug: &str,
    allow_insecure_http: bool,
) -> anyhow::Result<Vec<PreparedApproveInvite>> {
    let rec = resolve_pen(store, pen_slug)?.clone();
    let sk_owner = load_owner_secret_key(keychain, rec.group_id)?;
    let pending_list = store.list_pending_invites(&rec.group_id)?;
    let client = RegistryClient::for_state_dir(
        store.root_dir(),
        rec.registry_url.clone(),
        allow_insecure_http,
    )?;

    let remote_device_adds = client
        .list_pending_device_add_invites(&sk_owner, &rec.group_id)
        .await?;

    if pending_list.is_empty() && remote_device_adds.is_empty() {
        return Ok(Vec::new());
    }

    let (state, _meta) =
        sync_authority_state_from_registry(store, &client, &sk_owner, &rec.group_id).await?;
    let hydrated =
        load_or_hydrate_directory(store, keychain, &state, Some(&client), &sk_owner).await?;
    let active_handles = collect_active_member_handles(&hydrated.snapshot, Some(&state));

    let now_unix = unix_now_secs();
    let mut candidates = Vec::new();
    let mut seen_invite_ids = BTreeSet::new();

    // 1. Local owner-created pending invites.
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
        let (meta, unapprovable_reason) = match submission.decrypt_meta(&pending.invite_meta_key) {
            Ok(m) => {
                let reason = match validate_owner_ingested_device_name(&m.device_name) {
                    Ok(_) => None,
                    Err(err) => {
                        warn!(
                            invite_id = %inv_id.to_hex(),
                            %err,
                            "pending invite submission has non-canonical legacy device_name; keeping visible as non-approvable"
                        );
                        Some(LEGACY_DEVICE_NAME_UNAPPROVABLE_REASON.to_owned())
                    }
                };
                (m, reason)
            }
            Err(err) => {
                warn!(
                    invite_id = %inv_id.to_hex(),
                    %err,
                    "skipping pending invite submission whose metadata failed AEAD decryption"
                );
                continue;
            }
        };
        if state
            .active_devices()
            .contains_key(&submission.device_pubkey)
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

        let device_name_collision = !handle_collision
            && member_has_device_name_collision(
                &state,
                &hydrated.snapshot,
                &assigned_handle,
                &meta.device_name,
            );

        let verify_code = derive_invite_verify_code(
            &pending.bind_key,
            &submission.device_pubkey,
            &meta.handle,
            meta.requested_server,
        );

        seen_invite_ids.insert(inv_id);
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
            is_device_add: false,
            is_door_vouched: false,
            requester_device_pubkey: None,
            requester_device_name: None,
            verify_code,
            verify_code_formatted: format_verify_code(verify_code),
            handle_collision,
            device_name_collision,
            active_handles: active_handles.clone(),
            existing_handle_subpens: Vec::new(),
            unapprovable_reason,
        });
    }

    // 2. Remote member-initiated `device add` invites opened with local `owner_dk`.
    if !remote_device_adds.is_empty()
        && let Some(owner_kem) = load_owner_kem_keypair_opt(keychain, rec.group_id)?
    {
        for item in &remote_device_adds {
            if seen_invite_ids.contains(&item.invite_id) {
                continue;
            }
            let is_v2 =
                SealedDeviceAddEnvelope::from_canonical_cbor(&item.sealed_device_add_envelope_cbor)
                    .is_ok_and(|e| e.version == DEVICE_ADD_ENVELOPE_VERSION_V2);
            if !is_v2 && item.step2_submission_cbor.is_none() {
                continue;
            }
            let verified = match verify_device_add_item(
                &rec,
                &state,
                &hydrated.snapshot,
                &owner_kem,
                item,
                now_unix,
            ) {
                Ok(v) => v,
                Err(err) => {
                    warn!(
                        invite_id = %item.invite_id.to_hex(),
                        %err,
                        "skipping remote device-add invite that failed verification"
                    );
                    continue;
                }
            };

            let device_name_collision = member_has_device_name_collision(
                &state,
                &hydrated.snapshot,
                &verified.authoritative_handle,
                &verified.meta.device_name,
            );
            let (verify_code, verify_code_formatted) = match verified.bind_key.as_ref() {
                Some(bk) => {
                    let vc = derive_invite_verify_code(
                        bk,
                        &verified.device_pubkey,
                        &verified.meta.handle,
                        verified.meta.requested_server,
                    );
                    (vc, format_verify_code(vc))
                }
                None => (0, "DOOR-VOUCHED".to_owned()),
            };

            candidates.push(PreparedApproveInvite {
                group_id: rec.group_id,
                pen_slug: rec.pen_slug.clone(),
                pen_apex: rec.pen_apex.clone(),
                invite_id: item.invite_id,
                invite_id_hex: item.invite_id.to_hex(),
                submitter_device_pubkey: verified.device_pubkey,
                submitter_fingerprint: format_device_fingerprint(&verified.device_pubkey),
                submitted_handle: verified.meta.handle,
                handle: verified.authoritative_handle,
                device_name: verified.meta.device_name,
                requested_server: false,
                approved_is_host: false,
                pinned_handle: None,
                is_additional_device: true,
                is_device_add: true,
                is_door_vouched: verified.is_door_vouched,
                requester_device_pubkey: Some(verified.requester_device_pubkey),
                requester_device_name: Some(verified.requester_device_name),
                verify_code,
                verify_code_formatted,
                handle_collision: false,
                device_name_collision,
                active_handles: active_handles.clone(),
                existing_handle_subpens: Vec::new(),
                unapprovable_reason: None,
            });
        }
    }

    Ok(candidates)
}
