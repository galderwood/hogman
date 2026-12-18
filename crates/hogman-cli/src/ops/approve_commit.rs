//! Step-3 Owner invite approval commit/sign phase (`#4393`, `#4402`, `#4416`, `#4433`,
//! `#4665` §2 & §5, `#4675`).

use std::collections::BTreeSet;

use anyhow::bail;

use hogman_dag::{
    AddDeviceOp, CanonicalCbor, CertGrantScope, GrantId, IssueCertGrantOp, LogOp, MemberProfile,
    PROTOCOL_VERSION, SigAlg, SubPenAddMemberOp, UnsignedLogEntry, format_device_name_for_render,
    sign_acme_root_grant, wrap_gmk,
};

use crate::registry_client::RegistryClient;
use crate::state::{AutoRenewGrantRecord, AutoRenewScope, ClientStore, KeychainStore};

use super::approve::{
    AUTO_SERVER_CERT_GRANT_TTL_DAYS, ApproveCommitOptions, ApproveInviteOutcome,
    PreparedApproveInvite, member_has_device_name_collision, prepare_approve_invite,
    resolve_owner_assigned_handle, validate_owner_ingested_device_name, verify_device_add_item,
};
use super::directory::{load_or_hydrate_directory, publish_directory_with_state};
use super::invite::collect_active_member_handles;
use super::sync::sync_authority_state_from_registry;
use super::{
    load_owner_kem_keypair, load_owner_secret_key, load_verified_pen_gmk,
    parse_and_validate_relays, resolve_pen, unix_now_secs,
};

/// Owner Step 3 (commit/sign phase) supporting both local owner-created new-member invites
/// and remote member-initiated `device add` invites with live Layer-0 re-verification.
pub async fn commit_approve_invite_with_options(
    store: &mut ClientStore,
    keychain: &dyn KeychainStore,
    prepared: &PreparedApproveInvite,
    opts: &ApproveCommitOptions,
    allow_insecure_http: bool,
) -> anyhow::Result<ApproveInviteOutcome> {
    if let Some(ref reason) = prepared.unapprovable_reason {
        bail!(
            "cannot approve pending invite {} for '{}': {reason}",
            &prepared.invite_id_hex[..12.min(prepared.invite_id_hex.len())],
            prepared.handle
        );
    }
    if prepared.handle_collision {
        bail!(
            "handle '{}' is already taken in pen '{}'; re-run with --handle <distinct> or have '{}' run `hogman device add` (submission remains pending)",
            prepared.handle,
            prepared.pen_slug,
            prepared.handle
        );
    }
    if prepared.device_name_collision {
        bail!(
            "member '{}' already has an active device named '{}' in pen '{}'; choose a distinct device name",
            prepared.handle,
            format_device_name_for_render(&prepared.device_name, &prepared.submitter_device_pubkey),
            prepared.pen_slug
        );
    }

    let rec = resolve_pen(store, &prepared.pen_slug)?.clone();
    let inv_id = prepared.invite_id;
    let sk_owner = load_owner_secret_key(keychain, rec.group_id)?;

    let client = RegistryClient::for_state_dir(
        store.root_dir(),
        rec.registry_url.clone(),
        allow_insecure_http,
    )?;

    let (mut state, entries_meta) = Box::pin(sync_authority_state_from_registry(
        store,
        &client,
        &sk_owner,
        &rec.group_id,
    ))
    .await?;
    let hydrated = Box::pin(load_or_hydrate_directory(
        store,
        keychain,
        &state,
        Some(&client),
        &sk_owner,
    ))
    .await?;

    let (submission, meta, final_handle, approved_is_host, is_additional_device, requester_pk_opt) =
        if prepared.is_device_add {
            let owner_kem = load_owner_kem_keypair(keychain, rec.group_id)?;
            let remote_items = client
                .list_pending_device_add_invites(&sk_owner, &rec.group_id)
                .await?;
            let item = remote_items
                .into_iter()
                .find(|it| it.invite_id == inv_id)
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "pending device-add invite {} is no longer available on registry",
                        prepared.invite_id_hex
                    )
                })?;

            let verified = verify_device_add_item(
                &rec,
                &state,
                &hydrated.snapshot,
                &owner_kem,
                &item,
                unix_now_secs(),
            )?;

            if let Some(expected_req) = prepared.requester_device_pubkey
                && verified.requester_device_pubkey != expected_req
            {
                bail!("device-add requester_device_pubkey changed during confirmation");
            }
            if verified.submission.device_pubkey != prepared.submitter_device_pubkey {
                bail!(
                    "pending invite submission device_pubkey changed during confirmation (expected {}, got {})",
                    prepared.submitter_device_pubkey.to_hex(),
                    verified.submission.device_pubkey.to_hex()
                );
            }
            if verified.meta.handle != prepared.submitted_handle
                || verified.meta.device_name != prepared.device_name
                || verified.meta.requested_server
            {
                bail!("pending device-add submission metadata changed during confirmation");
            }
            if verified.authoritative_handle != prepared.handle {
                bail!(
                    "member handle for requester changed during confirmation (expected '{}', live '{}')",
                    prepared.handle,
                    verified.authoritative_handle
                );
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
                    format_device_name_for_render(
                        &verified.meta.device_name,
                        &verified.submission.device_pubkey
                    ),
                    rec.pen_slug
                );
            }

            // #4665 §2 [MUST]: device-add ALWAYS commits `is_host: false`.
            (
                verified.submission,
                verified.meta,
                verified.authoritative_handle,
                false,
                true,
                Some(verified.requester_device_pubkey),
            )
        } else {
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
            validate_owner_ingested_device_name(&meta.device_name)?;
            if meta.handle != prepared.submitted_handle
                || meta.device_name != prepared.device_name
                || meta.requested_server != prepared.requested_server
            {
                bail!("pending invite submission metadata changed during confirmation");
            }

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

            // Defense in depth: NEVER upgrade a PERSONAL DEVICE request into SERVER.
            let approved_is_host = meta.requested_server && prepared.approved_is_host;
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
                    "handle '{}' is already taken in pen '{}'; re-run with --handle <distinct> or have '{}' run `hogman device add` (submission remains pending)",
                    final_handle,
                    rec.pen_slug,
                    final_handle
                );
            }
            if member_has_device_name_collision(
                &state,
                &hydrated.snapshot,
                &final_handle,
                &meta.device_name,
            ) {
                bail!(
                    "member '{}' already has an active device named '{}' in pen '{}'; choose a distinct device name",
                    final_handle,
                    format_device_name_for_render(&meta.device_name, &submission.device_pubkey),
                    rec.pen_slug
                );
            }

            (
                submission,
                meta,
                final_handle,
                approved_is_host,
                pending.pinned_handle.is_some(),
                None,
            )
        };

    for sp_id in &opts.add_to_subpens {
        if !state.subpen_commits().contains_key(sp_id) {
            bail!(
                "requested Sub-Pen {} is not active in pen '{}'",
                sp_id.to_hex(),
                rec.pen_slug
            );
        }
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
    if !prepared.is_device_add {
        store.delete_pending_invite(&rec.group_id, &inv_id)?;
    }

    // #4393, #4402, #4416: Automatically issue a 90-day Root-Pen ACME CertGrant on `--server`
    // approval and record a local-only `0600` AutoRenewGrantRecord unless `opts.no_auto_renew`.
    let mut auto_cert_grant_id = None;
    let mut auto_cert_grant_seq = None;
    let mut auto_cert_expires_at_unix = None;
    let mut auto_renew_record: Option<AutoRenewGrantRecord> = None;
    if approved_is_host {
        let grant_id = GrantId::generate()?;
        let now_unix = unix_now_secs();
        let expires_at_unix = now_unix
            .checked_add(AUTO_SERVER_CERT_GRANT_TTL_DAYS.saturating_mul(86_400))
            .ok_or_else(|| anyhow::anyhow!("auto CertGrant expires_at_unix overflow"))?;
        let ns1_grant_sig = sign_acme_root_grant(
            &sk_owner,
            &rec.group_id,
            state.owner_epoch(),
            &grant_id,
            &approved_pk,
            expires_at_unix,
        );
        let grant_entry = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: rec.group_id,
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
                host_pubkey: approved_pk,
                scope: CertGrantScope::RootPen,
                expires_at_unix,
                ns1_grant_sig,
            }),
        }
        .sign(&sk_owner)?;
        state.apply_entry(grant_entry.clone(), None)?;
        store.persist_pending_op(&grant_entry)?;
        let grant_commit = client
            .append_entry(&sk_owner, &rec.group_id, &grant_entry, None, &[])
            .await?;
        store.clear_pending_op(&rec.group_id, grant_entry.body.seq)?;

        auto_cert_grant_id = Some(grant_id);
        auto_cert_grant_seq = Some(grant_commit.seq);
        auto_cert_expires_at_unix = Some(expires_at_unix);
        if !opts.no_auto_renew {
            auto_renew_record = Some(AutoRenewGrantRecord {
                grant_id,
                host_pubkey: approved_pk,
                scope: AutoRenewScope::RootPen,
                ttl_days: AUTO_SERVER_CERT_GRANT_TTL_DAYS as u64,
                last_renewed_at_unix: now_unix,
                expires_at_unix,
            });
        }
    }

    // #4433 #2 + #4665 §4: NEVER inherit Sub-Pens implicitly; add ONLY explicitly confirmed IDs!
    let mut added_to_subpens = Vec::new();
    let mut seen_subpens = BTreeSet::new();
    for &sp_id in &opts.add_to_subpens {
        if !seen_subpens.insert(sp_id) {
            continue;
        }
        let sp_entry = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: rec.group_id,
            seq: state.head_seq() + 1,
            prev_hash: state.head_hash(),
            owner_epoch: state.owner_epoch(),
            recovery_epoch: state.recovery_epoch(),
            author: sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: None,
            op: LogOp::SubPenAddMember(SubPenAddMemberOp {
                subpen_id: sp_id,
                device_pubkey: approved_pk,
            }),
        }
        .sign(&sk_owner)?;
        state.apply_entry(sp_entry.clone(), None)?;
        store.persist_pending_op(&sp_entry)?;
        client
            .append_entry(&sk_owner, &rec.group_id, &sp_entry, None, &[])
            .await?;
        store.clear_pending_op(&rec.group_id, sp_entry.body.seq)?;
        added_to_subpens.push(sp_id);
    }

    let auto_renew_enabled = auto_renew_record.is_some();
    let relays = parse_and_validate_relays(&commit.allowed_relay_urls, allow_insecure_http)
        .or_else(|_| {
            parse_and_validate_relays(&entries_meta.allowed_relay_urls, allow_insecure_http)
        })
        .unwrap_or_default();
    store.mutate_pen_atomic(&rec.group_id, |updated_rec| {
        updated_rec.record_verified_authority_head(&state);
        updated_rec.owner_epoch = state.owner_epoch();
        updated_rec.recovery_epoch = state.recovery_epoch();
        updated_rec.gmk_epoch = state.gmk_epoch();
        if let Some(ar) = auto_renew_record {
            updated_rec.record_auto_renew_grant(ar);
        }
        // L4: Never overwrite owner-signed relay URLs with unsigned registry commit metadata.
        if !relays.is_empty()
            && updated_rec.owner_signed_relay_urls.is_empty()
            && updated_rec.allowed_relay_urls.is_empty()
        {
            updated_rec.allowed_relay_urls = relays;
        }
        Ok(())
    })?;
    store.save_pen_authority_log(&state)?;

    let mut dir = hydrated.snapshot;
    dir.members.insert(
        approved_pk,
        MemberProfile {
            handle: final_handle.clone(),
            device_name: meta.device_name.clone(),
        },
    );
    let pub_out = Box::pin(publish_directory_with_state(
        store,
        keychain,
        &state,
        Some(&client),
        &sk_owner,
        dir,
        hydrated.dir_seq,
    ))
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
        is_additional_device,
        is_device_add: prepared.is_device_add,
        requester_device_pubkey: requester_pk_opt,
        stolen_device_warning: prepared.stolen_device_warning(),
        verify_code: prepared.verify_code_formatted.clone(),
        entry_seq: commit.seq,
        gmk_epoch: commit.gmk_epoch,
        wrapped_gmk_bytes,
        directory_seq: pub_out.dir_seq,
        directory_published: pub_out.registry_synced,
        auto_cert_grant_id,
        auto_cert_grant_seq,
        auto_cert_expires_at_unix,
        auto_renew_enabled,
        added_to_subpens,
    })
}

/// Default Step-3 Owner approval wrapper using [`ApproveCommitOptions::default()`].
pub async fn commit_approve_invite(
    store: &mut ClientStore,
    keychain: &dyn KeychainStore,
    prepared: &PreparedApproveInvite,
    allow_insecure_http: bool,
) -> anyhow::Result<ApproveInviteOutcome> {
    commit_approve_invite_with_options(
        store,
        keychain,
        prepared,
        &ApproveCommitOptions::default(),
        allow_insecure_http,
    )
    .await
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
    let prepared = Box::pin(prepare_approve_invite(
        store,
        keychain,
        pen_slug,
        invite_id_hex,
        override_handle,
        downgrade_to_personal,
        allow_insecure_http,
    ))
    .await?;
    Box::pin(commit_approve_invite(
        store,
        keychain,
        &prepared,
        allow_insecure_http,
    ))
    .await
}
