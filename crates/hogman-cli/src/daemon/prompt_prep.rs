//! Server-side confirmation prompt preparation for [`super::LiveAdminActionExecutor`].
//!
//! Resolves EVERY field shown in [`crate::admin_ui::OwnerConfirmGate`] strictly from
//! verified local `AuthorityState`, decrypted `DirectorySnapshot`, or (for `approve`)
//! a `bind_key`-verified Step-2 `InviteSubmission` fetched from `hogman-registry`.
//! Never trusts browser-supplied summaries, labels, or `reactivated_devices`.

use std::path::Path;

use tokio::sync::Mutex;

use hogman_dag::names::{ShareLabel, validate_subpen_slug};
use hogman_dag::{
    AuthorityState, Ed25519PublicKey, compute_dns_scope_commit, validate_directory_display_str,
};

use crate::admin_ui::{
    AdminActionError, AdminActionPromptInput, OwnerMutationKind, OwnerMutationRequest,
    PreparedAdminPrompt,
};
use crate::ops;
use crate::state::{ClientStore, LocalFileKeychain, PenClientRecord};

use super::executor::{
    DEFAULT_ADMIN_GRANT_TTL_DAYS, DEFAULT_ADMIN_INVITE_TTL_SECS, map_ops_err,
    parse_grant_subpen_admin_target,
};

fn resolve_member_labels<'a>(
    rec: &'a PenClientRecord,
    pk: &Ed25519PublicKey,
) -> (&'a str, &'a str) {
    rec.directory
        .as_ref()
        .and_then(|d| d.members.get(pk))
        .map(|p| (p.handle.as_str(), p.device_name.as_str()))
        .unwrap_or(("unknown", "unknown"))
}

fn load_verified_local_authority(
    store: &mut ClientStore,
    rec: &PenClientRecord,
) -> Result<AuthorityState, AdminActionError> {
    store
        .load_pen_authority_log(&rec.group_id)
        .map_err(|e| map_ops_err(e.into()))?
        .ok_or_else(|| {
            AdminActionError::NotFound(format!(
                "no verified local authority log found for pen '{}'",
                rec.pen_slug
            ))
        })
}

pub(super) async fn prepare_live_action_prompt(
    state_dir: &Path,
    allow_insecure_http: bool,
    store_lock: &Mutex<()>,
    input: AdminActionPromptInput<'_>,
) -> Result<PreparedAdminPrompt, AdminActionError> {
    let _guard = store_lock.lock().await;
    let mut store =
        ClientStore::open(state_dir.to_path_buf()).map_err(|e| map_ops_err(e.into()))?;

    match input {
        AdminActionPromptInput::CreateInvite(req) => {
            let rec = ops::resolve_pen(&store, &req.pen)
                .map_err(map_ops_err)?
                .clone();
            let ttl = req.ttl_secs.unwrap_or(DEFAULT_ADMIN_INVITE_TTL_SECS);
            let for_desc = match req.for_handle.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                Some(raw_h) => {
                    let norm = hogman_dag::normalize_member_handle(raw_h)
                        .map_err(|e| AdminActionError::BadRequest(e.to_string()))?;
                    format!(" for={norm}")
                }
                None => String::new(),
            };
            Ok(PreparedAdminPrompt {
                prompt: OwnerMutationRequest {
                    kind: OwnerMutationKind::CreateInvite,
                    pen_slug: rec.pen_slug.clone(),
                    target: format!("ttl={ttl}s{for_desc}"),
                    summary: format!(
                        "Create 1-key invite (ttl={ttl}s{for_desc}) in pen {}",
                        rec.pen_slug
                    ),
                    reactivated_devices: Vec::new(),
                    requires_server_confirm: false,
                    expected_verify_code: None,
                },
                pinned_target: None,
            })
        }

        AdminActionPromptInput::ApproveInvite(req) => {
            let keychain =
                LocalFileKeychain::open(state_dir.join("keys")).map_err(|e| map_ops_err(e.into()))?;
            let prepared = ops::prepare_approve_invite(
                &mut store,
                &keychain,
                &req.pen,
                &req.invite_id,
                req.override_handle
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty()),
                req.downgrade_to_personal,
                allow_insecure_http,
            )
            .await
            .map_err(map_ops_err)?;
            let membership = prepared.membership_label();
            let role = if prepared.approved_is_host {
                "SERVER"
            } else {
                "PERSONAL DEVICE"
            };
            let downgrade_note = if prepared.requested_server && !prepared.approved_is_host {
                " (downgraded)"
            } else {
                ""
            };
            let pk_hex = prepared.submitter_device_pubkey.to_hex();
            // M2: NEVER reveal the expected 6-digit SAS verify code in `summary` or `target`;
            // store it strictly in non-serialized `expected_verify_code` for interactive verification.
            // #4393, #4402: explicitly warn on `--server` approvals that approving also grants
            // wildcard certificates for `*.<pen_apex>` for 90 days.
            let cert_grant_note = if prepared.approved_is_host {
                format!(" and grant certificates for *.{} for 90 days", prepared.pen_apex)
            } else {
                String::new()
            };
            let summary = format!(
                "Approve {membership} {role}{downgrade_note} handle={} device={} in {}{cert_grant_note}",
                prepared.handle, prepared.device_name, prepared.pen_slug
            );
            Ok(PreparedAdminPrompt {
                prompt: OwnerMutationRequest {
                    kind: OwnerMutationKind::ApproveDevice,
                    pen_slug: prepared.pen_slug.clone(),
                    target: format!("{} ({pk_hex})", prepared.submitter_fingerprint),
                    summary,
                    reactivated_devices: Vec::new(),
                    requires_server_confirm: prepared.approved_is_host,
                    expected_verify_code: Some(prepared.verify_code),
                },
                pinned_target: Some(pk_hex),
            })
        }

        AdminActionPromptInput::CreateSubpen(req) => {
            validate_subpen_slug(&req.subpen).map_err(|e| map_ops_err(e.into()))?;
            validate_directory_display_str("subpen.name", &req.subpen)
                .map_err(|e| map_ops_err(e.into()))?;
            let rec = ops::resolve_pen(&store, &req.pen)
                .map_err(map_ops_err)?
                .clone();
            let state = load_verified_local_authority(&mut store, &rec)?;
            let admin_pk = match req
                .admin_device
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(hex_pk) => {
                    let pk = Ed25519PublicKey::from_hex(hex_pk)
                        .map_err(|e| AdminActionError::BadRequest(e.to_string()))?;
                    pk.validate()
                        .map_err(|e| AdminActionError::BadRequest(e.to_string()))?;
                    pk
                }
                None => rec.device_pubkey,
            };
            let Some(dev_rec) = state.active_devices().get(&admin_pk) else {
                return Err(AdminActionError::NotFound(format!(
                    "Sub-Pen admin device {} is not an active device in pen '{}'",
                    admin_pk.to_hex(),
                    rec.pen_slug
                )));
            };
            let fp = ops::format_device_fingerprint(&admin_pk);
            let role = if dev_rec.is_host {
                "SERVER"
            } else {
                "PERSONAL DEVICE"
            };
            let (handle, device_name) = resolve_member_labels(&rec, &admin_pk);
            Ok(PreparedAdminPrompt {
                prompt: OwnerMutationRequest {
                    kind: OwnerMutationKind::GrantSubPenAdmin,
                    pen_slug: rec.pen_slug.clone(),
                    target: format!("{}:{fp} ({})", req.subpen, admin_pk.to_hex()),
                    summary: format!(
                        "Create Sub-Pen '{}' & grant SubPenAdmin to {role} handle={handle} device={device_name} in {}",
                        req.subpen, rec.pen_slug
                    ),
                    reactivated_devices: Vec::new(),
                    requires_server_confirm: false,
                    expected_verify_code: None,
                },
                pinned_target: Some(format!("{}:{}", req.subpen, admin_pk.to_hex())),
            })
        }

        AdminActionPromptInput::AddShare(req) => {
            let rec = ops::resolve_pen(&store, &req.pen)
                .map_err(map_ops_err)?
                .clone();
            let label = ShareLabel::new(&req.share, req.subpen.as_deref(), &rec.pen_slug)
                .map_err(|e| AdminActionError::BadRequest(e.to_string()))?;
            let fqdn = label
                .to_fqdn(&rec.pen_apex)
                .map_err(|e| AdminActionError::BadRequest(e.to_string()))?;
            if let Some(ref disp) = req.display_name {
                validate_directory_display_str("display_name", disp)
                    .map_err(|e| AdminActionError::BadRequest(e.to_string()))?;
            }
            let host_pk = Ed25519PublicKey::from_hex(req.host_pubkey.trim())
                .map_err(|e| AdminActionError::BadRequest(e.to_string()))?;
            host_pk
                .validate()
                .map_err(|e| AdminActionError::BadRequest(e.to_string()))?;
            let state = load_verified_local_authority(&mut store, &rec)?;
            if !state.is_host_active(&host_pk) {
                return Err(AdminActionError::BadRequest(format!(
                    "device {} is not an active host (is_host=true) in pen '{}'",
                    host_pk.to_hex(),
                    rec.pen_slug
                )));
            }
            let fp = ops::format_device_fingerprint(&host_pk);
            let (handle, _) = resolve_member_labels(&rec, &host_pk);
            Ok(PreparedAdminPrompt {
                prompt: OwnerMutationRequest {
                    kind: OwnerMutationKind::AddShare,
                    pen_slug: rec.pen_slug.clone(),
                    target: fqdn.clone(),
                    summary: format!(
                        "Publish share {} on host {fp} (handle={handle}) in pen {}",
                        label.as_label(),
                        rec.pen_slug
                    ),
                    reactivated_devices: Vec::new(),
                    requires_server_confirm: false,
                    expected_verify_code: None,
                },
                pinned_target: Some(fqdn),
            })
        }

        AdminActionPromptInput::RemoveShare(req) => {
            let rec = ops::resolve_pen(&store, &req.pen)
                .map_err(map_ops_err)?
                .clone();
            let label = ShareLabel::new(&req.share, req.subpen.as_deref(), &rec.pen_slug)
                .map_err(|e| AdminActionError::BadRequest(e.to_string()))?;
            let fqdn = label
                .to_fqdn(&rec.pen_apex)
                .map_err(|e| AdminActionError::BadRequest(e.to_string()))?;
            let share_key = label.as_label();
            let host_desc = rec
                .directory
                .as_ref()
                .and_then(|d| d.shares.get(&share_key))
                .map(|def| {
                    let fp = ops::format_device_fingerprint(&def.host_pubkey);
                    let (handle, _) = resolve_member_labels(&rec, &def.host_pubkey);
                    format!(" on host {fp} (handle={handle})")
                })
                .unwrap_or_default();
            Ok(PreparedAdminPrompt {
                prompt: OwnerMutationRequest {
                    kind: OwnerMutationKind::RemoveShare,
                    pen_slug: rec.pen_slug.clone(),
                    target: fqdn.clone(),
                    summary: format!(
                        "Remove share {share_key}{host_desc} from pen {}",
                        rec.pen_slug
                    ),
                    reactivated_devices: Vec::new(),
                    requires_server_confirm: false,
                    expected_verify_code: None,
                },
                pinned_target: Some(fqdn),
            })
        }

        AdminActionPromptInput::IssueCertGrant(req) => {
            let ttl_days = req.ttl_days.unwrap_or(DEFAULT_ADMIN_GRANT_TTL_DAYS);
            if !(1..=90).contains(&ttl_days) {
                return Err(AdminActionError::BadRequest(format!(
                    "--ttl-days must be between 1 and 90 (got {ttl_days})"
                )));
            }
            if let Some(ref sp) = req.subpen {
                validate_subpen_slug(sp)
                    .map_err(|e| AdminActionError::BadRequest(e.to_string()))?;
            }
            let rec = ops::resolve_pen(&store, &req.pen)
                .map_err(map_ops_err)?
                .clone();
            let host_pk = Ed25519PublicKey::from_hex(req.host_pubkey.trim())
                .map_err(|e| AdminActionError::BadRequest(e.to_string()))?;
            host_pk
                .validate()
                .map_err(|e| AdminActionError::BadRequest(e.to_string()))?;
            let state = load_verified_local_authority(&mut store, &rec)?;
            if !state.is_host_active(&host_pk) {
                return Err(AdminActionError::BadRequest(format!(
                    "device {} is not an active host (is_host=true) in pen '{}'",
                    host_pk.to_hex(),
                    rec.pen_slug
                )));
            }
            let fp = ops::format_device_fingerprint(&host_pk);
            let (handle, _) = resolve_member_labels(&rec, &host_pk);
            let scope = match req.subpen.as_deref() {
                None => "RootPen".to_owned(),
                Some(sp) => format!("SubPen {sp}"),
            };
            Ok(PreparedAdminPrompt {
                prompt: OwnerMutationRequest {
                    kind: OwnerMutationKind::IssueCertGrant,
                    pen_slug: rec.pen_slug.clone(),
                    target: format!("{fp} ({})", host_pk.to_hex()),
                    summary: format!(
                        "Issue {scope} ACME CertGrant ({ttl_days}d) for host {fp} (handle={handle}) in pen {}",
                        rec.pen_slug
                    ),
                    reactivated_devices: Vec::new(),
                    requires_server_confirm: false,
                    expected_verify_code: None,
                },
                pinned_target: Some(host_pk.to_hex()),
            })
        }

        AdminActionPromptInput::OwnerMutation(req) => match req.kind {
            OwnerMutationKind::RevokeDevice => {
                let rec = ops::resolve_pen(&store, &req.pen_slug)
                    .map_err(map_ops_err)?
                    .clone();
                let target_pk = Ed25519PublicKey::from_hex(req.target.trim())
                    .map_err(|e| AdminActionError::BadRequest(e.to_string()))?;
                let state = load_verified_local_authority(&mut store, &rec)?;
                let Some(dev_rec) = state.active_devices().get(&target_pk) else {
                    return Err(AdminActionError::NotFound(format!(
                        "device {} is not an active device in pen '{}'",
                        target_pk.to_hex(),
                        rec.pen_slug
                    )));
                };
                let fp = ops::format_device_fingerprint(&target_pk);
                let role = if dev_rec.is_host {
                    "SERVER"
                } else {
                    "PERSONAL DEVICE"
                };
                let (handle, device_name) = resolve_member_labels(&rec, &target_pk);
                let pk_hex = target_pk.to_hex();
                Ok(PreparedAdminPrompt {
                    prompt: OwnerMutationRequest {
                        kind: OwnerMutationKind::RevokeDevice,
                        pen_slug: rec.pen_slug.clone(),
                        target: format!("{fp} ({pk_hex})"),
                        summary: format!(
                            "Sign Layer-0 RevokeDevice & rotate GMK for {role} handle={handle} device={device_name} in pen {}",
                            rec.pen_slug
                        ),
                        reactivated_devices: Vec::new(),
                        requires_server_confirm: false,
                        expected_verify_code: None,
                    },
                    pinned_target: Some(pk_hex),
                })
            }

            OwnerMutationKind::GrantSubPenAdmin => {
                let (subpen_slug, admin_device_hex) =
                    parse_grant_subpen_admin_target(&req.target)?;
                validate_subpen_slug(&subpen_slug)
                    .map_err(|e| AdminActionError::BadRequest(e.to_string()))?;
                let admin_pk = Ed25519PublicKey::from_hex(&admin_device_hex)
                    .map_err(|e| AdminActionError::BadRequest(e.to_string()))?;
                admin_pk
                    .validate()
                    .map_err(|e| AdminActionError::BadRequest(e.to_string()))?;
                let rec = ops::resolve_pen(&store, &req.pen_slug)
                    .map_err(map_ops_err)?
                    .clone();
                let state = load_verified_local_authority(&mut store, &rec)?;
                let Some(dev_rec) = state.active_devices().get(&admin_pk) else {
                    return Err(AdminActionError::NotFound(format!(
                        "Sub-Pen admin device {} is not an active device in pen '{}'",
                        admin_pk.to_hex(),
                        rec.pen_slug
                    )));
                };
                let Some((subpen_id, salt)) = rec.directory.as_ref().and_then(|d| {
                    d.subpens
                        .iter()
                        .find(|(_, profile)| profile.slug == subpen_slug)
                        .map(|(id, profile)| (*id, profile.scope_salt))
                }) else {
                    return Err(AdminActionError::NotFound(format!(
                        "Sub-Pen '{subpen_slug}' not found in pen '{}' directory",
                        rec.pen_slug
                    )));
                };
                let expected_commit = compute_dns_scope_commit(&rec.group_id, &subpen_slug, &salt)
                    .map_err(|e| AdminActionError::BadRequest(e.to_string()))?;
                if !state
                    .subpen_commits()
                    .get(&subpen_id)
                    .is_some_and(|c| c.ct_eq(&expected_commit))
                {
                    return Err(AdminActionError::BadRequest(format!(
                        "Sub-Pen '{subpen_slug}' is not active in Layer-0 state"
                    )));
                }
                let fp = ops::format_device_fingerprint(&admin_pk);
                let role = if dev_rec.is_host {
                    "SERVER"
                } else {
                    "PERSONAL DEVICE"
                };
                let (handle, device_name) = resolve_member_labels(&rec, &admin_pk);
                let pk_hex = admin_pk.to_hex();
                Ok(PreparedAdminPrompt {
                    prompt: OwnerMutationRequest {
                        kind: OwnerMutationKind::GrantSubPenAdmin,
                        pen_slug: rec.pen_slug.clone(),
                        target: format!("{subpen_slug}:{fp} ({pk_hex})"),
                        summary: format!(
                            "Grant SubPenAdmin on '{subpen_slug}' to {role} handle={handle} device={device_name} in pen {}",
                            rec.pen_slug
                        ),
                        reactivated_devices: Vec::new(),
                        requires_server_confirm: false,
                        expected_verify_code: None,
                    },
                    pinned_target: Some(format!("{subpen_slug}:{pk_hex}")),
                })
            }

            OwnerMutationKind::RotateOwner | OwnerMutationKind::RotateRecoveryKey => {
                Err(AdminActionError::BadRequest(
                    "recovery operations require the CLI (`hogman recover`) so 24-word phrases never enter the browser"
                        .to_owned(),
                ))
            }

            OwnerMutationKind::CreateInvite
            | OwnerMutationKind::ApproveDevice
            | OwnerMutationKind::AddShare
            | OwnerMutationKind::RemoveShare
            | OwnerMutationKind::IssueCertGrant => Err(AdminActionError::BadRequest(
                "use the dedicated /api/actions/* endpoint for this owner operation".to_owned(),
            )),
        },
    }
}
