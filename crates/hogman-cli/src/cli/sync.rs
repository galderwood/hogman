//! Thin `hogman sync` CLI wrapper delegating to [`crate::ops::sync_pen_once`].

use std::path::Path;

use anyhow::bail;
use url::Url;

use hogman_dag::{Ed25519PublicKey, GroupId, format_device_name_for_render};

use crate::ops::{SyncPenOutcome, sync_pen_once};
use crate::state::{ClientStore, OwnerKeyVaultStore, PendingNotice, SessionDeviceKeychains};

use super::knock::{ApprovePromptIo, StdApproveIo};
use super::owner_unlock::{PasswordSource, reconcile_and_unlock_pen_record};
use super::style;
use super::terminal::sanitize_cli_display;
use super::{CliContext, format_revoked_published_waker_warning_with_dir};

pub(super) async fn run_sync(
    ctx: &CliContext,
    group_id: Option<String>,
    pen: Option<String>,
    registry: Option<Url>,
    save_registry: bool,
) -> anyhow::Result<()> {
    let mut std_io = StdApproveIo;
    run_sync_with_io(ctx, group_id, pen, registry, save_registry, &mut std_io).await
}

/// Executes `hogman sync` against an explicit [`ApprovePromptIo`] for deterministic tests
/// verifying pending-notice surfacing and post-print atomic clearing (`#4665` §2).
#[allow(clippy::too_many_arguments)]
pub async fn execute_sync_with_io<IO: ApprovePromptIo>(
    state_dir: &Path,
    allow_insecure_http: bool,
    json: bool,
    group_id: Option<String>,
    pen: Option<String>,
    registry: Option<Url>,
    save_registry: bool,
    io: &mut IO,
) -> anyhow::Result<()> {
    let ctx = CliContext {
        state_dir: state_dir.to_path_buf(),
        using_default_state_dir: false,
        json,
        verbose: false,
        allow_insecure_http,
        password_file: None,
        config: crate::config::load_config(state_dir, allow_insecure_http)?,
    };
    run_sync_with_io(&ctx, group_id, pen, registry, save_registry, io).await
}

async fn run_sync_with_io<IO: ApprovePromptIo>(
    ctx: &CliContext,
    group_id: Option<String>,
    pen: Option<String>,
    registry: Option<Url>,
    save_registry: bool,
    io: &mut IO,
) -> anyhow::Result<()> {
    let mut store = ClientStore::open(ctx.state_dir.clone())?;
    let keychain = SessionDeviceKeychains::open(&ctx.state_dir)?;
    let pw_source = PasswordSource::from_cli(ctx.password_file.as_deref(), ctx.json);

    if group_id.is_some() || pen.is_some() {
        let selector = resolve_sync_selector(&store, group_id.as_deref(), pen.as_deref())?;
        let out = sync_pen_once(
            &mut store,
            &keychain,
            &selector,
            registry,
            save_registry,
            ctx.allow_insecure_http,
        )
        .await?;
        maybe_promote_matching_sealed_pending_vault(&mut store, &keychain, out.group_id, &pw_source)?;
        emit_revoked_published_waker_warnings(&out, io)?;
        let notices_rendered = emit_single_sync_output(ctx.json, ctx.verbose, &out, io)?;
        if notices_rendered {
            clear_printed_pending_notices(&mut store, &out)?;
        }
        return Ok(());
    }

    let mut pen_selectors: Vec<(String, String)> = store
        .list_pens()
        .into_iter()
        .map(|rec| (rec.pen_slug.clone(), rec.group_id.to_hex()))
        .collect();
    if pen_selectors.is_empty() {
        bail!("no local pens found; run 'hogman init' or 'hogman knock' first");
    }
    pen_selectors.sort();

    let total = pen_selectors.len();
    let mut outcomes = Vec::with_capacity(total);
    let mut failures = Vec::new();
    let mut emitted_any = false;
    for (slug, gid_hex) in pen_selectors {
        match sync_pen_once(
            &mut store,
            &keychain,
            &gid_hex,
            registry.clone(),
            save_registry,
            ctx.allow_insecure_http,
        )
        .await
        {
            Ok(out) => {
                if let Err(err) = maybe_promote_matching_sealed_pending_vault(
                    &mut store,
                    &keychain,
                    out.group_id,
                    &pw_source,
                ) {
                    let safe_slug = sanitize_cli_display(&slug);
                    eprintln!(
                        "Warning: pending owner vault promotion deferred for pen '{safe_slug}': {err}"
                    );
                }
                emit_revoked_published_waker_warnings(&out, io)?;
                if !ctx.json {
                    let (rendered, notices_rendered) =
                        format_sync_outcome(&out, ctx.verbose, io.use_stdout_color());
                    if emitted_any {
                        io.write_output("\n")?;
                    }
                    io.write_output(&rendered)?;
                    emitted_any = true;
                    if notices_rendered {
                        clear_printed_pending_notices(&mut store, &out)?;
                    }
                }
                outcomes.push(out);
            }
            Err(err) => {
                if total == 1 {
                    return Err(err);
                }
                let safe_slug = sanitize_cli_display(&slug);
                let safe_err = sanitize_cli_display(&crate::registry_client::redact_invite_tokens(
                    &format!("{err:#}"),
                ));
                eprintln!("Failed syncing pen '{safe_slug}': {safe_err}");
                failures.push(format!("{safe_slug}: {safe_err}"));
            }
        }
    }

    if ctx.json {
        let rows: Vec<serde_json::Value> = outcomes.iter().map(sync_outcome_json).collect();
        io.write_output(&format!(
            "{}\n",
            serde_json::to_string_pretty(&serde_json::json!({
                "pens": rows,
            }))?
        ))?;
        for out in &outcomes {
            if can_clear_pending_notices_after_sync(out) {
                clear_printed_pending_notices(&mut store, out)?;
            }
        }
    }

    if !failures.is_empty() {
        bail!(
            "failed syncing {} pen(s): {}",
            failures.len(),
            failures.join("; ")
        );
    }
    Ok(())
}

/// Promotes a staged `pending-owner-vault-<gid>.key` interactively after `hogman sync` ONLY
/// when its authenticated cleartext `public_meta` matches the pen's verified Layer-0 active
/// `pk_owner` or `owner_ek_hash`. Never prompts on ordinary locked pens without a matching
/// staged recovery bundle.
fn maybe_promote_matching_sealed_pending_vault(
    store: &mut ClientStore,
    keychain: &SessionDeviceKeychains,
    group_id: GroupId,
    pw_source: &PasswordSource<'_>,
) -> anyhow::Result<()> {
    let Some(hdr) = keychain.inspect_sealed_pending_owner_vault(group_id)? else {
        return Ok(());
    };
    let Some(state) = store.load_pen_authority_log_readonly(&group_id)? else {
        return Ok(());
    };
    let pk_matches = hdr.public_meta.pk_owner == Some(state.pk_owner());
    let ek_matches = state.owner_ek_hash().is_some()
        && hdr.public_meta.owner_ek_hash == state.owner_ek_hash().copied();
    if pk_matches || ek_matches {
        reconcile_and_unlock_pen_record(store, keychain, group_id, false, pw_source)?;
    }
    Ok(())
}

fn emit_revoked_published_waker_warnings<IO: ApprovePromptIo>(
    out: &SyncPenOutcome,
    io: &mut IO,
) -> anyhow::Result<()> {
    if out.revoked || out.frozen || out.pending_delete || out.registry_access_denied {
        return Ok(());
    }
    for rw in &out.revoked_published_wakers {
        let warning = format_revoked_published_waker_warning_with_dir(rw, out.directory.as_ref());
        io.write_prompt(&format!("{warning}\n"))?;
    }
    Ok(())
}

/// Returns `true` iff `out` represents a clean verified sync display where clearing
/// `pending_notices` is safe (`N3`: NEVER clear notices on `registry_access_denied`, `revoked`,
/// or `frozen` outcomes).
fn can_clear_pending_notices_after_sync(out: &SyncPenOutcome) -> bool {
    !out.pending_notices.is_empty()
        && !out.revoked
        && !out.frozen
        && !out.pending_delete
        && !out.registry_access_denied
}

/// Clears ONLY the exact [`PendingNotice`] items that were just rendered by `hogman sync`
/// atomically (leaving any concurrently queued newer notices intact, `#4665` §2, `N3`).
fn clear_printed_pending_notices(
    store: &mut ClientStore,
    out: &SyncPenOutcome,
) -> anyhow::Result<()> {
    if !can_clear_pending_notices_after_sync(out) {
        return Ok(());
    }
    let printed = out.pending_notices.clone();
    let printed_overflow_count: u64 = printed
        .iter()
        .filter_map(|n| match n {
            PendingNotice::NewMemberDeviceOverflow { count } => Some(*count),
            _ => None,
        })
        .fold(0u64, u64::saturating_add);
    store.mutate_pen_atomic(&out.group_id, |rec| {
        rec.pending_notices.retain_mut(|n| match n {
            PendingNotice::NewMemberDeviceOverflow { count } if printed_overflow_count > 0 => {
                if *count > printed_overflow_count {
                    *count -= printed_overflow_count;
                    true
                } else {
                    false
                }
            }
            other => !printed.contains(other),
        });
        Ok(())
    })?;
    Ok(())
}

fn sync_outcome_json(out: &SyncPenOutcome) -> serde_json::Value {
    let mut obj = serde_json::json!({
        "group_id": out.group_id.to_hex(),
        "pen_slug": out.pen_slug,
        "head_seq": out.head_seq,
        "owner_epoch": out.owner_epoch,
        "gmk_epoch": out.gmk_epoch,
        "directory_seq": out.directory_seq,
        "device_pubkey": out.device_pubkey.to_hex(),
        "wrapped_gmk_bytes": out.wrapped_gmk_bytes,
        "gmk_unwrap_ok": out.gmk_unwrap_ok,
        "revoked": out.revoked,
        "pending_delete": out.pending_delete,
        "layer0_revocation_confirmed": out.layer0_revocation_confirmed,
        "registry_access_denied": out.registry_access_denied,
        "allowed_relay_urls": out.allowed_relay_urls,
        "new_member_devices": out.new_member_devices,
        "hosting_enabled_notice": out.hosting_enabled_notice,
        "pending_notices": out.pending_notices,
        "committed_owner_ek": out.committed_owner_ek,
    });
    if out.self_revokes_since_gmk_rotation > 0
        && let Some(map) = obj.as_object_mut()
    {
        map.insert(
            "self_revokes_since_gmk_rotation".to_owned(),
            serde_json::json!(out.self_revokes_since_gmk_rotation),
        );
    }
    obj
}

fn emit_single_sync_output<IO: ApprovePromptIo>(
    json: bool,
    verbose: bool,
    out: &SyncPenOutcome,
    io: &mut IO,
) -> anyhow::Result<bool> {
    if json {
        io.write_output(&format!(
            "{}\n",
            serde_json::to_string_pretty(&sync_outcome_json(out))?
        ))?;
        Ok(can_clear_pending_notices_after_sync(out))
    } else {
        let (rendered, notices_rendered) = format_sync_outcome(out, verbose, io.use_stdout_color());
        io.write_output(&rendered)?;
        Ok(notices_rendered)
    }
}

fn format_notice_device_name(raw: &str, pk_hex: &str) -> String {
    match Ed25519PublicKey::from_hex(pk_hex) {
        Ok(pk) => sanitize_cli_display(&format_device_name_for_render(raw, &pk)),
        Err(_) => sanitize_cli_display(raw),
    }
}

/// Renders a human-readable sync summary and returns `(rendered, notices_rendered)` where
/// `notices_rendered` is `true` ONLY when `out.pending_notices` were actually rendered on a
/// clean verified sync (NEVER on `revoked`, `frozen`, or `registry_access_denied` outcomes, `N3`).
fn format_sync_outcome(out: &SyncPenOutcome, verbose: bool, use_color: bool) -> (String, bool) {
    let mut rendered = String::new();
    let mut notices_rendered = false;
    let safe_slug = sanitize_cli_display(&out.pen_slug);
    let dev_fp = style::short_hex_fingerprint(&out.device_pubkey.to_hex());

    if out.revoked {
        if verbose {
            rendered.push_str(&format!(
                "Device {} revoked in Layer-0 at seq={} (GMK wiped; pen Quarantined).\n",
                out.device_pubkey.to_hex(),
                out.head_seq
            ));
        } else {
            rendered.push_str(&format!(
                "{} Device [{dev_fp}] revoked in pen '{safe_slug}' at seq {} (GMK wiped; pen quarantined).\n",
                style::error("!", use_color),
                out.head_seq,
            ));
        }
    } else if out.frozen {
        if verbose {
            rendered.push_str(&format!(
                "Pen {} frozen by verified Layer-0 equivocation at seq={} (GMK wiped pending RotateOwner).\n",
                out.group_id.to_hex(),
                out.head_seq
            ));
        } else {
            rendered.push_str(&format!(
                "{} Pen '{safe_slug}' frozen by verified Layer-0 equivocation at seq {} (GMK wiped pending `hogman recover`).\n",
                style::error("!", use_color),
                out.head_seq,
            ));
        }
    } else if out.pending_delete {
        if verbose {
            rendered.push_str(&format!(
                "Pen '{safe_slug}' ({}) is pending deletion at seq={} (GMK wiped; cancel within 72 hours with `hogman pen cancel-delete {safe_slug}`).\n",
                out.group_id.to_hex(),
                out.head_seq,
            ));
        } else {
            rendered.push_str(&format!(
                "{} Pen '{safe_slug}' is pending deletion at seq {} (GMK wiped; cancel within 72 hours with `hogman pen cancel-delete {safe_slug}`).\n",
                style::warn("!", use_color),
                out.head_seq,
            ));
        }
    } else if out.registry_access_denied {
        if verbose {
            rendered.push_str(&format!(
                "Registry denied access (HTTP 403) for device {} in pen {} without signed Layer-0 revocation; local GMK and state preserved.\n",
                out.device_pubkey.to_hex(),
                out.group_id.to_hex()
            ));
        } else {
            rendered.push_str(&format!(
                "{} Registry denied access (HTTP 403) for device [{dev_fp}] in pen '{safe_slug}' without signed Layer-0 revocation; local GMK and state preserved.\n",
                style::warn("!", use_color),
            ));
        }
    } else {
        if verbose {
            rendered.push_str(&format!(
                "Synced pen '{safe_slug}' ({}, head_seq={}, owner_epoch={}, gmk_epoch={}, dir_seq={}, wrap={} B, GMK unwrapped OK).\n",
                out.group_id.to_hex(),
                out.head_seq,
                out.owner_epoch,
                out.gmk_epoch,
                out.directory_seq,
                out.wrapped_gmk_bytes,
            ));
        } else {
            rendered.push_str(&format!(
                "{} Synced pen '{}' (seq {}, epoch {})\n",
                style::ok("✓", use_color),
                style::pen_name(&safe_slug, use_color),
                out.head_seq,
                out.gmk_epoch,
            ));
        }
        if out.committed_owner_ek {
            rendered.push_str(&format!(
                "  Upgraded pen '{safe_slug}' with Layer-0 owner_ek commitment (enables member own-device enrollment via 'hogman open --own-device').\n",
            ));
        }
        // Surface ALL persisted pending notices (both newly detected and previously queued by daemon).
        for notice in &out.pending_notices {
            match notice {
                PendingNotice::NewMemberDevice {
                    handle,
                    device_name,
                    device_pubkey_hex,
                    fingerprint,
                } => {
                    rendered.push_str(&format!(
                        "  Notice: new device \"{}\" ({}) was added to your account '{}' in pen '{safe_slug}'.\n  If you did not request this, contact your pen owner.\n",
                        format_notice_device_name(device_name, device_pubkey_hex),
                        sanitize_cli_display(fingerprint),
                        sanitize_cli_display(handle),
                    ));
                }
                PendingNotice::NewMemberDeviceOverflow { count } => {
                    let wrapped = style::wrap_indented(
                        &format!(
                            "{count} additional new device(s) were added to your account in pen '{safe_slug}' (notice queue cap reached). Run 'hogman status' and contact your pen owner if unrecognized."
                        ),
                        style::WRAP_WIDTH,
                        "  Notice: ",
                        "          ",
                    );
                    rendered.push_str(&format!("{wrapped}\n"));
                }
                PendingNotice::HostingEnabled => {
                    rendered.push_str(&format!(
                        "  Hosting enabled for this device in pen '{safe_slug}'; run 'hogman share' to start.\n",
                    ));
                }
            }
        }
        notices_rendered = !out.pending_notices.is_empty();
        if out.self_revokes_since_gmk_rotation > 0 {
            let prefix = format!("  {} ", style::warn("Notice:", use_color));
            let body = format!(
                "{} device(s) left via self-revocation since the last GMK rotation (pen '{safe_slug}', gmk_epoch={}). Live access is revoked; directory metadata key clears at the next kick of a remaining device, or immediately via `hogman recover --pen {safe_slug} --keep-device <pubkey>...` (requires your 24-word recovery phrase and replaces the owner key).",
                out.self_revokes_since_gmk_rotation, out.gmk_epoch,
            );
            rendered.push_str(&format!(
                "{}\n",
                style::wrap_indented(&body, style::WRAP_WIDTH, &prefix, "    ")
            ));
        }
    }
    (rendered, notices_rendered)
}

fn resolve_sync_selector(
    store: &ClientStore,
    group_id: Option<&str>,
    pen: Option<&str>,
) -> anyhow::Result<String> {
    match (group_id, pen) {
        (Some(gid_hex), Some(slug)) => {
            let gid = GroupId::from_hex(gid_hex)?;
            let by_gid = store.get_pen(&gid).ok_or_else(|| {
                anyhow::anyhow!("unpinned pen {gid_hex}; run `hogman init` or `hogman knock` first")
            })?;
            if by_gid.pen_slug != slug {
                bail!(
                    "--group-id {gid_hex} refers to pen '{}', not '--pen {slug}'",
                    by_gid.pen_slug
                );
            }
            Ok(gid_hex.to_owned())
        }
        (Some(gid_hex), None) => Ok(gid_hex.to_owned()),
        (None, Some(slug)) => Ok(slug.to_owned()),
        (None, None) => bail!("no local pens found; run 'hogman init' or 'hogman knock' first"),
    }
}
