//! Thin `hogman sync` CLI wrapper delegating to [`crate::ops::sync_pen_once_with_hostd_init`].

use std::path::Path;

use anyhow::bail;
use url::Url;

use hogman_dag::{Ed25519PublicKey, GroupId, format_device_name_for_render};

use crate::ops::{SyncPenOutcome, sync_pen_once_with_hostd_init};
use crate::state::{ClientStore, LocalFileKeychain, PendingNotice};

use super::CliContext;
use super::approve::{ApprovePromptIo, StdApproveIo};
use super::terminal::sanitize_cli_display;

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
        allow_insecure_http,
        config: crate::config::load_config(state_dir, allow_insecure_http).unwrap_or_default(),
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
    let keychain = LocalFileKeychain::open(ctx.state_dir.join("keys"))?;

    if group_id.is_some() || pen.is_some() {
        let selector = resolve_sync_selector(&store, group_id.as_deref(), pen.as_deref())?;
        let (out, auto_init) = sync_pen_once_with_hostd_init(
            &mut store,
            &keychain,
            &selector,
            registry,
            save_registry,
            ctx.allow_insecure_http,
        )
        .await?;
        emit_single_sync_output(ctx.json, &out, auto_init.as_deref(), io)?;
        clear_printed_pending_notices(&mut store, &out)?;
        return Ok(());
    }

    let mut pen_selectors: Vec<(String, String)> = store
        .list_pens()
        .into_iter()
        .map(|rec| (rec.pen_slug.clone(), rec.group_id.to_hex()))
        .collect();
    if pen_selectors.is_empty() {
        bail!("no local pens found; run 'hogman init' or 'hogman join' first");
    }
    pen_selectors.sort();

    let total = pen_selectors.len();
    let mut outcomes = Vec::with_capacity(total);
    let mut failures = Vec::new();
    for (slug, gid_hex) in pen_selectors {
        match sync_pen_once_with_hostd_init(
            &mut store,
            &keychain,
            &gid_hex,
            registry.clone(),
            save_registry,
            ctx.allow_insecure_http,
        )
        .await
        {
            Ok((out, auto_init)) => {
                if !ctx.json {
                    io.write_output(&format_sync_outcome_plain(&out, auto_init.as_deref()))?;
                    clear_printed_pending_notices(&mut store, &out)?;
                }
                outcomes.push((out, auto_init));
            }
            Err(err) => {
                if total == 1 {
                    return Err(err);
                }
                eprintln!("Failed syncing pen '{slug}' ({gid_hex}): {err}");
                failures.push(format!("{slug}: {err}"));
            }
        }
    }

    if ctx.json {
        let rows: Vec<serde_json::Value> = outcomes
            .iter()
            .map(|(out, auto_init)| sync_outcome_json(out, auto_init.as_deref()))
            .collect();
        io.write_output(&format!(
            "{}\n",
            serde_json::to_string_pretty(&serde_json::json!({
                "pens": rows,
            }))?
        ))?;
        for (out, _) in &outcomes {
            clear_printed_pending_notices(&mut store, out)?;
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

/// Clears ONLY the exact [`PendingNotice`] items that were just printed by `hogman sync`
/// atomically (leaving any concurrently queued newer notices intact, `#4665` §2).
fn clear_printed_pending_notices(
    store: &mut ClientStore,
    out: &SyncPenOutcome,
) -> anyhow::Result<()> {
    if out.pending_notices.is_empty() {
        return Ok(());
    }
    let printed = out.pending_notices.clone();
    store.mutate_pen_atomic(&out.group_id, |rec| {
        rec.pending_notices.retain(|n| !printed.contains(n));
        Ok(())
    })?;
    Ok(())
}

fn sync_outcome_json(out: &SyncPenOutcome, auto_init_path: Option<&Path>) -> serde_json::Value {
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
        "layer0_revocation_confirmed": out.layer0_revocation_confirmed,
        "registry_access_denied": out.registry_access_denied,
        "allowed_relay_urls": out.allowed_relay_urls,
        "new_member_devices": out.new_member_devices,
        "hosting_enabled_notice": out.hosting_enabled_notice,
        "pending_notices": out.pending_notices,
        "committed_owner_ek": out.committed_owner_ek,
    });
    if let Some(cfg_path) = auto_init_path
        && let Some(map) = obj.as_object_mut()
    {
        map.insert(
            "auto_initialized_hostd_config".to_owned(),
            serde_json::json!(cfg_path),
        );
    }
    obj
}

fn emit_single_sync_output<IO: ApprovePromptIo>(
    json: bool,
    out: &SyncPenOutcome,
    auto_init_path: Option<&Path>,
    io: &mut IO,
) -> anyhow::Result<()> {
    if json {
        io.write_output(&format!(
            "{}\n",
            serde_json::to_string_pretty(&sync_outcome_json(out, auto_init_path))?
        ))?;
    } else {
        io.write_output(&format_sync_outcome_plain(out, auto_init_path))?;
    }
    Ok(())
}

fn format_notice_device_name(raw: &str, pk_hex: &str) -> String {
    match Ed25519PublicKey::from_hex(pk_hex) {
        Ok(pk) => sanitize_cli_display(&format_device_name_for_render(raw, &pk)),
        Err(_) => sanitize_cli_display(raw),
    }
}

fn format_sync_outcome_plain(out: &SyncPenOutcome, auto_init_path: Option<&Path>) -> String {
    let mut rendered = String::new();
    if out.revoked {
        rendered.push_str(&format!(
            "Device {} revoked in Layer-0 at seq={} (GMK wiped; pen Quarantined).\n",
            out.device_pubkey.to_hex(),
            out.head_seq
        ));
    } else if out.frozen {
        rendered.push_str(&format!(
            "Pen {} frozen by verified Layer-0 equivocation at seq={} (GMK wiped pending RotateOwner).\n",
            out.group_id.to_hex(),
            out.head_seq
        ));
    } else if out.registry_access_denied {
        rendered.push_str(&format!(
            "Registry denied access (HTTP 403) for device {} in pen {} without signed Layer-0 revocation; local GMK and state preserved.\n",
            out.device_pubkey.to_hex(),
            out.group_id.to_hex()
        ));
    } else {
        rendered.push_str(&format!(
            "Synced pen '{}' ({}, head_seq={}, owner_epoch={}, gmk_epoch={}, dir_seq={}, wrap={} B, GMK unwrapped OK).\n",
            out.pen_slug,
            out.group_id.to_hex(),
            out.head_seq,
            out.owner_epoch,
            out.gmk_epoch,
            out.directory_seq,
            out.wrapped_gmk_bytes,
        ));
        if out.committed_owner_ek {
            rendered.push_str(&format!(
                "Upgraded pen '{}' with Layer-0 owner_ek commitment (enables 'hogman device add').\n",
                sanitize_cli_display(&out.pen_slug),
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
                        "Notice: new device \"{}\" ({}) was added to your account '{}' in pen '{}'. If you did not request this, contact your pen owner.\n",
                        format_notice_device_name(device_name, device_pubkey_hex),
                        sanitize_cli_display(fingerprint),
                        sanitize_cli_display(handle),
                        sanitize_cli_display(&out.pen_slug),
                    ));
                }
                PendingNotice::HostingEnabled => {
                    rendered.push_str(&format!(
                        "Hosting enabled for this device in pen '{}'; run 'hogman share' to start.\n",
                        sanitize_cli_display(&out.pen_slug),
                    ));
                }
            }
        }
        if let Some(cfg_path) = auto_init_path {
            rendered.push_str(&format!(
                "Initialized hostd config {} — hogman-hostd will start automatically.\n",
                cfg_path.display()
            ));
        }
    }
    rendered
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
                anyhow::anyhow!("unpinned pen {gid_hex}; run `hogman init` or `hogman join` first")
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
        (None, None) => bail!("no local pens found; run 'hogman init' or 'hogman join' first"),
    }
}
