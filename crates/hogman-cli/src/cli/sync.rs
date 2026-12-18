//! Thin `hogman sync` CLI wrapper delegating to [`crate::ops::sync_pen_once_with_hostd_init`].

use std::path::Path;

use anyhow::bail;
use url::Url;

use hogman_dag::GroupId;

use crate::ops::{SyncPenOutcome, sync_pen_once_with_hostd_init};
use crate::state::{ClientStore, LocalFileKeychain};

use super::CliContext;
use super::terminal::sanitize_cli_display;

pub(super) async fn run_sync(
    ctx: &CliContext,
    group_id: Option<String>,
    pen: Option<String>,
    registry: Option<Url>,
    save_registry: bool,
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
        emit_single_sync_output(ctx.json, &out, auto_init.as_deref())?;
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
                    print_sync_outcome_plain(&out, auto_init.as_deref());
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
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "pens": rows,
            }))?
        );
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

fn emit_single_sync_output(
    json: bool,
    out: &SyncPenOutcome,
    auto_init_path: Option<&Path>,
) -> anyhow::Result<()> {
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&sync_outcome_json(out, auto_init_path))?
        );
    } else {
        print_sync_outcome_plain(out, auto_init_path);
    }
    Ok(())
}

fn print_sync_outcome_plain(out: &SyncPenOutcome, auto_init_path: Option<&Path>) {
    if out.revoked {
        println!(
            "Device {} revoked in Layer-0 at seq={} (GMK wiped; pen Quarantined).",
            out.device_pubkey.to_hex(),
            out.head_seq
        );
    } else if out.frozen {
        println!(
            "Pen {} frozen by verified Layer-0 equivocation at seq={} (GMK wiped pending RotateOwner).",
            out.group_id.to_hex(),
            out.head_seq
        );
    } else if out.registry_access_denied {
        println!(
            "Registry denied access (HTTP 403) for device {} in pen {} without signed Layer-0 revocation; local GMK and state preserved.",
            out.device_pubkey.to_hex(),
            out.group_id.to_hex()
        );
    } else {
        println!(
            "Synced pen '{}' ({}, head_seq={}, owner_epoch={}, gmk_epoch={}, dir_seq={}, wrap={} B, GMK unwrapped OK).",
            out.pen_slug,
            out.group_id.to_hex(),
            out.head_seq,
            out.owner_epoch,
            out.gmk_epoch,
            out.directory_seq,
            out.wrapped_gmk_bytes,
        );
        if out.committed_owner_ek {
            println!(
                "Upgraded pen '{}' with Layer-0 owner_ek commitment (enables 'hogman device add').",
                sanitize_cli_display(&out.pen_slug),
            );
        }
        for dev in &out.new_member_devices {
            println!(
                "Notice: new device \"{}\" ({}) was added to your account '{}' in pen '{}'. If you did not request this, contact your pen owner.",
                sanitize_cli_display(&dev.device_name),
                dev.fingerprint,
                sanitize_cli_display(&dev.handle),
                sanitize_cli_display(&out.pen_slug),
            );
        }
        if out.hosting_enabled_notice {
            println!(
                "Hosting enabled for this device in pen '{}'; run 'hogman share' to start.",
                sanitize_cli_display(&out.pen_slug),
            );
        }
        if let Some(cfg_path) = auto_init_path {
            println!(
                "Initialized hostd config {} — hogman-hostd will start automatically.",
                cfg_path.display()
            );
        }
    }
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
