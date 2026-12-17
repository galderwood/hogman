//! Thin `hogman sync` CLI wrapper delegating to [`crate::ops::sync_pen_once`].

use anyhow::bail;
use url::Url;

use hogman_dag::GroupId;

use crate::ops::sync_pen_once;
use crate::state::{ClientStore, LocalFileKeychain};

use super::CliContext;

pub(super) async fn run_sync(
    ctx: &CliContext,
    group_id: Option<String>,
    pen: Option<String>,
    registry: Option<Url>,
    save_registry: bool,
) -> anyhow::Result<()> {
    let mut store = ClientStore::open(ctx.state_dir.clone())?;
    let selector = resolve_sync_selector(&store, group_id.as_deref(), pen.as_deref())?;
    let keychain = LocalFileKeychain::open(ctx.state_dir.join("keys"))?;

    let out = sync_pen_once(
        &mut store,
        &keychain,
        &selector,
        registry,
        save_registry,
        ctx.allow_insecure_http,
    )
    .await?;

    if ctx.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "group_id": out.group_id.to_hex(),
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
            }))?
        );
    } else if out.revoked {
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
            "Synced pen {} (head_seq={}, owner_epoch={}, gmk_epoch={}, dir_seq={}, wrap={} B, GMK unwrapped OK).",
            out.group_id.to_hex(),
            out.head_seq,
            out.owner_epoch,
            out.gmk_epoch,
            out.directory_seq,
            out.wrapped_gmk_bytes,
        );
    }
    Ok(())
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
        (None, None) => bail!("pass either --group-id <hex64> or --pen <slug>"),
    }
}
