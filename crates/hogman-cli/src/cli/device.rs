//! Member-initiated `hogman device add` CLI command handler (`#4664`, `#4665` §2).

use crate::config::resolve_effective_pen_arg;
use crate::ops::{DEFAULT_DEVICE_ADD_TTL_SECS, create_device_add_invite};
use crate::state::{ClientStore, LocalFileKeychain};

use super::terminal::sanitize_cli_display;
use super::{CliContext, DeviceCommand, note_implicit_pen};

pub(super) async fn run_device(ctx: &CliContext, action: DeviceCommand) -> anyhow::Result<()> {
    match action {
        DeviceCommand::Add { pen, ttl_secs } => {
            let mut store = ClientStore::open(ctx.state_dir.clone())?;
            let keychain = LocalFileKeychain::open(ctx.state_dir.join("keys"))?;
            let resolved = resolve_effective_pen_arg(&store, &ctx.config, pen.as_deref(), true)?;
            note_implicit_pen(ctx, &resolved);

            let effective_ttl = ttl_secs.unwrap_or(DEFAULT_DEVICE_ADD_TTL_SECS);
            let out = create_device_add_invite(
                &mut store,
                &keychain,
                &resolved.pen,
                effective_ttl,
                ctx.allow_insecure_http,
            )
            .await?;

            if ctx.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "group_id": out.group_id.to_hex(),
                        "pen_slug": out.pen_slug,
                        "genesis_hash": out.genesis_hash.to_hex(),
                        "pk_owner": out.pk_owner.to_hex(),
                        "requester_device_pubkey": out.requester_device_pubkey.to_hex(),
                        "invite_id": out.invite_id.to_hex(),
                        "expires_at_unix": out.expires_at_unix,
                        "is_device_add": true,
                        "invite_token_oob": &*out.invite_token_oob,
                    }))?
                );
            } else {
                println!(
                    "Created single-use device-add code for pen '{}' (expires_at: {}):",
                    sanitize_cli_display(&out.pen_slug),
                    out.expires_at_unix,
                );
                println!("  {}", &*out.invite_token_oob);
                println!(
                    "On your new device, run `hogman join` and enter this code, then ask your pen owner to approve it."
                );
            }
            Ok(())
        }
    }
}
