//! `clap` command-line interface definition and command execution for `hogman` V2.

mod admission;
mod approve;
mod args;
mod browser_setup;
mod cli_handoff;
mod device;
mod invite;
mod kick;
mod open;
mod pen;
pub(crate) mod runtime;
mod server;
mod service;
pub(crate) mod share;
mod status;
pub(crate) mod style;
mod subpen;
mod sync;
mod terminal;
mod update;

#[cfg(test)]
mod tests;

use std::ffi::OsStr;
use std::path::PathBuf;

use anyhow::bail;
use tracing::warn;

use crate::config::{HogmanConfig, ResolvedPenArg, load_config};
use crate::ops::{
    load_or_init_master_seed, parse_and_validate_relays, store_device_hybrid_kem, store_pen_gmk,
};

pub use admission::{
    DEFAULT_SIGNUP_URL, admit_pen_via_signup, read_admission_voucher_file, read_claim_code_file,
    validate_pig_claim_code, validate_signup_url,
};
pub use approve::{
    ApprovePromptIo, VERIFY_CODE_PROMPT, execute_approve_with_io, execute_approve_with_options_io,
};
pub use args::{
    BrowserTarget, Cli, CliGameProto, Commands, DeviceCommand, GameCommand, HostdCommand,
    MemberCommand, PenCommand, ServerCommand, ServiceCommand, ShareArgs, ShareCommand,
    SubpenCommand,
};
pub use invite::{
    POSITIONAL_INVITE_ARGV_WARNING, execute_join_with_secret, resolve_join_prompts_with_io,
    resolve_join_prompts_with_proposal_io,
};
pub use kick::execute_kick_with_io;
pub use pen::{
    B2_BACKUP_RETENTION_DISCLOSURE, CLAIM_CODE_UNUSED_NOTICE, POSITIONAL_CLAIM_CODE_ARGV_WARNING,
    execute_leave_pen_with_io, execute_pen_cancel_delete_with_io, execute_pen_delete_with_io,
    resolve_init_prompts_with_io, resolve_init_prompts_with_proposal_io,
};
pub use runtime::run_native_host_multicall;
#[cfg(test)]
pub(crate) use runtime::spawn_native_snapshot_watcher;
pub use server::execute_server_with_io;
pub use service::{AutoSetupReport, run_post_enrollment_setup};
pub use status::{
    DeviceStatusView, MemberStatusView, PenStatusView, PendingNoticeStatusView, StatusReport,
    SubpenStatusView, build_status_report, render_status_plain,
};
pub use subpen::execute_subpen_with_io;
pub use sync::execute_sync_with_io;
pub use terminal::{
    DEVICE_NAME_VISIBILITY_HINT, default_device_name, default_device_name_with_config,
    prompt_device_name_proposal_with_io, prompt_device_name_with_io, prompt_handle_with_io,
    prompt_pen_name_with_io, propose_default_device_name, propose_default_device_name_with_config,
    resolve_default_device_name_non_interactive, sanitize_cli_display,
};

/// Production Hogman V2 dedicated pen apex domain (`p.hogpen.network`).
pub use hogman_dag::DEFAULT_PEN_APEX;

/// Default registry URL placeholder used when `--registry` is omitted.
pub const DEFAULT_REGISTRY_URL: &str = "https://registry.hogman.network";

pub(crate) struct CliContext {
    pub(crate) state_dir: PathBuf,
    pub(crate) using_default_state_dir: bool,
    pub(crate) json: bool,
    pub(crate) verbose: bool,
    pub(crate) allow_insecure_http: bool,
    pub(crate) config: HogmanConfig,
}

fn note_implicit_pen(ctx: &CliContext, resolved: &ResolvedPenArg) {
    if resolved.implicit && !ctx.json {
        eprintln!("pen: {}", sanitize_cli_display(&resolved.pen));
    }
}

fn resolve_default_state_dir(
    xdg_state_home: Option<&OsStr>,
    home: Option<&OsStr>,
) -> anyhow::Result<PathBuf> {
    if let Some(xdg) = xdg_state_home
        && !xdg.is_empty()
    {
        return Ok(PathBuf::from(xdg).join("hogman"));
    }
    if let Some(home) = home
        && !home.is_empty()
    {
        return Ok(PathBuf::from(home).join(".hogman"));
    }
    bail!(
        "cannot determine local Hogman state directory: neither XDG_STATE_HOME nor HOME is set \
         (pass --state-dir or set HOGMAN_STATE_DIR explicitly)"
    )
}

/// Resolves the default local state directory cleanly without embedding personal paths
/// or falling back to world-shared `/tmp`.
pub fn default_state_dir() -> anyhow::Result<PathBuf> {
    let xdg = std::env::var_os("XDG_STATE_HOME");
    let home = std::env::var_os("HOME");
    #[cfg(windows)]
    {
        if xdg.as_deref().is_none_or(|v| v.is_empty())
            && home.as_deref().is_none_or(|v| v.is_empty())
        {
            if let Some(local_app_data) = std::env::var_os("LOCALAPPDATA")
                && !local_app_data.is_empty()
            {
                return Ok(PathBuf::from(local_app_data).join("hogman"));
            }
            if let Some(user_profile) = std::env::var_os("USERPROFILE")
                && !user_profile.is_empty()
            {
                return Ok(PathBuf::from(user_profile).join(".hogman"));
            }
        }
    }
    resolve_default_state_dir(xdg.as_deref(), home.as_deref())
}

/// Executes a parsed [`Cli`] invocation.
pub async fn run_cli(cli: Cli) -> anyhow::Result<()> {
    if cli.allow_insecure_http {
        warn!(
            "--allow-insecure-http is active; plaintext http:// control-plane URLs are restricted strictly to loopback hosts and must not be used in production"
        );
    }
    let using_default_state_dir = cli.state_dir.is_none();
    let state_dir = match cli.state_dir {
        Some(dir) => dir,
        None => default_state_dir()?,
    };
    let is_doctor = matches!(cli.command, Commands::Doctor { .. });
    let config = if is_doctor {
        load_config(&state_dir, cli.allow_insecure_http).unwrap_or_default()
    } else {
        load_config(&state_dir, cli.allow_insecure_http)?
    };
    if !is_doctor && let Some(notice) = config.format_non_default_endpoint_notice() {
        eprintln!("{notice}");
    }
    let default_sock = config
        .socket
        .as_deref()
        .map(PathBuf::from)
        .unwrap_or_else(|| state_dir.join("daemon.sock"));
    let ctx = CliContext {
        state_dir,
        using_default_state_dir,
        json: cli.json,
        verbose: cli.verbose,
        allow_insecure_http: cli.allow_insecure_http,
        config,
    };

    match cli.command {
        Commands::Init {
            code,
            code_flag,
            pen,
            name,
            apex,
            handle,
            device_name,
            registry,
            relays,
            server,
            client_only,
            no_browser_open,
            offline,
            no_service,
            no_browser_setup,
            admission_voucher_file,
            claim_code_file,
            claim_code_stdin,
            email,
            signup_url,
        } => {
            Box::pin(pen::run_init_with_verbosity(
                &ctx,
                pen::InitCommandArgs {
                    code: code.or(code_flag),
                    pen,
                    name,
                    apex,
                    handle,
                    device_name,
                    registry,
                    relays,
                    server,
                    client_only,
                    no_browser_open,
                    offline,
                    no_service,
                    no_browser_setup,
                    admission_voucher_file,
                    claim_code_file,
                    claim_code_stdin,
                    email,
                    signup_url,
                },
                ctx.verbose,
            ))
            .await
        }
        Commands::Open {
            pen,
            duration,
            no_timeout,
        } => Box::pin(open::run_open(&ctx, pen, duration, no_timeout)).await,
        Commands::Status { pen } => status::run_status(&ctx, &default_sock, pen),
        Commands::Invite {
            pen,
            ttl_secs,
            offline,
        } => Box::pin(invite::run_invite(&ctx, pen, ttl_secs, offline)).await,
        Commands::Device { action } => Box::pin(device::run_device(&ctx, action)).await,
        Commands::Server { action } => Box::pin(server::run_server(&ctx, action)).await,
        Commands::Join {
            invite_token,
            handle,
            device_name,
            server,
            stdin,
            registry,
            offline,
            no_service,
            no_browser_setup,
            group_id,
            genesis_hash,
            pk_owner,
            invite_id,
            relays,
            pen,
            apex,
        } => {
            Box::pin(invite::run_join(
                &ctx,
                invite::JoinCommandArgs {
                    invite_token,
                    handle,
                    device_name,
                    server,
                    stdin,
                    registry,
                    offline,
                    no_service,
                    no_browser_setup,
                    group_id,
                    genesis_hash,
                    pk_owner,
                    invite_id,
                    relays,
                    pen,
                    apex,
                },
            ))
            .await
        }
        Commands::Approve {
            pen,
            verify_code,
            invite_id,
            device,
            handle,
            yes,
            confirm_server,
            no_auto_renew,
            add_to_subpens,
        } => {
            Box::pin(approve::run_approve(
                &ctx,
                pen,
                verify_code,
                invite_id,
                device,
                handle,
                yes,
                confirm_server,
                no_auto_renew,
                add_to_subpens,
            ))
            .await
        }
        Commands::Sync {
            group_id,
            pen,
            registry,
            save_registry,
        } => Box::pin(sync::run_sync(&ctx, group_id, pen, registry, save_registry)).await,
        Commands::IssueGrant {
            pen,
            server,
            scope_salt,
            ttl_days,
            auto_renew,
            offline,
        } => {
            Box::pin(subpen::run_issue_grant(
                &ctx, pen, server, scope_salt, ttl_days, auto_renew, offline,
            ))
            .await
        }
        Commands::Kick {
            pen,
            target,
            device,
            all,
            yes,
        } => Box::pin(kick::run_kick(&ctx, pen, target, device, all, yes)).await,
        Commands::Member { action } => Box::pin(pen::run_member(&ctx, action)).await,
        Commands::Pen { action } => Box::pin(pen::run_pen(&ctx, action)).await,
        Commands::Leave { pen, yes, offline } => {
            Box::pin(pen::run_leave(&ctx, pen, yes, offline)).await
        }
        Commands::Subpen { action } => Box::pin(subpen::run_subpen(&ctx, action)).await,
        Commands::Share(args) => Box::pin(share::run_share(&ctx, args)).await,
        Commands::Unshare {
            name,
            pen,
            shares_file,
            pid_file,
            offline,
        } => {
            Box::pin(share::run_unshare(
                &ctx,
                name,
                pen,
                shares_file,
                pid_file,
                offline,
            ))
            .await
        }
        Commands::Hostd { action } => share::run_hostd(&ctx, action),
        Commands::Game { action } => Box::pin(runtime::run_game(&ctx, action)).await,
        Commands::Recover {
            pen,
            rollback_to_seq,
            revoke,
            authority_log,
            offline,
        } => {
            Box::pin(pen::run_recover(
                &ctx,
                pen,
                rollback_to_seq,
                revoke,
                authority_log,
                offline,
            ))
            .await
        }
        Commands::Doctor {
            relays,
            proxy,
            socket,
        } => {
            Box::pin(runtime::run_doctor_cmd(
                &ctx,
                default_sock,
                relays,
                proxy,
                socket,
            ))
            .await
        }
        Commands::NativeHost {
            socket,
            print_manifest,
            parent_window,
            #[cfg(any(test, debug_assertions))]
            extension_ids,
            #[cfg(any(test, debug_assertions))]
            insecure_allow_no_origin,
            origin_args,
        } => {
            Box::pin(runtime::run_native_host(
                &ctx,
                runtime::NativeHostCommandArgs {
                    default_sock,
                    socket,
                    print_manifest,
                    parent_window,
                    #[cfg(any(test, debug_assertions))]
                    extension_ids,
                    #[cfg(any(test, debug_assertions))]
                    insecure_allow_no_origin,
                    origin_args,
                },
            ))
            .await
        }
        Commands::Service { action } => service::run_service(&ctx, action),
        Commands::BrowserSetup {
            status,
            uninstall,
            all,
            binary,
            #[cfg(any(test, debug_assertions))]
            chrome_ids,
            #[cfg(any(test, debug_assertions))]
            firefox_ids,
        } => browser_setup::run_browser_setup(
            &ctx,
            browser_setup::BrowserSetupCommandArgs {
                status,
                uninstall,
                all,
                binary,
                #[cfg(any(test, debug_assertions))]
                chrome_ids,
                #[cfg(any(test, debug_assertions))]
                firefox_ids,
            },
        ),
        Commands::Update {
            check_only,
            version,
            releases_base_url,
        } => {
            Box::pin(update::run_update(
                &ctx,
                check_only,
                version,
                releases_base_url,
            ))
            .await
        }
        Commands::Daemon { socket } => {
            Box::pin(runtime::run_daemon(&ctx, default_sock, socket)).await
        }
        Commands::Vt100 { pen, refresh_secs } => {
            if ctx.json {
                bail!(
                    "hogman vt100 is interactive and does not support --json; use hogman status --json"
                );
            }
            let door = Box::new(crate::tui::door::LiveDoorController::new(
                ctx.state_dir.clone(),
                ctx.allow_insecure_http,
            ));
            Box::pin(crate::tui::app::run_terminal_with_door(
                &ctx,
                pen,
                refresh_secs,
                door,
            ))
            .await
        }
    }
}
