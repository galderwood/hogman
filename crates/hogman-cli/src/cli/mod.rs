//! `clap` command-line interface definition and command execution for `hogman` V2.

mod admission;
mod approve;
mod args;
mod browser_setup;
mod invite;
mod kick;
mod pen;
mod runtime;
mod service;
mod share;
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

use crate::ops::{
    load_or_init_master_seed, parse_and_validate_relays, store_device_hybrid_kem, store_pen_gmk,
};

pub use admission::{
    DEFAULT_SIGNUP_URL, read_admission_voucher_file, read_claim_code_file, validate_signup_url,
};
pub use approve::{
    ApprovePromptIo, VERIFY_CODE_PROMPT, execute_approve_with_io, execute_approve_with_options_io,
};
pub use args::{
    BrowserTarget, Cli, CliGameProto, Commands, GameCommand, HostdCommand, PenCommand,
    ServiceCommand, ShareArgs, ShareCommand, SubpenCommand,
};
pub use invite::{POSITIONAL_INVITE_ARGV_WARNING, execute_join_with_secret};
pub use kick::execute_kick_with_io;
pub use runtime::run_native_host_multicall;
pub use service::{AutoSetupReport, run_post_enrollment_setup};
pub use subpen::execute_subpen_with_io;
pub use terminal::default_device_name;
#[cfg(test)]
pub(crate) use runtime::spawn_native_snapshot_watcher;

/// Production Hogman V2 dedicated pen apex domain (`p.hogpen.network`).
pub use hogman_dag::DEFAULT_PEN_APEX;

/// Default registry URL placeholder used when `--registry` is omitted.
pub const DEFAULT_REGISTRY_URL: &str = "https://registry.hogman.network";

struct CliContext {
    state_dir: PathBuf,
    using_default_state_dir: bool,
    json: bool,
    allow_insecure_http: bool,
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
    let default_sock = state_dir.join("daemon.sock");
    let ctx = CliContext {
        state_dir,
        using_default_state_dir,
        json: cli.json,
        allow_insecure_http: cli.allow_insecure_http,
    };

    match cli.command {
        Commands::Init {
            pen,
            name,
            apex,
            handle,
            device_name,
            registry,
            relays,
            server,
            offline,
            no_service,
            no_browser_setup,
            admission_voucher_file,
            claim_code_file,
            claim_code_stdin,
            email,
            signup_url,
        } => {
            pen::run_init(
                &ctx,
                pen::InitCommandArgs {
                    pen,
                    name,
                    apex,
                    handle,
                    device_name,
                    registry,
                    relays,
                    server,
                    offline,
                    no_service,
                    no_browser_setup,
                    admission_voucher_file,
                    claim_code_file,
                    claim_code_stdin,
                    email,
                    signup_url,
                },
            )
            .await
        }
        Commands::Invite {
            pen,
            for_handle,
            ttl_secs,
            offline,
        } => invite::run_invite(&ctx, pen, for_handle, ttl_secs, offline).await,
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
            invite::run_join(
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
            )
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
            approve::run_approve(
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
            )
            .await
        }
        Commands::Sync {
            group_id,
            pen,
            registry,
            save_registry,
        } => sync::run_sync(&ctx, group_id, pen, registry, save_registry).await,
        Commands::IssueGrant {
            pen,
            server,
            scope_salt,
            ttl_days,
            auto_renew,
            offline,
        } => {
            subpen::run_issue_grant(
                &ctx,
                pen,
                server,
                scope_salt,
                ttl_days,
                auto_renew,
                offline,
            )
            .await
        }
        Commands::Kick {
            pen,
            target,
            device,
            all,
            confirm,
        } => kick::run_kick(&ctx, pen, target, device, all, confirm).await,
        Commands::Pen { action } => pen::run_pen(&ctx, action).await,
        Commands::Subpen { action } => subpen::run_subpen(&ctx, action).await,
        Commands::Share(args) => share::run_share(&ctx, args).await,
        Commands::Unshare {
            name,
            pen,
            shares_file,
            pid_file,
            offline,
        } => share::run_unshare(&ctx, name, pen, shares_file, pid_file, offline).await,
        Commands::Hostd { action } => share::run_hostd(&ctx, action),
        Commands::Game { action } => runtime::run_game(&ctx, action).await,
        Commands::Recover {
            pen,
            rollback_to_seq,
            authority_log,
        } => pen::run_recover(&ctx, pen, rollback_to_seq, authority_log),
        Commands::Admin {
            pairing_ttl_secs,
            logout_all,
        } => runtime::run_admin(&ctx, pairing_ttl_secs, logout_all).await,
        Commands::Doctor {
            relays,
            proxy,
            socket,
        } => runtime::run_doctor_cmd(&ctx, default_sock, relays, proxy, socket).await,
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
            runtime::run_native_host(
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
            )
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
        } => update::run_update(&ctx, check_only, version, releases_base_url).await,
        Commands::Daemon { socket, admin } => runtime::run_daemon(&ctx, default_sock, socket, admin).await,
    }
}
