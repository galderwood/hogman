//! `clap` command-line interface definition and command execution for `hogman` V2.

mod admission;
mod args;
mod browser_setup;
pub(crate) mod cli_handoff;
mod device;
mod grant;
mod kick;
pub mod knock;
mod pen;
#[cfg(test)]
pub(crate) use self::pen::{RecoverCliOptions, format_recovery_audit_summary, run_recover_with_io};
pub mod pobox;
mod proxy_url;
pub(crate) mod runtime;
mod server;
mod service;
pub(crate) mod share;
mod status;
mod stream;
pub(crate) mod style;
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
    CanceledSubscription, DEFAULT_SIGNUP_URL, OWNER_CANCEL_SUB_DOMAIN, admit_pen_via_signup,
    cancel_subscription_via_signup_with_proxy, owner_cancel_sub_payload,
    read_admission_voucher_file, read_claim_code_file, validate_pig_claim_code,
    validate_signup_url,
};
pub use args::{
    BrowserTarget, Cli, CliGameProto, Commands, DeviceCommand, GameCommand, HostdCommand,
    InboxArgs, InboxCommand, MemberCommand, PenCommand, ServerCommand, ServiceCommand, ShareArgs,
    ShareCommand,
};
pub use kick::execute_kick_with_io;
pub use knock::ApprovePromptIo;
pub use pen::{
    B2_BACKUP_RETENTION_DISCLOSURE, CLAIM_CODE_UNUSED_NOTICE, POSITIONAL_CLAIM_CODE_ARGV_WARNING,
    PenDeleteCliOptions, execute_leave_pen_with_io, execute_pen_cancel_delete_with_io,
    execute_pen_delete_with_io, resolve_init_prompts_with_io,
    resolve_init_prompts_with_proposal_io,
};
pub use runtime::run_native_host_multicall;
#[cfg(test)]
pub(crate) use runtime::spawn_native_snapshot_watcher;
pub use server::execute_server_with_io;
pub use service::{AutoSetupReport, run_post_enrollment_setup};
pub use status::{
    DeviceStatusView, MemberStatusView, PenStatusView, PendingNoticeStatusView, StatusReport,
    build_status_report, render_status_plain,
};
pub use stream::{ResolvedStreamPeer, StreamEndpointArg, parse_stream_endpoint_arg, resolve_stream_peer_arg};
pub use style::{WRAP_WIDTH, stderr_color};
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
        let line = format!("pen: {}", sanitize_cli_display(&resolved.pen));
        eprintln!("{}", style::dim(&line, style::stderr_color(ctx.json)));
    }
}

/// Formats a top-level CLI error for stderr, redacting invite tokens on every line, coloring
/// `Error:` red on stderr TTYs, optionally wrapping prose while preserving embedded newlines,
/// and displaying nested `anyhow` causes as indented `  Caused by:` lines.
pub fn format_cli_error(err: &anyhow::Error, use_color: bool, wrap_width: Option<usize>) -> String {
    let label = style::error("Error:", use_color);
    let primary_raw = crate::registry_client::redact_invite_tokens(&err.to_string());
    let first_indent = format!("{label} ");
    let cont_indent = "       ";

    let mut out = format_error_block(&primary_raw, &first_indent, cont_indent, wrap_width);

    let causes: Vec<String> = err
        .chain()
        .skip(1)
        .map(|cause| crate::registry_client::redact_invite_tokens(&cause.to_string()))
        .collect();
    if !causes.is_empty() {
        let cause_label = style::dim("Caused by:", use_color);
        let cause_first = format!("  {cause_label} ");
        let cause_cont = "             ";
        for cause in causes {
            out.push('\n');
            out.push_str(&format_error_block(
                &cause,
                &cause_first,
                cause_cont,
                wrap_width,
            ));
        }
    }
    out
}

fn format_error_block(
    text: &str,
    first_indent: &str,
    cont_indent: &str,
    wrap_width: Option<usize>,
) -> String {
    if let Some(width) = wrap_width {
        return style::wrap_indented(text, width, first_indent, cont_indent);
    }
    let mut rendered = String::new();
    for (idx, line) in text.split('\n').enumerate() {
        if idx > 0 {
            rendered.push('\n');
        }
        if idx == 0 {
            rendered.push_str(first_indent);
            rendered.push_str(line);
        } else if !line.is_empty() {
            rendered.push_str(cont_indent);
            rendered.push_str(line);
        }
    }
    rendered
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
        eprintln!("{}", style::dim(&notice, style::stderr_color(cli.json)));
    }
    let default_sock = config.resolved_daemon_socket_path(&state_dir);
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
            ttl,
            max_drops,
            show,
        } => {
            let mut io = knock::StdApproveIo;
            if show {
                Box::pin(knock::run_pobox_open_show(
                    &ctx.state_dir,
                    ctx.allow_insecure_http,
                    ctx.json,
                    pen.as_deref(),
                    &mut io,
                ))
                .await
                .map(|_| ())
            } else {
                Box::pin(knock::run_pobox_open(
                    &ctx.state_dir,
                    ctx.allow_insecure_http,
                    ctx.json,
                    pen.as_deref(),
                    ttl.as_deref(),
                    max_drops,
                    &mut io,
                ))
                .await
                .map(|_| ())
            }
        }
        Commands::Knock {
            door_key,
            stdin,
            handle,
            device_name,
            server,
            no_wait,
            no_service,
            no_browser_setup,
            registry,
        } => {
            let mut io = knock::StdApproveIo;
            let auto_service_enabled = service::is_auto_service_enabled(&ctx, no_service);
            let (_submitted, outcome) = Box::pin(knock::run_pobox_knock(
                &ctx.state_dir,
                ctx.allow_insecure_http,
                ctx.json,
                door_key.as_deref(),
                stdin,
                handle.as_deref(),
                device_name.as_deref(),
                server,
                no_wait,
                auto_service_enabled,
                registry,
                None,
                None,
                &mut io,
            ))
            .await?;
            if outcome != crate::ops::pobox_door::KnockWaitOutcome::DoorClosedOrExpired {
                service::maybe_auto_setup_after_enrollment(
                    &ctx,
                    false,
                    no_service,
                    no_browser_setup,
                    true,
                );
            }
            Ok(())
        }
        Commands::Close {
            pen,
            all,
            door_id_flag,
            door_id_pos,
        } => {
            let mut io = knock::StdApproveIo;
            Box::pin(knock::run_pobox_close(
                &ctx.state_dir,
                ctx.allow_insecure_http,
                ctx.json,
                pen.as_deref(),
                all,
                door_id_flag.as_deref().or(door_id_pos.as_deref()),
                &mut io,
            ))
            .await
            .map(|_| ())
        }
        Commands::Status { pen } => status::run_status(&ctx, &default_sock, pen),
        Commands::ProxyUrl { pen, all } => {
            Box::pin(proxy_url::run_proxy_url(&ctx, &default_sock, pen, all)).await
        }
        Commands::Device { action } => Box::pin(device::run_device(&ctx, action)).await,
        Commands::Server { action } => Box::pin(server::run_server(&ctx, action)).await,
        Commands::Approve {
            pen,
            door_id,
            no_auto_renew,
        } => {
            let mut io = knock::StdApproveIo;
            Box::pin(knock::run_pobox_approve(
                &ctx.state_dir,
                ctx.allow_insecure_http,
                ctx.json,
                pen.as_deref(),
                door_id.as_deref(),
                no_auto_renew,
                &mut io,
            ))
            .await
            .map(|_| ())
        }
        Commands::Msg {
            recipient,
            text,
            pen,
            secret_file,
        } => Box::pin(pobox::run_msg(&ctx, pen, recipient, text, secret_file)).await,
        Commands::Shout { text, pen, pin } => {
            Box::pin(pobox::run_shout(&ctx, pen, pin, text)).await
        }
        Commands::Inbox(args) => match args.action {
            None => Box::pin(pobox::run_inbox(&ctx, args.pen, args.reset_clock_guard)).await,
            Some(InboxCommand::ReadSecret {
                msg_id,
                out,
                pen,
                force,
            }) => Box::pin(pobox::run_inbox_read_secret(&ctx, pen, msg_id, out, force)).await,
        },
        Commands::Sync {
            group_id,
            pen,
            registry,
            save_registry,
        } => Box::pin(sync::run_sync(&ctx, group_id, pen, registry, save_registry)).await,
        Commands::IssueGrant {
            pen,
            server,
            ttl_days,
            auto_renew,
            offline,
        } => {
            Box::pin(grant::run_issue_grant(
                &ctx, pen, server, ttl_days, auto_renew, offline,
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
        Commands::Listen {
            pen,
            service,
            target,
            allow_peers,
            allow_sensitive_port,
            allow_relay,
        } => {
            Box::pin(stream::run_listen(
                &ctx,
                pen,
                service,
                target,
                allow_peers,
                allow_sensitive_port,
                allow_relay,
            ))
            .await
        }
        Commands::Dial {
            pen,
            service,
            peer,
            bind,
            http,
            allow_relay,
        } => Box::pin(stream::run_dial(&ctx, pen, service, peer, bind, http, allow_relay)).await,
        Commands::Recover {
            pen,
            keep_devices,
            dry_run,
            yes,
            revoke,
            keep_all_others,
            revoke_all_others: _,
            authority_log,
            offline,
        } => {
            Box::pin(pen::run_recover(
                &ctx,
                pen::RecoverCliOptions {
                    pen,
                    keep_devices,
                    revoke,
                    keep_all_others,
                    dry_run,
                    yes,
                    authority_log,
                    offline,
                },
            ))
            .await
        }
        Commands::Doctor {
            relays,
            proxy,
            socket,
            reset_state,
        } => {
            Box::pin(runtime::run_doctor_cmd(
                &ctx,
                default_sock,
                relays,
                proxy,
                socket,
                reset_state,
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
            let door = Box::new(crate::tui::PoboxDoorController::new(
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
