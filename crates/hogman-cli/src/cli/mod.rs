//! `clap` command-line interface definition and command execution for `hogman` V2.

mod admission;
mod args;
mod browser_setup;
pub(crate) mod cli_handoff;
mod device;
mod events;
mod grant;
pub(crate) mod key;
mod kick;
pub mod knock;
mod manifest;
mod owner_unlock;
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
pub(crate) mod wake;

#[cfg(test)]
mod tests;

use std::ffi::OsStr;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;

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
    ApplyArgs, BrowserSetupArgs, BrowserTarget, Cli, CliGameProto, Commands, DeviceCommand,
    ExportArgs, GameCommand, HostdCommand, HostdInitConfigArgs, InboxArgs, InboxCommand, InitArgs,
    KeyCommand, KnockArgs, MemberCommand, MsgArgs, NativeHostArgs, PenCommand, RecoverArgs,
    ServerCommand, ServiceCommand, ShareArgs, ShareCommand, WakeCommand,
};
pub use events::format_daemon_event_plain;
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
    DeviceStatusView, MemberStatusView, PenStatusView, PendingNoticeStatusView, ShareStatusView,
    StatusReport, build_status_report, render_status_plain,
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

/// Dedicated pen apex domain (`p.hogpen.network` in prod; `p.dev.hogman-test.jp.net` under `--features dev-client`).
#[cfg(not(feature = "dev-client"))]
pub use hogman_dag::DEFAULT_PEN_APEX;
/// Dedicated pen apex domain (`p.dev.hogman-test.jp.net` under `--features dev-client`).
#[cfg(feature = "dev-client")]
pub const DEFAULT_PEN_APEX: &str = crate::dev_guard::DEV_DEFAULT_PEN_APEX;

/// Default registry URL used when `--registry` is omitted.
#[cfg(not(feature = "dev-client"))]
pub const DEFAULT_REGISTRY_URL: &str = "https://registry.hogman.network";
/// Default registry URL used when `--registry` is omitted (`hogman-v2-dev` under `--features dev-client`).
#[cfg(feature = "dev-client")]
pub const DEFAULT_REGISTRY_URL: &str = crate::dev_guard::DEV_DEFAULT_REGISTRY_URL;

/// Formats the canonical Design v2.1 §4.2 operator warning for a revoked previously authorized
/// wake publisher (`stderr` only; every string sanitized through [`sanitize_cli_display`]).
pub(crate) fn format_revoked_published_waker_warning(
    waker: &crate::state::RevokedPublishedWaker,
    handle_device: Option<(&str, &str)>,
) -> String {
    let short_hex: String = waker.waker_device_pubkey_hex.chars().take(12).collect();
    let safe_short = sanitize_cli_display(&short_hex);
    let safe_host = sanitize_cli_display(&waker.url_host);
    let label = match handle_device {
        Some((handle, device_name)) => format!(
            "@{}/{} ({safe_short})",
            sanitize_cli_display(handle),
            sanitize_cli_display(device_name),
        ),
        None => safe_short,
    };
    format!(
        "WARNING: Previously authorized waker {label} was revoked. Because it already decrypted your wake hook, rotate the trigger URL / bearer token at {safe_host} and re-run 'hogman wake publish' for remaining wakers."
    )
}

/// Resolves an optional `@handle/device` from `dir` and delegates to
/// [`format_revoked_published_waker_warning`].
pub(crate) fn format_revoked_published_waker_warning_with_dir(
    waker: &crate::state::RevokedPublishedWaker,
    dir: Option<&hogman_dag::DirectorySnapshot>,
) -> String {
    let handle_device = dir.and_then(|d| {
        let pk = hogman_dag::Ed25519PublicKey::from_hex(&waker.waker_device_pubkey_hex).ok()?;
        let profile = d.members.get(&pk)?;
        Some((profile.handle.as_str(), profile.device_name.as_str()))
    });
    format_revoked_published_waker_warning(waker, handle_device)
}

pub(crate) struct CliContext {
    pub(crate) state_dir: PathBuf,
    pub(crate) using_default_state_dir: bool,
    pub(crate) json: bool,
    pub(crate) verbose: bool,
    pub(crate) allow_insecure_http: bool,
    pub(crate) password_file: Option<PathBuf>,
    pub(crate) config: HogmanConfig,
}

impl CliContext {
    pub(crate) fn resolve_effective_pen_or_pick(
        &self,
        store: &crate::state::ClientStore,
        explicit_pen: Option<&str>,
        allow_multi_default: bool,
    ) -> anyhow::Result<ResolvedPenArg> {
        let mut io = knock::StdApproveIo;
        terminal::resolve_effective_pen_or_pick_with_io(
            store,
            &self.config,
            explicit_pen,
            allow_multi_default,
            self.json,
            self.password_file.as_deref(),
            &mut io,
        )
    }
}

fn note_implicit_pen(ctx: &CliContext, resolved: &ResolvedPenArg) {
    if resolved.implicit && !ctx.json {
        let line = format!("pen: {}", sanitize_cli_display(&resolved.pen));
        eprintln!("{}", style::dim(&line, style::stderr_color(ctx.json)));
    }
}

/// Formats a top-level CLI error for stderr, redacting invite tokens on every line, coloring
/// `Error:` red on stderr TTYs, optionally wrapping prose while preserving embedded newlines,
/// displaying nested `anyhow` causes as indented `  Caused by:` lines, and appending a single
/// actionable `Hint:` line for registry HTTP or connectivity errors when one is not already present.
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

    if !out.contains("Hint:")
        && let Some(hint) = registry_error_hint(err)
    {
        let hint_label = style::dim("Hint:", use_color);
        let hint_first = format!("{hint_label} ");
        let hint_cont = "      ";
        out.push('\n');
        out.push_str(&format_error_block(hint, &hint_first, hint_cont, wrap_width));
    }

    out
}

fn registry_error_hint(err: &anyhow::Error) -> Option<&'static str> {
    for cause in err.chain() {
        let Some(reg_err) = cause.downcast_ref::<crate::registry_client::RegistryClientError>()
        else {
            continue;
        };
        match reg_err {
            crate::registry_client::RegistryClientError::Transport(detail) => {
                let lower = detail.to_ascii_lowercase();
                if lower.contains("tls") || lower.contains("certificate") {
                    return Some(
                        "Check your system clock and proxy or firewall TLS settings, then run `hogman doctor` to diagnose connectivity.",
                    );
                }
                return Some(
                    "Check your internet connection, DNS, or proxy settings, then run `hogman doctor` to diagnose connectivity.",
                );
            }
            crate::registry_client::RegistryClientError::HttpStatus {
                status: 401 | 403, ..
            } => {
                return Some(
                    "Check that your system clock is accurate and run `hogman sync` (this device may have been revoked or lack permission for this action).",
                );
            }
            crate::registry_client::RegistryClientError::HttpStatus { status: 404, .. } => {
                return Some(
                    "Run `hogman pen list` to verify the pen name, or run `hogman sync` if the pen or resource changed recently.",
                );
            }
            crate::registry_client::RegistryClientError::HttpStatus { status: 429, .. } => {
                return Some("Too many requests; wait a moment and try again.");
            }
            crate::registry_client::RegistryClientError::HttpStatus {
                status: 500..=599, ..
            } => {
                return Some(
                    "The Hogman registry is temporarily unavailable; try again in a moment or run `hogman doctor`.",
                );
            }
            _ => {}
        }
    }
    None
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
    #[cfg(not(feature = "dev-client"))]
    const XDG_DIR_NAME: &str = "hogman";
    #[cfg(feature = "dev-client")]
    const XDG_DIR_NAME: &str = "hogman-dev";

    #[cfg(not(feature = "dev-client"))]
    const HOME_DIR_NAME: &str = ".hogman";
    #[cfg(feature = "dev-client")]
    const HOME_DIR_NAME: &str = ".hogman-dev";

    if let Some(xdg) = xdg_state_home
        && !xdg.is_empty()
    {
        return Ok(PathBuf::from(xdg).join(XDG_DIR_NAME));
    }
    if let Some(home) = home
        && !home.is_empty()
    {
        return Ok(PathBuf::from(home).join(HOME_DIR_NAME));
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
        #[cfg(not(feature = "dev-client"))]
        const WIN_LOCAL_DIR_NAME: &str = "hogman";
        #[cfg(feature = "dev-client")]
        const WIN_LOCAL_DIR_NAME: &str = "hogman-dev";

        #[cfg(not(feature = "dev-client"))]
        const WIN_PROFILE_DIR_NAME: &str = ".hogman";
        #[cfg(feature = "dev-client")]
        const WIN_PROFILE_DIR_NAME: &str = ".hogman-dev";

        if xdg.as_deref().is_none_or(|v| v.is_empty())
            && home.as_deref().is_none_or(|v| v.is_empty())
        {
            if let Some(local_app_data) = std::env::var_os("LOCALAPPDATA")
                && !local_app_data.is_empty()
            {
                return Ok(PathBuf::from(local_app_data).join(WIN_LOCAL_DIR_NAME));
            }
            if let Some(user_profile) = std::env::var_os("USERPROFILE")
                && !user_profile.is_empty()
            {
                return Ok(PathBuf::from(user_profile).join(WIN_PROFILE_DIR_NAME));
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
    crate::dev_guard::ensure_not_prod_state_dir(&state_dir)?;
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
        password_file: cli.password_file,
        config,
    };

    dispatch_cli_command(ctx, default_sock, cli.command).await
}

/// Non-`async` dispatcher boxing only the single selected command future so `run_cli`'s
/// async state machine never merges all 30+ subcommand frames onto the caller stack.
fn dispatch_cli_command(
    ctx: CliContext,
    default_sock: PathBuf,
    command: Commands,
) -> Pin<Box<dyn Future<Output = anyhow::Result<()>>>> {
    match command {
        Commands::Init(args) => Box::pin(async move {
            let a = *args;
            pen::run_init_with_verbosity(
                &ctx,
                pen::InitCommandArgs {
                    code: a.code.or(a.code_flag),
                    pen: a.pen,
                    name: a.name,
                    apex: a.apex,
                    handle: a.handle,
                    device_name: a.device_name,
                    registry: a.registry,
                    relays: a.relays,
                    server: a.server,
                    client_only: a.client_only,
                    no_browser_open: a.no_browser_open,
                    offline: a.offline,
                    no_service: a.no_service,
                    no_browser_setup: a.no_browser_setup,
                    admission_voucher_file: a.admission_voucher_file,
                    claim_code_file: a.claim_code_file,
                    claim_code_stdin: a.claim_code_stdin,
                    email: a.email,
                    signup_url: a.signup_url,
                    lock: a.lock,
                },
                ctx.verbose,
            )
            .await
        }),
        Commands::Open {
            pen,
            own_device,
            ttl,
            max_drops,
            show,
        } => Box::pin(async move {
            let mut io = knock::StdApproveIo;
            if show {
                knock::run_pobox_open_show(
                    &ctx.state_dir,
                    ctx.allow_insecure_http,
                    ctx.json,
                    pen.as_deref(),
                    &mut io,
                )
                .await
                .map(|_| ())
            } else {
                knock::run_pobox_open_with_password_file(
                    &ctx.state_dir,
                    ctx.allow_insecure_http,
                    ctx.json,
                    pen.as_deref(),
                    ttl.as_deref(),
                    max_drops,
                    own_device,
                    ctx.password_file.as_deref(),
                    &mut io,
                )
                .await
                .map(|_| ())
            }
        }),
        Commands::Knock(args) => Box::pin(async move {
            let a = *args;
            let mut io = knock::StdApproveIo;
            let auto_service_enabled = service::is_auto_service_enabled(&ctx, a.no_service);
            let (submitted, outcome) = knock::run_pobox_knock(
                &ctx.state_dir,
                ctx.allow_insecure_http,
                ctx.json,
                a.door_key.as_deref(),
                a.stdin,
                a.handle.as_deref(),
                a.device_name.as_deref(),
                a.server,
                a.no_wait,
                auto_service_enabled,
                a.registry,
                None,
                None,
                &mut io,
            )
            .await?;
            if outcome != crate::ops::pobox_door::KnockWaitOutcome::DoorClosedOrExpired {
                service::maybe_auto_setup_after_enrollment_with_verbosity(
                    &ctx,
                    false,
                    a.no_service,
                    a.no_browser_setup,
                    true,
                    ctx.verbose,
                );
            }
            if !ctx.json && outcome == crate::ops::pobox_door::KnockWaitOutcome::Approved {
                let active_pen_count =
                    crate::state::ClientStore::open_readonly(ctx.state_dir.clone())
                        .map(|store| {
                            store
                                .list_pens()
                                .into_iter()
                                .filter(|r| {
                                    matches!(r.status, crate::state::PenLifecycleStatus::Active)
                                        && (r.head_seq > 0 || r.group_id == submitted.group_id)
                                })
                                .count()
                        })
                        .unwrap_or(1)
                        .max(1);
                print!(
                    "{}",
                    knock::format_knock_approved_next_steps(
                        &submitted.pen_slug,
                        active_pen_count,
                        style::stdout_color(ctx.json),
                    )
                );
            }
            Ok(())
        }),
        Commands::Close {
            pen,
            all,
            door_id_flag,
            door_id_pos,
        } => Box::pin(async move {
            let mut io = knock::StdApproveIo;
            knock::run_pobox_close_with_password_file(
                &ctx.state_dir,
                ctx.allow_insecure_http,
                ctx.json,
                pen.as_deref(),
                all,
                door_id_flag.as_deref().or(door_id_pos.as_deref()),
                ctx.password_file.as_deref(),
                &mut io,
            )
            .await
            .map(|_| ())
        }),
        Commands::Status { pen } => Box::pin(async move { status::run_status(&ctx, &default_sock, pen) }),
        Commands::Events { pen } => {
            Box::pin(async move { events::run_events(&ctx, pen).await })
        }
        Commands::ProxyUrl { pen, all } => {
            Box::pin(async move { proxy_url::run_proxy_url(&ctx, &default_sock, pen, all).await })
        }
        Commands::Device { action } => Box::pin(async move { device::run_device(&ctx, action).await }),
        Commands::Server { action } => Box::pin(async move { server::run_server(&ctx, action).await }),
        Commands::Approve {
            pen,
            door_id,
            no_auto_renew,
        } => Box::pin(async move {
            let mut io = knock::StdApproveIo;
            knock::run_pobox_approve_with_password_file(
                &ctx.state_dir,
                ctx.allow_insecure_http,
                ctx.json,
                pen.as_deref(),
                door_id.as_deref(),
                no_auto_renew,
                ctx.password_file.as_deref(),
                &mut io,
            )
            .await
            .map(|_| ())
        }),
        Commands::Msg(args) => Box::pin(async move {
            let a = *args;
            pobox::run_msg(
                &ctx,
                pobox::MsgCommandArgs {
                    args: a.args,
                    pen: a.pen,
                    peer: a.peer,
                    app: a.app,
                    content_type: a.content_type,
                    stdin: a.stdin,
                    file: a.file,
                    secret_file: a.secret_file,
                },
            )
            .await
        }),
        Commands::Shout { text, pen, pin } => {
            Box::pin(async move { pobox::run_shout(&ctx, pen, pin, text).await })
        }
        Commands::Inbox(args) => Box::pin(async move {
            match args.action {
                None if args.watch => {
                    pobox::run_inbox_watch(
                        &ctx,
                        pobox::InboxWatchArgs {
                            pen: args.pen,
                            app: args.app,
                            shouts_only: args.shouts,
                            from_start: args.from_start,
                            since: args.since,
                            standalone: args.standalone,
                        },
                    )
                    .await
                }
                None if args.shouts => pobox::run_inbox_shouts(&ctx, args.pen, args.since).await,
                None => pobox::run_inbox(&ctx, args.pen, args.reset_clock_guard).await,
                Some(InboxCommand::ReadSecret {
                    msg_id,
                    out,
                    pen,
                    force,
                }) => pobox::run_inbox_read_secret(&ctx, pen, msg_id, out, force).await,
                Some(InboxCommand::ReadResult {
                    sender,
                    msg_id,
                    pen,
                }) => pobox::run_inbox_read_result(&ctx, pen, sender, msg_id).await,
                Some(InboxCommand::Delete {
                    sender,
                    msg_id,
                    pen,
                }) => pobox::run_inbox_delete(&ctx, pen, sender, msg_id).await,
            }
        }),
        Commands::Wake { action } => Box::pin(async move { wake::run_wake(&ctx, action).await }),
        Commands::Sync {
            group_id,
            pen,
            registry,
            save_registry,
        } => Box::pin(async move { sync::run_sync(&ctx, group_id, pen, registry, save_registry).await }),
        Commands::Grant { action } => Box::pin(async move { grant::run_grant(&ctx, action).await }),
        Commands::Key { action } => Box::pin(async move { key::run_key(&ctx, action).await }),
        Commands::IssueGrant {
            pen,
            server,
            ttl_days,
            auto_renew,
            offline,
        } => Box::pin(async move {
            grant::run_issue_grant(&ctx, pen, server, ttl_days, auto_renew, offline).await
        }),
        Commands::Kick {
            pen,
            target,
            device,
            all,
            yes,
        } => Box::pin(async move { kick::run_kick(&ctx, pen, target, device, all, yes).await }),
        Commands::Member { action } => Box::pin(async move { pen::run_member(&ctx, action).await }),
        Commands::Pen { action } => Box::pin(async move { pen::run_pen(&ctx, action).await }),
        Commands::Pens => Box::pin(async move { pen::run_pen_list(&ctx) }),
        Commands::Leave { pen, yes, offline } => {
            Box::pin(async move { pen::run_leave(&ctx, pen, yes, offline).await })
        }
        Commands::Share(args) => Box::pin(async move { share::run_share(&ctx, args).await }),
        Commands::Unshare {
            name,
            pen,
            shares_file,
            pid_file,
            offline,
        } => Box::pin(async move {
            share::run_unshare(&ctx, name, pen, shares_file, pid_file, offline).await
        }),
        Commands::Hostd { action } => Box::pin(async move { share::run_hostd(&ctx, action).await }),
        Commands::Game { action } => Box::pin(async move { runtime::run_game(&ctx, action).await }),
        Commands::Listen {
            pen,
            list,
            persist,
            remove,
            service,
            target,
            allow_peers,
            allow_sensitive_port,
            allow_relay,
            http_identity,
            allow_loopback_identity_headers,
            max_body_bytes,
            max_streams_per_peer,
            max_concurrent_streams,
            response_header_timeout,
            log_requests,
        } => Box::pin(async move {
            stream::run_listen(
                &ctx,
                stream::StreamListenArgs {
                    pen,
                    list,
                    persist,
                    remove,
                    service,
                    target,
                    allow_peers,
                    allow_sensitive_port,
                    allow_relay,
                    http_identity,
                    allow_loopback_identity_headers,
                    max_body_bytes,
                    max_streams_per_peer,
                    max_concurrent_streams,
                    response_header_timeout_secs: response_header_timeout,
                    log_requests,
                },
            )
            .await
        }),
        Commands::Dial {
            pen,
            list,
            persist,
            remove,
            name,
            service,
            peer,
            bind,
            http,
            allow_relay,
        } => Box::pin(async move {
            stream::run_dial(
                &ctx,
                stream::StreamDialArgs {
                    pen,
                    list,
                    persist,
                    remove,
                    name,
                    service,
                    peer,
                    bind,
                    http,
                    allow_relay,
                },
            )
            .await
        }),
        Commands::Recover(args) => Box::pin(async move {
            let a = *args;
            let _ = a.revoke_all_others;
            pen::run_recover(
                &ctx,
                pen::RecoverCliOptions {
                    pen: a.pen,
                    keep_devices: a.keep_devices,
                    revoke: a.revoke,
                    keep_all_others: a.keep_all_others,
                    dry_run: a.dry_run,
                    yes: a.yes,
                    authority_log: a.authority_log,
                    offline: a.offline,
                    lock: a.lock,
                    no_lock: a.no_lock,
                },
            )
            .await
        }),
        Commands::Doctor {
            relays,
            proxy,
            socket,
            reset_state,
        } => Box::pin(async move {
            runtime::run_doctor_cmd(&ctx, default_sock, relays, proxy, socket, reset_state).await
        }),
        Commands::NativeHost(args) => Box::pin(async move {
            let a = *args;
            runtime::run_native_host(
                &ctx,
                runtime::NativeHostCommandArgs {
                    default_sock,
                    socket: a.socket,
                    print_manifest: a.print_manifest,
                    parent_window: a.parent_window,
                    #[cfg(any(test, debug_assertions))]
                    extension_ids: a.extension_ids,
                    #[cfg(any(test, debug_assertions))]
                    insecure_allow_no_origin: a.insecure_allow_no_origin,
                    origin_args: a.origin_args,
                },
            )
            .await
        }),
        Commands::Service { action } => Box::pin(async move { service::run_service(&ctx, action) }),
        Commands::BrowserSetup(args) => Box::pin(async move {
            let a = *args;
            browser_setup::run_browser_setup(
                &ctx,
                browser_setup::BrowserSetupCommandArgs {
                    status: a.status,
                    uninstall: a.uninstall,
                    all: a.all,
                    binary: a.binary,
                    #[cfg(any(test, debug_assertions))]
                    chrome_ids: a.chrome_ids,
                    #[cfg(any(test, debug_assertions))]
                    firefox_ids: a.firefox_ids,
                },
            )
        }),
        Commands::Update {
            check_only,
            version,
            releases_base_url,
        } => Box::pin(async move {
            update::run_update(&ctx, check_only, version, releases_base_url).await
        }),
        Commands::Daemon { socket } => {
            Box::pin(async move { runtime::run_daemon(&ctx, default_sock, socket).await })
        }
        Commands::Apply(args) => Box::pin(async move { manifest::run_apply(&ctx, args).await }),
        Commands::Export(args) => Box::pin(async move { manifest::run_export(&ctx, args) }),
        Commands::Vt100 { pen, refresh_secs } => Box::pin(async move {
            if ctx.json {
                bail!(
                    "hogman vt100 is interactive and does not support --json; use hogman status --json"
                );
            }
            let owner_unlock_cache = std::sync::Arc::new(crate::state::OwnerUnlockCache::new());
            let door = Box::new(crate::tui::PoboxDoorController::with_unlock_cache(
                ctx.state_dir.clone(),
                ctx.allow_insecure_http,
                std::sync::Arc::clone(&owner_unlock_cache),
            ));
            crate::tui::app::run_terminal_with_door_and_cache(
                &ctx,
                pen,
                refresh_secs,
                door,
                owner_unlock_cache,
            )
            .await
        }),
    }
}
