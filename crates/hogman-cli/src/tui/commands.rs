//! Shared slash-command parser, confirmation gate evaluator, and executor for `hogman vt100`.
//!
//! Business logic delegates strictly to existing `hogman-cli` helpers (`ops::*`,
//! `cli::share::infer_publish_target`, `doctor::run_doctor`). Destructive or privileged actions
//! (`/approve`, `/kick`, and live Timed Door knock approvals) always populate
//! [`PendingConfirmation`] and require explicit operator confirmation before executing.

use std::path::Path;

use hogman_dag::{DOOR_DEFAULT_TTL_SECS, format_device_name_for_render, parse_door_duration};

use crate::browser_setup::BrowserSetupEnv;
use crate::cli::render_status_plain;
use crate::config::HogmanConfig;
use crate::doctor::{CheckStatus, DoctorConfig, run_doctor};
use crate::ops::{
    ApproveCommitOptions, PenTarget, PublishHostShareRequest, ResolvedDeviceCandidate,
    ResolvedDeviceMatch, commit_approve_invite_with_options, kick_devices,
    list_verified_pending_approvals, prepare_approve_invite_with_options,
    prepare_kick_targets_with_owner_info, publish_host_share, remove_host_share, sync_pen_once,
};
use crate::service::ServiceEnv;
use crate::state::{ClientStore, LocalFileKeychain};

use super::sanitize::sanitize_single_line;
use super::state::{LogLevel, PendingConfirmation, TuiState};

/// Non-interactive execution context passed into slash-command handlers.
#[derive(Debug, Clone, Copy)]
pub struct CommandContext<'a> {
    pub state_dir: &'a Path,
    pub using_default_state_dir: bool,
    pub allow_insecure_http: bool,
    pub config: &'a HogmanConfig,
}

/// Parsed slash command submitted from the `hogman>` prompt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SlashCommand {
    Help,
    Status,
    Sync,
    Doctor,
    Pen {
        slug: Option<String>,
    },
    ApproveList,
    ApproveCode {
        verify_code: String,
        allow_server: bool,
    },
    ShareList,
    SharePublish {
        slug: String,
        target: String,
        display_name: Option<String>,
        subpen: Option<String>,
        allow_dir_listing: bool,
    },
    Unshare {
        slug: String,
        subpen: Option<String>,
    },
    Kick {
        target: String,
        device: Option<String>,
    },
    Open {
        max_duration_secs: Option<u64>,
    },
    Close,
    Quit,
}

/// Evaluated response to an active [`PendingConfirmation`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfirmAction {
    Approve { confirmed: bool },
    Kick { confirmed: bool },
    DoorKnock { knock_id: String, approved: bool },
}

/// Follow-up action requested by a slash command or confirmation handler for the event loop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommandOutcome {
    None,
    RefreshSnapshot,
    OpenDoor { max_duration_secs: Option<u64> },
    CloseDoor,
    ResolveDoorKnock { knock_id: String, approved: bool },
    Quit,
}

/// Shell-style argument tokenizer supporting single quotes, double quotes, and `\` escapes
/// inside double quotes. Rejects unclosed quotes.
pub fn tokenize_args(input: &str) -> Result<Vec<String>, String> {
    let mut args = Vec::new();
    let mut current = String::new();
    let mut in_token = false;
    let mut quote: Option<char> = None;
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        match quote {
            Some('\'') => {
                if ch == '\'' {
                    quote = None;
                } else {
                    current.push(ch);
                }
            }
            Some('"') => {
                if ch == '"' {
                    quote = None;
                } else if ch == '\\' {
                    match chars.next() {
                        Some(escaped) => current.push(escaped),
                        None => return Err("trailing backslash inside double quotes".to_owned()),
                    }
                } else {
                    current.push(ch);
                }
            }
            Some(_) => unreachable!(),
            None => match ch {
                '\'' | '"' => {
                    quote = Some(ch);
                    in_token = true;
                }
                '\\' => match chars.next() {
                    Some(escaped) => {
                        current.push(escaped);
                        in_token = true;
                    }
                    None => return Err("trailing backslash".to_owned()),
                },
                c if c.is_whitespace() => {
                    if in_token {
                        args.push(std::mem::take(&mut current));
                        in_token = false;
                    }
                }
                c => {
                    current.push(c);
                    in_token = true;
                }
            },
        }
    }

    if quote.is_some() {
        return Err("unclosed quote in command".to_owned());
    }
    if in_token {
        args.push(current);
    }
    Ok(args)
}

/// Normalizes a 6-digit SAS verify code accepting `"123456"` or `"123-456"`.
pub fn normalize_verify_code(raw: &str) -> Result<String, String> {
    let compact: String = raw
        .trim()
        .chars()
        .filter(|&c| c != '-' && c != ' ')
        .collect();
    if compact.len() != 6 || !compact.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!(
            "invalid verify code '{}': expected 6 digits (e.g. 123456 or 123-456)",
            sanitize_single_line(raw)
        ));
    }
    Ok(compact)
}

/// Parses a single slash command line submitted from the TUI prompt.
pub fn parse_slash_command(input: &str) -> Result<SlashCommand, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err("empty command (type /help for available commands)".to_owned());
    }
    if !trimmed.starts_with('/') {
        return Err(format!(
            "commands start with '/' (try /help; got '{}')",
            sanitize_single_line(trimmed)
        ));
    }

    let tokens = tokenize_args(trimmed)?;
    let cmd = tokens[0].to_ascii_lowercase();
    let rest = &tokens[1..];

    match cmd.as_str() {
        "/help" | "/?" => {
            ensure_no_args(&cmd, rest)?;
            Ok(SlashCommand::Help)
        }
        "/status" => {
            ensure_no_args(&cmd, rest)?;
            Ok(SlashCommand::Status)
        }
        "/sync" => {
            ensure_no_args(&cmd, rest)?;
            Ok(SlashCommand::Sync)
        }
        "/doctor" => {
            ensure_no_args(&cmd, rest)?;
            Ok(SlashCommand::Doctor)
        }
        "/pen" => match rest {
            [] => Ok(SlashCommand::Pen { slug: None }),
            [slug] => Ok(SlashCommand::Pen {
                slug: Some(slug.clone()),
            }),
            _ => Err("usage: /pen [slug]".to_owned()),
        },
        "/approve" => parse_approve(rest),
        "/share" => parse_share(rest),
        "/unshare" => parse_unshare(rest),
        "/kick" => parse_kick(rest),
        "/open" => parse_open(rest),
        "/close" => {
            ensure_no_args(&cmd, rest)?;
            Ok(SlashCommand::Close)
        }
        "/quit" | "/exit" => {
            ensure_no_args(&cmd, rest)?;
            Ok(SlashCommand::Quit)
        }
        other => Err(format!(
            "unknown command '{}' (type /help for available commands)",
            sanitize_single_line(other)
        )),
    }
}

fn ensure_no_args(cmd: &str, rest: &[String]) -> Result<(), String> {
    if rest.is_empty() {
        Ok(())
    } else {
        Err(format!("{cmd} does not accept arguments"))
    }
}

fn parse_approve(args: &[String]) -> Result<SlashCommand, String> {
    if args.is_empty() || (args.len() == 1 && args[0].eq_ignore_ascii_case("list")) {
        return Ok(SlashCommand::ApproveList);
    }
    let mut code: Option<String> = None;
    let mut allow_server = false;
    for arg in args {
        if arg == "--server" {
            allow_server = true;
        } else if arg.starts_with('-') {
            return Err(format!(
                "unknown flag '{}' for /approve (usage: /approve [list | <6-digit-code> [--server]])",
                sanitize_single_line(arg)
            ));
        } else if code.is_none() {
            code = Some(normalize_verify_code(arg)?);
        } else {
            return Err("usage: /approve [list | <6-digit-code> [--server]]".to_owned());
        }
    }
    let Some(verify_code) = code else {
        return Err("usage: /approve [list | <6-digit-code> [--server]]".to_owned());
    };
    Ok(SlashCommand::ApproveCode {
        verify_code,
        allow_server,
    })
}

fn parse_share(args: &[String]) -> Result<SlashCommand, String> {
    if args.is_empty() || (args.len() == 1 && args[0].eq_ignore_ascii_case("list")) {
        return Ok(SlashCommand::ShareList);
    }
    let mut positionals = Vec::new();
    let mut display_name = None;
    let mut subpen = None;
    let mut allow_dir_listing = false;

    let mut idx = 0;
    while idx < args.len() {
        match args[idx].as_str() {
            "--display-name" => {
                let val = args
                    .get(idx + 1)
                    .ok_or_else(|| "missing value after --display-name".to_owned())?;
                display_name = Some(val.clone());
                idx += 2;
            }
            "--subpen" => {
                let val = args
                    .get(idx + 1)
                    .ok_or_else(|| "missing value after --subpen".to_owned())?;
                subpen = Some(val.clone());
                idx += 2;
            }
            "--allow-dir-listing" => {
                allow_dir_listing = true;
                idx += 1;
            }
            flag if flag.starts_with('-') => {
                return Err(format!(
                    "unknown flag '{}' for /share",
                    sanitize_single_line(flag)
                ));
            }
            pos => {
                positionals.push(pos.to_owned());
                idx += 1;
            }
        }
    }

    if positionals.len() != 2 {
        return Err(
            "usage: /share [<slug> <target> [--display-name <name>] [--subpen <subpen>] [--allow-dir-listing]]"
                .to_owned(),
        );
    }

    Ok(SlashCommand::SharePublish {
        slug: positionals.remove(0),
        target: positionals.remove(0),
        display_name,
        subpen,
        allow_dir_listing,
    })
}

fn parse_unshare(args: &[String]) -> Result<SlashCommand, String> {
    let mut slug = None;
    let mut subpen = None;
    let mut idx = 0;
    while idx < args.len() {
        match args[idx].as_str() {
            "--subpen" => {
                let val = args
                    .get(idx + 1)
                    .ok_or_else(|| "missing value after --subpen".to_owned())?;
                subpen = Some(val.clone());
                idx += 2;
            }
            flag if flag.starts_with('-') => {
                return Err(format!(
                    "unknown flag '{}' for /unshare",
                    sanitize_single_line(flag)
                ));
            }
            pos => {
                if slug.is_none() {
                    slug = Some(pos.to_owned());
                    idx += 1;
                } else {
                    return Err("usage: /unshare <slug> [--subpen <subpen>]".to_owned());
                }
            }
        }
    }
    let Some(slug) = slug else {
        return Err("usage: /unshare <slug> [--subpen <subpen>]".to_owned());
    };
    Ok(SlashCommand::Unshare { slug, subpen })
}

fn parse_kick(args: &[String]) -> Result<SlashCommand, String> {
    let mut target = None;
    let mut device = None;
    let mut idx = 0;
    while idx < args.len() {
        match args[idx].as_str() {
            "--device" => {
                let val = args
                    .get(idx + 1)
                    .ok_or_else(|| "missing value after --device".to_owned())?;
                device = Some(val.clone());
                idx += 2;
            }
            flag if flag.starts_with('-') => {
                return Err(format!(
                    "unknown flag '{}' for /kick",
                    sanitize_single_line(flag)
                ));
            }
            pos => {
                if target.is_none() {
                    target = Some(pos.to_owned());
                    idx += 1;
                } else {
                    return Err("usage: /kick <target> [--device <name|hex>]".to_owned());
                }
            }
        }
    }
    let Some(target) = target else {
        return Err("usage: /kick <target> [--device <name|hex>]".to_owned());
    };
    Ok(SlashCommand::Kick { target, device })
}

fn parse_open(args: &[String]) -> Result<SlashCommand, String> {
    let mut duration: Option<String> = None;
    let mut no_timeout = false;
    let mut idx = 0;
    while idx < args.len() {
        match args[idx].as_str() {
            "--for" => {
                let val = args
                    .get(idx + 1)
                    .ok_or_else(|| "missing duration after --for (e.g. --for 5m)".to_owned())?;
                if duration.is_some() {
                    return Err("--for specified more than once".to_owned());
                }
                duration = Some(val.clone());
                idx += 2;
            }
            "--no-timeout" => {
                no_timeout = true;
                idx += 1;
            }
            flag => {
                return Err(format!(
                    "unknown argument '{}' for /open (usage: /open [--for <dur> | --no-timeout])",
                    sanitize_single_line(flag)
                ));
            }
        }
    }
    if no_timeout && duration.is_some() {
        return Err("cannot combine --for with --no-timeout".to_owned());
    }
    let max_duration_secs = if no_timeout {
        None
    } else if let Some(ref raw) = duration {
        Some(parse_door_duration(raw).map_err(|e| e.to_string())?)
    } else {
        Some(DOOR_DEFAULT_TTL_SECS)
    };
    Ok(SlashCommand::Open { max_duration_secs })
}

/// Evaluates an operator's confirmation response strictly fail-closed:
/// - `Approve { require_server_word: true }`: ONLY exact case-sensitive `"SERVER"` approves.
/// - `Approve { require_server_word: false }`: `"y"` or `"yes"` (case-insensitive) approves.
/// - `Kick`: `"y"` or `"yes"` (case-insensitive) or exact `"KICK"` approves.
/// - `DoorKnock`: `"y"` or `"yes"` (case-insensitive) approves.
///
/// Any other input cancels/rejects.
pub fn evaluate_confirmation(pending: &PendingConfirmation, raw_input: &str) -> ConfirmAction {
    let trimmed = raw_input.trim();
    match pending {
        PendingConfirmation::Approve {
            require_server_word,
            ..
        } => {
            let confirmed = if *require_server_word {
                trimmed == "SERVER"
            } else {
                trimmed.eq_ignore_ascii_case("y") || trimmed.eq_ignore_ascii_case("yes")
            };
            ConfirmAction::Approve { confirmed }
        }
        PendingConfirmation::Kick { .. } => {
            let confirmed = trimmed == "KICK"
                || trimmed.eq_ignore_ascii_case("y")
                || trimmed.eq_ignore_ascii_case("yes");
            ConfirmAction::Kick { confirmed }
        }
        PendingConfirmation::DoorKnock { knock_id, .. } => {
            let approved = trimmed.eq_ignore_ascii_case("y") || trimmed.eq_ignore_ascii_case("yes");
            ConfirmAction::DoorKnock {
                knock_id: knock_id.clone(),
                approved,
            }
        }
    }
}

/// Executes a parsed [`SlashCommand`] against live state and logs results into `state`.
pub async fn execute_slash_command(
    state: &mut TuiState,
    ctx: &CommandContext<'_>,
    cmd: SlashCommand,
) -> CommandOutcome {
    match cmd {
        SlashCommand::Help => {
            log_help(state);
            CommandOutcome::None
        }
        SlashCommand::Status => {
            if let Some(report) = state.snapshot.status.as_ref() {
                let rendered = render_status_plain(report);
                state.push_log(LogLevel::Info, rendered);
            } else {
                state.push_log(LogLevel::Warn, "No local status report available.");
            }
            CommandOutcome::RefreshSnapshot
        }
        SlashCommand::Sync => execute_sync(state, ctx).await,
        SlashCommand::Doctor => execute_doctor(state, ctx).await,
        SlashCommand::Pen { slug } => {
            match slug {
                None => {
                    let slugs = state.pen_slugs();
                    if slugs.is_empty() {
                        state.push_log(LogLevel::Info, "No pens found in local state.");
                    } else {
                        let active = state.active_pen.as_deref().unwrap_or("");
                        let mut lines = vec!["Pens:".to_owned()];
                        for s in slugs {
                            let mark = if s == active { "*" } else { " " };
                            lines.push(format!("  {mark} {}", sanitize_single_line(s)));
                        }
                        state.push_log(LogLevel::Info, lines.join("\n"));
                    }
                }
                Some(target) => {
                    if state.select_pen(&target) {
                        state.push_log(
                            LogLevel::Ok,
                            format!("Active pen set to '{}'.", sanitize_single_line(&target)),
                        );
                        return CommandOutcome::RefreshSnapshot;
                    } else {
                        state.push_log(
                            LogLevel::Error,
                            format!(
                                "Pen '{}' not found in local state.",
                                sanitize_single_line(&target)
                            ),
                        );
                    }
                }
            }
            CommandOutcome::None
        }
        SlashCommand::ApproveList => execute_approve_list(state, ctx).await,
        SlashCommand::ApproveCode {
            verify_code,
            allow_server,
        } => execute_approve_prepare(state, ctx, &verify_code, allow_server).await,
        SlashCommand::ShareList => {
            execute_share_list(state);
            CommandOutcome::None
        }
        SlashCommand::SharePublish {
            slug,
            target,
            display_name,
            subpen,
            allow_dir_listing,
        } => {
            execute_share_publish(
                state,
                ctx,
                slug,
                target,
                display_name,
                subpen,
                allow_dir_listing,
            )
            .await
        }
        SlashCommand::Unshare { slug, subpen } => execute_unshare(state, ctx, slug, subpen).await,
        SlashCommand::Kick { target, device } => {
            execute_kick_prepare(state, ctx, &target, device.as_deref()).await
        }
        SlashCommand::Open { max_duration_secs } => CommandOutcome::OpenDoor { max_duration_secs },
        SlashCommand::Close => CommandOutcome::CloseDoor,
        SlashCommand::Quit => {
            state.should_quit = true;
            CommandOutcome::Quit
        }
    }
}

/// Consumes `state.pending_confirm`, evaluates `raw_input`, and executes or cancels the action.
pub async fn execute_pending_confirmation(
    state: &mut TuiState,
    ctx: &CommandContext<'_>,
    raw_input: &str,
) -> CommandOutcome {
    let Some(pending) = state.pending_confirm.take() else {
        return CommandOutcome::None;
    };
    let decision = evaluate_confirmation(&pending, raw_input);
    match (pending, decision) {
        (
            PendingConfirmation::Approve { prepared, .. },
            ConfirmAction::Approve { confirmed: true },
        ) => {
            let mut store = match ClientStore::open(ctx.state_dir.to_path_buf()) {
                Ok(s) => s,
                Err(err) => {
                    state.push_log(LogLevel::Error, format!("Failed opening store: {err}"));
                    return CommandOutcome::None;
                }
            };
            let keychain = match LocalFileKeychain::open(ctx.state_dir.join("keys")) {
                Ok(k) => k,
                Err(err) => {
                    state.push_log(LogLevel::Error, format!("Failed opening keychain: {err}"));
                    return CommandOutcome::None;
                }
            };
            match commit_approve_invite_with_options(
                &mut store,
                &keychain,
                &prepared,
                &ApproveCommitOptions::default(),
                ctx.allow_insecure_http,
            )
            .await
            {
                Ok(out) => {
                    let role = if out.is_host { "SERVER" } else { "personal" };
                    state.push_log(
                        LogLevel::Ok,
                        format!(
                            "Approved '{}' device '{}' ({role}) in pen '{}' (seq={}, gmk_epoch={}).",
                            sanitize_single_line(&out.handle),
                            sanitize_single_line(&format_device_name_for_render(
                                &out.device_name,
                                &out.approved_device_pubkey
                            )),
                            sanitize_single_line(&out.pen_slug),
                            out.entry_seq,
                            out.gmk_epoch
                        ),
                    );
                    CommandOutcome::RefreshSnapshot
                }
                Err(err) => {
                    state.push_log(LogLevel::Error, format!("Approval failed: {err}"));
                    CommandOutcome::RefreshSnapshot
                }
            }
        }
        (PendingConfirmation::Approve { .. }, ConfirmAction::Approve { confirmed: false }) => {
            state.push_log(LogLevel::Warn, "Approval canceled.");
            CommandOutcome::None
        }
        (
            PendingConfirmation::Kick {
                pen_slug,
                target_summary,
                device_pubkeys,
            },
            ConfirmAction::Kick { confirmed: true },
        ) => {
            let mut store = match ClientStore::open(ctx.state_dir.to_path_buf()) {
                Ok(s) => s,
                Err(err) => {
                    state.push_log(LogLevel::Error, format!("Failed opening store: {err}"));
                    return CommandOutcome::None;
                }
            };
            let keychain = match LocalFileKeychain::open(ctx.state_dir.join("keys")) {
                Ok(k) => k,
                Err(err) => {
                    state.push_log(LogLevel::Error, format!("Failed opening keychain: {err}"));
                    return CommandOutcome::None;
                }
            };
            match kick_devices(
                &mut store,
                &keychain,
                &pen_slug,
                &device_pubkeys,
                ctx.allow_insecure_http,
            )
            .await
            {
                Ok(out) => {
                    state.push_log(
                        LogLevel::Ok,
                        format!(
                            "Revoked {} device(s) ({}) in pen '{}' (seq={}, new gmk_epoch={}).",
                            out.revoked_devices.len(),
                            sanitize_single_line(&target_summary),
                            sanitize_single_line(&out.pen_slug),
                            out.entry_seq,
                            out.gmk_epoch
                        ),
                    );
                    CommandOutcome::RefreshSnapshot
                }
                Err(err) => {
                    state.push_log(LogLevel::Error, format!("Kick failed: {err}"));
                    CommandOutcome::RefreshSnapshot
                }
            }
        }
        (PendingConfirmation::Kick { .. }, ConfirmAction::Kick { confirmed: false }) => {
            state.push_log(LogLevel::Warn, "Kick canceled.");
            CommandOutcome::None
        }
        (
            PendingConfirmation::DoorKnock { .. },
            ConfirmAction::DoorKnock { knock_id, approved },
        ) => {
            if approved {
                state.push_log(LogLevel::Info, "Approving door knock...");
            } else {
                state.push_log(LogLevel::Warn, "Rejecting door knock.");
            }
            CommandOutcome::ResolveDoorKnock { knock_id, approved }
        }
        _ => CommandOutcome::None,
    }
}

fn log_help(state: &mut TuiState) {
    state.push_log(
        LogLevel::Info,
        concat!(
            "Commands:\n",
            "  /help                                        Show this command list\n",
            "  /status                                      Show local pen status\n",
            "  /sync                                        Sync active pen with registry\n",
            "  /doctor                                      Run diagnostics\n",
            "  /pen [slug]                                  List pens or switch active pen\n",
            "  /approve [list | <6-digit-code> [--server]]  List or approve pending join requests\n",
            "  /share [<slug> <target> [--display-name <n>] [--subpen <s>] [--allow-dir-listing]]\n",
            "  /unshare <slug> [--subpen <s>]               Remove a hosted share\n",
            "  /kick <target> [--device <name|hex>]         Revoke a device (requires confirm)\n",
            "  /open [--for <dur> | --no-timeout]           Open a Timed Door\n",
            "  /close                                       Close the active Timed Door\n",
            "  /quit                                        Exit hogman vt100\n",
            "Keys: Tab/1-9 switch pen | PgUp/PgDn scroll | Up/Down history | Ctrl-C quit",
        ),
    );
}

fn require_active_pen(state: &mut TuiState) -> Option<String> {
    if let Some(slug) = state.active_pen.clone() {
        return Some(slug);
    }
    state.push_log(
        LogLevel::Error,
        "No active pen selected. Run /pen <slug> or initialize a pen first.",
    );
    None
}

async fn execute_sync(state: &mut TuiState, ctx: &CommandContext<'_>) -> CommandOutcome {
    let Some(pen_slug) = require_active_pen(state) else {
        return CommandOutcome::None;
    };
    state.push_log(
        LogLevel::Info,
        format!("Syncing pen '{}'...", sanitize_single_line(&pen_slug)),
    );
    let mut store = match ClientStore::open(ctx.state_dir.to_path_buf()) {
        Ok(s) => s,
        Err(err) => {
            state.push_log(LogLevel::Error, format!("Failed opening store: {err}"));
            return CommandOutcome::None;
        }
    };
    let keychain = match LocalFileKeychain::open(ctx.state_dir.join("keys")) {
        Ok(k) => k,
        Err(err) => {
            state.push_log(LogLevel::Error, format!("Failed opening keychain: {err}"));
            return CommandOutcome::None;
        }
    };
    match sync_pen_once(
        &mut store,
        &keychain,
        &pen_slug,
        None,
        false,
        ctx.allow_insecure_http,
    )
    .await
    {
        Ok(out) => {
            state.push_log(
                LogLevel::Ok,
                format!(
                    "Synced '{}': seq={}, owner_epoch={}, gmk_epoch={}, dir_seq={}.",
                    sanitize_single_line(&out.pen_slug),
                    out.head_seq,
                    out.owner_epoch,
                    out.gmk_epoch,
                    out.directory_seq
                ),
            );
            CommandOutcome::RefreshSnapshot
        }
        Err(err) => {
            state.push_log(LogLevel::Error, format!("Sync failed: {err}"));
            CommandOutcome::None
        }
    }
}

async fn execute_doctor(state: &mut TuiState, ctx: &CommandContext<'_>) -> CommandOutcome {
    let sock_path = ctx
        .config
        .socket
        .as_deref()
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| ctx.state_dir.join("daemon.sock"));
    let (service_env, browser_setup_env) = if ctx.using_default_state_dir {
        (
            Some(ServiceEnv::from_system(ctx.state_dir.to_path_buf())),
            Some(BrowserSetupEnv::from_system(ctx.state_dir.to_path_buf())),
        )
    } else {
        (None, None)
    };
    let report = run_doctor(&DoctorConfig {
        daemon_socket_path: Some(sock_path),
        state_dir: Some(ctx.state_dir.to_path_buf()),
        service_env,
        browser_setup_env,
        allow_insecure_http: ctx.allow_insecure_http,
        ..DoctorConfig::default()
    })
    .await;

    for check in &report.checks {
        let (tag, level) = match check.status {
            CheckStatus::Pass => ("[PASS]", LogLevel::Ok),
            CheckStatus::Warn => ("[WARN]", LogLevel::Warn),
            CheckStatus::Fail => ("[FAIL]", LogLevel::Error),
        };
        state.push_log(level, format!("{tag} {}: {}", check.name, check.detail));
        if let Some(ref fix) = check.remediation {
            state.push_log(LogLevel::Info, format!("       fix: {fix}"));
        }
    }
    CommandOutcome::None
}

async fn execute_approve_list(state: &mut TuiState, ctx: &CommandContext<'_>) -> CommandOutcome {
    let Some(pen_slug) = require_active_pen(state) else {
        return CommandOutcome::None;
    };
    let mut store = match ClientStore::open(ctx.state_dir.to_path_buf()) {
        Ok(s) => s,
        Err(err) => {
            state.push_log(LogLevel::Error, format!("Failed opening store: {err}"));
            return CommandOutcome::None;
        }
    };
    let keychain = match LocalFileKeychain::open(ctx.state_dir.join("keys")) {
        Ok(k) => k,
        Err(err) => {
            state.push_log(LogLevel::Error, format!("Failed opening keychain: {err}"));
            return CommandOutcome::None;
        }
    };
    match list_verified_pending_approvals(&mut store, &keychain, &pen_slug, ctx.allow_insecure_http)
        .await
    {
        Ok(items) => {
            if items.is_empty() {
                state.push_log(
                    LogLevel::Info,
                    format!(
                        "No pending approvals for pen '{}'.",
                        sanitize_single_line(&pen_slug)
                    ),
                );
            } else {
                state.push_log(
                    LogLevel::Info,
                    format!("Pending approvals ({}):", items.len()),
                );
                for item in &items {
                    let role = if item.requested_server {
                        "SERVER"
                    } else {
                        "personal"
                    };
                    let dev = format_device_name_for_render(
                        &item.device_name,
                        &item.submitter_device_pubkey,
                    );
                    let suffix = item
                        .unapprovable_reason
                        .as_deref()
                        .map(|r| format!(" [UNAPPROVABLE: {r}]"))
                        .unwrap_or_default();
                    state.push_log(
                        LogLevel::Warn,
                        format!(
                            "  code={} | handle={} | device={} | role={} | fp={}{suffix}",
                            item.verify_code_formatted,
                            item.handle,
                            dev,
                            role,
                            item.submitter_fingerprint
                        ),
                    );
                }
            }
            state.snapshot.pending_approvals = items;
            state.snapshot.pending_approvals_warning = None;
            CommandOutcome::None
        }
        Err(err) => {
            state.push_log(
                LogLevel::Error,
                format!("Failed listing pending approvals: {err}"),
            );
            CommandOutcome::None
        }
    }
}

async fn execute_approve_prepare(
    state: &mut TuiState,
    ctx: &CommandContext<'_>,
    verify_code: &str,
    allow_server: bool,
) -> CommandOutcome {
    let Some(pen_slug) = require_active_pen(state) else {
        return CommandOutcome::None;
    };
    let mut store = match ClientStore::open(ctx.state_dir.to_path_buf()) {
        Ok(s) => s,
        Err(err) => {
            state.push_log(LogLevel::Error, format!("Failed opening store: {err}"));
            return CommandOutcome::None;
        }
    };
    let keychain = match LocalFileKeychain::open(ctx.state_dir.join("keys")) {
        Ok(k) => k,
        Err(err) => {
            state.push_log(LogLevel::Error, format!("Failed opening keychain: {err}"));
            return CommandOutcome::None;
        }
    };
    let pending_items = match list_verified_pending_approvals(
        &mut store,
        &keychain,
        &pen_slug,
        ctx.allow_insecure_http,
    )
    .await
    {
        Ok(items) => items,
        Err(err) => {
            state.push_log(
                LogLevel::Error,
                format!("Failed fetching pending approvals: {err}"),
            );
            return CommandOutcome::None;
        }
    };

    let target_code: u32 = match verify_code.parse() {
        Ok(c) => c,
        Err(_) => {
            state.push_log(LogLevel::Error, "Invalid 6-digit verify code.");
            return CommandOutcome::None;
        }
    };
    let matches: Vec<_> = pending_items
        .into_iter()
        .filter(|it| !it.is_door_vouched && it.verify_code == target_code)
        .collect();
    if matches.is_empty() {
        state.push_log(
            LogLevel::Warn,
            format!("No pending approval matched verify code {verify_code}."),
        );
        return CommandOutcome::None;
    }
    if matches.len() > 1 {
        state.push_log(
            LogLevel::Error,
            format!(
                "Verify code {verify_code} matched {} submissions; use `hogman approve --invite-id <id>`.",
                matches.len()
            ),
        );
        return CommandOutcome::None;
    }
    let matched = &matches[0];
    if let Some(ref reason) = matched.unapprovable_reason {
        state.push_log(LogLevel::Error, format!("Cannot approve: {reason}"));
        return CommandOutcome::None;
    }
    if matched.requested_server && !allow_server {
        state.push_log(
            LogLevel::Warn,
            format!(
                "This request asks for SERVER privileges. Re-run `/approve {verify_code} --server` and confirm by typing SERVER."
            ),
        );
        return CommandOutcome::None;
    }

    let prepared = match prepare_approve_invite_with_options(
        &mut store,
        &keychain,
        &pen_slug,
        &matched.invite_id_hex,
        None,
        false,
        false,
        ctx.allow_insecure_http,
    )
    .await
    {
        Ok(p) => p,
        Err(err) => {
            state.push_log(LogLevel::Error, format!("Prepare approve failed: {err}"));
            return CommandOutcome::None;
        }
    };

    let require_server_word = prepared.approved_is_host;
    let role = if require_server_word {
        "SERVER"
    } else {
        "personal"
    };
    let dev =
        format_device_name_for_render(&prepared.device_name, &prepared.submitter_device_pubkey);
    state.push_log(
        LogLevel::Warn,
        format!(
            "Confirm approve: {} | handle={} | device={} | role={} | fp={}",
            prepared.membership_label(),
            prepared.handle,
            dev,
            role,
            prepared.submitter_fingerprint
        ),
    );
    if let Some(warning) = prepared.stolen_device_warning() {
        state.push_log(LogLevel::Warn, format!("WARNING: {warning}"));
    }
    if require_server_word {
        state.push_log(
            LogLevel::Warn,
            "Type exact `SERVER` to confirm SERVER role approval, or anything else to cancel.",
        );
    } else {
        state.push_log(
            LogLevel::Info,
            "Type `y` to confirm approval, or anything else to cancel.",
        );
    }
    state.pending_confirm = Some(PendingConfirmation::Approve {
        prepared: Box::new(prepared),
        require_server_word,
    });
    CommandOutcome::None
}

fn execute_share_list(state: &mut TuiState) {
    let Some(pen) = state.active_pen_view() else {
        state.push_log(LogLevel::Info, "No active pen selected.");
        return;
    };
    let pen_slug = sanitize_single_line(&pen.pen_slug);
    if pen.shares.is_empty() {
        state.push_log(
            LogLevel::Info,
            format!("No shares published in pen '{pen_slug}'."),
        );
        return;
    }
    let header = format!("Shares in '{pen_slug}' ({}):", pen.shares.len());
    let rows: Vec<String> = pen
        .shares
        .iter()
        .map(|share| {
            let cert = share.cert_status.as_deref().unwrap_or("—");
            let sub = share
                .subpen_slug
                .as_deref()
                .map(|s| format!(" [subpen:{s}]"))
                .unwrap_or_default();
            format!(
                "  {} ({}) -> {} [cert: {cert}]{sub}",
                share.share_slug, share.display_name, share.fqdn
            )
        })
        .collect();
    state.push_log(LogLevel::Info, header);
    for row in rows {
        state.push_log(LogLevel::Info, row);
    }
}

async fn execute_share_publish(
    state: &mut TuiState,
    ctx: &CommandContext<'_>,
    slug: String,
    raw_target: String,
    display_name: Option<String>,
    subpen: Option<String>,
    allow_dir_listing: bool,
) -> CommandOutcome {
    let Some(pen_slug) = require_active_pen(state) else {
        return CommandOutcome::None;
    };
    let target = match crate::cli::share::infer_publish_target(
        &raw_target,
        None,
        None,
        allow_dir_listing,
        false,
        false,
    ) {
        Ok(t) => t,
        Err(err) => {
            state.push_log(LogLevel::Error, format!("Invalid share target: {err}"));
            return CommandOutcome::None;
        }
    };
    let mut store = match ClientStore::open(ctx.state_dir.to_path_buf()) {
        Ok(s) => s,
        Err(err) => {
            state.push_log(LogLevel::Error, format!("Failed opening store: {err}"));
            return CommandOutcome::None;
        }
    };
    let keychain = match LocalFileKeychain::open(ctx.state_dir.join("keys")) {
        Ok(k) => k,
        Err(err) => {
            state.push_log(LogLevel::Error, format!("Failed opening keychain: {err}"));
            return CommandOutcome::None;
        }
    };
    let pen_target = PenTarget {
        pen_slug,
        subpen_slug: subpen,
    };
    match publish_host_share(
        &mut store,
        &keychain,
        PublishHostShareRequest {
            pen_target,
            slug,
            target,
            display_name,
            shares_file_override: None,
            pid_file_override: None,
            forbidden_self_ports: Vec::new(),
            offline: false,
            allow_insecure_http: ctx.allow_insecure_http,
        },
    )
    .await
    {
        Ok(out) => {
            state.push_log(
                LogLevel::Ok,
                format!(
                    "Published '{}' -> {} (seq={}, synced={}, hostd_signaled={}).",
                    out.slug, out.url, out.shares_seq, out.registry_synced, out.hostd_signaled
                ),
            );
            CommandOutcome::RefreshSnapshot
        }
        Err(err) => {
            state.push_log(LogLevel::Error, format!("Share failed: {err}"));
            CommandOutcome::None
        }
    }
}

async fn execute_unshare(
    state: &mut TuiState,
    ctx: &CommandContext<'_>,
    slug: String,
    subpen: Option<String>,
) -> CommandOutcome {
    let Some(pen_slug) = require_active_pen(state) else {
        return CommandOutcome::None;
    };
    let mut store = match ClientStore::open(ctx.state_dir.to_path_buf()) {
        Ok(s) => s,
        Err(err) => {
            state.push_log(LogLevel::Error, format!("Failed opening store: {err}"));
            return CommandOutcome::None;
        }
    };
    let keychain = match LocalFileKeychain::open(ctx.state_dir.join("keys")) {
        Ok(k) => k,
        Err(err) => {
            state.push_log(LogLevel::Error, format!("Failed opening keychain: {err}"));
            return CommandOutcome::None;
        }
    };
    let pen_target = PenTarget {
        pen_slug,
        subpen_slug: subpen,
    };
    match remove_host_share(
        &mut store,
        &keychain,
        &pen_target,
        &slug,
        None,
        None,
        false,
        ctx.allow_insecure_http,
    )
    .await
    {
        Ok(out) => {
            state.push_log(
                LogLevel::Ok,
                format!(
                    "Unshared '{}' ({}) (seq={}, synced={}, hostd_signaled={}).",
                    out.slug, out.fqdn, out.shares_seq, out.registry_synced, out.hostd_signaled
                ),
            );
            CommandOutcome::RefreshSnapshot
        }
        Err(err) => {
            state.push_log(LogLevel::Error, format!("Unshare failed: {err}"));
            CommandOutcome::None
        }
    }
}

async fn execute_kick_prepare(
    state: &mut TuiState,
    ctx: &CommandContext<'_>,
    target: &str,
    device_narrow: Option<&str>,
) -> CommandOutcome {
    let Some(pen_slug) = require_active_pen(state) else {
        return CommandOutcome::None;
    };
    let mut store = match ClientStore::open(ctx.state_dir.to_path_buf()) {
        Ok(s) => s,
        Err(err) => {
            state.push_log(LogLevel::Error, format!("Failed opening store: {err}"));
            return CommandOutcome::None;
        }
    };
    let keychain = match LocalFileKeychain::open(ctx.state_dir.join("keys")) {
        Ok(k) => k,
        Err(err) => {
            state.push_log(LogLevel::Error, format!("Failed opening keychain: {err}"));
            return CommandOutcome::None;
        }
    };
    let (resolved, owner_device_pk, _owner_handle) = match prepare_kick_targets_with_owner_info(
        &mut store,
        &keychain,
        &pen_slug,
        target,
        ctx.allow_insecure_http,
    )
    .await
    {
        Ok(triple) => triple,
        Err(err) => {
            state.push_log(LogLevel::Error, format!("Kick lookup failed: {err}"));
            return CommandOutcome::None;
        }
    };

    let mut candidates: Vec<ResolvedDeviceCandidate> = match resolved {
        ResolvedDeviceMatch::ExactPubkey(c) | ResolvedDeviceMatch::UniqueDeviceName(c) => vec![c],
        ResolvedDeviceMatch::Handle { devices, .. } => devices,
        ResolvedDeviceMatch::Ambiguous(cands) => {
            state.push_log(
                LogLevel::Warn,
                format!(
                    "Target '{}' matched {} devices; pass --device <name|hex> or exact 64-hex pubkey.",
                    sanitize_single_line(target),
                    cands.len()
                ),
            );
            return CommandOutcome::None;
        }
    };

    if let Some(selector) = device_narrow {
        let lower = selector.trim().to_ascii_lowercase();
        let is_hex =
            (16..=64).contains(&lower.len()) && lower.bytes().all(|b| b.is_ascii_hexdigit());
        candidates.retain(|c| {
            (is_hex && c.device_pubkey.to_hex().starts_with(&lower))
                || c.device_name
                    .as_deref()
                    .is_some_and(|dn| dn.eq_ignore_ascii_case(selector.trim()))
        });
    }

    if candidates.is_empty() {
        state.push_log(
            LogLevel::Warn,
            format!(
                "No revocable device matched '{}'.",
                sanitize_single_line(target)
            ),
        );
        return CommandOutcome::None;
    }
    if candidates.len() > 1 {
        state.push_log(
            LogLevel::Warn,
            format!(
                "Multiple devices matched '{}'; narrow with --device <name|hex>:",
                sanitize_single_line(target)
            ),
        );
        for c in &candidates {
            let dn = c.device_name.as_deref().unwrap_or("<unknown>");
            state.push_log(
                LogLevel::Info,
                format!(
                    "  {} | {} | {}",
                    c.handle.as_deref().unwrap_or("?"),
                    dn,
                    c.fingerprint
                ),
            );
        }
        return CommandOutcome::None;
    }
    let chosen = &candidates[0];
    if chosen.device_pubkey == owner_device_pk {
        state.push_log(
            LogLevel::Error,
            "Cannot kick the active owner device; use `hogman recover` to rotate owner keys.",
        );
        return CommandOutcome::None;
    }
    let dev_display = chosen
        .device_name
        .as_deref()
        .map(|raw| format_device_name_for_render(raw, &chosen.device_pubkey))
        .unwrap_or_else(|| "<unknown>".to_owned());
    let summary = format!(
        "{} / {} ({}, {})",
        chosen.handle.as_deref().unwrap_or("<unknown>"),
        dev_display,
        chosen.role_label(),
        chosen.fingerprint
    );
    state.push_log(
        LogLevel::Warn,
        format!(
            "Confirm revoke in '{}': {summary}",
            sanitize_single_line(&pen_slug)
        ),
    );
    state.push_log(
        LogLevel::Warn,
        "Type `y` or `KICK` to confirm revocation, or anything else to cancel.",
    );
    state.pending_confirm = Some(PendingConfirmation::Kick {
        pen_slug,
        target_summary: summary,
        device_pubkeys: vec![chosen.device_pubkey],
    });
    CommandOutcome::None
}
