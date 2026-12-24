//! Shared slash-command parser, confirmation gate evaluator, and executor for `hogman vt100`.
//!
//! Business logic delegates strictly to existing `hogman-cli` helpers (`ops::*`,
//! `cli::share::infer_publish_target`, `doctor::run_doctor`). Destructive or privileged actions
//! (`/approve`, `/kick`, and live Timed Door knock approvals) always populate
//! [`PendingConfirmation`] and require explicit operator confirmation before executing.

use std::path::Path;

use hogman_dag::format_device_name_for_render;
use hogman_dag::pobox::DoorKind;

use crate::browser_setup::BrowserSetupEnv;
use crate::cli::render_status_plain;
use crate::config::HogmanConfig;
use crate::doctor::{CheckStatus, DoctorConfig, run_doctor};
use crate::ops::pobox_door::{
    DEFAULT_POBOX_DOOR_TTL_SECS, OwnerRequestAction, default_max_drops, parse_pobox_door_ttl,
    validate_max_drops, verify_typed_sas,
};
use crate::ops::{
    PenTarget, PublishHostShareRequest, ResolvedDeviceCandidate, ResolvedDeviceMatch, kick_devices,
    prepare_kick_targets_with_owner_info, publish_host_share, remove_host_share, sync_pen_once,
};
use crate::service::ServiceEnv;
use crate::state::{ClientStore, LocalFileKeychain};

use super::app::DoorKnockDecision;
use super::pobox_door::{
    commit_pobox_add_own_forward, commit_pobox_join_approval, commit_pobox_join_backfill,
    commit_pobox_owner_device_add, inspect_pen_pending_approvals,
};
use super::sanitize::{format_safe_error, sanitize_single_line};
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
    Admin,
    Sync,
    Doctor,
    Pen {
        slug: Option<String>,
    },
    ApproveInteractive,
    ApproveList,
    ApproveCode {
        verify_code: String,
    },
    ShareList,
    SharePublish {
        slug: String,
        target: String,
        display_name: Option<String>,
        allow_dir_listing: bool,
    },
    Unshare {
        slug: String,
    },
    Kick {
        target: String,
        device: Option<String>,
    },
    Open {
        ttl_secs: i64,
        max_drops: u8,
    },
    Close {
        door_id: Option<String>,
    },
    Quit,
}

/// Evaluated response to an active [`PendingConfirmation`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfirmAction {
    Kick {
        confirmed: bool,
    },
    DoorKnock {
        knock_id: String,
        approved: bool,
        typed_sas: String,
    },
    PoboxEscalation {
        confirmed: bool,
    },
    OwnerDeviceAdd {
        confirmed: bool,
    },
}

/// Follow-up action requested by a slash command or confirmation handler for the event loop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommandOutcome {
    None,
    RefreshSnapshot,
    OpenDoor { ttl_secs: i64, max_drops: u8 },
    CloseDoor { door_id: Option<String> },
    ResolveDoorKnock(DoorKnockDecision),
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
        "/admin" => {
            ensure_no_args(&cmd, rest)?;
            Ok(SlashCommand::Admin)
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
        "/close" => match rest {
            [] => Ok(SlashCommand::Close { door_id: None }),
            [door_id] => {
                super::pobox_door::parse_door_id_hex(door_id).map_err(|e| e.to_string())?;
                Ok(SlashCommand::Close {
                    door_id: Some(door_id.trim().to_ascii_lowercase()),
                })
            }
            _ => Err("usage: /close [<32-hex-door-id>]".to_owned()),
        },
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
    if args.is_empty() {
        return Ok(SlashCommand::ApproveInteractive);
    }
    if args.len() == 1 && args[0].eq_ignore_ascii_case("list") {
        return Ok(SlashCommand::ApproveList);
    }
    let mut code: Option<String> = None;
    for arg in args {
        if arg == "--server" {
            return Err(
                "remove --server; server access requests are confirmed interactively by typing SERVER after entering the 6-digit verification code"
                    .to_owned(),
            );
        } else if arg.starts_with('-') {
            return Err(format!(
                "unknown flag '{}' for /approve (usage: /approve [list | <6-digit-code>])",
                sanitize_single_line(arg)
            ));
        } else if code.is_none() {
            code = Some(normalize_verify_code(arg)?);
        } else {
            return Err("usage: /approve [list | <6-digit-code>]".to_owned());
        }
    }
    let Some(verify_code) = code else {
        return Err("usage: /approve [list | <6-digit-code>]".to_owned());
    };
    Ok(SlashCommand::ApproveCode { verify_code })
}

fn parse_share(args: &[String]) -> Result<SlashCommand, String> {
    if args.is_empty() || (args.len() == 1 && args[0].eq_ignore_ascii_case("list")) {
        return Ok(SlashCommand::ShareList);
    }
    let mut positionals = Vec::new();
    let mut display_name = None;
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
            "usage: /share [<slug> <target> [--display-name <name>] [--allow-dir-listing]]"
                .to_owned(),
        );
    }

    Ok(SlashCommand::SharePublish {
        slug: positionals.remove(0),
        target: positionals.remove(0),
        display_name,
        allow_dir_listing,
    })
}

fn parse_unshare(args: &[String]) -> Result<SlashCommand, String> {
    let mut slug = None;
    let mut idx = 0;
    while idx < args.len() {
        match args[idx].as_str() {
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
                    return Err("usage: /unshare <slug>".to_owned());
                }
            }
        }
    }
    let Some(slug) = slug else {
        return Err("usage: /unshare <slug>".to_owned());
    };
    Ok(SlashCommand::Unshare { slug })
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
    let mut max_drops: Option<u8> = None;
    let mut idx = 0;
    while idx < args.len() {
        match args[idx].as_str() {
            "--for" | "--ttl" => {
                let flag_name = args[idx].as_str();
                let val = args.get(idx + 1).ok_or_else(|| {
                    format!("missing duration after {flag_name} (e.g. {flag_name} 1h)")
                })?;
                if duration.is_some() {
                    return Err("door duration specified more than once".to_owned());
                }
                duration = Some(val.clone());
                idx += 2;
            }
            "--max-drops" => {
                let val = args
                    .get(idx + 1)
                    .ok_or_else(|| "missing count after --max-drops (1..=100)".to_owned())?;
                if max_drops.is_some() {
                    return Err("--max-drops specified more than once".to_owned());
                }
                let parsed: u8 = val.parse().map_err(|_| {
                    format!(
                        "invalid --max-drops '{}': expected 1..=100",
                        sanitize_single_line(val)
                    )
                })?;
                max_drops = Some(validate_max_drops(parsed).map_err(|e| e.to_string())?);
                idx += 2;
            }
            "--no-timeout" => {
                return Err(
                    "PO Box doors require a TTL (1s..=7d, default 1h); use --for <dur> (e.g. --for 2h, 24h, or 7d)"
                        .to_owned(),
                );
            }
            flag => {
                return Err(format!(
                    "unknown argument '{}' for /open (usage: /open [--for <dur>] [--max-drops <1..=100>])",
                    sanitize_single_line(flag)
                ));
            }
        }
    }
    let ttl_secs = match duration.as_deref() {
        Some(raw) => parse_pobox_door_ttl(Some(raw)).map_err(|e| e.to_string())?,
        None => DEFAULT_POBOX_DOOR_TTL_SECS,
    };
    Ok(SlashCommand::Open {
        ttl_secs,
        max_drops: max_drops.unwrap_or_else(default_max_drops),
    })
}

/// Evaluates an operator's confirmation response strictly fail-closed:
/// - `Kick`: exact `"KICK"`, or `"y"`/`"yes"` (case-insensitive), approves.
/// - `DoorKnock`: ONLY the full 6-digit SAS code matching `sas_code` in constant time
///   (`123-456` or `123456`) approves (plain `y`/`yes`, last-3 digits, or wrong digits never approve).
/// - `PoboxEscalation`: ONLY exact case-sensitive `required_token` (`"SERVER"` or `"OWNER-HANDLE"`).
/// - `OwnerDeviceAdd`: `"y"` or `"yes"` (case-insensitive).
///
/// Any other input cancels/rejects.
pub fn evaluate_confirmation(pending: &PendingConfirmation, raw_input: &str) -> ConfirmAction {
    let trimmed = raw_input.trim();
    match pending {
        PendingConfirmation::Kick { .. } => {
            let confirmed = trimmed == "KICK"
                || trimmed.eq_ignore_ascii_case("y")
                || trimmed.eq_ignore_ascii_case("yes");
            ConfirmAction::Kick { confirmed }
        }
        PendingConfirmation::DoorKnock {
            knock_id, sas_code, ..
        } => {
            let approved = verify_typed_sas(sas_code, trimmed);
            ConfirmAction::DoorKnock {
                knock_id: knock_id.clone(),
                approved,
                typed_sas: trimmed.to_owned(),
            }
        }
        PendingConfirmation::PoboxEscalation { required_token, .. } => {
            ConfirmAction::PoboxEscalation {
                confirmed: trimmed == *required_token,
            }
        }
        PendingConfirmation::OwnerDeviceAdd { .. } => ConfirmAction::OwnerDeviceAdd {
            confirmed: trimmed.eq_ignore_ascii_case("y") || trimmed.eq_ignore_ascii_case("yes"),
        },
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
            } else if let Some(ref err) = state.snapshot.state_error {
                state.push_log(
                    LogLevel::Error,
                    format!(
                        "Status unavailable (local state failed to load: {}). Run /doctor or `hogman doctor`.",
                        sanitize_single_line(err)
                    ),
                );
            } else {
                state.push_log(
                    LogLevel::Warn,
                    "Local status report unavailable. Run /doctor to inspect.",
                );
            }
            CommandOutcome::RefreshSnapshot
        }
        SlashCommand::Admin => {
            if !state.open_admin_overlay() {
                state.push_log(
                    LogLevel::Warn,
                    "Finish or cancel the active confirmation prompt before opening /admin.",
                );
            }
            CommandOutcome::None
        }
        SlashCommand::Sync => execute_sync(state, ctx).await,
        SlashCommand::Doctor => execute_doctor(state, ctx).await,
        SlashCommand::Pen { slug } => {
            match slug {
                None => {
                    let slugs = state.pen_slugs();
                    if slugs.is_empty() {
                        if let Some(ref err) = state.snapshot.state_error {
                            state.push_log(
                                LogLevel::Error,
                                format!(
                                    "Cannot list pens because local state failed to load: {}. Run /doctor or `hogman doctor`.",
                                    sanitize_single_line(err)
                                ),
                            );
                        } else {
                            state.push_log(LogLevel::Info, "No pens found in local state.");
                        }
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
        SlashCommand::ApproveInteractive => execute_approve_interactive(state, ctx).await,
        SlashCommand::ApproveList => execute_approve_list(state, ctx).await,
        SlashCommand::ApproveCode { verify_code } => {
            execute_approve_by_code(state, ctx, &verify_code).await
        }
        SlashCommand::ShareList => {
            execute_share_list(state);
            CommandOutcome::None
        }
        SlashCommand::SharePublish {
            slug,
            target,
            display_name,
            allow_dir_listing,
        } => execute_share_publish(state, ctx, slug, target, display_name, allow_dir_listing).await,
        SlashCommand::Unshare { slug } => execute_unshare(state, ctx, slug).await,
        SlashCommand::Kick { target, device } => {
            execute_kick_prepare(state, ctx, &target, device.as_deref()).await
        }
        SlashCommand::Open {
            ttl_secs,
            max_drops,
        } => {
            if is_active_pen_pending_delete(state) {
                let slug = state.active_pen.as_deref().unwrap_or("").to_owned();
                log_pending_delete_guard(state, &slug);
                return CommandOutcome::None;
            }
            CommandOutcome::OpenDoor {
                ttl_secs,
                max_drops,
            }
        }
        SlashCommand::Close { door_id } => CommandOutcome::CloseDoor { door_id },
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
    state.confirm_installed_at = None;
    let decision = evaluate_confirmation(&pending, raw_input);
    let outcome = match (pending, decision) {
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
                    state.push_log(
                        LogLevel::Error,
                        format_safe_error("Failed opening store", err),
                    );
                    state.promote_queued_door_knock_at(std::time::Instant::now());
                    return CommandOutcome::None;
                }
            };
            let keychain = match LocalFileKeychain::open(ctx.state_dir.join("keys")) {
                Ok(k) => k,
                Err(err) => {
                    state.push_log(
                        LogLevel::Error,
                        format_safe_error("Failed opening keychain", err),
                    );
                    state.promote_queued_door_knock_at(std::time::Instant::now());
                    return CommandOutcome::None;
                }
            };
            state.in_flight_commit = Some("kick");
            let kick_res = kick_devices(
                &mut store,
                &keychain,
                &pen_slug,
                &device_pubkeys,
                ctx.allow_insecure_http,
            )
            .await;
            state.in_flight_commit = None;
            match kick_res {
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
                    state.push_log(LogLevel::Error, format_safe_error("Kick failed", err));
                    CommandOutcome::RefreshSnapshot
                }
            }
        }
        (PendingConfirmation::Kick { .. }, ConfirmAction::Kick { confirmed: false }) => {
            state.push_log(LogLevel::Warn, "Kick canceled.");
            CommandOutcome::None
        }
        (
            PendingConfirmation::DoorKnock {
                knock_id,
                door_id_hex,
                door_kind,
                pen_slug,
                handle,
                device_name,
                fingerprint,
                wants_host,
                is_owner_own_device,
                from_live_door,
                ..
            },
            ConfirmAction::DoorKnock {
                approved,
                typed_sas,
                ..
            },
        ) => {
            if approved {
                if door_kind == DoorKind::JoinPen && is_owner_own_device {
                    state.push_log(
                        LogLevel::Warn,
                        format!(
                            "WARNING: knock for '{}' ({}, {}) uses the owner's handle; host/server role will be forced OFF.",
                            sanitize_single_line(&handle),
                            sanitize_single_line(&device_name),
                            sanitize_single_line(&fingerprint),
                        ),
                    );
                    state.push_log(
                        LogLevel::Warn,
                        "Type OWNER-HANDLE to approve this device under the owner handle [anything else skips].",
                    );
                    state.install_confirmation(PendingConfirmation::PoboxEscalation {
                        pen_slug,
                        knock_id,
                        door_id_hex,
                        handle,
                        device_name,
                        fingerprint,
                        typed_sas: Some(typed_sas),
                        required_token: "OWNER-HANDLE",
                        from_live_door,
                        backfill_only: false,
                    });
                    return CommandOutcome::None;
                }
                if door_kind == DoorKind::JoinPen && wants_host {
                    state.push_log(
                        LogLevel::Warn,
                        format!(
                            "Type SERVER to approve server access for '{}' ({}, {}) for 90 days [anything else skips].",
                            sanitize_single_line(&handle),
                            sanitize_single_line(&device_name),
                            sanitize_single_line(&fingerprint),
                        ),
                    );
                    state.install_confirmation(PendingConfirmation::PoboxEscalation {
                        pen_slug,
                        knock_id,
                        door_id_hex,
                        handle,
                        device_name,
                        fingerprint,
                        typed_sas: Some(typed_sas),
                        required_token: "SERVER",
                        from_live_door,
                        backfill_only: false,
                    });
                    return CommandOutcome::None;
                }
                if from_live_door {
                    state.push_log(LogLevel::Info, "Approving door drop...");
                    CommandOutcome::ResolveDoorKnock(DoorKnockDecision::Approve {
                        knock_id,
                        typed_sas,
                        confirm_server: None,
                        confirm_owner_handle: false,
                    })
                } else {
                    commit_standalone_door_drop(
                        state,
                        ctx,
                        door_kind,
                        &pen_slug,
                        &door_id_hex,
                        &knock_id,
                        &typed_sas,
                        None,
                        false,
                    )
                    .await
                }
            } else {
                let trimmed = raw_input.trim();
                let explicit_decline = trimmed.is_empty()
                    || trimmed.eq_ignore_ascii_case("n")
                    || trimmed.eq_ignore_ascii_case("no");
                if explicit_decline {
                    state.push_log(LogLevel::Warn, "Skipped door drop.");
                } else {
                    state.push_log(
                        LogLevel::Warn,
                        "Verification code mismatch — skipping door drop.",
                    );
                }
                if from_live_door {
                    CommandOutcome::ResolveDoorKnock(DoorKnockDecision::Decline { knock_id })
                } else {
                    CommandOutcome::None
                }
            }
        }
        (
            PendingConfirmation::PoboxEscalation {
                pen_slug,
                knock_id,
                door_id_hex,
                handle,
                device_name,
                typed_sas,
                required_token,
                from_live_door,
                backfill_only,
                ..
            },
            ConfirmAction::PoboxEscalation { confirmed },
        ) => {
            if confirmed {
                let confirm_server = (required_token == "SERVER").then(|| "SERVER".to_owned());
                let confirm_owner_handle = required_token == "OWNER-HANDLE";
                if backfill_only {
                    state.in_flight_commit = Some("directory backfill");
                    let res = commit_pobox_join_backfill(
                        ctx.state_dir,
                        ctx.allow_insecure_http,
                        &pen_slug,
                        &door_id_hex,
                        &knock_id,
                        confirm_owner_handle,
                    )
                    .await;
                    state.in_flight_commit = None;
                    match res {
                        Ok(Some((h, dn, dir_seq))) => {
                            state.push_log(
                                LogLevel::Ok,
                                format!(
                                    "Backfilled directory entry for '{}' ({}) (dir_seq={dir_seq}).",
                                    sanitize_single_line(&h),
                                    sanitize_single_line(&dn),
                                ),
                            );
                            CommandOutcome::RefreshSnapshot
                        }
                        Ok(None) => {
                            state.push_log(
                                LogLevel::Info,
                                format!(
                                    "Directory entry for '{}' ({}) is already up to date.",
                                    sanitize_single_line(&handle),
                                    sanitize_single_line(&device_name),
                                ),
                            );
                            CommandOutcome::RefreshSnapshot
                        }
                        Err(err) => {
                            state.push_log(
                                LogLevel::Error,
                                format_safe_error("Directory backfill failed", err),
                            );
                            CommandOutcome::None
                        }
                    }
                } else if from_live_door {
                    state.push_log(LogLevel::Info, "Approving door drop...");
                    CommandOutcome::ResolveDoorKnock(DoorKnockDecision::Approve {
                        knock_id,
                        typed_sas: typed_sas.unwrap_or_default(),
                        confirm_server,
                        confirm_owner_handle,
                    })
                } else {
                    commit_standalone_door_drop(
                        state,
                        ctx,
                        DoorKind::JoinPen,
                        &pen_slug,
                        &door_id_hex,
                        &knock_id,
                        &typed_sas.unwrap_or_default(),
                        confirm_server.as_deref(),
                        confirm_owner_handle,
                    )
                    .await
                }
            } else {
                state.push_log(
                    LogLevel::Warn,
                    format!("Approval skipped (must type {required_token})."),
                );
                if from_live_door {
                    CommandOutcome::ResolveDoorKnock(DoorKnockDecision::Decline { knock_id })
                } else {
                    CommandOutcome::None
                }
            }
        }
        (
            PendingConfirmation::OwnerDeviceAdd {
                pen_slug,
                msg_id_hex,
                ..
            },
            ConfirmAction::OwnerDeviceAdd { confirmed },
        ) => {
            if confirmed {
                state.in_flight_commit = Some("approve");
                let res = commit_pobox_owner_device_add(
                    ctx.state_dir,
                    ctx.allow_insecure_http,
                    &pen_slug,
                    &msg_id_hex,
                )
                .await;
                state.in_flight_commit = None;
                match res {
                    Ok(OwnerRequestAction::ApprovedAndAcked(approved)) => {
                        state.push_log(
                            LogLevel::Ok,
                            format!(
                                "Approved device '{}' for '{}' in pen '{}' (seq={}).",
                                sanitize_single_line(&approved.device_name),
                                sanitize_single_line(&approved.handle),
                                sanitize_single_line(&approved.pen_slug),
                                approved.entry_seq,
                            ),
                        );
                        CommandOutcome::RefreshSnapshot
                    }
                    Ok(OwnerRequestAction::BackfilledDirectoryAndAcked {
                        handle,
                        device_name,
                        ..
                    }) => {
                        state.push_log(
                            LogLevel::Ok,
                            format!(
                                "Backfilled directory entry for '{}' ({}) and acknowledged.",
                                sanitize_single_line(&handle),
                                sanitize_single_line(&device_name),
                            ),
                        );
                        CommandOutcome::RefreshSnapshot
                    }
                    Ok(OwnerRequestAction::AutoAckedAlreadyPresent { .. }) => {
                        state.push_log(
                            LogLevel::Info,
                            "Device was already active in pen; acknowledged request.",
                        );
                        CommandOutcome::RefreshSnapshot
                    }
                    Ok(OwnerRequestAction::AutoAckedRevoked { .. }) => {
                        state.push_log(
                            LogLevel::Warn,
                            "Device was previously revoked; acknowledged request.",
                        );
                        CommandOutcome::RefreshSnapshot
                    }
                    Err(err) => {
                        state.push_log(
                            LogLevel::Error,
                            format_safe_error("Owner device-add approval failed", err),
                        );
                        CommandOutcome::RefreshSnapshot
                    }
                }
            } else {
                state.push_log(LogLevel::Warn, "Owner device-add request skipped.");
                CommandOutcome::None
            }
        }
        _ => CommandOutcome::None,
    };
    state.promote_queued_door_knock_at(std::time::Instant::now());
    outcome
}

/// Formats the stderr reconciliation notice printed when `Ctrl-C` interrupts an in-flight
/// commit (`N4`).
pub fn format_in_flight_interrupt_warning(op: &str) -> String {
    format!("Interrupted during {op}; run `hogman sync` to reconcile local state.")
}

fn log_help(state: &mut TuiState) {
    state.push_log(
        LogLevel::Info,
        concat!(
            "Commands:\n",
            "  /help                                        Show this command list\n",
            "  /status                                      Show local pen status (epochs/seq)\n",
            "  /admin                                       Open admin overlay (Ctrl-A)\n",
            "  /sync                                        Sync active pen with registry\n",
            "  /doctor                                      Run diagnostics\n",
            "  /pen [slug]                                  List pens or switch active pen\n",
            "  /approve [list | <6-digit-code>]             Review or approve PO Box door drops & device-add requests\n",
            "  /share [<slug> <target> [--display-name <n>] [--allow-dir-listing]]\n",
            "  /unshare <slug>                              Remove a hosted share\n",
            "  /kick <target> [--device <name|hex>]         Revoke a device (requires confirm)\n",
            "  /open [--for <dur>] [--max-drops <1..=100>]  Open a PO Box door (default 1h, max 7d)\n",
            "  /close                                       Close the active pen's open PO Box door\n",
            "  /quit                                        Exit hogman vt100\n",
            "Keys: Tab/Alt+1-9 switch pen | Ctrl-A admin | PgUp/PgDn scroll | Up/Down history | Ctrl-C quit",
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

fn is_pending_delete_status(status: &str) -> bool {
    status.eq_ignore_ascii_case("pending delete") || status.eq_ignore_ascii_case("pending_delete")
}

fn is_active_pen_pending_delete(state: &TuiState) -> bool {
    let status_pending = state
        .active_pen_status()
        .is_some_and(|s| is_pending_delete_status(&s.status));
    let view_pending = state
        .active_pen_view()
        .is_some_and(|v| is_pending_delete_status(&v.status));
    status_pending || view_pending
}

fn log_pending_delete_guard(state: &mut TuiState, pen_slug: &str) {
    let slug = sanitize_single_line(pen_slug);
    state.push_log(
        LogLevel::Warn,
        format!(
            "Pen '{slug}' is pending deletion; cancel with `hogman pen cancel-delete {slug}` before running this action."
        ),
    );
}

fn require_mutable_active_pen(state: &mut TuiState) -> Option<String> {
    let slug = require_active_pen(state)?;
    if is_active_pen_pending_delete(state) {
        log_pending_delete_guard(state, &slug);
        return None;
    }
    Some(slug)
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
            state.push_log(
                LogLevel::Error,
                format_safe_error("Failed opening store", err),
            );
            return CommandOutcome::None;
        }
    };
    let keychain = match LocalFileKeychain::open(ctx.state_dir.join("keys")) {
        Ok(k) => k,
        Err(err) => {
            state.push_log(
                LogLevel::Error,
                format_safe_error("Failed opening keychain", err),
            );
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
            if out.pending_delete {
                let slug = sanitize_single_line(&out.pen_slug);
                state.push_log(
                    LogLevel::Warn,
                    format!(
                        "Pen '{slug}' is pending deletion (seq={}). Cancel within 72 hours with `hogman pen cancel-delete {slug}`.",
                        out.head_seq
                    ),
                );
            } else {
                let slug = sanitize_single_line(&out.pen_slug);
                state.push_log(
                    LogLevel::Ok,
                    format!(
                        "Synced '{slug}': seq={}, owner_epoch={}, gmk_epoch={}, dir_seq={}.",
                        out.head_seq, out.owner_epoch, out.gmk_epoch, out.directory_seq
                    ),
                );
                if out.self_revokes_since_gmk_rotation > 0 {
                    state.push_log(
                        LogLevel::Warn,
                        format!(
                            "{} device(s) left '{slug}' via self-revocation since the last GMK rotation (gmk_epoch={}). Live access is revoked; metadata key clears at the next kick of a remaining device, or immediately via `hogman recover --pen {slug} --keep-device <pubkey>...` (requires your 24-word recovery phrase and replaces the owner key).",
                            out.self_revokes_since_gmk_rotation, out.gmk_epoch
                        ),
                    );
                }
            }
            CommandOutcome::RefreshSnapshot
        }
        Err(err) => {
            state.push_log(LogLevel::Error, format_safe_error("Sync failed", err));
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
        state.push_log(
            level,
            format!(
                "{tag} {}: {}",
                sanitize_single_line(&check.name),
                sanitize_single_line(&check.detail)
            ),
        );
        if let Some(ref fix) = check.remediation {
            state.push_log(
                LogLevel::Info,
                format!("       fix: {}", sanitize_single_line(fix)),
            );
        }
    }
    CommandOutcome::None
}

#[allow(clippy::too_many_arguments)]
async fn commit_standalone_door_drop(
    state: &mut TuiState,
    ctx: &CommandContext<'_>,
    door_kind: DoorKind,
    pen_slug: &str,
    door_id_hex: &str,
    knock_id: &str,
    typed_sas: &str,
    confirm_server: Option<&str>,
    confirm_owner_handle: bool,
) -> CommandOutcome {
    match door_kind {
        DoorKind::JoinPen => {
            state.in_flight_commit = Some("approve");
            let res = commit_pobox_join_approval(
                ctx.state_dir,
                ctx.allow_insecure_http,
                pen_slug,
                door_id_hex,
                knock_id,
                typed_sas,
                confirm_server,
                confirm_owner_handle,
            )
            .await;
            state.in_flight_commit = None;
            match res {
                Ok((approved, door_closed)) => {
                    let role = if approved.is_host {
                        "SERVER"
                    } else {
                        "personal"
                    };
                    state.push_log(
                        LogLevel::Ok,
                        format!(
                            "Approved '{}' ({}, {role}) in pen '{}' (seq={}).",
                            sanitize_single_line(&approved.handle),
                            sanitize_single_line(&approved.device_name),
                            sanitize_single_line(&approved.pen_slug),
                            approved.entry_seq,
                        ),
                    );
                    if door_closed {
                        if state
                            .active_door
                            .as_ref()
                            .is_some_and(|d| d.window_id_hex == door_id_hex)
                        {
                            state.active_door = None;
                        }
                        state.push_log(LogLevel::Info, "Door auto-closed (max_drops reached).");
                    }
                    CommandOutcome::RefreshSnapshot
                }
                Err(err) => {
                    state.push_log(LogLevel::Error, format_safe_error("Approval failed", err));
                    CommandOutcome::RefreshSnapshot
                }
            }
        }
        DoorKind::AddOwnDevice => {
            state.in_flight_commit = Some("device-add");
            let res = commit_pobox_add_own_forward(
                ctx.state_dir,
                ctx.allow_insecure_http,
                pen_slug,
                door_id_hex,
                knock_id,
                typed_sas,
            )
            .await;
            state.in_flight_commit = None;
            match res {
                Ok(out) => {
                    state.push_log(
                        LogLevel::Ok,
                        format!(
                            "Forwarded device-add request for '{}' in pen '{}' to pen owner{}.",
                            sanitize_single_line(&out.device_name),
                            sanitize_single_line(pen_slug),
                            if out.door_closed {
                                " (door closed)"
                            } else {
                                ""
                            },
                        ),
                    );
                    if state
                        .active_door
                        .as_ref()
                        .is_some_and(|d| d.window_id_hex == door_id_hex)
                    {
                        state.active_door = None;
                    }
                    CommandOutcome::RefreshSnapshot
                }
                Err(err) => {
                    state.push_log(
                        LogLevel::Error,
                        format_safe_error("Device-add forward failed", err),
                    );
                    CommandOutcome::RefreshSnapshot
                }
            }
        }
    }
}

async fn execute_approve_list(state: &mut TuiState, ctx: &CommandContext<'_>) -> CommandOutcome {
    let Some(pen_slug) = require_mutable_active_pen(state) else {
        return CommandOutcome::None;
    };
    let inspected = match inspect_pen_pending_approvals(
        ctx.state_dir,
        ctx.allow_insecure_http,
        &pen_slug,
        false,
    )
    .await
    {
        Ok(s) => s,
        Err(err) => {
            state.push_log(
                LogLevel::Error,
                format_safe_error("Failed loading pending approvals", err),
            );
            return CommandOutcome::None;
        }
    };

    let total =
        inspected.join_drops.len() + inspected.add_own_drops.len() + inspected.owner_requests.len();
    state
        .snapshot
        .pending_approvals_by_pen
        .insert(inspected.pen_slug.clone(), total);

    for note in &inspected.auto_handled_notes {
        state.push_log(LogLevel::Warn, note);
    }
    if inspected.invalid_owner_requests > 0 {
        state.push_log(
            LogLevel::Warn,
            format!(
                "Skipped {} invalid/unverified owner-lane envelope(s).",
                inspected.invalid_owner_requests
            ),
        );
    }

    if total == 0 {
        state.push_log(
            LogLevel::Info,
            format!(
                "No pending PO Box door drops or device-add requests for pen '{}'.",
                sanitize_single_line(&inspected.pen_slug)
            ),
        );
        return CommandOutcome::None;
    }

    state.push_log(
        LogLevel::Info,
        format!(
            "Pending PO Box approvals for '{}' ({total}):",
            sanitize_single_line(&inspected.pen_slug)
        ),
    );
    for item in &inspected.join_drops {
        let role = if item.drop.knock.wants_host && !item.is_owner_handle_collision {
            "SERVER"
        } else {
            "personal"
        };
        let suffix = if item.needs_backfill_only {
            " [directory backfill]"
        } else if item.is_owner_handle_collision {
            " [OWNER-HANDLE warning]"
        } else {
            ""
        };
        state.push_log(
            LogLevel::Info,
            format!(
                "  [JoinPen] {} / {} ({role}, {}) door={}{suffix}",
                sanitize_single_line(&item.drop.knock.handle),
                sanitize_single_line(&item.drop.knock.device_name),
                sanitize_single_line(&item.drop.fingerprint),
                sanitize_single_line(&item.door_id_hex),
            ),
        );
    }
    for item in &inspected.add_own_drops {
        state.push_log(
            LogLevel::Info,
            format!(
                "  [AddOwnDevice] {} ({}) door={}",
                sanitize_single_line(&item.drop.knock.device_name),
                sanitize_single_line(&item.drop.fingerprint),
                sanitize_single_line(&item.door_id_hex),
            ),
        );
    }
    for req in &inspected.owner_requests {
        state.push_log(
            LogLevel::Info,
            format!(
                "  [DeviceAdd] {} / {} (via {}, {})",
                sanitize_single_line(&req.authoritative_handle),
                sanitize_single_line(&req.knock.device_name),
                sanitize_single_line(&req.requester_device_name),
                sanitize_single_line(&req.fingerprint),
            ),
        );
    }
    state.push_log(
        LogLevel::Info,
        "Run `/approve` to review interactively, or `/approve <6-digit-code>` for a door drop.",
    );
    CommandOutcome::None
}

async fn execute_approve_interactive(
    state: &mut TuiState,
    ctx: &CommandContext<'_>,
) -> CommandOutcome {
    let Some(pen_slug) = require_mutable_active_pen(state) else {
        return CommandOutcome::None;
    };
    let inspected = match inspect_pen_pending_approvals(
        ctx.state_dir,
        ctx.allow_insecure_http,
        &pen_slug,
        true,
    )
    .await
    {
        Ok(s) => s,
        Err(err) => {
            state.push_log(
                LogLevel::Error,
                format_safe_error("Failed loading pending approvals", err),
            );
            return CommandOutcome::None;
        }
    };

    for note in &inspected.auto_handled_notes {
        state.push_log(LogLevel::Ok, note);
    }

    let total =
        inspected.join_drops.len() + inspected.add_own_drops.len() + inspected.owner_requests.len();
    state
        .snapshot
        .pending_approvals_by_pen
        .insert(inspected.pen_slug.clone(), total);

    if let Some(first) = inspected.join_drops.first() {
        if first.needs_backfill_only {
            state.push_log(
                LogLevel::Warn,
                format!(
                    "WARNING: backfilling directory entry for '{}' ({}, {}) uses the owner's handle; host/server role must be OFF.",
                    sanitize_single_line(&first.drop.knock.handle),
                    sanitize_single_line(&first.drop.knock.device_name),
                    sanitize_single_line(&first.drop.fingerprint),
                ),
            );
            state.push_log(
                LogLevel::Warn,
                "Type OWNER-HANDLE to backfill this device under the owner handle [anything else skips].",
            );
            state.install_confirmation(PendingConfirmation::PoboxEscalation {
                pen_slug: inspected.pen_slug,
                knock_id: first.knock_id.clone(),
                door_id_hex: first.door_id_hex.clone(),
                handle: first.drop.knock.handle.clone(),
                device_name: first.drop.knock.device_name.clone(),
                fingerprint: first.drop.fingerprint.clone(),
                typed_sas: None,
                required_token: "OWNER-HANDLE",
                from_live_door: false,
                backfill_only: true,
            });
            return CommandOutcome::None;
        }
        let role_tag = if first.drop.knock.wants_host && !first.is_owner_handle_collision {
            " [SERVER]"
        } else {
            ""
        };
        state.push_blank_line();
        state.push_log(
            LogLevel::Warn,
            format!(
                "Join request on '{}':",
                sanitize_single_line(&inspected.pen_slug),
            ),
        );
        state.push_log(
            LogLevel::Info,
            format!(
                "  Device:  {} / {}{role_tag}",
                sanitize_single_line(&first.drop.knock.handle),
                sanitize_single_line(&first.drop.knock.device_name),
            ),
        );
        state.push_log(
            LogLevel::Info,
            format!(
                "  Key ID:  {}",
                sanitize_single_line(&first.drop.fingerprint)
            ),
        );
        state.push_log(
            LogLevel::Info,
            "  Action:  Enter the 6-digit code from the joining device (n to skip)",
        );
        state.install_confirmation(PendingConfirmation::DoorKnock {
            knock_id: first.knock_id.clone(),
            door_id_hex: first.door_id_hex.clone(),
            door_kind: DoorKind::JoinPen,
            pen_slug: inspected.pen_slug.clone(),
            handle: first.drop.knock.handle.clone(),
            device_name: first.drop.knock.device_name.clone(),
            fingerprint: first.drop.fingerprint.clone(),
            wants_host: first.drop.knock.wants_host && !first.is_owner_handle_collision,
            sas_code: first.drop.sas.clone(),
            is_owner_own_device: first.is_owner_handle_collision,
            from_live_door: false,
        });
        if total > 1 {
            state.push_log(
                LogLevel::Info,
                format!(
                    "({} more pending approval(s) remain — run `/approve` again after this prompt.)",
                    total - 1
                ),
            );
        }
        return CommandOutcome::None;
    }

    if let Some(first) = inspected.add_own_drops.first() {
        state.push_blank_line();
        state.push_log(
            LogLevel::Warn,
            format!(
                "Add-own-device request on '{}':",
                sanitize_single_line(&inspected.pen_slug),
            ),
        );
        state.push_log(
            LogLevel::Info,
            format!(
                "  Device:  {}",
                sanitize_single_line(&first.drop.knock.device_name),
            ),
        );
        state.push_log(
            LogLevel::Info,
            format!(
                "  Key ID:  {}",
                sanitize_single_line(&first.drop.fingerprint)
            ),
        );
        state.push_log(
            LogLevel::Info,
            "  Action:  Enter the 6-digit code from your new device to forward to owner (n to skip)",
        );
        state.install_confirmation(PendingConfirmation::DoorKnock {
            knock_id: first.knock_id.clone(),
            door_id_hex: first.door_id_hex.clone(),
            door_kind: DoorKind::AddOwnDevice,
            pen_slug: inspected.pen_slug.clone(),
            handle: first.drop.knock.handle.clone(),
            device_name: first.drop.knock.device_name.clone(),
            fingerprint: first.drop.fingerprint.clone(),
            wants_host: false,
            sas_code: first.drop.sas.clone(),
            is_owner_own_device: false,
            from_live_door: false,
        });
        if total > 1 {
            state.push_log(
                LogLevel::Info,
                format!(
                    "({} more pending approval(s) remain — run `/approve` again after this prompt.)",
                    total - 1
                ),
            );
        }
        return CommandOutcome::None;
    }

    if let Some(req) = inspected.owner_requests.first() {
        state.push_blank_line();
        state.push_log(
            LogLevel::Warn,
            format!(
                "Device-add request on '{}':",
                sanitize_single_line(&inspected.pen_slug),
            ),
        );
        state.push_log(
            LogLevel::Info,
            format!(
                "  Device:  {} / {} (via {})",
                sanitize_single_line(&req.authoritative_handle),
                sanitize_single_line(&req.knock.device_name),
                sanitize_single_line(&req.requester_device_name),
            ),
        );
        state.push_log(
            LogLevel::Info,
            format!("  Key ID:  {}", sanitize_single_line(&req.fingerprint)),
        );
        state.push_log(
            LogLevel::Info,
            "  Action:  Type y/yes to approve this device (anything else skips)",
        );
        state.install_confirmation(PendingConfirmation::OwnerDeviceAdd {
            pen_slug: inspected.pen_slug,
            msg_id_hex: hex::encode(req.msg_id),
            authoritative_handle: req.authoritative_handle.clone(),
            requester_device_name: req.requester_device_name.clone(),
            new_device_name: req.knock.device_name.clone(),
            fingerprint: req.fingerprint.clone(),
        });
        if total > 1 {
            state.push_log(
                LogLevel::Info,
                format!(
                    "({} more pending approval(s) remain — run `/approve` again after this prompt.)",
                    total - 1
                ),
            );
        }
        return CommandOutcome::None;
    }

    state.push_log(
        LogLevel::Info,
        format!(
            "No pending join or device-add requests for pen '{}'.",
            sanitize_single_line(&inspected.pen_slug)
        ),
    );
    if !inspected.auto_handled_notes.is_empty() {
        CommandOutcome::RefreshSnapshot
    } else {
        CommandOutcome::None
    }
}

async fn execute_approve_by_code(
    state: &mut TuiState,
    ctx: &CommandContext<'_>,
    verify_code: &str,
) -> CommandOutcome {
    let Some(pen_slug) = require_mutable_active_pen(state) else {
        return CommandOutcome::None;
    };
    let inspected = match inspect_pen_pending_approvals(
        ctx.state_dir,
        ctx.allow_insecure_http,
        &pen_slug,
        true,
    )
    .await
    {
        Ok(s) => s,
        Err(err) => {
            state.push_log(
                LogLevel::Error,
                format_safe_error("Failed loading pending approvals", err),
            );
            return CommandOutcome::None;
        }
    };

    if let Some(matched) = inspected
        .join_drops
        .iter()
        .find(|d| !d.needs_backfill_only && verify_typed_sas(&d.drop.sas, verify_code))
    {
        if matched.is_owner_handle_collision {
            state.push_log(
                LogLevel::Warn,
                format!(
                    "WARNING: knock for '{}' ({}, {}) uses the owner's handle; host/server role will be forced OFF.",
                    sanitize_single_line(&matched.drop.knock.handle),
                    sanitize_single_line(&matched.drop.knock.device_name),
                    sanitize_single_line(&matched.drop.fingerprint),
                ),
            );
            state.push_log(
                LogLevel::Warn,
                "Type OWNER-HANDLE to approve this device under the owner handle [anything else skips].",
            );
            state.install_confirmation(PendingConfirmation::PoboxEscalation {
                pen_slug: inspected.pen_slug,
                knock_id: matched.knock_id.clone(),
                door_id_hex: matched.door_id_hex.clone(),
                handle: matched.drop.knock.handle.clone(),
                device_name: matched.drop.knock.device_name.clone(),
                fingerprint: matched.drop.fingerprint.clone(),
                typed_sas: Some(verify_code.to_owned()),
                required_token: "OWNER-HANDLE",
                from_live_door: false,
                backfill_only: false,
            });
            return CommandOutcome::None;
        }
        if matched.drop.knock.wants_host {
            state.push_log(
                LogLevel::Warn,
                format!(
                    "Type SERVER to approve server access for '{}' ({}, {}) for 90 days [anything else skips].",
                    sanitize_single_line(&matched.drop.knock.handle),
                    sanitize_single_line(&matched.drop.knock.device_name),
                    sanitize_single_line(&matched.drop.fingerprint),
                ),
            );
            state.install_confirmation(PendingConfirmation::PoboxEscalation {
                pen_slug: inspected.pen_slug,
                knock_id: matched.knock_id.clone(),
                door_id_hex: matched.door_id_hex.clone(),
                handle: matched.drop.knock.handle.clone(),
                device_name: matched.drop.knock.device_name.clone(),
                fingerprint: matched.drop.fingerprint.clone(),
                typed_sas: Some(verify_code.to_owned()),
                required_token: "SERVER",
                from_live_door: false,
                backfill_only: false,
            });
            return CommandOutcome::None;
        }
        return commit_standalone_door_drop(
            state,
            ctx,
            DoorKind::JoinPen,
            &inspected.pen_slug,
            &matched.door_id_hex,
            &matched.knock_id,
            verify_code,
            None,
            false,
        )
        .await;
    }

    if let Some(matched) = inspected
        .add_own_drops
        .iter()
        .find(|d| verify_typed_sas(&d.drop.sas, verify_code))
    {
        return commit_standalone_door_drop(
            state,
            ctx,
            DoorKind::AddOwnDevice,
            &inspected.pen_slug,
            &matched.door_id_hex,
            &matched.knock_id,
            verify_code,
            None,
            false,
        )
        .await;
    }

    state.push_log(
        LogLevel::Error,
        format!(
            "No pending door drop in '{}' matched that 6-digit verification code. Run `/approve list` to inspect pending drops.",
            sanitize_single_line(&inspected.pen_slug)
        ),
    );
    CommandOutcome::None
}

fn execute_share_list(state: &mut TuiState) {
    let Some(pen) = state.active_pen_view() else {
        if let Some(ref err) = state.snapshot.state_error {
            state.push_log(
                LogLevel::Error,
                format!(
                    "Cannot list shares because local state failed to load: {}. Run /doctor or `hogman doctor`.",
                    sanitize_single_line(err)
                ),
            );
        } else {
            state.push_log(LogLevel::Info, "No active pen selected.");
        }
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
            let cert = share
                .cert_status
                .as_deref()
                .map(sanitize_single_line)
                .unwrap_or_else(|| "—".to_owned());
            format!(
                "  {} ({}) -> {} [cert: {cert}]",
                sanitize_single_line(&share.share_slug),
                sanitize_single_line(&share.display_name),
                sanitize_single_line(&share.fqdn)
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
    allow_dir_listing: bool,
) -> CommandOutcome {
    let Some(pen_slug) = require_mutable_active_pen(state) else {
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
            state.push_log(
                LogLevel::Error,
                format_safe_error("Invalid share target", err),
            );
            return CommandOutcome::None;
        }
    };
    let mut store = match ClientStore::open(ctx.state_dir.to_path_buf()) {
        Ok(s) => s,
        Err(err) => {
            state.push_log(
                LogLevel::Error,
                format_safe_error("Failed opening store", err),
            );
            return CommandOutcome::None;
        }
    };
    let keychain = match LocalFileKeychain::open(ctx.state_dir.join("keys")) {
        Ok(k) => k,
        Err(err) => {
            state.push_log(
                LogLevel::Error,
                format_safe_error("Failed opening keychain", err),
            );
            return CommandOutcome::None;
        }
    };
    let pen_target = PenTarget { pen_slug };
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
                    sanitize_single_line(&out.slug),
                    sanitize_single_line(&out.url),
                    out.shares_seq,
                    out.registry_synced,
                    out.hostd_signaled
                ),
            );
            CommandOutcome::RefreshSnapshot
        }
        Err(err) => {
            state.push_log(LogLevel::Error, format_safe_error("Share failed", err));
            CommandOutcome::None
        }
    }
}

async fn execute_unshare(
    state: &mut TuiState,
    ctx: &CommandContext<'_>,
    slug: String,
) -> CommandOutcome {
    let Some(pen_slug) = require_mutable_active_pen(state) else {
        return CommandOutcome::None;
    };
    let mut store = match ClientStore::open(ctx.state_dir.to_path_buf()) {
        Ok(s) => s,
        Err(err) => {
            state.push_log(
                LogLevel::Error,
                format_safe_error("Failed opening store", err),
            );
            return CommandOutcome::None;
        }
    };
    let keychain = match LocalFileKeychain::open(ctx.state_dir.join("keys")) {
        Ok(k) => k,
        Err(err) => {
            state.push_log(
                LogLevel::Error,
                format_safe_error("Failed opening keychain", err),
            );
            return CommandOutcome::None;
        }
    };
    let pen_target = PenTarget { pen_slug };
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
                    sanitize_single_line(&out.slug),
                    sanitize_single_line(&out.fqdn),
                    out.shares_seq,
                    out.registry_synced,
                    out.hostd_signaled
                ),
            );
            CommandOutcome::RefreshSnapshot
        }
        Err(err) => {
            state.push_log(LogLevel::Error, format_safe_error("Unshare failed", err));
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
    let Some(pen_slug) = require_mutable_active_pen(state) else {
        return CommandOutcome::None;
    };
    let mut store = match ClientStore::open(ctx.state_dir.to_path_buf()) {
        Ok(s) => s,
        Err(err) => {
            state.push_log(
                LogLevel::Error,
                format_safe_error("Failed opening store", err),
            );
            return CommandOutcome::None;
        }
    };
    let keychain = match LocalFileKeychain::open(ctx.state_dir.join("keys")) {
        Ok(k) => k,
        Err(err) => {
            state.push_log(
                LogLevel::Error,
                format_safe_error("Failed opening keychain", err),
            );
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
            state.push_log(
                LogLevel::Error,
                format_safe_error("Kick lookup failed", err),
            );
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
            let dn = c
                .device_name
                .as_deref()
                .map(|raw| {
                    sanitize_single_line(&format_device_name_for_render(raw, &c.device_pubkey))
                })
                .unwrap_or_else(|| "<unknown>".to_owned());
            state.push_log(
                LogLevel::Info,
                format!(
                    "  {} | {} | {}",
                    sanitize_single_line(c.handle.as_deref().unwrap_or("?")),
                    dn,
                    sanitize_single_line(&c.fingerprint)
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
        .map(|raw| sanitize_single_line(&format_device_name_for_render(raw, &chosen.device_pubkey)))
        .unwrap_or_else(|| "<unknown>".to_owned());
    let summary = format!(
        "{} / {} ({}, {})",
        sanitize_single_line(chosen.handle.as_deref().unwrap_or("<unknown>")),
        dev_display,
        sanitize_single_line(chosen.role_label()),
        sanitize_single_line(&chosen.fingerprint)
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
        "Type KICK (or y) to revoke this device [anything else cancels].",
    );
    state.install_confirmation(PendingConfirmation::Kick {
        pen_slug,
        target_summary: summary,
        device_pubkeys: vec![chosen.device_pubkey],
    });
    CommandOutcome::None
}
