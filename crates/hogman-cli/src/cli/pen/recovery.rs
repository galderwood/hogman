//! Recovery phrase callout formatting, guarded emission, phrase file reading, and `recover`.

use std::collections::BTreeSet;
use std::io::{BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};

use anyhow::bail;
use zeroize::{Zeroize, Zeroizing};

use hogman_dag::{Ed25519PublicKey, RecoveryPhrase};

use crate::cli::CliContext;
use crate::cli::admission::{read_regular_file_bounded, read_stdin_bounded};
use crate::cli::knock::{ApprovePromptIo, StdApproveIo};
use crate::cli::style;
use crate::cli::terminal::{
    MAX_SECRET_LINE_BYTES, emit_secret_received_ok, read_bounded_secret_line,
    read_structured_secret_line_masked, sanitize_cli_display,
};
use crate::ops::{
    RecoverRotateOwnerOutcome, RecoverRotateOwnerPlan, RecoveryDeviceSummary,
    RecoveryRevocationPolicy, execute_recover_rotate_owner_with_vault_password,
    plan_recover_rotate_owner_with_options,
};
use crate::state::{
    ClientStore, OwnerCustodyKind, OwnerKeyVaultStore, open_hot_keychain, open_owner_vault,
    validate_new_owner_password,
};

const MAX_RECOVERY_PHRASE_FILE_BYTES: u64 = 1024;

pub(super) fn emit_recovery_phrase_callout(
    out: &mut dyn Write,
    words: &Zeroizing<String>,
    use_color: bool,
    leading_blank_line: bool,
) -> std::io::Result<()> {
    let mut callout = format_recovery_phrase_callout(words, use_color);
    let res = (|| {
        if leading_blank_line {
            writeln!(out, "\n{}", &*callout)?;
        } else {
            writeln!(out, "{}", &*callout)?;
        }
        out.flush()
    })();
    callout.zeroize();
    res
}

pub(super) fn run_with_recovery_phrase_guard<T, F>(
    json_mode: bool,
    use_color: bool,
    words: &Zeroizing<String>,
    phrase_printed: &mut bool,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
    op: F,
) -> anyhow::Result<T>
where
    F: FnOnce() -> anyhow::Result<T>,
{
    if !json_mode && !*phrase_printed {
        if let Err(stdout_err) = emit_recovery_phrase_callout(stdout, words, use_color, true) {
            emit_recovery_phrase_callout(stderr, words, false, false).map_err(|stderr_err| {
                anyhow::anyhow!(
                    "failed writing recovery phrase to stdout ({stdout_err}) and stderr ({stderr_err}); aborting before persisting pen state"
                )
            })?;
        }
        *phrase_printed = true;
    }
    match op() {
        Ok(val) => Ok(val),
        Err(err) => {
            if json_mode && !*phrase_printed {
                match emit_recovery_phrase_callout(stderr, words, false, false) {
                    Ok(()) => *phrase_printed = true,
                    Err(stderr_err) => {
                        return Err(err.context(format!(
                            "failed writing recovery phrase to stderr ({stderr_err})"
                        )));
                    }
                }
            }
            Err(err)
        }
    }
}

/// Formats the 24-word offline recovery phrase callout shown once during `hogman init`.
///
/// When `use_color` is `true` (interactive TTY with `NO_COLOR` unset/empty), renders a
/// light- and dark-theme-safe ANSI box using standard theme-aware yellow border (`\x1b[33m`) and
/// bold default foreground (`\x1b[1;39m`) for both the header and all 24 recovery words (`#6029`).
/// When `use_color` is `false` (piped output or `NO_COLOR` set), emits clean plain text with
/// zero ANSI escape sequences.
pub(crate) fn format_recovery_phrase_callout(phrase: &str, use_color: bool) -> Zeroizing<String> {
    let words: Vec<&str> = phrase.split_whitespace().collect();
    if !use_color {
        const PLAIN_PREFIX: &str =
            "Write down your 24-word offline recovery phrase (shown ONCE):\n  ";
        let joined = Zeroizing::new(words.join(" "));
        let mut out = Zeroizing::new(String::with_capacity(PLAIN_PREFIX.len() + joined.len()));
        out.push_str(PLAIN_PREFIX);
        out.push_str(&joined);
        return out;
    }

    const HEADER: &str =
        "IMPORTANT — WRITE DOWN YOUR 24-WORD OFFLINE RECOVERY PHRASE (SHOWN ONCE):";
    use crate::cli::style::{ANSI_BOLD, ANSI_GOLD, ANSI_RESET};

    let mut wrapped_lines: Vec<Zeroizing<String>> = Vec::new();
    for chunk in words.chunks(6) {
        wrapped_lines.push(Zeroizing::new(chunk.join(" ")));
    }
    if wrapped_lines.is_empty() {
        wrapped_lines.push(Zeroizing::new(String::new()));
    }

    let inner_width = wrapped_lines
        .iter()
        .map(|line| line.chars().count())
        .max()
        .unwrap_or(0)
        .max(HEADER.chars().count());
    let horiz = "═".repeat(inner_width + 2);
    let est_cap = (wrapped_lines.len() + 4) * (inner_width + 64);
    let mut out = Zeroizing::new(String::with_capacity(est_cap));
    out.push_str(&format!("{ANSI_GOLD}╔{horiz}╗{ANSI_RESET}\n"));
    let header_pad = " ".repeat(inner_width.saturating_sub(HEADER.chars().count()));
    out.push_str(&format!(
        "{ANSI_GOLD}║ {ANSI_BOLD}{HEADER}{header_pad}{ANSI_GOLD} ║{ANSI_RESET}\n"
    ));
    out.push_str(&format!(
        "{ANSI_GOLD}║ {} ║{ANSI_RESET}\n",
        " ".repeat(inner_width)
    ));
    for line in &wrapped_lines {
        let pad = " ".repeat(inner_width.saturating_sub(line.chars().count()));
        out.push_str(ANSI_GOLD);
        out.push_str("║ ");
        out.push_str(ANSI_BOLD);
        out.push_str(line);
        out.push_str(&pad);
        out.push_str(ANSI_GOLD);
        out.push_str(" ║");
        out.push_str(ANSI_RESET);
        out.push('\n');
    }
    out.push_str(&format!("{ANSI_GOLD}╚{horiz}╝{ANSI_RESET}"));
    out
}

fn format_recovery_device_line(dev: &RecoveryDeviceSummary) -> String {
    let label = match (&dev.handle, &dev.device_name) {
        (Some(h), Some(n)) => format!(
            " ({} / {})",
            sanitize_cli_display(h),
            sanitize_cli_display(n)
        ),
        (Some(h), None) => format!(" ({})", sanitize_cli_display(h)),
        (None, Some(n)) => format!(" ({})", sanitize_cli_display(n)),
        (None, None) => String::new(),
    };
    let local_tag = if dev.is_local_device {
        " [this device]"
    } else {
        ""
    };
    format!("  - {}{}{}", dev.device_pubkey.to_hex(), label, local_tag)
}

/// CLI options for `hogman recover`.
#[derive(Debug, Clone)]
pub struct RecoverCliOptions {
    pub pen: String,
    pub keep_devices: Vec<String>,
    pub revoke: Vec<String>,
    pub keep_all_others: bool,
    pub dry_run: bool,
    pub yes: bool,
    pub authority_log: Option<PathBuf>,
    pub offline: bool,
    pub lock: bool,
    pub no_lock: bool,
    pub clear_retired_handles: bool,
}

fn append_local_device_revoked_warning(
    lines: &mut Vec<String>,
    pen_slug: &str,
    local_device_already_revoked: bool,
) {
    let safe_slug = sanitize_cli_display(pen_slug);
    lines.push(String::new());
    if local_device_already_revoked {
        lines.push(
            "WARNING: This local device's transport key is ALREADY permanently revoked in Layer-0."
                .to_owned(),
        );
    } else {
        lines.push(
            "WARNING: This recovery revokes this local device's transport key permanently in Layer-0."
                .to_owned(),
        );
    }
    lines.push(style::wrap_indented(
        "Local pen status will remain Quarantined on this machine (it cannot connect to shares or host `hogman daemon` / `hogman hostd`), while this machine holds the rotated owner key.",
        style::WRAP_WIDTH,
        "  ",
        "  ",
    ));
    lines.push(String::new());
    lines.push("  Re-enroll a fresh active device under the rotated owner key:".to_owned());
    lines.push(format!(
        "    1. On this recovering machine: `hogman open --pen {safe_slug}`\n       (Keep its state directory until ownership moves.)"
    ));
    lines.push(
        "    2. On a fresh device (or fresh `--state-dir` on this machine):\n       `hogman knock <door-key>`"
            .to_owned(),
    );
    lines.push(format!(
        "    3. Back on this recovering machine: `hogman inbox approve --pen {safe_slug}`"
    ));
    lines.push(style::wrap_indented(
        &format!(
            "(Optional, to move ownership onto the newly enrolled active device): run `hogman pen recover --pen {safe_slug}` (with `--keep-device <pubkey>` for any other known-good devices) from that newly enrolled device using your 24-word recovery phrase, then retire this quarantined state directory."
        ),
        style::WRAP_WIDTH,
        "    4. ",
        "       ",
    ));
}

pub(crate) fn format_recovery_preview_plan(plan: &RecoverRotateOwnerPlan) -> String {
    let mut lines = Vec::new();
    let safe_slug = sanitize_cli_display(&plan.pen_slug);
    lines.push(format!(
        "Recovery preview for pen '{safe_slug}' (owner_epoch={} -> {}, seq={}, gmk_epoch={}):",
        plan.previous_owner_epoch, plan.new_owner_epoch, plan.next_seq, plan.next_gmk_epoch
    ));
    if plan.unfreezes_equivocation {
        lines.push("  - Clears active equivocation freeze.".to_owned());
    }
    if plan.cancels_pending_delete {
        lines.push("  - Cancels pending pen deletion.".to_owned());
    }

    lines.push(String::new());
    lines.push(format!(
        "Active devices to revoke ({}):",
        plan.revoked_device_summaries.len()
    ));
    if plan.revoked_device_summaries.is_empty() {
        lines.push("  (none)".to_owned());
    } else {
        for dev in &plan.revoked_device_summaries {
            lines.push(format_recovery_device_line(dev));
        }
    }

    lines.push(String::new());
    lines.push(format!(
        "Active devices to keep ({}):",
        plan.kept_device_summaries.len()
    ));
    if plan.kept_device_summaries.is_empty() {
        lines.push("  (none)".to_owned());
    } else {
        for dev in &plan.kept_device_summaries {
            lines.push(format_recovery_device_line(dev));
        }
    }

    lines.push(String::new());
    lines.push(format!(
        "All-time already-revoked devices ({}, remain permanently revoked):",
        plan.already_revoked_devices.len()
    ));
    if plan.already_revoked_devices.is_empty() {
        lines.push("  (none)".to_owned());
    } else {
        for pk in &plan.already_revoked_devices {
            lines.push(format!("  - {}", pk.to_hex()));
        }
    }

    lines.push(String::new());
    lines.push(format!(
        "Active ACME CertGrants to revoke: {}",
        plan.revoked_grants_count
    ));

    if plan.stripped_directory_shares > 0 {
        let names = plan
            .stripped_share_names
            .iter()
            .map(|s| sanitize_cli_display(s))
            .collect::<Vec<_>>()
            .join(", ");
        lines.push(format!(
            "Directory shares to strip ({}): {} (all shares must be re-shared after recovery).",
            plan.stripped_directory_shares, names
        ));
    } else {
        lines.push(
            "Directory shares to strip: 0 (any shares must be re-shared after recovery)."
                .to_owned(),
        );
    }

    if plan.stripped_relay_overrides {
        let relays = plan
            .stripped_relay_urls
            .iter()
            .map(|u| sanitize_cli_display(u))
            .collect::<Vec<_>>()
            .join(", ");
        lines.push(format!("Relay overrides to strip: {relays}"));
    }
    if plan.stripped_directory_members > 0 {
        lines.push(format!(
            "Non-surviving directory member entries to strip: {}",
            plan.stripped_directory_members
        ));
    }
    if plan.retired_handles_count > 0 || plan.handles_exhausted_at_unix.is_some() {
        let latch_desc = plan
            .handles_exhausted_at_unix
            .map(|ts| format!("; handles_exhausted latched {}", style::format_unix_brief(ts)))
            .unwrap_or_default();
        if plan.clear_retired_handles {
            lines.push(format!(
                "WARNING (--clear-retired-handles): Will CLEAR {} retired handle(s){latch_desc} and reset handles_exhausted! Previously retired handles will become re-enrollable — audit any handle-keyed app accounts first to prevent impersonation/takeover.",
                plan.retired_handles_count
            ));
        } else {
            lines.push(format!(
                "Retired handles preserved: {}{latch_desc}",
                plan.retired_handles_count
            ));
        }
    }

    if !plan.local_device_survives {
        append_local_device_revoked_warning(
            &mut lines,
            &plan.pen_slug,
            plan.local_device_already_revoked,
        );
    }

    lines.push(String::new());
    lines.push(style::wrap_indented(
        "Any all-time already-revoked devices (including any legitimate device revoked before recovery) remain permanently revoked and must re-enroll with a fresh keypair:\n`hogman open` -> `hogman knock` -> `hogman inbox approve`",
        style::WRAP_WIDTH,
        "Note: ",
        "      ",
    ));

    lines.join("\n")
}

pub(crate) fn format_recovery_audit_summary(out: &RecoverRotateOwnerOutcome) -> String {
    let mut lines = Vec::new();
    lines.push(format!(
        "Rotated ownership for pen '{}' (owner_epoch={} -> {}, seq={}, gmk_epoch={}, dir_seq={}, {}).",
        sanitize_cli_display(&out.pen_slug),
        out.previous_owner_epoch,
        out.new_owner_epoch,
        out.entry_seq,
        out.gmk_epoch,
        out.directory_seq,
        if out.registry_synced {
            "synced to registry"
        } else {
            "offline"
        }
    ));

    lines.push(String::new());
    lines.push(format!(
        "Active devices revoked ({}):",
        out.revoked_device_summaries.len()
    ));
    if out.revoked_device_summaries.is_empty() {
        lines.push("  (none)".to_owned());
    } else {
        for dev in &out.revoked_device_summaries {
            lines.push(format_recovery_device_line(dev));
        }
    }

    lines.push(String::new());
    lines.push(format!(
        "Active devices kept ({}):",
        out.kept_device_summaries.len()
    ));
    if out.kept_device_summaries.is_empty() {
        lines.push("  (none)".to_owned());
    } else {
        for dev in &out.kept_device_summaries {
            lines.push(format_recovery_device_line(dev));
        }
    }

    lines.push(String::new());
    lines.push(format!(
        "Active ACME CertGrants revoked: {}",
        out.revoked_grants_count
    ));
    if out.stripped_directory_members > 0
        || out.stripped_directory_shares > 0
        || out.stripped_relay_overrides
    {
        let share_detail = if out.stripped_share_names.is_empty() {
            String::new()
        } else {
            let names = out
                .stripped_share_names
                .iter()
                .map(|s| sanitize_cli_display(s))
                .collect::<Vec<_>>()
                .join(", ");
            format!(" [{names}]")
        };
        lines.push(format!(
            "Directory rebuilt cleanly (stripped {} non-surviving member(s), {} share(s){share_detail}{}; any shares must be re-shared after recovery).",
            out.stripped_directory_members,
            out.stripped_directory_shares,
            if out.stripped_relay_overrides {
                ", and relay overrides"
            } else {
                ""
            }
        ));
    }

    if !out.already_revoked_devices.is_empty() {
        lines.push(String::new());
        lines.push(format!(
            "All-time already-revoked devices ({}, remain permanently revoked):",
            out.already_revoked_devices.len()
        ));
        for pk in &out.already_revoked_devices {
            lines.push(format!("  - {}", pk.to_hex()));
        }
    }

    if !out.local_device_survives {
        append_local_device_revoked_warning(
            &mut lines,
            &out.pen_slug,
            out.local_device_already_revoked,
        );
    }

    lines.push(String::new());
    lines.push(style::wrap_indented(
        "Any all-time already-revoked devices (including any legitimate device revoked before recovery) remain permanently revoked and must re-enroll with a fresh keypair:\n`hogman open` -> `hogman knock` -> `hogman inbox approve`",
        style::WRAP_WIDTH,
        "Note: ",
        "      ",
    ));

    lines.join("\n")
}

fn parse_recovery_policy(opts: &RecoverCliOptions) -> anyhow::Result<RecoveryRevocationPolicy> {
    let mut parsed_keep = BTreeSet::new();
    for raw_pk in &opts.keep_devices {
        let pk = Ed25519PublicKey::from_hex(raw_pk.trim())?;
        pk.validate()?;
        parsed_keep.insert(pk);
    }
    let mut parsed_revoke = BTreeSet::new();
    for raw_pk in &opts.revoke {
        let pk = Ed25519PublicKey::from_hex(raw_pk.trim())?;
        pk.validate()?;
        parsed_revoke.insert(pk);
    }
    if opts.keep_all_others {
        Ok(RecoveryRevocationPolicy::KeepAllOthers {
            revoked_devices: parsed_revoke,
        })
    } else {
        Ok(RecoveryRevocationPolicy::RevokeAllOthers {
            keep_devices: parsed_keep,
            extra_revokes: parsed_revoke,
        })
    }
}

pub(in crate::cli) async fn run_recover(
    ctx: &CliContext,
    opts: RecoverCliOptions,
) -> anyhow::Result<()> {
    let interactive = std::io::stdin().is_terminal() && std::io::stderr().is_terminal();
    if !opts.dry_run && !interactive && !opts.yes {
        bail!(
            "non-interactive recovery requires --yes (or pass --dry-run to preview without signing)"
        );
    }
    let phrase = read_recovery_phrase_from_stdin().await?;
    let mut io = StdApproveIo;
    run_recover_with_io(ctx, opts, &phrase, interactive, &mut io).await
}

pub(crate) async fn run_recover_with_io<IO: ApprovePromptIo>(
    ctx: &CliContext,
    opts: RecoverCliOptions,
    phrase: &RecoveryPhrase,
    interactive: bool,
    io: &mut IO,
) -> anyhow::Result<()> {
    if !opts.dry_run && !interactive && !opts.yes {
        bail!(
            "non-interactive recovery requires --yes (or pass --dry-run to preview without signing)"
        );
    }
    if opts.lock && opts.no_lock {
        bail!("--lock and --no-lock cannot be combined");
    }
    if ctx.password_file.as_deref() == Some(Path::new("-")) {
        bail!(
            "cannot use --password-file - with 'hogman pen recover' because stdin is used for the 24-word recovery phrase; pass a 0600 file path instead"
        );
    }
    let mut store = ClientStore::open(ctx.state_dir.clone())?;
    let Some(existing_rec) = store.find_by_slug(&opts.pen).cloned() else {
        bail!("pen '{}' not found", opts.pen);
    };
    let policy = parse_recovery_policy(&opts)?;

    let plan = plan_recover_rotate_owner_with_options(
        &store,
        &opts.pen,
        phrase,
        policy,
        opts.authority_log.as_deref(),
        opts.offline,
        ctx.allow_insecure_http,
        opts.clear_retired_handles,
    )
    .await?;

    if opts.dry_run {
        if ctx.json {
            let json_out = serde_json::to_string_pretty(&serde_json::json!({
                "dry_run": true,
                "pen_slug": plan.pen_slug,
                "group_id": plan.group_id.to_hex(),
                "owner_epoch": plan.previous_owner_epoch,
                "next_owner_epoch": plan.new_owner_epoch,
                "next_seq": plan.next_seq,
                "next_gmk_epoch": plan.next_gmk_epoch,
                "cancels_pending_delete": plan.cancels_pending_delete,
                "unfreezes_equivocation": plan.unfreezes_equivocation,
                "revoked_devices": plan.revoked_devices.iter().map(Ed25519PublicKey::to_hex).collect::<Vec<_>>(),
                "revoked_device_summaries": plan.revoked_device_summaries,
                "kept_devices": plan.kept_devices.iter().map(Ed25519PublicKey::to_hex).collect::<Vec<_>>(),
                "kept_device_summaries": plan.kept_device_summaries,
                "already_revoked_devices": plan.already_revoked_devices.iter().map(Ed25519PublicKey::to_hex).collect::<Vec<_>>(),
                "revoked_grants_count": plan.revoked_grants_count,
                "stripped_directory_members": plan.stripped_directory_members,
                "stripped_directory_shares": plan.stripped_directory_shares,
                "stripped_share_names": plan.stripped_share_names,
                "stripped_relay_overrides": plan.stripped_relay_overrides,
                "stripped_relay_urls": plan.stripped_relay_urls,
                "local_device_already_revoked": plan.local_device_already_revoked,
                "local_device_survives": plan.local_device_survives,
            }))?;
            io.write_output(&format!("{json_out}\n"))?;
        } else {
            io.write_output(&format!(
                "{}\n\nDry run: no RotateOwner entry was signed, submitted, or persisted.\n",
                format_recovery_preview_plan(&plan)
            ))?;
        }
        return Ok(());
    }

    if interactive && !opts.yes {
        let slug = sanitize_cli_display(&plan.pen_slug);
        io.write_prompt(&format!("{}\n\n", format_recovery_preview_plan(&plan)))?;
        io.write_prompt(&format!(
            "Type '{slug}' to confirm irreversible forward-only owner recovery for pen '{slug}': "
        ))?;
        let Some(raw) = io.read_line()? else {
            io.write_output("Cancelled; no RotateOwner entry was signed or submitted.\n")?;
            return Ok(());
        };
        if raw.trim() != plan.pen_slug {
            io.write_output("Cancelled; no RotateOwner entry was signed or submitted.\n")?;
            return Ok(());
        }
        if plan.clear_retired_handles {
            let latch_desc = plan
                .handles_exhausted_at_unix
                .map(|ts| format!(" (handles_exhausted latched {})", style::format_unix_brief(ts)))
                .unwrap_or_default();
            io.write_prompt(&format!(
                "\nWARNING: Clearing {} retired handle(s){latch_desc} allows those handles to be re-registered in pen '{slug}', which can enable account impersonation/takeover in apps keyed on X-Hogman-Handle.\nType CLEAR-RETIRED to confirm clearing retired_handles [anything else cancels]: ",
                plan.retired_handles_count
            ))?;
            let Some(clear_raw) = io.read_line()? else {
                io.write_output("Cancelled; no RotateOwner entry was signed or submitted.\n")?;
                return Ok(());
            };
            if clear_raw.trim() != "CLEAR-RETIRED" {
                io.write_output("Cancelled; no RotateOwner entry was signed or submitted.\n")?;
                return Ok(());
            }
        }
    }

    let hot = open_hot_keychain(&ctx.state_dir)?;
    let owner = open_owner_vault(&ctx.state_dir)?;
    let was_sealed = existing_rec.owner_vault_sealed
        || owner
            .inspect_owner_state(existing_rec.group_id)
            .is_ok_and(|info| info.custody == OwnerCustodyKind::PasswordSealed);
    let should_seal = !opts.no_lock && (opts.lock || ctx.password_file.is_some() || was_sealed);
    let new_vault_password: Option<Zeroizing<String>> = if should_seal {
        if let Some(path) = ctx.password_file.as_deref() {
            let pw = crate::cli::terminal::read_password_from_file_or_stdin(path)?;
            validate_new_owner_password(&pw)?;
            Some(pw)
        } else if interactive {
            Some(crate::cli::terminal::read_new_owner_password_interactive(
                "New local owner password for recovered pen (min 12 chars)",
            )?)
        } else {
            bail!(
                "pen '{}' uses a password-sealed owner vault; pass --password-file <path> to set a new owner password for the recovered key, or pass --no-lock to store it unencrypted",
                sanitize_cli_display(&existing_rec.pen_slug)
            );
        }
    } else {
        None
    };

    let out = execute_recover_rotate_owner_with_vault_password(
        &mut store,
        &hot,
        &owner,
        phrase,
        plan,
        new_vault_password.as_deref().map(String::as_str),
    )
    .await?;

    if ctx.json {
        let json_out = serde_json::to_string_pretty(&serde_json::json!({
            "pen_slug": out.pen_slug,
            "group_id": out.group_id.to_hex(),
            "owner_epoch": out.previous_owner_epoch,
            "next_owner_epoch": out.new_owner_epoch,
            "pk_owner_new": out.pk_owner_new.to_hex(),
            "owner_ek_hash": out.owner_ek_hash_hex,
            "entry_seq": out.entry_seq,
            "gmk_epoch": out.gmk_epoch,
            "directory_seq": out.directory_seq,
            "revoked_devices": out.revoked_devices.iter().map(Ed25519PublicKey::to_hex).collect::<Vec<_>>(),
            "kept_devices": out.kept_devices.iter().map(Ed25519PublicKey::to_hex).collect::<Vec<_>>(),
            "already_revoked_devices": out.already_revoked_devices.iter().map(Ed25519PublicKey::to_hex).collect::<Vec<_>>(),
            "revoked_grants_count": out.revoked_grants_count,
            "stripped_directory_members": out.stripped_directory_members,
            "stripped_directory_shares": out.stripped_directory_shares,
            "stripped_share_names": out.stripped_share_names,
            "stripped_relay_overrides": out.stripped_relay_overrides,
            "stripped_relay_urls": out.stripped_relay_urls,
            "local_device_already_revoked": out.local_device_already_revoked,
            "local_device_survives": out.local_device_survives,
            "registry_synced": out.registry_synced,
            "owner_key_custody": out.owner_key_custody,
        }))?;
        io.write_output(&format!("{json_out}\n"))?;
    } else {
        io.write_output(&format!("{}\n", format_recovery_audit_summary(&out)))?;
    }
    Ok(())
}

pub(super) fn read_recovery_phrase_from_file(path: &Path) -> anyhow::Result<RecoveryPhrase> {
    let raw = if path == Path::new("-") {
        read_stdin_bounded(MAX_RECOVERY_PHRASE_FILE_BYTES, "recovery phrase")?
    } else {
        read_regular_file_bounded(path, MAX_RECOVERY_PHRASE_FILE_BYTES, "recovery phrase file")?
    };
    let text = std::str::from_utf8(&raw)
        .map_err(|_| anyhow::anyhow!("recovery phrase is not valid UTF-8"))?;
    let phrase = RecoveryPhrase::parse(text.trim())?;
    Ok(phrase)
}

/// Parses a 24-word BIP-39 recovery phrase from `line`, zeroizing the `Zeroizing<String>`
/// buffer immediately on both success and parse error.
fn parse_recovery_phrase_zeroizing(line: &mut Zeroizing<String>) -> anyhow::Result<RecoveryPhrase> {
    let parsed = RecoveryPhrase::parse(line.trim());
    line.zeroize();
    Ok(parsed?)
}

/// Reads and parses a 24-word BIP-39 recovery phrase from a bounded `BufRead` stream
/// (`<= MAX_SECRET_LINE_BYTES`), rejecting oversized inputs without truncating and zeroizing
/// the raw buffer unconditionally on both success and parse error.
pub(crate) fn read_recovery_phrase_from_reader<R: BufRead>(
    reader: R,
) -> anyhow::Result<RecoveryPhrase> {
    let mut line = read_bounded_secret_line(reader, MAX_SECRET_LINE_BYTES)?;
    parse_recovery_phrase_zeroizing(&mut line)
}

/// Interactively prompts for a 24-word recovery phrase with masked (`*`) feedback, parses and
/// zeroizes the raw buffer on both `Ok` and `Err`, and emits a secret-free confirmation line on
/// success.
pub(super) async fn read_recovery_phrase_interactive_masked(
    fallback_hint: &str,
) -> anyhow::Result<RecoveryPhrase> {
    let mut line =
        read_structured_secret_line_masked("Enter 24-word recovery phrase: ", fallback_hint).await?;
    let phrase = parse_recovery_phrase_zeroizing(&mut line)?;
    emit_secret_received_ok("24 words received");
    Ok(phrase)
}

async fn read_recovery_phrase_from_stdin() -> anyhow::Result<RecoveryPhrase> {
    if std::io::stdin().is_terminal() {
        read_recovery_phrase_interactive_masked("pipe the recovery phrase via stdin instead").await
    } else {
        read_recovery_phrase_from_reader(std::io::stdin().lock())
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    #[test]
    fn read_recovery_phrase_from_reader_accepts_valid_phrase() {
        let generated = RecoveryPhrase::generate().expect("generate valid 24-word phrase");
        let expected = generated.to_phrase_string();
        let input = format!("  {}  \r\nignored-second-line\n", &*expected);
        let parsed = read_recovery_phrase_from_reader(Cursor::new(input.as_bytes()))
            .expect("valid recovery phrase must parse");
        assert_eq!(*parsed.to_phrase_string(), *expected);
    }

    #[test]
    fn read_recovery_phrase_from_reader_rejects_oversized_without_truncating() {
        let oversized_nl = format!("{}\n", "a".repeat(MAX_SECRET_LINE_BYTES as usize));
        let err = read_recovery_phrase_from_reader(Cursor::new(oversized_nl.as_bytes()))
            .expect_err("newline-terminated input exceeding MAX_SECRET_LINE_BYTES must fail");
        assert!(
            err.to_string().contains("exceeds"),
            "unexpected error: {err}"
        );

        let oversized_raw = "b".repeat(MAX_SECRET_LINE_BYTES as usize + 128);
        let err2 = read_recovery_phrase_from_reader(Cursor::new(oversized_raw.as_bytes()))
            .expect_err("unterminated input exceeding MAX_SECRET_LINE_BYTES must fail");
        assert!(
            err2.to_string().contains("exceeds"),
            "unexpected error: {err2}"
        );
    }

    #[test]
    fn parse_recovery_phrase_zeroizes_buffer_on_parse_error_and_success() {
        let mut bad = Zeroizing::new("not a valid bip39 recovery phrase".to_owned());
        assert!(
            parse_recovery_phrase_zeroizing(&mut bad).is_err(),
            "invalid recovery phrase must fail closed"
        );
        assert!(
            bad.is_empty(),
            "Zeroizing buffer must be cleared/zeroized even when RecoveryPhrase::parse errors"
        );

        let valid = RecoveryPhrase::generate().expect("generate phrase");
        let expected = valid.to_phrase_string();
        let mut good = Zeroizing::new((*expected).clone());
        let parsed = parse_recovery_phrase_zeroizing(&mut good).expect("valid phrase must parse");
        assert_eq!(*parsed.to_phrase_string(), *expected);
        assert!(
            good.is_empty(),
            "Zeroizing buffer must be cleared/zeroized after successful parse"
        );
    }
}
