//! Recovery phrase callout formatting, guarded emission, phrase file reading, and
//! zero-downtime surgical + blank-machine `hogman pen recover` (`D-106`, `D-134`).

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};

use anyhow::bail;
use url::Url;
use zeroize::{Zeroize, Zeroizing};

use hogman_dag::{
    Ed25519PublicKey, RecoveryPhrase, normalize_and_validate_device_name, normalize_member_handle,
    normalize_member_handle_for_write,
};

use crate::cli::admission::{read_regular_file_bounded, read_stdin_bounded};
use crate::cli::knock::{ApprovePromptIo, StdApproveIo};
use crate::cli::terminal::{
    MAX_SECRET_LINE_BYTES, emit_secret_received_ok, prompt_device_name_proposal_with_io,
    prompt_handle_with_default_io, propose_default_device_name_with_config,
    propose_default_handle_with_store_and_config, read_bounded_secret_line, read_os_user_env,
    read_password_no_echo, read_structured_secret_line_masked,
    resolve_default_device_name_non_interactive, sanitize_cli_display,
};
use crate::cli::{CliContext, DEFAULT_REGISTRY_URL, style};
use crate::ops::{
    BlankMachineEnrollConfig, RecoverRotateOwnerOutcome, RecoverRotateOwnerPlan,
    RecoveryDeviceRiskFlag, RecoveryDeviceSummary, RecoveryExecuteOptions,
    RecoveryRevocationPolicy, ReissuedHostGrant, StagedRecoveryState,
    execute_recover_rotate_owner_with_options, plan_blank_machine_recovery,
    plan_recover_rotate_owner_with_options, resolve_pen, resume_staged_recovery,
};
use crate::state::{
    ClientStore, OwnerCustodyKind, OwnerKeyVaultStore, open_hot_keychain, open_owner_vault,
    validate_new_owner_password,
};

const MAX_RECOVERY_PHRASE_FILE_BYTES: u64 = 1024;

/// Untrusted-directory warning label displayed whenever directory-sourced handles/device names
/// are shown during ownership recovery review (`D-134`, `@swinherd` `#270`).
pub(crate) const DIRECTORY_NAMES_UNTRUSTED_LABEL: &str =
    "(names from a directory the old owner key could edit)";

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

/// CLI options for `hogman pen recover`.
#[derive(Debug, Clone, Default)]
pub struct RecoverCliOptions {
    pub pen: Option<String>,
    pub stolen: bool,
    pub revoke: Vec<String>,
    pub revoke_none: bool,
    pub dry_run: bool,
    pub yes: bool,
    pub registry: Option<Url>,
    pub handle: Option<String>,
    pub device_name: Option<String>,
    pub client_only: bool,
    pub authority_log: Option<PathBuf>,
    pub offline: bool,
    pub lock: bool,
    pub no_lock: bool,
    pub clear_retired_handles: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ExplicitRecoverMode {
    Stolen,
    Revoke(BTreeSet<Ed25519PublicKey>),
    RevokeNone,
}

fn parse_explicit_mode(opts: &RecoverCliOptions) -> anyhow::Result<Option<ExplicitRecoverMode>> {
    let count = usize::from(opts.stolen)
        + usize::from(opts.revoke_none)
        + usize::from(!opts.revoke.is_empty());
    if count > 1 {
        bail!("--stolen, --revoke, and --revoke-none cannot be combined");
    }
    if opts.stolen {
        return Ok(Some(ExplicitRecoverMode::Stolen));
    }
    if opts.revoke_none {
        return Ok(Some(ExplicitRecoverMode::RevokeNone));
    }
    if !opts.revoke.is_empty() {
        let mut parsed = BTreeSet::new();
        for raw_pk in &opts.revoke {
            let pk = Ed25519PublicKey::from_hex(raw_pk.trim())?;
            pk.validate()?;
            parsed.insert(pk);
        }
        return Ok(Some(ExplicitRecoverMode::Revoke(parsed)));
    }
    Ok(None)
}

fn initial_policy_for_mode(mode: Option<&ExplicitRecoverMode>) -> RecoveryRevocationPolicy {
    match mode {
        Some(ExplicitRecoverMode::Stolen) => RecoveryRevocationPolicy::Stolen,
        Some(ExplicitRecoverMode::Revoke(set)) => RecoveryRevocationPolicy::Surgical {
            revoked_devices: set.clone(),
        },
        Some(ExplicitRecoverMode::RevokeNone) | None => RecoveryRevocationPolicy::Surgical {
            revoked_devices: BTreeSet::new(),
        },
    }
}

fn validate_pre_plan_gate(
    ctx: &CliContext,
    opts: &RecoverCliOptions,
    interactive: bool,
) -> anyhow::Result<Option<ExplicitRecoverMode>> {
    if opts.lock && opts.no_lock {
        bail!("--lock and --no-lock cannot be combined");
    }
    if ctx.password_file.as_deref() == Some(Path::new("-")) {
        bail!(
            "cannot use --password-file - with 'hogman pen recover' because stdin is used for the 24-word recovery phrase; pass a 0600 file path instead"
        );
    }
    let explicit_mode = parse_explicit_mode(opts)?;
    if !interactive {
        if explicit_mode.is_none() {
            bail!(
                "non-interactive (or --json / piped-stdout) recovery requires an explicit mode: pass --stolen, --revoke <pubkey>..., or --revoke-none"
            );
        }
        if !opts.dry_run && !opts.yes {
            bail!(
                "non-interactive recovery requires --yes (or pass --dry-run to preview without signing)"
            );
        }
    } else if opts.yes && explicit_mode.is_none() {
        bail!("--yes requires an explicit mode (--stolen, --revoke <pubkey>..., or --revoke-none)");
    }
    if let Some(ref reg_url) = opts.registry {
        crate::dev_guard::reject_prod_url_in_dev_client("registry", reg_url)?;
    }
    Ok(explicit_mode)
}

fn format_risk_flag(flag: RecoveryDeviceRiskFlag) -> &'static str {
    match flag {
        RecoveryDeviceRiskFlag::UnknownToLocalState => {
            "unknown_to_local_state (absent from local pre-sync state)"
        }
        RecoveryDeviceRiskFlag::RecentCurrentEpoch => {
            "recent_current_epoch (admitted in current owner epoch)"
        }
        RecoveryDeviceRiskFlag::CompactedAdmissionUnknown => {
            "compacted_admission_unknown (admission entry compacted by checkpoint)"
        }
        RecoveryDeviceRiskFlag::RecentCertGrant => {
            "recent_cert_grant (host grant issued within last 7 days)"
        }
        RecoveryDeviceRiskFlag::BlankMachineNoBaseline => {
            "blank_machine_no_baseline (no local pre-sync baseline)"
        }
        RecoveryDeviceRiskFlag::DegradedDirectoryUnavailable => {
            "degraded_directory_unavailable (directory unavailable; pubkey-only)"
        }
    }
}

fn format_device_name_label(dev: &RecoveryDeviceSummary, degraded_pubkey_only: bool) -> String {
    if degraded_pubkey_only {
        return String::new();
    }
    match (&dev.handle, &dev.device_name) {
        (Some(h), Some(n)) => format!(
            " ({} / {})",
            sanitize_cli_display(h),
            sanitize_cli_display(n)
        ),
        (Some(h), None) => format!(" ({})", sanitize_cli_display(h)),
        (None, Some(n)) => format!(" ({})", sanitize_cli_display(n)),
        (None, None) => String::new(),
    }
}

fn format_recovery_device_block(
    dev: &RecoveryDeviceSummary,
    index: Option<usize>,
    degraded_pubkey_only: bool,
    reissued_grant: Option<&ReissuedHostGrant>,
) -> Vec<String> {
    let prefix = match index {
        Some(idx) => format!("  [{idx}] "),
        None => "  - ".to_owned(),
    };
    let label = format_device_name_label(dev, degraded_pubkey_only);
    let local_tag = if dev.is_local_device {
        " [this device]"
    } else {
        ""
    };
    let role = if dev.is_host { "host" } else { "client" };

    let mut lines = Vec::new();
    lines.push(format!(
        "{prefix}{}{label}{local_tag} [{role}]",
        dev.fingerprint
    ));

    let admission = match (dev.admitted_at_seq, dev.admitted_owner_epoch) {
        (Some(seq), Some(ep)) => format!("admitted: seq {seq} (owner_epoch {ep})"),
        _ => "admitted: compacted / unknown".to_owned(),
    };
    let mut meta_parts = vec![format!("pubkey: {}", dev.device_pubkey.to_hex()), admission];
    if let Some(reissued) = reissued_grant {
        meta_parts.push(format!(
            "re-issued 90d grant expires: {}",
            style::format_unix_brief(reissued.expires_at_unix)
        ));
    } else if let Some(exp) = dev.active_grant_expires_at_unix {
        meta_parts.push(format!("grant expires: {}", style::format_unix_brief(exp)));
    } else if dev.is_host {
        meta_parts.push("grant: none".to_owned());
    }
    if !degraded_pubkey_only && !dev.had_active_shares.is_empty() {
        let shares = dev
            .had_active_shares
            .iter()
            .map(|s| sanitize_cli_display(s))
            .collect::<Vec<_>>()
            .join(", ");
        meta_parts.push(format!("shares: {shares}"));
    }
    lines.push(format!("      {}", meta_parts.join(" | ")));

    if !dev.risk_flags.is_empty() {
        let flags = dev
            .risk_flags
            .iter()
            .map(|f| format_risk_flag(*f))
            .collect::<Vec<_>>()
            .join(", ");
        lines.push(format!("      risk flags: {flags}"));
    }
    lines
}

fn is_owner_device_summary(
    dev: &RecoveryDeviceSummary,
    owner_handle: Option<&str>,
    degraded_pubkey_only: bool,
) -> bool {
    if dev.is_local_device {
        return true;
    }
    if degraded_pubkey_only {
        return false;
    }
    let Some(expected) = owner_handle else {
        return false;
    };
    dev.handle
        .as_deref()
        .and_then(|h| normalize_member_handle(h).ok())
        .is_some_and(|h| h == expected)
}

fn resolve_owner_sort_handle(
    plan: &RecoverRotateOwnerPlan,
    all_devices: &[RecoveryDeviceSummary],
) -> Option<String> {
    if let Some(ref h) = plan.owner_inheritable_handle {
        return Some(h.clone());
    }
    all_devices
        .iter()
        .find(|d| d.is_local_device)
        .and_then(|d| d.handle.as_deref())
        .and_then(|h| normalize_member_handle(h).ok())
}

fn sort_recovery_devices(
    devices: &mut [RecoveryDeviceSummary],
    owner_handle: Option<&str>,
    degraded_pubkey_only: bool,
) {
    devices.sort_by(|a, b| {
        let tier = |d: &RecoveryDeviceSummary| -> u8 {
            if d.is_local_device {
                0
            } else if is_owner_device_summary(d, owner_handle, degraded_pubkey_only) {
                1
            } else {
                2
            }
        };
        tier(a)
            .cmp(&tier(b))
            .then_with(|| a.handle.cmp(&b.handle))
            .then_with(|| a.device_name.cmp(&b.device_name))
            .then_with(|| a.device_pubkey.as_bytes().cmp(b.device_pubkey.as_bytes()))
    });
}

fn requires_flagged_revoke_prompt(dev: &RecoveryDeviceSummary, degraded_pubkey_only: bool) -> bool {
    if degraded_pubkey_only {
        return true;
    }
    if dev.is_local_device {
        return false;
    }
    !dev.risk_flags.is_empty()
}

fn is_host_flagged_for_grant(
    host: &RecoveryDeviceSummary,
    is_blank_machine: bool,
    degraded_pubkey_only: bool,
) -> bool {
    degraded_pubkey_only || is_blank_machine || !host.risk_flags.is_empty()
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
            "(Optional, to move ownership onto the newly enrolled active device): run `hogman pen recover --pen {safe_slug} --revoke-none` (or interactive surgical `hogman pen recover --pen {safe_slug}`) from that newly enrolled device using your 24-word recovery phrase, then retire this quarantined state directory."
        ),
        style::WRAP_WIDTH,
        "    4. ",
        "       ",
    ));
}

#[derive(Debug, Clone)]
struct BlankEnrollPreview {
    handle: Option<String>,
    inherited_owner_handle: bool,
    device_name: Option<String>,
    client_only: bool,
}

fn format_recovery_preview_plan_detailed(
    plan: &RecoverRotateOwnerPlan,
    confirmed_surviving_hosts: &BTreeSet<Ed25519PublicKey>,
    skipped_flagged_hosts: &[RecoveryDeviceSummary],
    blank_enroll: Option<&BlankEnrollPreview>,
) -> String {
    let mut lines = Vec::new();
    let safe_slug = sanitize_cli_display(&plan.pen_slug);
    let mode_tag = if plan.is_blank_machine {
        " [blank-machine recovery]"
    } else {
        ""
    };
    lines.push(format!(
        "Recovery preview for pen '{safe_slug}'{mode_tag} (owner_epoch={} -> {}, seq={}, gmk_epoch={}):",
        plan.previous_owner_epoch, plan.new_owner_epoch, plan.next_seq, plan.next_gmk_epoch
    ));
    if plan.degraded_pubkey_only {
        lines.push(
            "  WARNING: Degraded pubkey-only mode (directory metadata unavailable; fingerprints only)."
                .to_owned(),
        );
    } else {
        lines.push(format!("  {DIRECTORY_NAMES_UNTRUSTED_LABEL}"));
    }
    if plan.unfreezes_equivocation {
        lines.push("  - Clears active equivocation freeze.".to_owned());
    }
    if plan.cancels_pending_delete {
        lines.push("  - Cancels pending pen deletion.".to_owned());
    }

    let owner_handle = plan.owner_inheritable_handle.as_deref();
    let mut revoked_sorted = plan.revoked_device_summaries.clone();
    sort_recovery_devices(&mut revoked_sorted, owner_handle, plan.degraded_pubkey_only);
    let mut kept_sorted = plan.kept_device_summaries.clone();
    sort_recovery_devices(&mut kept_sorted, owner_handle, plan.degraded_pubkey_only);

    lines.push(String::new());
    lines.push(format!(
        "Active devices to revoke ({}):",
        revoked_sorted.len()
    ));
    if revoked_sorted.is_empty() {
        lines.push("  (none)".to_owned());
    } else {
        for dev in &revoked_sorted {
            lines.extend(format_recovery_device_block(
                dev,
                None,
                plan.degraded_pubkey_only,
                None,
            ));
        }
    }

    lines.push(String::new());
    lines.push(format!("Active devices to keep ({}):", kept_sorted.len()));
    if kept_sorted.is_empty() {
        lines.push("  (none)".to_owned());
    } else {
        for dev in &kept_sorted {
            lines.extend(format_recovery_device_block(
                dev,
                None,
                plan.degraded_pubkey_only,
                None,
            ));
        }
    }

    let confirmed_host_summaries: Vec<&RecoveryDeviceSummary> = plan
        .surviving_hosts
        .iter()
        .filter(|h| confirmed_surviving_hosts.contains(&h.device_pubkey))
        .collect();
    if !confirmed_host_summaries.is_empty() || !skipped_flagged_hosts.is_empty() {
        lines.push(String::new());
        lines.push(format!(
            "Surviving hosts scheduled for fresh 90-day CertGrant re-issuance ({}):",
            confirmed_host_summaries.len()
        ));
        if confirmed_host_summaries.is_empty() {
            lines.push("  (none)".to_owned());
        } else {
            for host in &confirmed_host_summaries {
                lines.push(format!(
                    "  - {}{} ({})",
                    host.fingerprint,
                    format_device_name_label(host, plan.degraded_pubkey_only),
                    host.device_pubkey.to_hex()
                ));
            }
        }
        if !skipped_flagged_hosts.is_empty() {
            lines.push(format!(
                "Flagged surviving hosts NOT auto-confirmed in non-interactive mode ({}; will keep Layer-0 membership with NO CertGrant — run interactive `hogman pen recover` or `hogman pen renew`):",
                skipped_flagged_hosts.len()
            ));
            for host in skipped_flagged_hosts {
                lines.push(format!(
                    "  - {}{} ({})",
                    host.fingerprint,
                    format_device_name_label(host, plan.degraded_pubkey_only),
                    host.device_pubkey.to_hex()
                ));
            }
        }
    }

    if let Some(enroll) = blank_enroll {
        lines.push(String::new());
        let handle_desc = match (&enroll.handle, enroll.inherited_owner_handle) {
            (Some(h), true) => format!("@{} (inherited owner handle)", sanitize_cli_display(h)),
            (Some(h), false) => format!("@{}", sanitize_cli_display(h)),
            (None, _) => "(prompt interactively or pass --handle)".to_owned(),
        };
        let dev_desc = enroll
            .device_name
            .as_deref()
            .map(sanitize_cli_display)
            .unwrap_or_else(|| "(prompt interactively or pass --device-name)".to_owned());
        let role_desc = if enroll.client_only {
            "client-only (no CertGrant)"
        } else {
            "host (with fresh 90-day CertGrant)"
        };
        lines.push("Blank-machine self-enrollment (AddDevice at seq N+1):".to_owned());
        lines.push(format!("  - Handle:      {handle_desc}"));
        lines.push(format!("  - Device name: {dev_desc}"));
        lines.push(format!("  - Role:        {role_desc}"));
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
        if confirmed_surviving_hosts.is_empty() {
            lines.push(format!(
                "Directory shares to strip ({}): {} (all shares must be re-shared after recovery).",
                plan.stripped_directory_shares, names
            ));
        } else {
            lines.push(format!(
                "Pre-rotation directory shares ({}): {} (preserved for confirmed surviving hosts; stripped for revoked or unconfirmed hosts).",
                plan.stripped_directory_shares, names
            ));
        }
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

    if !plan.is_blank_machine && !plan.local_device_survives {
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

#[cfg(test)]
pub(crate) fn format_recovery_audit_summary(out: &RecoverRotateOwnerOutcome) -> String {
    format_recovery_audit_summary_with_context(out, false, &[])
}

fn format_recovery_audit_summary_with_context(
    out: &RecoverRotateOwnerOutcome,
    stolen_mode: bool,
    skipped_flagged_hosts: &[RecoveryDeviceSummary],
) -> String {
    let mut lines = Vec::new();
    let resumed_note = if out.resumed_from_staged_recovery {
        ", resumed from staged recovery"
    } else {
        ""
    };
    lines.push(format!(
        "Rotated ownership for pen '{}' (owner_epoch={} -> {}, seq={}, final_seq={}, gmk_epoch={}, dir_seq={}, {}{resumed_note}).",
        sanitize_cli_display(&out.pen_slug),
        out.previous_owner_epoch,
        out.new_owner_epoch,
        out.entry_seq,
        out.final_head_seq,
        out.gmk_epoch,
        out.directory_seq,
        if out.registry_synced {
            "synced to registry"
        } else {
            "offline"
        }
    ));
    if out.degraded_pubkey_only {
        lines.push(
            "  Mode: degraded pubkey-only (directory metadata was unavailable prior to recovery)."
                .to_owned(),
        );
    } else {
        lines.push(format!("  {DIRECTORY_NAMES_UNTRUSTED_LABEL}"));
    }

    if let Some(enrolled_pk) = out.blank_machine_enrolled_device {
        let seq_note = out
            .blank_machine_add_device_seq
            .map(|s| format!(" (AddDevice seq={s})"))
            .unwrap_or_default();
        lines.push(format!(
            "Enrolled this recovering machine: {} ({}){seq_note}",
            crate::ops::format_device_fingerprint(&enrolled_pk),
            enrolled_pk.to_hex()
        ));
    }

    lines.push(String::new());
    lines.push(format!(
        "Active devices revoked ({}):",
        out.revoked_device_summaries.len()
    ));
    if out.revoked_device_summaries.is_empty() {
        lines.push("  (none)".to_owned());
    } else {
        for dev in &out.revoked_device_summaries {
            lines.extend(format_recovery_device_block(
                dev,
                None,
                out.degraded_pubkey_only,
                None,
            ));
        }
    }

    let reissued_by_host: BTreeMap<Ed25519PublicKey, &ReissuedHostGrant> = out
        .reissued_grants
        .iter()
        .map(|g| (g.host_pubkey, g))
        .collect();

    lines.push(String::new());
    lines.push(format!(
        "Active devices kept ({}):",
        out.kept_device_summaries.len()
    ));
    if out.kept_device_summaries.is_empty() {
        lines.push("  (none)".to_owned());
    } else {
        for dev in &out.kept_device_summaries {
            let reissued = reissued_by_host.get(&dev.device_pubkey).copied();
            lines.extend(format_recovery_device_block(
                dev,
                None,
                out.degraded_pubkey_only,
                reissued,
            ));
        }
    }

    lines.push(String::new());
    lines.push(format!(
        "Active ACME CertGrants revoked: {}",
        out.revoked_grants_count
    ));
    lines.push(format!(
        "Fresh 90-day ACME CertGrants re-issued: {}",
        out.reissued_grants.len()
    ));
    for grant in &out.reissued_grants {
        lines.push(format!(
            "  - host {} ({}) -> grant expires {}",
            crate::ops::format_device_fingerprint(&grant.host_pubkey),
            grant.host_pubkey.to_hex(),
            style::format_unix_brief(grant.expires_at_unix)
        ));
    }

    if !skipped_flagged_hosts.is_empty() {
        lines.push(String::new());
        lines.push(format!(
            "Notice: {} flagged surviving host(s) did NOT receive an automatic 90-day CertGrant in non-interactive mode (run interactive `hogman pen recover --pen {}` or `hogman pen renew --pen {}` after auditing):",
            skipped_flagged_hosts.len(),
            sanitize_cli_display(&out.pen_slug),
            sanitize_cli_display(&out.pen_slug),
        ));
        for host in skipped_flagged_hosts {
            lines.push(format!(
                "  - {}{} ({})",
                host.fingerprint,
                format_device_name_label(host, out.degraded_pubkey_only),
                host.device_pubkey.to_hex()
            ));
        }
    }

    if !out.preserved_share_names.is_empty() {
        let names = out
            .preserved_share_names
            .iter()
            .map(|s| sanitize_cli_display(s))
            .collect::<Vec<_>>()
            .join(", ");
        lines.push(format!(
            "Directory shares preserved for confirmed hosts ({}): {names}",
            out.preserved_share_names.len()
        ));
    }
    if out.local_host_shares_republished {
        lines.push(
            "Local host shares immediately republished for the new GMK epoch.".to_owned(),
        );
    }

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
            "Directory rebuilt cleanly (stripped {} non-surviving member(s), {} share(s){share_detail}{}; stripped shares must be re-shared after recovery).",
            out.stripped_directory_members,
            out.stripped_directory_shares,
            if out.stripped_relay_overrides {
                ", and relay overrides"
            } else {
                ""
            }
        ));
    }

    let remaining_non_local: Vec<&RecoveryDeviceSummary> = out
        .kept_device_summaries
        .iter()
        .filter(|d| !d.is_local_device)
        .collect();
    if !remaining_non_local.is_empty() {
        lines.push(String::new());
        lines.push("To revoke any remaining non-local device later:".to_owned());
        for dev in remaining_non_local {
            lines.push(format!("  {}", sanitize_cli_display(&dev.kick_command)));
        }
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

    if stolen_mode {
        lines.push(String::new());
        lines.push(style::wrap_indented(
            "If your 24-word recovery phrase may have been stored on the stolen machine, rotate your recovery phrase with `RotateRecoveryKey` as soon as possible.",
            style::WRAP_WIDTH,
            "Security recommendation: ",
            "                         ",
        ));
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

fn resolve_blank_registry_url(ctx: &CliContext, opts: &RecoverCliOptions) -> anyhow::Result<Url> {
    let url = match opts.registry.clone() {
        Some(u) => u,
        None => match ctx.config.registry_url.as_deref() {
            Some(s) => Url::parse(s)?,
            None => Url::parse(DEFAULT_REGISTRY_URL)?,
        },
    };
    crate::dev_guard::reject_prod_url_in_dev_client("registry", &url)?;
    Ok(url)
}

fn check_enrolled_registry_override(
    opts: &RecoverCliOptions,
    pinned_registry: &Url,
    pen_slug: &str,
) -> anyhow::Result<()> {
    if let Some(ref reg_override) = opts.registry {
        let a = reg_override.as_str().trim_end_matches('/');
        let b = pinned_registry.as_str().trim_end_matches('/');
        if a != b {
            bail!(
                "--registry '{}' does not match pinned registry '{}' for already-enrolled pen '{}'; omit --registry for enrolled recovery",
                reg_override,
                pinned_registry,
                sanitize_cli_display(pen_slug)
            );
        }
    }
    Ok(())
}

async fn plan_recovery_for_cli(
    ctx: &CliContext,
    opts: &RecoverCliOptions,
    phrase: &RecoveryPhrase,
    initial_policy: RecoveryRevocationPolicy,
) -> anyhow::Result<(RecoverRotateOwnerPlan, Option<crate::state::PenClientRecord>)> {
    let store = ClientStore::open_readonly(ctx.state_dir.clone())?;
    let pk_recovery = phrase.derive_secrets().pk_recovery();

    match opts.pen.as_deref() {
        Some(pen_arg) => {
            if let Ok(rec) = resolve_pen(&store, pen_arg).cloned() {
                check_enrolled_registry_override(opts, &rec.registry_url, &rec.pen_slug)?;
                let plan = Box::pin(plan_recover_rotate_owner_with_options(
                    &store,
                    &rec.pen_slug,
                    phrase,
                    initial_policy,
                    opts.authority_log.as_deref(),
                    opts.offline,
                    ctx.allow_insecure_http,
                    opts.clear_retired_handles,
                ))
                .await?;
                Ok((plan, Some(rec)))
            } else {
                if opts.offline || opts.authority_log.is_some() {
                    bail!(
                        "pen '{}' not found in local state (blank-machine recovery requires online registry access without --offline or --authority-log)",
                        sanitize_cli_display(pen_arg)
                    );
                }
                let registry_url = resolve_blank_registry_url(ctx, opts)?;
                let plan = Box::pin(plan_blank_machine_recovery(
                    &store,
                    registry_url,
                    phrase,
                    initial_policy,
                    Some(pen_arg),
                    ctx.allow_insecure_http,
                    opts.clear_retired_handles,
                ))
                .await?;
                Ok((plan, None))
            }
        }
        None => {
            let mut matches: Vec<crate::state::PenClientRecord> = store
                .list_pens()
                .into_iter()
                .filter(|r| r.pk_recovery == pk_recovery)
                .cloned()
                .collect();
            if matches.len() > 1 {
                bail!(
                    "multiple local pens match this 24-word recovery phrase; specify --pen <slug> explicitly"
                );
            }
            if let Some(rec) = matches.pop() {
                check_enrolled_registry_override(opts, &rec.registry_url, &rec.pen_slug)?;
                let plan = Box::pin(plan_recover_rotate_owner_with_options(
                    &store,
                    &rec.pen_slug,
                    phrase,
                    initial_policy,
                    opts.authority_log.as_deref(),
                    opts.offline,
                    ctx.allow_insecure_http,
                    opts.clear_retired_handles,
                ))
                .await?;
                Ok((plan, Some(rec)))
            } else {
                if opts.offline || opts.authority_log.is_some() {
                    bail!(
                        "no local pen matches this 24-word recovery phrase (blank-machine recovery requires online registry access without --offline or --authority-log)"
                    );
                }
                let registry_url = resolve_blank_registry_url(ctx, opts)?;
                let plan = Box::pin(plan_blank_machine_recovery(
                    &store,
                    registry_url,
                    phrase,
                    initial_policy,
                    None,
                    ctx.allow_insecure_http,
                    opts.clear_retired_handles,
                ))
                .await?;
                Ok((plan, None))
            }
        }
    }
}

fn emit_post_recovery_output<IO: ApprovePromptIo>(
    ctx: &CliContext,
    out: &RecoverRotateOwnerOutcome,
    stolen_mode: bool,
    skipped_flagged_hosts: &[RecoveryDeviceSummary],
    io: &mut IO,
) -> anyhow::Result<()> {
    if ctx.json {
        let json_out = serde_json::to_string_pretty(&serde_json::json!({
            "pen_slug": out.pen_slug,
            "group_id": out.group_id.to_hex(),
            "owner_epoch": out.previous_owner_epoch,
            "next_owner_epoch": out.new_owner_epoch,
            "pk_owner_new": out.pk_owner_new.to_hex(),
            "owner_ek_hash": out.owner_ek_hash_hex,
            "entry_seq": out.entry_seq,
            "final_head_seq": out.final_head_seq,
            "gmk_epoch": out.gmk_epoch,
            "directory_seq": out.directory_seq,
            "revoked_devices": out.revoked_devices.iter().map(Ed25519PublicKey::to_hex).collect::<Vec<_>>(),
            "revoked_device_summaries": out.revoked_device_summaries,
            "kept_devices": out.kept_devices.iter().map(Ed25519PublicKey::to_hex).collect::<Vec<_>>(),
            "kept_device_summaries": out.kept_device_summaries,
            "already_revoked_devices": out.already_revoked_devices.iter().map(Ed25519PublicKey::to_hex).collect::<Vec<_>>(),
            "revoked_grants_count": out.revoked_grants_count,
            "reissued_grants": out.reissued_grants,
            "preserved_share_names": out.preserved_share_names,
            "stripped_directory_members": out.stripped_directory_members,
            "stripped_directory_shares": out.stripped_directory_shares,
            "stripped_share_names": out.stripped_share_names,
            "stripped_relay_overrides": out.stripped_relay_overrides,
            "stripped_relay_urls": out.stripped_relay_urls,
            "local_device_already_revoked": out.local_device_already_revoked,
            "local_device_survives": out.local_device_survives,
            "blank_machine_enrolled_device": out.blank_machine_enrolled_device.map(|pk| pk.to_hex()),
            "blank_machine_add_device_seq": out.blank_machine_add_device_seq,
            "local_host_shares_republished": out.local_host_shares_republished,
            "resumed_from_staged_recovery": out.resumed_from_staged_recovery,
            "degraded_pubkey_only": out.degraded_pubkey_only,
            "retired_handles_cleared": out.retired_handles_cleared,
            "cleared_handles_exhausted": out.cleared_handles_exhausted,
            "skipped_flagged_surviving_hosts": skipped_flagged_hosts.iter().map(|h| h.device_pubkey.to_hex()).collect::<Vec<_>>(),
            "stolen_rotate_recovery_key_recommended": stolen_mode,
            "registry_synced": out.registry_synced,
            "owner_key_custody": out.owner_key_custody,
        }))?;
        io.write_output(&format!("{json_out}\n"))?;
    } else {
        io.write_output(&format!(
            "{}\n",
            format_recovery_audit_summary_with_context(out, stolen_mode, skipped_flagged_hosts)
        ))?;
    }
    Ok(())
}

async fn handle_staged_resume<IO: ApprovePromptIo>(
    ctx: &CliContext,
    opts: &RecoverCliOptions,
    phrase: &RecoveryPhrase,
    plan: RecoverRotateOwnerPlan,
    staged: StagedRecoveryState,
    interactive: bool,
    io: &mut IO,
) -> anyhow::Result<()> {
    let safe_slug = sanitize_cli_display(&staged.pen_slug);
    if opts.dry_run {
        if ctx.json {
            let json_out = serde_json::to_string_pretty(&serde_json::json!({
                "dry_run": true,
                "resuming_staged_recovery": true,
                "pen_slug": staged.pen_slug,
                "group_id": staged.group_id.to_hex(),
                "owner_epoch": staged.target_owner_epoch,
                "rotate_seq": staged.rotate_seq,
                "is_blank_machine": staged.is_blank_machine,
                "degraded_pubkey_only": staged.degraded_pubkey_only,
                "confirmed_surviving_hosts": staged.confirmed_surviving_hosts.iter().map(Ed25519PublicKey::to_hex).collect::<Vec<_>>(),
            }))?;
            io.write_output(&format!("{json_out}\n"))?;
        } else {
            io.write_output(&format!(
                "Detected interrupted recovery for pen '{safe_slug}' (owner_epoch={}, RotateOwner seq={} already committed).\nDry run: re-run without --dry-run to resume post-rotation steps (AddDevice, IssueCertGrants, PUT /directory).\n",
                staged.target_owner_epoch, staged.rotate_seq
            ))?;
        }
        return Ok(());
    }

    let seal_pw: Option<Zeroizing<String>> = if staged.seal_owner_vault {
        if let Some(path) = ctx.password_file.as_deref() {
            Some(crate::cli::terminal::read_password_from_file_or_stdin(path)?)
        } else if interactive {
            Some(read_password_no_echo(&format!(
                "Owner password for staged recovery vault on pen '{safe_slug}': "
            ))?)
        } else {
            bail!(
                "staged recovery for pen '{safe_slug}' uses a password-sealed owner vault; pass --password-file <path> to resume"
            );
        }
    } else {
        None
    };

    if !ctx.json {
        io.write_output(&format!(
            "Resuming interrupted recovery for pen '{safe_slug}' (owner_epoch={}, RotateOwner seq={})...\n",
            staged.target_owner_epoch, staged.rotate_seq
        ))?;
    }

    let mut store = ClientStore::open(ctx.state_dir.clone())?;
    let hot = open_hot_keychain(&ctx.state_dir)?;
    let owner = open_owner_vault(&ctx.state_dir)?;

    let out = if !opts.offline && opts.authority_log.is_none() {
        Box::pin(resume_staged_recovery(
            &mut store,
            &hot,
            &owner,
            phrase,
            staged.group_id,
            seal_pw.as_deref().map(String::as_str),
            ctx.allow_insecure_http,
        ))
        .await?
    } else {
        Box::pin(execute_recover_rotate_owner_with_options(
            &mut store,
            &hot,
            &owner,
            phrase,
            plan,
            RecoveryExecuteOptions {
                seal_password: seal_pw,
                ..Default::default()
            },
        ))
        .await?
    };

    emit_post_recovery_output(ctx, &out, opts.stolen, &[], io)
}

fn build_blank_enroll_preview(
    ctx: &CliContext,
    opts: &RecoverCliOptions,
    plan: &RecoverRotateOwnerPlan,
) -> Option<BlankEnrollPreview> {
    if !plan.is_blank_machine {
        return None;
    }
    let (handle, inherited_owner_handle) = match opts.handle.as_deref() {
        Some(h) => (Some(h.to_owned()), false),
        None => match plan.owner_inheritable_handle.as_deref() {
            Some(owner_h) => (Some(owner_h.to_owned()), true),
            None => (None, false),
        },
    };
    let device_name = opts.device_name.clone().or_else(|| {
        resolve_default_device_name_non_interactive(&propose_default_device_name_with_config(
            &ctx.config,
        ))
        .ok()
    });
    Some(BlankEnrollPreview {
        handle,
        inherited_owner_handle,
        device_name,
        client_only: opts.client_only,
    })
}

fn resolve_blank_enroll_non_interactive(
    ctx: &CliContext,
    opts: &RecoverCliOptions,
    plan: &RecoverRotateOwnerPlan,
) -> anyhow::Result<BlankMachineEnrollConfig> {
    let handle = match opts.handle.as_deref() {
        Some(raw) => Some(normalize_member_handle_for_write(raw)?),
        None => {
            if plan.owner_inheritable_handle.is_some() {
                None
            } else {
                bail!(
                    "cannot determine owner handle automatically (directory unavailable or owner device absent); pass --handle <HANDLE> for non-interactive blank-machine recovery"
                );
            }
        }
    };
    let device_name = match opts.device_name.as_deref() {
        Some(raw) => normalize_and_validate_device_name(raw)?,
        None => resolve_default_device_name_non_interactive(
            &propose_default_device_name_with_config(&ctx.config),
        )?,
    };
    Ok(BlankMachineEnrollConfig {
        handle,
        device_name,
        client_only: opts.client_only,
        pen_slug_override: plan.degraded_pubkey_only.then(|| opts.pen.clone()).flatten(),
        pen_apex_override: ctx.config.apex.clone(),
    })
}

fn resolve_blank_enroll_interactive<IO: ApprovePromptIo>(
    ctx: &CliContext,
    opts: &RecoverCliOptions,
    plan: &RecoverRotateOwnerPlan,
    io: &mut IO,
) -> anyhow::Result<BlankMachineEnrollConfig> {
    let safe_slug = sanitize_cli_display(&plan.pen_slug);
    io.write_prompt(&format!(
        "\nStep C — Enroll this recovering machine into pen '{safe_slug}':\n"
    ))?;
    let handle = match opts.handle.as_deref() {
        Some(raw) => Some(normalize_member_handle_for_write(raw)?),
        None => {
            if let Some(ref owner_h) = plan.owner_inheritable_handle {
                io.write_prompt(&format!(
                    "  Owner handle '{}' detected from pen directory (press Enter to inherit owner identity).\n",
                    sanitize_cli_display(owner_h)
                ))?;
                Some(prompt_handle_with_default_io(Some(owner_h), io)?)
            } else {
                let os_user = read_os_user_env();
                let default_h = propose_default_handle_with_store_and_config(
                    None,
                    &ctx.config,
                    os_user.as_deref(),
                );
                Some(prompt_handle_with_default_io(default_h.as_deref(), io)?)
            }
        }
    };
    let device_name = match opts.device_name.as_deref() {
        Some(raw) => normalize_and_validate_device_name(raw)?,
        None => {
            let proposal = propose_default_device_name_with_config(&ctx.config);
            prompt_device_name_proposal_with_io(&proposal, io)?
        }
    };
    Ok(BlankMachineEnrollConfig {
        handle,
        device_name,
        client_only: opts.client_only,
        pen_slug_override: plan.degraded_pubkey_only.then(|| opts.pen.clone()).flatten(),
        pen_apex_override: ctx.config.apex.clone(),
    })
}

fn normalize_fingerprint_token(raw: &str) -> String {
    raw.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

fn parse_known_revoke_selection(
    raw_line: &str,
    all_devices: &[RecoveryDeviceSummary],
) -> anyhow::Result<Vec<Ed25519PublicKey>> {
    let trimmed = raw_line.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("none") {
        return Ok(Vec::new());
    }
    let mut selected = Vec::new();
    for token in trimmed
        .split(|c: char| c == ',' || c.is_ascii_whitespace())
        .filter(|s| !s.is_empty())
    {
        if let Ok(idx) = token.parse::<usize>()
            && (1..=all_devices.len()).contains(&idx)
        {
            selected.push(all_devices[idx - 1].device_pubkey);
            continue;
        }
        if let Ok(pk) = Ed25519PublicKey::from_hex(token)
            && all_devices.iter().any(|d| d.device_pubkey == pk)
        {
            selected.push(pk);
            continue;
        }
        let norm_tok = normalize_fingerprint_token(token);
        let fp_matches: Vec<Ed25519PublicKey> = all_devices
            .iter()
            .filter(|d| normalize_fingerprint_token(&d.fingerprint) == norm_tok)
            .map(|d| d.device_pubkey)
            .collect();
        if fp_matches.len() == 1 {
            selected.push(fp_matches[0]);
            continue;
        }
        bail!(
            "unrecognized device selector '{}' (enter index 1-{}, fingerprint, 64-hex pubkey, or Enter for none)",
            sanitize_cli_display(token),
            all_devices.len()
        );
    }
    Ok(selected)
}

enum InteractiveReviewResult {
    Proceed {
        plan: Box<RecoverRotateOwnerPlan>,
        confirmed_surviving_hosts: BTreeSet<Ed25519PublicKey>,
        blank_enroll: Option<BlankMachineEnrollConfig>,
    },
    Cancelled,
}

fn run_interactive_surgical_review<IO: ApprovePromptIo>(
    ctx: &CliContext,
    opts: &RecoverCliOptions,
    plan: RecoverRotateOwnerPlan,
    explicit_mode: Option<&ExplicitRecoverMode>,
    io: &mut IO,
) -> anyhow::Result<InteractiveReviewResult> {
    let safe_slug = sanitize_cli_display(&plan.pen_slug);

    // Combine all active devices (both revoked and kept under initial policy) for full visibility.
    let mut all_devices: Vec<RecoveryDeviceSummary> = Vec::with_capacity(
        plan.revoked_device_summaries.len() + plan.kept_device_summaries.len(),
    );
    all_devices.extend(plan.revoked_device_summaries.iter().cloned());
    all_devices.extend(plan.kept_device_summaries.iter().cloned());
    let owner_handle = resolve_owner_sort_handle(&plan, &all_devices);
    sort_recovery_devices(
        &mut all_devices,
        owner_handle.as_deref(),
        plan.degraded_pubkey_only,
    );

    // Display full active device inventory (owner devices first, both clients AND hosts).
    if plan.degraded_pubkey_only {
        io.write_prompt(&format!(
            "Active devices in pen '{safe_slug}' (DEGRADED PUBKEY-ONLY MODE — directory metadata unavailable; fingerprints only):\n"
        ))?;
    } else {
        io.write_prompt(&format!(
            "Active devices in pen '{safe_slug}' {DIRECTORY_NAMES_UNTRUSTED_LABEL}:\n"
        ))?;
    }
    if all_devices.is_empty() {
        io.write_prompt("  (none)\n")?;
    } else {
        for (idx, dev) in all_devices.iter().enumerate() {
            for line in format_recovery_device_block(
                dev,
                Some(idx + 1),
                plan.degraded_pubkey_only,
                None,
            ) {
                io.write_prompt(&format!("{line}\n"))?;
            }
        }
    }

    // Step A: Per-device revoke picker inside RotateOwner (covers ALL surviving devices, clients AND hosts).
    let mut revoked_set: BTreeSet<Ed25519PublicKey> = match explicit_mode {
        Some(ExplicitRecoverMode::Revoke(pre)) => pre.clone(),
        _ => BTreeSet::new(),
    };

    let flagged_devices: Vec<&RecoveryDeviceSummary> = all_devices
        .iter()
        .filter(|d| {
            !revoked_set.contains(&d.device_pubkey)
                && requires_flagged_revoke_prompt(d, plan.degraded_pubkey_only)
        })
        .collect();
    if !flagged_devices.is_empty() {
        io.write_prompt(
            "\nStep A — Review flagged devices (one explicit decision per device; default = REVOKE):\n",
        )?;
        for dev in flagged_devices {
            let role = if dev.is_host { "host" } else { "client" };
            let name_part = format_device_name_label(dev, plan.degraded_pubkey_only);
            let flags_str = dev
                .risk_flags
                .iter()
                .map(|f| format_risk_flag(*f))
                .collect::<Vec<_>>()
                .join(", ");
            io.write_prompt(&format!(
                "  Device {}{name_part} [{role}] — flags: {flags_str}\n",
                dev.fingerprint
            ))?;
            loop {
                io.write_prompt(&format!(
                    "  Revoke {}{name_part} ({role})? [R/k] (Enter = revoke, 'k' = keep): ",
                    dev.fingerprint
                ))?;
                let Some(raw) = io.read_line()? else {
                    io.write_output("Cancelled; no RotateOwner entry was signed or submitted.\n")?;
                    return Ok(InteractiveReviewResult::Cancelled);
                };
                let ans = raw.trim();
                if ans.is_empty()
                    || ans.eq_ignore_ascii_case("r")
                    || ans.eq_ignore_ascii_case("revoke")
                {
                    revoked_set.insert(dev.device_pubkey);
                    break;
                }
                if ans.eq_ignore_ascii_case("k") || ans.eq_ignore_ascii_case("keep") {
                    break;
                }
                io.write_prompt("  Please enter 'r' (or Enter) to revoke, or 'k' to keep.\n")?;
            }
        }
    }

    // For unflagged known devices on enrolled machines, let owner choose any lost/dead device(s) to revoke.
    let has_unflagged_known = !plan.degraded_pubkey_only
        && all_devices.iter().any(|d| {
            !revoked_set.contains(&d.device_pubkey)
                && !requires_flagged_revoke_prompt(d, plan.degraded_pubkey_only)
        });
    if explicit_mode.is_none() && has_unflagged_known {
        io.write_prompt(
            "\nRevoke any known device(s) above? Enter number(s), fingerprint(s), or pubkey(s) (comma-separated), or Enter for none: ",
        )?;
        let Some(raw) = io.read_line()? else {
            io.write_output("Cancelled; no RotateOwner entry was signed or submitted.\n")?;
            return Ok(InteractiveReviewResult::Cancelled);
        };
        for pk in parse_known_revoke_selection(&raw, &all_devices)? {
            revoked_set.insert(pk);
        }
    }

    // Degraded mode: keeping ANY device without directory names requires typing the exact pen slug (`@swinherd` #272)!
    if plan.degraded_pubkey_only {
        let surviving_count = all_devices
            .iter()
            .filter(|d| !revoked_set.contains(&d.device_pubkey))
            .count();
        if surviving_count > 0 {
            io.write_prompt(&format!(
                "\nWARNING (degraded pubkey-only mode): You chose to keep {surviving_count} unverified device(s) without directory names.\nType '{safe_slug}' to confirm keeping those fingerprint(s) [anything else cancels]: "
            ))?;
            let Some(raw) = io.read_line()? else {
                io.write_output("Cancelled; no RotateOwner entry was signed or submitted.\n")?;
                return Ok(InteractiveReviewResult::Cancelled);
            };
            if raw.trim() != plan.pen_slug {
                io.write_output("Cancelled; no RotateOwner entry was signed or submitted.\n")?;
                return Ok(InteractiveReviewResult::Cancelled);
            }
        }
    }

    // Explicit deliberate confirmation for "Revoke none" when resulting revocation set is empty (`D-134` Part 1 §2).
    if revoked_set.is_empty() && !opts.stolen {
        io.write_prompt(
            "\nNo devices selected for revocation (0 revocations; ownership and GMK will still rotate).\nType 'REVOKE NONE' to confirm revoking 0 devices [anything else cancels]: ",
        )?;
        let Some(raw) = io.read_line()? else {
            io.write_output("Cancelled; no RotateOwner entry was signed or submitted.\n")?;
            return Ok(InteractiveReviewResult::Cancelled);
        };
        if !raw.trim().eq_ignore_ascii_case("revoke none") {
            io.write_output("Cancelled; no RotateOwner entry was signed or submitted.\n")?;
            return Ok(InteractiveReviewResult::Cancelled);
        }
    }

    let plan = plan.with_policy(RecoveryRevocationPolicy::Surgical {
        revoked_devices: revoked_set,
    })?;

    // Step B: Separate Host Grant Re-Issuance confirmation (surviving hosts ONLY; `@swinherd` #245 + #270 §3).
    let mut surviving_hosts = plan.surviving_hosts.clone();
    sort_recovery_devices(
        &mut surviving_hosts,
        owner_handle.as_deref(),
        plan.degraded_pubkey_only,
    );
    let mut confirmed_surviving_hosts = BTreeSet::new();
    if !surviving_hosts.is_empty() {
        io.write_prompt(
            "\nStep B — Surviving host 90-day HTTPS CertGrant re-issuance (surviving hosts only):\n  Confirming a host re-issues a fresh 90-day CertGrant and preserves its directory shares.\n  Declining keeps the host in Layer-0 with NO CertGrant and strips its shares (re-enable later with `hogman pen renew`).\n",
        )?;
        for host in &surviving_hosts {
            let name_part = format_device_name_label(host, plan.degraded_pubkey_only);
            let flagged =
                is_host_flagged_for_grant(host, plan.is_blank_machine, plan.degraded_pubkey_only);
            let shares_note = if !plan.degraded_pubkey_only && !host.had_active_shares.is_empty() {
                let s = host
                    .had_active_shares
                    .iter()
                    .map(|v| sanitize_cli_display(v))
                    .collect::<Vec<_>>()
                    .join(", ");
                format!(" | shares: {s}")
            } else {
                String::new()
            };
            if flagged {
                let flags_str = host
                    .risk_flags
                    .iter()
                    .map(|f| format_risk_flag(*f))
                    .collect::<Vec<_>>()
                    .join(", ");
                io.write_prompt(&format!(
                    "  Host {}{name_part}{shares_note} — flags: {flags_str}\n  Re-issue 90-day CertGrant & preserve shares for FLAGGED host {}{name_part}? [y/N]: ",
                    host.fingerprint, host.fingerprint
                ))?;
                let Some(raw) = io.read_line()? else {
                    io.write_output("Cancelled; no RotateOwner entry was signed or submitted.\n")?;
                    return Ok(InteractiveReviewResult::Cancelled);
                };
                let ans = raw.trim();
                if ans.eq_ignore_ascii_case("y") || ans.eq_ignore_ascii_case("yes") {
                    confirmed_surviving_hosts.insert(host.device_pubkey);
                }
            } else {
                io.write_prompt(&format!(
                    "  Re-issue 90-day CertGrant & preserve shares for known host {}{name_part}{shares_note}? [Y/n]: ",
                    host.fingerprint
                ))?;
                let Some(raw) = io.read_line()? else {
                    io.write_output("Cancelled; no RotateOwner entry was signed or submitted.\n")?;
                    return Ok(InteractiveReviewResult::Cancelled);
                };
                let ans = raw.trim();
                if ans.is_empty() || ans.eq_ignore_ascii_case("y") || ans.eq_ignore_ascii_case("yes")
                {
                    confirmed_surviving_hosts.insert(host.device_pubkey);
                }
            }
        }
    }

    // Step C: Blank-machine self-enrollment config (if not locally enrolled).
    let blank_enroll = if plan.is_blank_machine {
        Some(resolve_blank_enroll_interactive(ctx, opts, &plan, io)?)
    } else {
        None
    };

    Ok(InteractiveReviewResult::Proceed {
        plan: Box::new(plan),
        confirmed_surviving_hosts,
        blank_enroll,
    })
}

fn confirm_final_interactive_write<IO: ApprovePromptIo>(
    plan: &RecoverRotateOwnerPlan,
    confirmed_surviving_hosts: &BTreeSet<Ed25519PublicKey>,
    blank_enroll: Option<&BlankMachineEnrollConfig>,
    io: &mut IO,
) -> anyhow::Result<bool> {
    let slug = sanitize_cli_display(&plan.pen_slug);
    let preview_enroll = blank_enroll.map(|cfg| BlankEnrollPreview {
        handle: cfg
            .handle
            .clone()
            .or_else(|| plan.owner_inheritable_handle.clone()),
        inherited_owner_handle: cfg.handle.is_none()
            || cfg.handle.as_deref() == plan.owner_inheritable_handle.as_deref(),
        device_name: Some(cfg.device_name.clone()),
        client_only: cfg.client_only,
    });
    io.write_prompt(&format!(
        "\n{}\n\n",
        format_recovery_preview_plan_detailed(
            plan,
            confirmed_surviving_hosts,
            &[],
            preview_enroll.as_ref(),
        )
    ))?;
    io.write_prompt(&format!(
        "Type '{slug}' to confirm irreversible forward-only owner recovery for pen '{slug}': "
    ))?;
    let Some(raw) = io.read_line()? else {
        io.write_output("Cancelled; no RotateOwner entry was signed or submitted.\n")?;
        return Ok(false);
    };
    if raw.trim() != plan.pen_slug {
        io.write_output("Cancelled; no RotateOwner entry was signed or submitted.\n")?;
        return Ok(false);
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
            return Ok(false);
        };
        if clear_raw.trim() != "CLEAR-RETIRED" {
            io.write_output("Cancelled; no RotateOwner entry was signed or submitted.\n")?;
            return Ok(false);
        }
    }
    Ok(true)
}

pub(in crate::cli) async fn run_recover(
    ctx: &CliContext,
    opts: RecoverCliOptions,
) -> anyhow::Result<()> {
    let mut io = StdApproveIo;
    let interactive = io.is_foreground_tty() && !ctx.json;
    let _ = validate_pre_plan_gate(ctx, &opts, interactive)?;
    let phrase = read_recovery_phrase_from_stdin().await?;
    run_recover_with_io(ctx, opts, &phrase, &mut io).await
}

pub(crate) async fn run_recover_with_io<IO: ApprovePromptIo>(
    ctx: &CliContext,
    opts: RecoverCliOptions,
    phrase: &RecoveryPhrase,
    io: &mut IO,
) -> anyhow::Result<()> {
    Box::pin(run_recover_with_io_inner(ctx, opts, phrase, io)).await
}

async fn run_recover_with_io_inner<IO: ApprovePromptIo>(
    ctx: &CliContext,
    opts: RecoverCliOptions,
    phrase: &RecoveryPhrase,
    io: &mut IO,
) -> anyhow::Result<()> {
    let interactive = io.is_foreground_tty() && !ctx.json;
    let explicit_mode = validate_pre_plan_gate(ctx, &opts, interactive)?;
    let initial_policy = initial_policy_for_mode(explicit_mode.as_ref());

    let (plan, existing_rec) =
        Box::pin(plan_recovery_for_cli(ctx, &opts, phrase, initial_policy)).await?;

    // Step D: Crash-resume detection on rerun (`@swinherd` #270 §2).
    if let Some(staged) = plan.staged_resume().cloned() {
        return Box::pin(handle_staged_resume(
            ctx,
            &opts,
            phrase,
            plan,
            staged,
            interactive,
            io,
        ))
        .await;
    }

    if !plan.is_blank_machine
        && (opts.handle.is_some() || opts.device_name.is_some() || opts.client_only)
    {
        bail!(
            "--handle, --device-name, and --client-only apply only to blank-machine recovery (pen '{}' is already enrolled locally)",
            sanitize_cli_display(&plan.pen_slug)
        );
    }

    // Dry-run preview path (strictly read-only; zero registry/store/keychain mutations).
    if opts.dry_run {
        let mut confirmed_hosts = BTreeSet::new();
        let mut skipped_flagged = Vec::new();
        if !opts.stolen && !plan.is_blank_machine && !plan.degraded_pubkey_only {
            for h in &plan.surviving_hosts {
                if h.risk_flags.is_empty() {
                    confirmed_hosts.insert(h.device_pubkey);
                } else {
                    skipped_flagged.push(h.clone());
                }
            }
        } else if !opts.stolen {
            skipped_flagged = plan.surviving_hosts.clone();
        }
        let blank_preview = build_blank_enroll_preview(ctx, &opts, &plan);
        if ctx.json {
            let json_out = serde_json::to_string_pretty(&serde_json::json!({
                "dry_run": true,
                "pen_slug": plan.pen_slug,
                "group_id": plan.group_id.to_hex(),
                "is_blank_machine": plan.is_blank_machine,
                "degraded_pubkey_only": plan.degraded_pubkey_only,
                "has_staged_resume": plan.has_staged_resume,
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
                "surviving_hosts": plan.surviving_hosts,
                "confirmed_surviving_hosts": confirmed_hosts.iter().map(Ed25519PublicKey::to_hex).collect::<Vec<_>>(),
                "skipped_flagged_surviving_hosts": skipped_flagged.iter().map(|h| h.device_pubkey.to_hex()).collect::<Vec<_>>(),
                "blank_machine_enroll": blank_preview.as_ref().map(|b| serde_json::json!({
                    "handle": b.handle,
                    "inherited_owner_handle": b.inherited_owner_handle,
                    "device_name": b.device_name,
                    "client_only": b.client_only,
                })),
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
                format_recovery_preview_plan_detailed(
                    &plan,
                    &confirmed_hosts,
                    &skipped_flagged,
                    blank_preview.as_ref(),
                )
            ))?;
        }
        return Ok(());
    }

    let (final_plan, confirmed_surviving_hosts, skipped_flagged_hosts, blank_machine_enroll) =
        if !interactive || opts.yes {
            // Non-interactive (or `--yes`) fail-closed gate for blank machine & degraded mode!
            let unverified_kept_count = plan
                .kept_device_summaries
                .iter()
                .filter(|d| !d.is_local_device)
                .count();
            if (plan.is_blank_machine || plan.degraded_pubkey_only)
                && explicit_mode != Some(ExplicitRecoverMode::Stolen)
                && unverified_kept_count > 0
            {
                if plan.degraded_pubkey_only {
                    bail!(
                        "refusing non-interactive recovery keeping {unverified_kept_count} unverified device(s) in degraded pubkey-only mode (directory metadata unavailable); run in an interactive foreground terminal to review fingerprints, or pass --stolen --yes"
                    );
                }
                bail!(
                    "refusing non-interactive recovery keeping {unverified_kept_count} unverified pre-existing device(s) on a blank machine (no local baseline); run in an interactive foreground terminal to review each device, or pass --stolen --yes"
                );
            }

            // Enrolled machine non-TTY `--revoke` / `--revoke-none`: auto-confirm ONLY unflagged
            // known surviving hosts; NEVER silently issue a 90-day grant to a flagged surviving host.
            let mut confirmed = BTreeSet::new();
            let mut skipped = Vec::new();
            if !opts.stolen && !plan.is_blank_machine && !plan.degraded_pubkey_only {
                for h in &plan.surviving_hosts {
                    if h.risk_flags.is_empty() {
                        confirmed.insert(h.device_pubkey);
                    } else {
                        skipped.push(h.clone());
                    }
                }
            }

            let blank_enroll = if plan.is_blank_machine {
                Some(resolve_blank_enroll_non_interactive(ctx, &opts, &plan)?)
            } else {
                None
            };

            (plan, confirmed, skipped, blank_enroll)
        } else if opts.stolen {
            // Interactive `--stolen` lockdown: single-flag full lockdown + blank enroll (if needed) + confirm.
            let blank_enroll = if plan.is_blank_machine {
                Some(resolve_blank_enroll_interactive(ctx, &opts, &plan, io)?)
            } else {
                None
            };
            let confirmed = BTreeSet::new();
            if !confirm_final_interactive_write(&plan, &confirmed, blank_enroll.as_ref(), io)? {
                return Ok(());
            }
            (plan, confirmed, Vec::new(), blank_enroll)
        } else {
            // Interactive foreground TTY surgical review (Step A + Step B + Step C + final confirm).
            match run_interactive_surgical_review(ctx, &opts, plan, explicit_mode.as_ref(), io)? {
                InteractiveReviewResult::Cancelled => return Ok(()),
                InteractiveReviewResult::Proceed {
                    plan,
                    confirmed_surviving_hosts,
                    blank_enroll,
                } => {
                    if !confirm_final_interactive_write(
                        &plan,
                        &confirmed_surviving_hosts,
                        blank_enroll.as_ref(),
                        io,
                    )? {
                        return Ok(());
                    }
                    (*plan, confirmed_surviving_hosts, Vec::new(), blank_enroll)
                }
            }
        };

    let mut store = ClientStore::open(ctx.state_dir.clone())?;
    let hot = open_hot_keychain(&ctx.state_dir)?;
    let owner = open_owner_vault(&ctx.state_dir)?;
    let was_sealed = existing_rec.as_ref().is_some_and(|rec| {
        rec.owner_vault_sealed
            || owner
                .inspect_owner_state(rec.group_id)
                .is_ok_and(|info| info.custody == OwnerCustodyKind::PasswordSealed)
    });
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
                sanitize_cli_display(&final_plan.pen_slug)
            );
        }
    } else {
        None
    };

    let out = Box::pin(execute_recover_rotate_owner_with_options(
        &mut store,
        &hot,
        &owner,
        phrase,
        final_plan,
        RecoveryExecuteOptions {
            confirmed_surviving_hosts,
            blank_machine_enroll,
            seal_password: new_vault_password,
        },
    ))
    .await?;

    emit_post_recovery_output(ctx, &out, opts.stolen, &skipped_flagged_hosts, io)
}

pub(super) fn read_recovery_phrase_from_file(path: &Path) -> anyhow::Result<RecoveryPhrase> {
    let raw = Zeroizing::new(if path == Path::new("-") {
        read_stdin_bounded(MAX_RECOVERY_PHRASE_FILE_BYTES, "recovery phrase")?
    } else {
        read_regular_file_bounded(path, MAX_RECOVERY_PHRASE_FILE_BYTES, "recovery phrase file")?
    });
    let text = std::str::from_utf8(&raw)
        .map_err(|_| anyhow::anyhow!("recovery phrase is not valid UTF-8"))?;
    let mut owned = Zeroizing::new(text.to_owned());
    parse_recovery_phrase_zeroizing(&mut owned)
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
