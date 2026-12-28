//! Pen lifecycle handlers: `delete`, `cancel-delete`, `leave`, and `register`.

use std::io::IsTerminal;
use std::path::{Path, PathBuf};

use anyhow::bail;
use url::Url;
use zeroize::Zeroize;

use hogman_dag::{
    AuthorityState, CanonicalCbor, RecoveryPhrase, SignedDirectorySnapshot, SignedLogEntry,
    sign_pen_slug_binding,
};

use crate::cli::admission::{
    CanceledSubscription, DEFAULT_SIGNUP_URL, admit_pen_via_signup_with_proxy,
    cancel_subscription_via_signup_with_proxy, validate_signup_url,
};
use crate::cli::args::PenRegisterArgs;
use crate::cli::knock::{ApprovePromptIo, StdApproveIo};
use crate::cli::style;
use crate::cli::terminal::{read_secret_line_no_echo_with_fallback, sanitize_cli_display};
use crate::cli::{CliContext, parse_and_validate_relays};
use crate::config::load_config;
use crate::ops::{
    ActiveSubscriptionBlocked, PenDeleteSummary, apply_pinned_relay_hint, canonical_relay_url_str,
    collect_directory_relay_urls, ensure_not_pen_owner_for_leave, ensure_owner_ek_on_directory,
    execute_leave_pen, execute_pen_cancel_delete, execute_pen_delete, inspect_pen_for_delete,
    load_owner_secret_key, load_verified_pen_gmk, resolve_pen,
    unix_now_secs,
};
use crate::registry_client::{RegistryClient, RegistryClientError};
use crate::state::{
    ClientStore, OwnerKeyVaultStore, PenLifecycleStatus, SessionDeviceKeychains,
    open_device_keychains, validate_control_plane_url,
};

use super::init::{AdmissionInput, load_admission_input};
use super::recovery::read_recovery_phrase_from_file;

/// Mandatory Backblaze B2 Object Lock backup retention disclosure shown on pen deletion (`D-100`).
pub const B2_BACKUP_RETENTION_DISCLOSURE: &str = "Backups: Backblaze B2 Object Lock retains encrypted pen backup data for up to 28 days after deletion.";

pub(super) fn format_lifecycle_status_label(status: &PenLifecycleStatus) -> &'static str {
    match status {
        PenLifecycleStatus::Active => "active",
        PenLifecycleStatus::Quarantined { .. } => "quarantined",
        PenLifecycleStatus::Frozen { .. } => "frozen",
        PenLifecycleStatus::PendingDelete { .. } => "pending delete",
    }
}

/// CLI options for `hogman pen delete`.
#[derive(Debug, Clone)]
pub struct PenDeleteCliOptions {
    pub pen: String,
    pub confirm: Option<String>,
    pub offline: bool,
    pub cancel_subscription: bool,
    pub signup_url: Option<Url>,
}

fn format_paid_subscription_notice(slug: &str) -> String {
    [
        "  Paid subscription notice:".to_owned(),
        "    Continuing cancels your yearly Stripe subscription immediately with no refund for unused time and stops hosted sync/relay right away.".to_owned(),
        format!(
            "    If you cancel deletion within 72 hours (`hogman pen cancel-delete {slug}`), your pen will stay paused until you start a new subscription."
        ),
        "    To stop auto-renewal without deleting your pen (keeping it active through your paid year), cancel via Stripe billing instead of running `hogman pen delete`.".to_owned(),
        String::new(),
    ]
    .join("\n")
}

fn format_delete_err_after_cancel(
    err: anyhow::Error,
    canceled_sub: Option<&CanceledSubscription>,
    slug: &str,
) -> anyhow::Error {
    if let Some(c) = canceled_sub {
        anyhow::anyhow!(
            "Stripe subscription {} was cancelled (plan tier -> {}), but pen deletion failed: {err}\nRe-run `hogman pen delete {slug}` to finish deleting the pen.",
            sanitize_cli_display(&c.subscription_id),
            sanitize_cli_display(&c.tier),
        )
    } else {
        err
    }
}

fn format_pen_delete_summary(
    summary: &PenDeleteSummary,
    cancel_subscription: bool,
    interactive_prompt: bool,
) -> String {
    let slug = sanitize_cli_display(&summary.pen_slug);
    let members_word = if summary.member_count == 1 {
        "member"
    } else {
        "members"
    };
    let devices_word = if summary.device_count == 1 {
        "device"
    } else {
        "devices"
    };
    let shares_word = if summary.share_count == 1 {
        "share"
    } else {
        "shares"
    };
    let mut out = format!(
        "Pen '{slug}'\n  Scope: {} {members_word}, {} {devices_word}, {} {shares_word}\n",
        summary.member_count, summary.device_count, summary.share_count,
    );
    match summary.plan_tier.as_deref() {
        Some(tier @ ("paid" | "work")) => {
            if cancel_subscription {
                out.push_str(&format!("  Plan: {tier}\n"));
                out.push_str(&format_paid_subscription_notice(&slug));
            } else if interactive_prompt {
                out.push_str(&format!(
                    "  Plan: {tier} — active Stripe subscriptions must be cancelled before deleting a paid pen.\n"
                ));
                out.push_str(&format_paid_subscription_notice(&slug));
            } else {
                out.push_str(&format!(
                    "  Plan: {tier} — active Stripe subscriptions block deletion; pass --cancel-subscription to cancel the subscription immediately (no refund) and delete.\n"
                ));
            }
        }
        Some(tier) => {
            out.push_str(&format!("  Plan: {}\n", sanitize_cli_display(tier)));
        }
        None => {}
    }
    if summary.already_pending_delete {
        out.push_str("  Status: already pending deletion\n");
    }
    out.push('\n');
    out.push_str(&format!(
        "  Freeze window:   72-hour freeze before permanent purge (cancel with `hogman pen cancel-delete {slug}`).\n"
    ));
    out.push_str(&format!(
        "  Slug retirement: '{slug}' will be permanently retired and cannot be re-registered.\n"
    ));
    out.push_str(&format!("  {B2_BACKUP_RETENTION_DISCLOSURE}\n"));
    out
}

/// Executes `hogman pen delete <pen>` against an explicit [`ApprovePromptIo`] for deterministic
/// TTY / non-TTY / typed-slug / subscription-cancellation tests (`D-100`, `I-141`).
pub async fn execute_pen_delete_with_io<IO: ApprovePromptIo>(
    state_dir: &Path,
    allow_insecure_http: bool,
    json: bool,
    opts: PenDeleteCliOptions,
    interactive: bool,
    io: &mut IO,
) -> anyhow::Result<()> {
    let ctx = CliContext {
        state_dir: state_dir.to_path_buf(),
        using_default_state_dir: false,
        json,
        verbose: false,
        allow_insecure_http,
        password_file: None,
        config: load_config(state_dir, allow_insecure_http)?,
    };
    run_pen_delete_with_io(&ctx, opts, interactive, io).await
}

pub(super) async fn run_pen_delete_with_io<IO: ApprovePromptIo>(
    ctx: &CliContext,
    opts: PenDeleteCliOptions,
    interactive: bool,
    io: &mut IO,
) -> anyhow::Result<()> {
    if opts.cancel_subscription && opts.offline {
        bail!("--cancel-subscription cannot be combined with --offline");
    }
    let has_explicit_signup_url = opts.signup_url.is_some();
    let effective_signup_url = match opts.signup_url {
        Some(u) => u,
        None => match ctx.config.validated_signup_url(ctx.allow_insecure_http)? {
            Some(u) => u,
            None => Url::parse(DEFAULT_SIGNUP_URL).expect("default signup URL is valid"),
        },
    };
    if opts.cancel_subscription || has_explicit_signup_url {
        validate_signup_url(&effective_signup_url)?;
    }

    let mut store = ClientStore::open(ctx.state_dir.clone())?;
    let keychain = SessionDeviceKeychains::open(&ctx.state_dir)?;
    if let Ok(rec) = resolve_pen(&store, &opts.pen) {
        let gid = rec.group_id;
        let pw_source = crate::cli::owner_unlock::PasswordSource::InteractiveOrFile {
            password_file: ctx.password_file.as_deref(),
            interactive: interactive && !ctx.json,
        };
        crate::cli::owner_unlock::reconcile_and_unlock_pen_record(
            &mut store,
            &keychain,
            gid,
            true,
            &pw_source,
        )?;
    }
    let summary = inspect_pen_for_delete(
        &store,
        &keychain,
        &opts.pen,
        opts.offline,
        ctx.allow_insecure_http,
    )
    .await?;
    let slug = sanitize_cli_display(&summary.pen_slug);

    // Validate explicit --confirm (and require it in non-TTY mode) before printing the summary.
    if let Some(ref confirm_val) = opts.confirm {
        if confirm_val != &summary.pen_slug {
            bail!(
                "confirmation slug mismatch: expected '{}', got '{}'",
                slug,
                sanitize_cli_display(confirm_val)
            );
        }
    } else if !interactive {
        bail!("non-interactive delete requires --confirm <pen-slug>");
    }

    let interactive_prompt = interactive && opts.confirm.is_none();
    if !ctx.json {
        let summary_text =
            format_pen_delete_summary(&summary, opts.cancel_subscription, interactive_prompt);
        if interactive_prompt {
            io.write_prompt(&summary_text)?;
        } else {
            io.write_output(&summary_text)?;
        }
    }

    if interactive_prompt {
        io.write_prompt(&format!(
            "\nType '{slug}' to confirm deletion of pen '{slug}': "
        ))?;
        let Some(raw) = io.read_line()? else {
            io.write_output("Cancelled.\n")?;
            return Ok(());
        };
        let typed = raw.trim_end_matches(['\r', '\n']);
        if typed != summary.pen_slug {
            io.write_output("Cancelled.\n")?;
            return Ok(());
        }
    }

    let mut canceled_sub: Option<CanceledSubscription> = None;
    let out = if opts.cancel_subscription {
        if !matches!(summary.plan_tier.as_deref(), Some("free" | "paused")) {
            let sk_owner = load_owner_secret_key(&keychain, summary.group_id)?;
            let proxy = ctx.config.validated_proxy_url()?;
            canceled_sub = cancel_subscription_via_signup_with_proxy(
                &effective_signup_url,
                &sk_owner,
                &summary.group_id,
                summary.owner_epoch,
                proxy.as_ref(),
            )
            .await?;
        }
        execute_pen_delete(
            &mut store,
            &keychain,
            &opts.pen,
            opts.offline,
            ctx.allow_insecure_http,
        )
        .await
        .map_err(|err| format_delete_err_after_cancel(err, canceled_sub.as_ref(), &slug))?
    } else {
        match execute_pen_delete(
            &mut store,
            &keychain,
            &opts.pen,
            opts.offline,
            ctx.allow_insecure_http,
        )
        .await
        {
            Ok(out) => out,
            Err(err)
                if interactive_prompt
                    && err.downcast_ref::<ActiveSubscriptionBlocked>().is_some() =>
            {
                io.write_prompt(&format!(
                    "\nPen '{slug}' has an active Stripe subscription.\nCancelling now cancels your yearly Stripe subscription immediately with no refund for unused time and stops hosted sync/relay right away.\n\nCancel subscription and delete '{slug}'? [y/N]: "
                ))?;
                let Some(raw) = io.read_line()? else {
                    io.write_output("Cancelled.\n")?;
                    return Ok(());
                };
                if !matches!(raw.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
                    io.write_output("Cancelled.\n")?;
                    return Ok(());
                }
                validate_signup_url(&effective_signup_url)?;
                let sk_owner = load_owner_secret_key(&keychain, summary.group_id)?;
                let proxy = ctx.config.validated_proxy_url()?;
                canceled_sub = cancel_subscription_via_signup_with_proxy(
                    &effective_signup_url,
                    &sk_owner,
                    &summary.group_id,
                    summary.owner_epoch,
                    proxy.as_ref(),
                )
                .await?;
                execute_pen_delete(
                    &mut store,
                    &keychain,
                    &opts.pen,
                    opts.offline,
                    ctx.allow_insecure_http,
                )
                .await
                .map_err(|err| format_delete_err_after_cancel(err, canceled_sub.as_ref(), &slug))?
            }
            Err(err) => return Err(err),
        }
    };

    let out_slug = sanitize_cli_display(&out.pen_slug);
    let cancel_cmd = format!("hogman pen cancel-delete {}", out.pen_slug);

    if ctx.json {
        io.write_output(&format!(
            "{}\n",
            serde_json::to_string_pretty(&serde_json::json!({
                "group_id": out.group_id.to_hex(),
                "pen_slug": out.pen_slug,
                "delete_seq": out.delete_seq,
                "requested_at_unix": out.requested_at_unix,
                "delete_at_unix": out.delete_at_unix,
                "registry_synced": out.registry_synced,
                "subscription_canceled": canceled_sub.is_some(),
                "subscription_id": canceled_sub.as_ref().map(|c| c.subscription_id.as_str()),
                "freeze_window_hours": 72,
                "cancel_command": cancel_cmd,
                "backup_retention_disclosure": B2_BACKUP_RETENTION_DISCLOSURE,
            }))?
        ))?;
    } else {
        let sync_label = if out.registry_synced {
            "synced to registry"
        } else {
            "offline"
        };
        let mut msg = String::new();
        if let Some(ref c) = canceled_sub {
            msg.push_str(&format!(
                "Cancelled Stripe subscription {} (plan tier -> {}).\n",
                sanitize_cli_display(&c.subscription_id),
                sanitize_cli_display(&c.tier)
            ));
        }
        msg.push_str(&format!(
            "Pen '{out_slug}' entered pending delete (delete_seq={}, {sync_label}).\n",
            out.delete_seq
        ));
        match out.delete_at_unix {
            Some(ts) => {
                msg.push_str(&format!(
                    "Scheduled purge: {} (72-hour freeze window).\n",
                    style::format_unix_brief(ts)
                ));
            }
            None => {
                msg.push_str("Freeze window: 72 hours before permanent purge.\n");
            }
        }
        msg.push('\n');
        msg.push_str(&format!(
            "To cancel deletion during the freeze window: hogman pen cancel-delete {out_slug}\n"
        ));
        msg.push_str(&format!(
            "Slug '{out_slug}' will be permanently retired after purge and cannot be re-registered.\n"
        ));
        msg.push_str(&format!("{B2_BACKUP_RETENTION_DISCLOSURE}\n"));
        io.write_output(&msg)?;
    }
    Ok(())
}

/// Executes `hogman pen cancel-delete <pen>` against an explicit [`ApprovePromptIo`] for
/// deterministic owner-key and recovery-phrase tests (`D-100`).
#[allow(clippy::too_many_arguments)]
pub async fn execute_pen_cancel_delete_with_io<IO: ApprovePromptIo>(
    state_dir: &Path,
    allow_insecure_http: bool,
    json: bool,
    pen: String,
    recovery: bool,
    phrase_file: Option<PathBuf>,
    offline: bool,
    interactive: bool,
    io: &mut IO,
) -> anyhow::Result<()> {
    let ctx = CliContext {
        state_dir: state_dir.to_path_buf(),
        using_default_state_dir: false,
        json,
        verbose: false,
        allow_insecure_http,
        password_file: None,
        config: load_config(state_dir, allow_insecure_http)?,
    };
    run_pen_cancel_delete_with_io(
        &ctx,
        pen,
        recovery,
        phrase_file,
        offline,
        interactive,
        false,
        io,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn run_pen_cancel_delete_with_io<IO: ApprovePromptIo>(
    ctx: &CliContext,
    pen: String,
    recovery: bool,
    phrase_file: Option<PathBuf>,
    offline: bool,
    interactive: bool,
    use_no_echo_stdin: bool,
    io: &mut IO,
) -> anyhow::Result<()> {
    if recovery && phrase_file.is_some() {
        bail!("pass either --recovery or --phrase-file, not both");
    }

    let mut store = ClientStore::open(ctx.state_dir.clone())?;
    let keychain = SessionDeviceKeychains::open(&ctx.state_dir)?;
    let rec = resolve_pen(&store, &pen)?.clone();
    let effective_pk_owner = store
        .load_pen_authority_log_readonly(&rec.group_id)
        .ok()
        .flatten()
        .map_or(rec.pk_owner, |st| st.pk_owner());

    // Check `--phrase-file` / `--recovery` BEFORE inspecting or touching `owner_vault` so
    // recovery-based cancel-delete never prompts for or depends on a locked/corrupt vault (`I-137`).
    let recovery_phrase = if let Some(ref path) = phrase_file {
        Some(read_recovery_phrase_from_file(path)?)
    } else if recovery {
        if !interactive {
            bail!("non-interactive recovery cancel-delete requires --phrase-file <path|->");
        }
        let parsed = if use_no_echo_stdin {
            let line = read_secret_line_no_echo_with_fallback(
                "Enter 24-word BIP-39 recovery phrase: ",
                "pass the recovery phrase via --phrase-file instead",
            )
            .await?;
            RecoveryPhrase::parse(line.trim())
        } else {
            io.write_prompt("Enter 24-word BIP-39 recovery phrase: ")?;
            let Some(mut line) = io.read_line()? else {
                bail!("canceled (EOF)");
            };
            let res = RecoveryPhrase::parse(line.trim());
            line.zeroize();
            res
        };
        Some(parsed?)
    } else {
        let has_local_owner_key = keychain
            .owner()
            .inspect_owner_state(rec.group_id)?
            .matches_active_owner(&effective_pk_owner)
            .unwrap_or(false);
        if !has_local_owner_key {
            if !interactive {
                bail!("non-interactive recovery cancel-delete requires --phrase-file <path|->");
            }
            let parsed = if use_no_echo_stdin {
                let line = read_secret_line_no_echo_with_fallback(
                    "Enter 24-word BIP-39 recovery phrase: ",
                    "pass the recovery phrase via --phrase-file instead",
                )
                .await?;
                RecoveryPhrase::parse(line.trim())
            } else {
                io.write_prompt("Enter 24-word BIP-39 recovery phrase: ")?;
                let Some(mut line) = io.read_line()? else {
                    bail!("canceled (EOF)");
                };
                let res = RecoveryPhrase::parse(line.trim());
                line.zeroize();
                res
            };
            Some(parsed?)
        } else {
            // Using local owner key for cancel-delete (NOT --recovery / --phrase-file):
            // unlock password-sealed vault cleanly now.
            let pw_source = crate::cli::owner_unlock::PasswordSource::InteractiveOrFile {
                password_file: ctx.password_file.as_deref(),
                interactive: interactive && !ctx.json,
            };
            crate::cli::owner_unlock::reconcile_and_unlock_pen_record(
                &mut store,
                &keychain,
                rec.group_id,
                true,
                &pw_source,
            )?;
            None
        }
    };

    let out = execute_pen_cancel_delete(
        &mut store,
        &keychain,
        &pen,
        recovery_phrase.as_ref(),
        offline,
        ctx.allow_insecure_http,
    )
    .await?;

    if ctx.json {
        io.write_output(&format!(
            "{}\n",
            serde_json::to_string_pretty(&serde_json::json!({
                "group_id": out.group_id.to_hex(),
                "pen_slug": out.pen_slug,
                "cancel_seq": out.cancel_seq,
                "cancelled_by_recovery": out.cancelled_by_recovery,
                "registry_synced": out.registry_synced,
                "gmk_restored": out.gmk_restored,
            }))?
        ))?;
    } else {
        let slug = sanitize_cli_display(&out.pen_slug);
        let auth_mode = if out.cancelled_by_recovery {
            "recovery phrase"
        } else {
            "owner key"
        };
        let sync_label = if out.registry_synced {
            "synced to registry"
        } else {
            "offline"
        };
        let gmk_label = if out.gmk_restored {
            "GMK restored"
        } else {
            "run `hogman sync` to restore GMK"
        };
        io.write_output(&format!(
            "Cancelled pending deletion for pen '{slug}' (cancel_seq={}, via {auth_mode}, {sync_label}; {gmk_label}).\n",
            out.cancel_seq
        ))?;
    }
    Ok(())
}

pub(in crate::cli) async fn run_leave(
    ctx: &CliContext,
    pen: String,
    yes: bool,
    offline: bool,
) -> anyhow::Result<()> {
    let interactive = std::io::stdin().is_terminal() && !ctx.json;
    let mut std_io = StdApproveIo;
    run_leave_pen_with_io(ctx, pen, yes, offline, interactive, &mut std_io).await
}

/// Executes `hogman leave <pen>` against an explicit [`ApprovePromptIo`] for deterministic
/// owner-guard, TTY / non-TTY confirmation, and offline-wipe tests (`D-100`).
#[allow(clippy::too_many_arguments)]
pub async fn execute_leave_pen_with_io<IO: ApprovePromptIo>(
    state_dir: &Path,
    allow_insecure_http: bool,
    using_default_state_dir: bool,
    json: bool,
    pen: String,
    yes: bool,
    offline: bool,
    interactive: bool,
    io: &mut IO,
) -> anyhow::Result<()> {
    let ctx = CliContext {
        state_dir: state_dir.to_path_buf(),
        using_default_state_dir,
        json,
        verbose: false,
        allow_insecure_http,
        password_file: None,
        config: load_config(state_dir, allow_insecure_http)?,
    };
    run_leave_pen_with_io(&ctx, pen, yes, offline, interactive, io).await
}

async fn run_leave_pen_with_io<IO: ApprovePromptIo>(
    ctx: &CliContext,
    pen: String,
    yes: bool,
    offline: bool,
    interactive: bool,
    io: &mut IO,
) -> anyhow::Result<()> {
    let mut store = ClientStore::open(ctx.state_dir.clone())?;
    let keychain = open_device_keychains(&ctx.state_dir)?;
    let rec = resolve_pen(&store, &pen)?.clone();
    let slug = sanitize_cli_display(&rec.pen_slug);

    // Owner guard runs BEFORE prompting so owners never waste a confirmation step.
    ensure_not_pen_owner_for_leave(&store, &keychain, &rec, None)?;

    if !yes {
        if !interactive {
            bail!("non-interactive leave requires --yes");
        }
        io.write_prompt(&format!(
            "Leave pen '{slug}' and securely wipe local keys, shares, and state on this device? [y/N]: "
        ))?;
        let Some(raw) = io.read_line()? else {
            io.write_output("Cancelled.\n")?;
            return Ok(());
        };
        let answer = raw.trim();
        if !answer.eq_ignore_ascii_case("y") && !answer.eq_ignore_ascii_case("yes") {
            io.write_output("Cancelled.\n")?;
            return Ok(());
        }
    }

    let out = execute_leave_pen(
        &mut store,
        &keychain,
        &pen,
        offline,
        ctx.using_default_state_dir,
        ctx.allow_insecure_http,
    )
    .await?;

    if ctx.json {
        io.write_output(&format!(
            "{}\n",
            serde_json::to_string_pretty(&serde_json::json!({
                "group_id": out.group_id.to_hex(),
                "pen_slug": out.pen_slug,
                "revoked_on_registry": out.revoked_on_registry,
                "already_revoked_or_pending_delete": out.already_revoked_or_pending_delete,
                "self_revoke_seq": out.self_revoke_seq,
                "offline_kick_hint": out.offline_kick_hint,
                "wipe": {
                    "hostd_wiped": out.wipe.hostd_wiped,
                    "hostd_service_uninstalled": out.wipe.hostd_service_uninstalled,
                    "daemon_service_uninstalled": out.wipe.daemon_service_uninstalled,
                    "master_seed_wiped": out.wipe.master_seed_wiped,
                    "remaining_pens": out.wipe.remaining_pens,
                },
            }))?
        ))?;
    } else {
        let out_slug = sanitize_cli_display(&out.pen_slug);
        let mut msg = if out.revoked_on_registry {
            match out.self_revoke_seq {
                Some(seq) => {
                    format!("Left pen '{out_slug}' (self-revoked on registry at seq={seq}).\n")
                }
                None => format!("Left pen '{out_slug}' (self-revoked on registry).\n"),
            }
        } else if out.already_revoked_or_pending_delete {
            format!(
                "Left pen '{out_slug}' (device was already revoked or pen is pending deletion).\n"
            )
        } else {
            format!("Left pen '{out_slug}' (registry unreachable or offline; local state wiped).\n")
        };
        if let Some(hint) = out.offline_kick_hint.as_deref() {
            msg.push_str(&format!("Warning: {}\n", sanitize_cli_display(hint)));
        }
        msg.push_str(&format!(
            "Wiped local keys, shares, authority log, and state for '{out_slug}' (remaining pens: {}).\n",
            out.wipe.remaining_pens
        ));
        if out.wipe.hostd_wiped {
            msg.push_str("  - Cleared matching hostd config, key, and ACME state.\n");
        }
        if out.wipe.hostd_service_uninstalled {
            msg.push_str("  - Uninstalled hogman-hostd background service.\n");
        }
        if out.wipe.daemon_service_uninstalled {
            msg.push_str("  - Uninstalled hogman-daemon background service.\n");
        }
        if out.wipe.master_seed_wiped {
            msg.push_str("  - Wiped transport master seed (no pens remaining).\n");
        }
        io.write_output(&msg)?;
    }
    Ok(())
}

pub(super) async fn run_pen_register(
    ctx: &CliContext,
    args: PenRegisterArgs,
) -> anyhow::Result<()> {
    let PenRegisterArgs {
        pen,
        registry,
        admission_voucher_file,
        claim_code_file,
        claim_code_stdin,
        email,
        signup_url,
    } = args;
    let mut store = ClientStore::open(ctx.state_dir.clone())?;
    let keychain = SessionDeviceKeychains::open(&ctx.state_dir)?;
    let rec = resolve_pen(&store, &pen)?.clone();
    if !matches!(rec.status, PenLifecycleStatus::Active) {
        bail!(
            "cannot register pen '{}' while in {} state",
            sanitize_cli_display(&rec.pen_slug),
            format_lifecycle_status_label(&rec.status)
        );
    }

    let target_registry = registry.unwrap_or_else(|| rec.registry_url.clone());
    validate_control_plane_url("registry", &target_registry, ctx.allow_insecure_http)?;

    let pw_source = crate::cli::owner_unlock::PasswordSource::from_cli(
        ctx.password_file.as_deref(),
        ctx.json,
    );
    crate::cli::owner_unlock::reconcile_and_unlock_pen_record(
        &mut store,
        &keychain,
        rec.group_id,
        true,
        &pw_source,
    )?;
    let sk_owner = load_owner_secret_key(&keychain, rec.group_id)?;
    let pending_genesis = store.load_pending_op(&rec.group_id, 1)?;
    let has_pending_genesis = pending_genesis.is_some();
    let genesis_entry = if let Some(pending) = pending_genesis {
        SignedLogEntry::from_canonical_cbor(&pending.canonical_cbor)?
    } else if let Some(local_state) = store.load_pen_authority_log(&rec.group_id)? {
        local_state.entry(1).cloned().ok_or_else(|| {
            anyhow::anyhow!(
                "local Genesis entry (seq=1) not found in authority log for pen '{}'",
                rec.pen_slug
            )
        })?
    } else {
        bail!(
            "local Genesis entry (seq=1) not found for pen '{}' (initialize locally with `hogman init --offline` first)",
            rec.pen_slug
        );
    };

    let genesis_state = AuthorityState::from_genesis(genesis_entry.clone())?;
    if genesis_state.group_id() != rec.group_id || genesis_state.genesis_hash() != rec.genesis_hash
    {
        bail!(
            "local Genesis entry does not match pinned (group_id, genesis_hash) for pen '{}'",
            rec.pen_slug
        );
    }
    if sk_owner.public_key() != genesis_state.pk_owner()
        || sk_owner.public_key() != rec.genesis_pk_owner
    {
        bail!(
            "local owner signing key does not match Genesis pk_owner for pen '{}'",
            rec.pen_slug
        );
    }
    let gmk = load_verified_pen_gmk(&keychain, &genesis_state)?;

    let signup_url = match signup_url {
        Some(u) => u,
        None => match ctx.config.validated_signup_url(ctx.allow_insecure_http)? {
            Some(u) => u,
            None => Url::parse(DEFAULT_SIGNUP_URL).expect("default signup URL is valid"),
        },
    };
    let proxy = ctx.config.validated_proxy_url()?;

    // Validate admission inputs BEFORE redeeming any single-use claim code or hitting registry.
    let admission_input = load_admission_input(
        None,
        admission_voucher_file,
        claim_code_file,
        claim_code_stdin,
        false,
        email,
        signup_url,
        false,
    )
    .await?;

    if !ctx.allow_insecure_http
        && matches!(admission_input, AdmissionInput::None)
        && rec.admission_voucher.is_none()
    {
        bail!(
            "online `hogman pen register` requires signup admission: pass --claim-code-stdin (or --claim-code-file <path>), or pass --admission-voucher-file <path> (or HOGMAN_ADMISSION_VOUCHER_FILE)"
        );
    }

    let client = RegistryClient::new_with_proxy(
        target_registry.clone(),
        ctx.allow_insecure_http,
        proxy.as_ref(),
    )?;

    let (effective_pen_slug, admission_voucher) = match admission_input {
        AdmissionInput::None => match rec.admission_voucher.clone() {
            Some(v) => {
                v.validate()?;
                if v.group_id != rec.group_id.to_hex() || v.pen_slug != rec.pen_slug {
                    bail!(
                        "persisted admission voucher does not match pen '{}' ({})",
                        rec.pen_slug,
                        rec.group_id.to_hex()
                    );
                }
                (rec.pen_slug.clone(), Some(v))
            }
            None => (rec.pen_slug.clone(), None),
        },
        AdmissionInput::Voucher(voucher) => {
            if voucher.group_id != rec.group_id.to_hex() {
                bail!(
                    "admission voucher group_id '{}' does not match pen '{}' group_id '{}'",
                    sanitize_cli_display(&voucher.group_id),
                    sanitize_cli_display(&rec.pen_slug),
                    sanitize_cli_display(&rec.group_id.to_hex())
                );
            }
            if voucher.pen_slug != rec.pen_slug {
                bail!(
                    "admission voucher pen_slug '{}' does not match local pen_slug '{}'",
                    sanitize_cli_display(&voucher.pen_slug),
                    sanitize_cli_display(&rec.pen_slug)
                );
            }
            (rec.pen_slug.clone(), Some(voucher))
        }
        AdmissionInput::ClaimCode {
            code,
            email: norm_email,
            signup_url: s_url,
        } => {
            // Preflight `target_registry` BEFORE spending a single-use claim code (`V2`):
            // - Already registered (200) -> refuse without calling signup.
            // - Transport / 5xx / 403 -> fail closed without calling signup.
            // - 404 Not Found -> safe to check saved voucher and redeem claim code.
            match client.probe_pen_exists(&sk_owner, &rec.group_id).await {
                Ok(Some(_meta)) => {
                    bail!(
                        "pen '{}' is already registered on {} — refusing to spend a new claim code",
                        rec.pen_slug,
                        target_registry
                    );
                }
                Ok(None) => {}
                Err(err) => {
                    bail!(
                        "failed checking whether pen '{}' already exists on {} before spending claim code: {err}",
                        rec.pen_slug,
                        target_registry
                    );
                }
            }
            if let Some(ref saved) = rec.admission_voucher
                && saved.validate().is_ok()
                && saved.group_id == rec.group_id.to_hex()
                && unix_now_secs() <= saved.expires_at
            {
                bail!(
                    "pen '{}' already has an unexpired saved admission voucher; retry `hogman pen register {}` without a claim code to reuse it",
                    rec.pen_slug,
                    rec.pen_slug
                );
            }
            let admitted = admit_pen_via_signup_with_proxy(
                &s_url,
                &code,
                &rec.group_id,
                &rec.pen_slug,
                norm_email.as_deref(),
                proxy.as_ref(),
            )
            .await?;
            (admitted.pen, Some(admitted.voucher))
        }
    };

    let pen_slug_binding = sign_pen_slug_binding(
        &sk_owner,
        rec.group_id,
        genesis_state.owner_epoch(),
        &effective_pen_slug,
    )?;
    genesis_state.verify_pen_slug_binding(&pen_slug_binding)?;

    let mut dir_snap = rec.directory.clone().unwrap_or_default();
    if dir_snap.pen_name.is_empty() || dir_snap.pen_name == rec.pen_slug {
        dir_snap.pen_name = effective_pen_slug.clone();
    }
    dir_snap.pen_slug = effective_pen_slug.clone();
    dir_snap.pen_slug_binding = Some(pen_slug_binding.clone());
    if dir_snap.allowed_relay_urls.is_empty() && !rec.owner_signed_relay_urls.is_empty() {
        dir_snap.allowed_relay_urls = collect_directory_relay_urls(&rec.owner_signed_relay_urls)?;
    }
    ensure_owner_ek_on_directory(
        &keychain,
        &genesis_state,
        &mut dir_snap,
        rec.directory.as_ref(),
    )?;

    // Persist adopted slug, pen_slug_binding, admission_voucher, registry_url, and updated
    // directory into ClientStore (`0600`) BEFORE `POST /v2/pens` or `PUT /directory` so a
    // registry failure can be retried cleanly without spending another claim code (`V2`).
    let has_admission_voucher = admission_voucher.is_some();
    if has_admission_voucher {
        let slug_pre = effective_pen_slug.clone();
        let reg_pre = target_registry.clone();
        let binding_pre = pen_slug_binding.clone();
        let voucher_pre = admission_voucher.clone();
        let dir_pre = dir_snap.clone();
        store.mutate_pen_atomic(&rec.group_id, |updated_rec| {
            updated_rec.pen_slug = slug_pre;
            updated_rec.registry_url = reg_pre;
            updated_rec.pen_slug_binding = Some(binding_pre);
            updated_rec.admission_voucher = voucher_pre;
            updated_rec.directory = Some(dir_pre);
            Ok(())
        })?;
    }

    let (plan_tier, pinned_relay_url, allowed_relay_urls) = if !has_pending_genesis {
        match client.probe_pen_exists(&sk_owner, &rec.group_id).await {
            Ok(Some(meta)) => (
                meta.plan_tier,
                meta.pinned_relay_url,
                meta.allowed_relay_urls,
            ),
            Ok(None) => match client
                .create_pen(&sk_owner, &genesis_entry, &[], admission_voucher.as_ref())
                .await
            {
                Ok(resp) => {
                    let _ = store.clear_pending_op(&rec.group_id, 1);
                    (
                        resp.plan_tier,
                        resp.pinned_relay_url,
                        resp.allowed_relay_urls,
                    )
                }
                Err(err) => {
                    if has_admission_voucher {
                        bail!(
                            "could not register pen '{effective_pen_slug}' with the registry: {err}\nPen '{effective_pen_slug}' and its admission voucher were saved locally — retry with `hogman pen register {effective_pen_slug}` before the voucher expires without spending another claim code."
                        );
                    }
                    return Err(err.into());
                }
            },
            Err(err) => {
                if has_admission_voucher {
                    bail!(
                        "failed checking pen '{effective_pen_slug}' status on {target_registry}: {err}; pen '{effective_pen_slug}' and its admission voucher were saved locally — retry with `hogman pen register {effective_pen_slug}` without spending another claim code"
                    );
                }
                return Err(err.into());
            }
        }
    } else {
        match client
            .create_pen(&sk_owner, &genesis_entry, &[], admission_voucher.as_ref())
            .await
        {
            Ok(resp) => {
                let _ = store.clear_pending_op(&rec.group_id, 1);
                (
                    resp.plan_tier,
                    resp.pinned_relay_url,
                    resp.allowed_relay_urls,
                )
            }
            Err(RegistryClientError::HttpStatus {
                status: 409,
                code,
                message,
            }) => match client.probe_pen_exists(&sk_owner, &rec.group_id).await {
                Ok(Some(meta))
                    if meta.head_seq >= 1
                        && (meta.head_seq > 1 || meta.head_hash == rec.genesis_hash) =>
                {
                    let _ = store.clear_pending_op(&rec.group_id, 1);
                    (
                        meta.plan_tier,
                        meta.pinned_relay_url,
                        meta.allowed_relay_urls,
                    )
                }
                _ => {
                    return Err(RegistryClientError::HttpStatus {
                        status: 409,
                        code,
                        message,
                    }
                    .into());
                }
            },
            Err(err) => {
                if has_admission_voucher {
                    bail!(
                        "POST /v2/pens to {target_registry} failed: {err}; pen '{effective_pen_slug}' and its admission voucher were saved locally — retry with `hogman pen register {effective_pen_slug}` before the voucher expires without spending another claim code"
                    );
                }
                return Err(err.into());
            }
        }
    };

    let next_dir_seq = rec.directory_seq.saturating_add(1).max(1);
    let signed_dir = SignedDirectorySnapshot::sign(
        &sk_owner,
        rec.group_id,
        genesis_state.owner_epoch(),
        genesis_state.gmk_epoch(),
        next_dir_seq,
        &gmk,
        &dir_snap,
    )?;
    let dir_cbor = signed_dir.to_canonical_cbor()?;
    if let Err(err) = client
        .put_directory(&rec.group_id, &sk_owner, &dir_cbor)
        .await
    {
        if has_admission_voucher {
            bail!(
                "could not publish directory for pen '{effective_pen_slug}' to the registry: {err}\nPen '{effective_pen_slug}' and its admission voucher were saved locally — retry with `hogman pen register {effective_pen_slug}` without spending another claim code."
            );
        }
        return Err(err.into());
    }

    let effective_relays = if !rec.owner_signed_relay_urls.is_empty() {
        let mut pinned = rec.owner_signed_relay_urls.clone();
        apply_pinned_relay_hint(&mut pinned, &pinned_relay_url);
        pinned
    } else {
        let mut reg_relays =
            parse_and_validate_relays(&allowed_relay_urls, ctx.allow_insecure_http)?;
        if reg_relays.is_empty() {
            rec.allowed_relay_urls.clone()
        } else {
            apply_pinned_relay_hint(&mut reg_relays, &pinned_relay_url);
            reg_relays
        }
    };

    let voucher_tier = admission_voucher.as_ref().map(|v| v.tier.clone());
    let slug_for_store = effective_pen_slug.clone();
    let reg_for_store = target_registry.clone();
    let relays_for_store = effective_relays.clone();
    let binding_for_store = pen_slug_binding;
    let voucher_for_store = admission_voucher;
    let dir_for_store = dir_snap;

    store.mutate_pen_atomic(&rec.group_id, |updated_rec| {
        updated_rec.pen_slug = slug_for_store;
        updated_rec.registry_url = reg_for_store;
        updated_rec.allowed_relay_urls = relays_for_store;
        updated_rec.pen_slug_binding = Some(binding_for_store);
        updated_rec.admission_voucher = voucher_for_store;
        updated_rec.directory = Some(dir_for_store);
        updated_rec.directory_seq = next_dir_seq;
        Ok(())
    })?;

    let relay_strings: Vec<String> = effective_relays
        .iter()
        .map(canonical_relay_url_str)
        .collect();
    if ctx.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "group_id": rec.group_id.to_hex(),
                "genesis_hash": rec.genesis_hash.to_hex(),
                "pen": effective_pen_slug,
                "pen_slug": effective_pen_slug,
                "plan_tier": plan_tier,
                "voucher_tier": voucher_tier,
                "registry_url": target_registry.to_string(),
                "allowed_relay_urls": relay_strings,
                "dir_seq": next_dir_seq,
                "registry_synced": true,
                "has_admission_voucher": has_admission_voucher,
            }))?
        );
    } else if ctx.verbose {
        println!(
            "Registered pen '{effective_pen_slug}' (GroupID: {}) on {} (plan_tier={}, dir_seq={next_dir_seq}).",
            rec.group_id.to_hex(),
            target_registry,
            plan_tier
        );
    } else {
        println!(
            "Registered pen '{}' on {} (plan: {plan_tier}).",
            sanitize_cli_display(&effective_pen_slug),
            target_registry,
        );
    }
    Ok(())
}
