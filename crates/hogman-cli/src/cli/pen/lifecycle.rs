//! Pen lifecycle handlers: `delete`, `cancel-delete`, `leave`, and `register`.

use std::io::IsTerminal;
use std::path::{Path, PathBuf};

use anyhow::bail;
use url::Url;
use zeroize::Zeroize;

use hogman_dag::RecoveryPhrase;

use crate::cli::admission::{
    CanceledSubscription, cancel_subscription_via_signup_with_proxy, validate_signup_url,
};
use crate::cli::args::PenRegisterArgs;
use crate::cli::knock::{ApprovePromptIo, StdApproveIo};
use crate::cli::style;
use crate::cli::terminal::sanitize_cli_display;
use crate::cli::CliContext;
use crate::config::load_config;
use crate::ops::{
    ActiveSubscriptionBlocked, PenDeleteSummary, ensure_not_pen_owner_for_leave,
    execute_leave_pen, execute_pen_cancel_delete, execute_pen_delete, inspect_pen_for_delete,
    load_owner_secret_key, register_local_pen, resolve_pen,
};
use std::sync::Arc;

use crate::state::{
    ClientStore, OwnerKeyVaultStore, OwnerUnlockCache, PenLifecycleStatus, open_hot_keychain,
    open_owner_vault, open_owner_vault_with_cache,
};

use super::init::{load_admission_input, resolve_signup_url_from_config};
use super::recovery::{
    read_recovery_phrase_from_file, read_recovery_phrase_interactive_masked,
};

/// Mandatory Backblaze B2 Object Lock backup retention disclosure shown on pen deletion (`D-100`).
pub const B2_BACKUP_RETENTION_DISCLOSURE: &str = "Backups: Backblaze B2 Object Lock retains encrypted pen backup data for up to 28 days after deletion.";

pub(super) fn format_lifecycle_status_label(status: &PenLifecycleStatus) -> &'static str {
    crate::ops::lifecycle_status_label(status)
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
    fn plural<'a>(n: usize, s: &'a str, p: &'a str) -> &'a str {
        if n == 1 { s } else { p }
    }
    let mut out = format!(
        "Pen '{slug}'\n  Scope: {} {}, {} {}, {} {}\n",
        summary.member_count,
        plural(summary.member_count, "member", "members"),
        summary.device_count,
        plural(summary.device_count, "device", "devices"),
        summary.share_count,
        plural(summary.share_count, "share", "shares"),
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
    let effective_signup_url = resolve_signup_url_from_config(
        opts.signup_url.clone(),
        &ctx.config,
        ctx.allow_insecure_http,
    )?;
    if opts.cancel_subscription || has_explicit_signup_url {
        validate_signup_url(&effective_signup_url)?;
    }

    let mut store = ClientStore::open(ctx.state_dir.clone())?;
    let hot = open_hot_keychain(&ctx.state_dir)?;
    let owner = open_owner_vault_with_cache(&ctx.state_dir, Arc::new(OwnerUnlockCache::new()))?;
    if let Ok(rec) = resolve_pen(&store, &opts.pen) {
        let gid = rec.group_id;
        let pw_source = crate::cli::owner_unlock::PasswordSource::InteractiveOrFile {
            password_file: ctx.password_file.as_deref(),
            interactive: interactive && !ctx.json,
        };
        crate::cli::owner_unlock::reconcile_and_unlock_pen_record(
            &mut store,
            &owner,
            gid,
            true,
            &pw_source,
        )?;
    }
    let summary = inspect_pen_for_delete(
        &store,
        &owner,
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

    #[allow(clippy::too_many_arguments)]
    async fn cancel_and_delete(
        ctx: &CliContext,
        store: &mut ClientStore,
        hot: &crate::state::HotKeychain,
        owner: &crate::state::OwnerKeyVault,
        summary: &PenDeleteSummary,
        opts: &PenDeleteCliOptions,
        effective_signup_url: &Url,
        slug: &str,
        canceled_sub: &mut Option<CanceledSubscription>,
        skip_cancel: bool,
    ) -> anyhow::Result<crate::ops::PenDeleteOutcome> {
        if !skip_cancel {
            validate_signup_url(effective_signup_url)?;
            let sk_owner = load_owner_secret_key(owner, summary.group_id)?;
            let proxy = ctx.config.validated_proxy_url()?;
            *canceled_sub = cancel_subscription_via_signup_with_proxy(
                effective_signup_url,
                &sk_owner,
                &summary.group_id,
                summary.owner_epoch,
                proxy.as_ref(),
            )
            .await?;
        }
        execute_pen_delete(store, hot, owner, &opts.pen, opts.offline, ctx.allow_insecure_http)
            .await
            .map_err(|err| format_delete_err_after_cancel(err, canceled_sub.as_ref(), slug))
    }

    let mut canceled_sub: Option<CanceledSubscription> = None;
    let out = if opts.cancel_subscription {
        let skip = matches!(summary.plan_tier.as_deref(), Some("free" | "paused"));
        cancel_and_delete(
            ctx,
            &mut store,
            &hot,
            &owner,
            &summary,
            &opts,
            &effective_signup_url,
            &slug,
            &mut canceled_sub,
            skip,
        )
        .await?
    } else {
        match execute_pen_delete(
            &mut store,
            &hot,
            &owner,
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
                cancel_and_delete(
                    ctx,
                    &mut store,
                    &hot,
                    &owner,
                    &summary,
                    &opts,
                    &effective_signup_url,
                    &slug,
                    &mut canceled_sub,
                    false,
                )
                .await?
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
    let hot = open_hot_keychain(&ctx.state_dir)?;
    let owner = open_owner_vault_with_cache(&ctx.state_dir, Arc::new(OwnerUnlockCache::new()))?;
    let rec = resolve_pen(&store, &pen)?.clone();
    let effective_pk_owner = store
        .load_pen_authority_log_readonly(&rec.group_id)
        .ok()
        .flatten()
        .map_or(rec.pk_owner, |st| st.pk_owner());

    let read_interactive_phrase = async |io: &mut IO| -> anyhow::Result<RecoveryPhrase> {
        if !interactive {
            bail!("non-interactive recovery cancel-delete requires --phrase-file <path|->");
        }
        if use_no_echo_stdin {
            read_recovery_phrase_interactive_masked(
                "pass the recovery phrase via --phrase-file instead",
            )
            .await
        } else {
            io.write_prompt("Enter 24-word recovery phrase: ")?;
            let Some(mut line) = io.read_line()? else {
                bail!("canceled (EOF)");
            };
            let res = RecoveryPhrase::parse(line.trim());
            line.zeroize();
            res.map_err(Into::into)
        }
    };

    // Check `--phrase-file` / `--recovery` BEFORE inspecting or touching `owner_vault` so
    // recovery-based cancel-delete never prompts for or depends on a locked/corrupt vault (`I-137`).
    let recovery_phrase = if let Some(ref path) = phrase_file {
        Some(read_recovery_phrase_from_file(path)?)
    } else if recovery {
        Some(read_interactive_phrase(io).await?)
    } else {
        let has_local_owner_key = owner
            .inspect_owner_state(rec.group_id)?
            .matches_active_owner(&effective_pk_owner)
            .unwrap_or(false);
        if !has_local_owner_key {
            Some(read_interactive_phrase(io).await?)
        } else {
            let pw_source = crate::cli::owner_unlock::PasswordSource::InteractiveOrFile {
                password_file: ctx.password_file.as_deref(),
                interactive: interactive && !ctx.json,
            };
            crate::cli::owner_unlock::reconcile_and_unlock_pen_record(
                &mut store,
                &owner,
                rec.group_id,
                true,
                &pw_source,
            )?;
            None
        }
    };

    let out = execute_pen_cancel_delete(
        &mut store,
        &hot,
        &owner,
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
            "run `hogman status --sync` to restore GMK"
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
    let hot = open_hot_keychain(&ctx.state_dir)?;
    let owner = open_owner_vault(&ctx.state_dir)?;
    let rec = resolve_pen(&store, &pen)?.clone();
    let slug = sanitize_cli_display(&rec.pen_slug);

    // Owner guard runs BEFORE prompting so owners never waste a confirmation step.
    ensure_not_pen_owner_for_leave(&store, &owner, &rec, None)?;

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
        &hot,
        &owner,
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
    let hot = open_hot_keychain(&ctx.state_dir)?;
    let owner = open_owner_vault_with_cache(&ctx.state_dir, Arc::new(OwnerUnlockCache::new()))?;
    let rec = resolve_pen(&store, &pen)?.clone();
    if !matches!(rec.status, PenLifecycleStatus::Active) {
        bail!(
            "cannot register pen '{}' while in {} state",
            sanitize_cli_display(&rec.pen_slug),
            format_lifecycle_status_label(&rec.status)
        );
    }
    let target_registry = registry.clone().unwrap_or_else(|| rec.registry_url.clone());
    crate::state::validate_control_plane_url("registry", &target_registry, ctx.allow_insecure_http)?;
    let pw_source = crate::cli::owner_unlock::PasswordSource::from_cli(
        ctx.password_file.as_deref(),
        ctx.json,
    );
    crate::cli::owner_unlock::reconcile_and_unlock_pen_record(
        &mut store,
        &owner,
        rec.group_id,
        true,
        &pw_source,
    )?;

    let signup_url =
        resolve_signup_url_from_config(signup_url, &ctx.config, ctx.allow_insecure_http)?;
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

    let out = register_local_pen(
        &mut store,
        &hot,
        &owner,
        &pen,
        registry,
        admission_input,
        proxy.as_ref(),
        ctx.allow_insecure_http,
    )
    .await?;

    if ctx.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "group_id": out.group_id.to_hex(),
                "genesis_hash": out.genesis_hash.to_hex(),
                "pen": out.pen_slug,
                "pen_slug": out.pen_slug,
                "plan_tier": out.plan_tier,
                "voucher_tier": out.voucher_tier,
                "registry_url": out.registry_url.to_string(),
                "allowed_relay_urls": out.allowed_relay_urls,
                "dir_seq": out.dir_seq,
                "registry_synced": true,
                "has_admission_voucher": out.has_admission_voucher,
            }))?
        );
    } else if ctx.verbose {
        println!(
            "Registered pen '{}' (GroupID: {}) on {} (plan_tier={}, dir_seq={}).",
            out.pen_slug,
            out.group_id.to_hex(),
            out.registry_url,
            out.plan_tier,
            out.dir_seq,
        );
    } else {
        println!(
            "Registered pen '{}' on {} (plan: {}).",
            sanitize_cli_display(&out.pen_slug),
            out.registry_url,
            out.plan_tier,
        );
    }
    Ok(())
}
