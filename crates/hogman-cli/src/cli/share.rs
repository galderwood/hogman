//! 1-command host share publishing (`hogman share <name> <target>`), `hogman unshare`,
//! share listing with validated `cert_status.json` (`#4393`, `#4434`, `#4441`, `#4442`,
//! `#4447`, `#4450`), share URL / static PAC, and Owner directory catalog commands.

use std::io::Write as _;
use std::path::Path;
use std::time::Duration;

use anyhow::bail;

use hogman_dag::HostShareKind;
use hogman_dag::names::ShareLabel;

use crate::ops::{
    PenTarget, PublishHostShareRequest, PublishShareTarget, ShareCertStatus, assign_share,
    compute_retry_wait_minutes, default_cert_status_path, default_shares_file_path,
    list_effective_shares, list_shares, load_cert_status_file_optional, parse_pen_target,
    poll_share_cert_status, publish_host_share, remove_host_share, resolve_pen, unix_now_secs,
};
use std::sync::Arc;

use crate::state::{
    ClientStore, OwnerUnlockCache, canonical_share_scope_key, open_hot_keychain,
    open_owner_vault_with_cache,
};

use super::args::ShareArgs;
use super::terminal::sanitize_cli_display;
use super::{CliContext, ShareCommand, note_implicit_pen};

/// Default maximum time `hogman share` waits for `hogman-hostd` to report `Ready` /
/// `RateLimited` / `Error` in `cert_status.json` (`#4441`, `#4447`).
pub const DEFAULT_CERT_WAIT_TIMEOUT: Duration = Duration::from_secs(12);

/// Polling interval while waiting for `cert_status.json` transitions.
const CERT_WAIT_POLL_INTERVAL: Duration = Duration::from_millis(150);

fn effective_cert_wait_timeout() -> Duration {
    if let Ok(raw) = std::env::var("HOGMAN_CERT_WAIT_TIMEOUT_MS")
        && let Ok(ms) = raw.trim().parse::<u64>()
    {
        return Duration::from_millis(ms.min(60_000));
    }
    DEFAULT_CERT_WAIT_TIMEOUT
}

/// Resolves `--pen <pen>` via shared default-pen resolution (`#4649`).
fn resolve_host_pen_target(
    ctx: &CliContext,
    store: &ClientStore,
    pen_arg: Option<&str>,
) -> anyhow::Result<PenTarget> {
    let resolved = ctx.resolve_effective_pen_or_pick(store, pen_arg, true)?;
    note_implicit_pen(ctx, &resolved);
    parse_pen_target(&resolved.pen)
}

/// Resolves `--pen` for read-only `hogman share list`, using shared default-pen resolution (`#4649`).
fn resolve_list_pen_target(
    ctx: &CliContext,
    store: &ClientStore,
    pen_arg: Option<&str>,
) -> anyhow::Result<String> {
    let resolved = ctx.resolve_effective_pen_or_pick(store, pen_arg, true)?;
    Ok(resolved.pen)
}

#[cfg(test)]
pub(crate) use crate::ops::{
    format_ct_log_visibility_notice, infer_publish_target_with_base_dir,
};
pub(crate) use crate::ops::{
    emit_ct_log_notice_once, infer_publish_target, should_emit_ct_log_notice_before_write,
};

/// Validates a CLI share `<name>` argument against `hogman-dag`'s canonical share slug rules
/// and returns plain-English guidance (including argument-order hints when the user passes a
/// path or `<pen>/<name>` as the first argument, `#6030`).
pub(super) fn validate_cli_share_name(name: &str) -> anyhow::Result<()> {
    if hogman_dag::names::validate_share_slug(name).is_ok() {
        return Ok(());
    }
    let safe = sanitize_cli_display(name);
    if hogman_dag::names::is_reserved_share_slug(name) {
        bail!(
            "invalid share name '{safe}': '{safe}' is reserved (reserved names: home, admin, console, _psl, _dmarc, and names starting with 'ns'). Pick another 3-20 character name such as 'docs' or 'photos'."
        );
    }
    if name.contains('/') {
        bail!(
            "invalid share name '{safe}': <name> is the short URL label (https://<name>--<pen>.p.hogpen.network), 3-20 lowercase letters, digits, or single hyphens (no '/').\nhint: use --pen <pen> instead of <pen>/<name>\nTo share a local folder, put the path second: hogman share <name> /path/to/folder"
        );
    }
    if name.contains('\\') || name.starts_with('.') || name.starts_with('~') {
        bail!(
            "invalid share name '{safe}': <name> is the short URL label (https://<name>--<pen>.p.hogpen.network), 3-20 lowercase letters, digits, or single hyphens (no '/').\nTo share a local folder, put the path second: hogman share <name> /path/to/folder\nTo target a specific pen, use: --pen <pen>"
        );
    }
    bail!(
        "invalid share name '{safe}': <name> is the short URL label (https://<name>--<pen>.p.hogpen.network), 3-20 lowercase letters, digits, or single hyphens, starting and ending with a letter or digit (no '--')."
    );
}

/// Returns a clear 1-line stderr warning when an imperative `hogman share` command replaces an
/// existing local share in `shares.json` and loosens its host-local `direct_only = true` setting
/// (`#6289`).
pub(crate) fn collect_share_overwrite_loosening_warnings(
    existing: Option<&hogman_hostd::config::LocalShareSpec>,
    slug: &str,
    _new_target: &PublishShareTarget,
    new_direct_only: bool,
) -> Vec<String> {
    let Some(existing) = existing else {
        return Vec::new();
    };
    let safe_slug = sanitize_cli_display(slug);
    let mut warnings = Vec::new();
    if existing.direct_only && !new_direct_only {
        warnings.push(format!(
            "Warning: replacing share '{safe_slug}' clears its existing direct_only = true setting (pass --direct-only or use 'hogman apply' to preserve hogman.toml settings)."
        ));
    }
    warnings
}

pub(super) async fn run_share(ctx: &CliContext, args: ShareArgs) -> anyhow::Result<()> {
    if let Some(action) = args.action {
        return run_share_subcommand(ctx, action).await;
    }

    let Some(name) = args.name else {
        bail!(
            "usage: `hogman share <name> <target> [--pen <pen>]` or `hogman share <list|remove|assign>`"
        );
    };
    validate_cli_share_name(&name)?;
    let Some(raw_target) = args.target else {
        bail!(
            "missing <target> for `hogman share {} <target>` (e.g., `hogman share {} /path/to/folder` or `hogman share {} http://127.0.0.1:8080`)",
            sanitize_cli_display(&name),
            sanitize_cli_display(&name),
            sanitize_cli_display(&name),
        );
    };

    let target = infer_publish_target(&raw_target)?;

    let mut store = ClientStore::open(ctx.state_dir.clone())?;
    let keychain = open_hot_keychain(&ctx.state_dir)?;
    let pen_target = resolve_host_pen_target(ctx, &store, args.pen.as_deref())?;

    let existing_pen_gid = resolve_pen(&store, &pen_target.pen_slug)
        .ok()
        .map(|p| p.group_id);
    let emit_ct_notice = matches!(
        target,
        PublishShareTarget::Web { .. } | PublishShareTarget::Folder { .. }
    ) && existing_pen_gid.is_some_and(|gid| {
        should_emit_ct_log_notice_before_write(&store, &ctx.state_dir, &gid)
    });

    // Inspect any existing local share spec BEFORE overwriting `shares.json` so imperative
    // `hogman share` warns if it loosens `direct_only = true` (`@swinherd` `#6289` nit).
    let existing_share_spec = resolve_pen(&store, &pen_target.pen_slug)
        .ok()
        .and_then(|pen| {
            let shares_path = default_shares_file_path(&ctx.state_dir, &pen.group_id);
            crate::ops::load_local_shares_file_optional(&shares_path)
                .ok()
                .flatten()
        })
        .and_then(|file| {
            file.shares
                .into_iter()
                .find(|s| s.slug.eq_ignore_ascii_case(&name))
        });
    let loosening_warnings = collect_share_overwrite_loosening_warnings(
        existing_share_spec.as_ref(),
        &name,
        &target,
        args.direct_only,
    );

    let out = publish_host_share(
        &mut store,
        &keychain,
        PublishHostShareRequest {
            pen_target: pen_target.clone(),
            slug: name.clone(),
            target,
            direct_only: args.direct_only,
            shares_file_override: None,
            forbidden_self_ports: Vec::new(),
            offline: args.offline,
            allow_insecure_http: ctx.allow_insecure_http,
        },
    )
    .await?;

    for warning in &loosening_warnings {
        eprintln!("{warning}");
    }
    if emit_ct_notice && out.kind.requires_cert_grant() {
        emit_ct_log_notice_once(&mut store, &out.group_id, &out.fqdn, ctx.json);
    }

    // Opportunistic `<= 30d` CertGrant renewal for unsealed active owners (empty cache -> never prompts).
    if !args.offline
        && let Ok(owner) =
            open_owner_vault_with_cache(&ctx.state_dir, Arc::new(OwnerUnlockCache::new()))
    {
        super::grant::maybe_renew_expiring_cert_grants_opportunistically(
            ctx.allow_insecure_http,
            ctx.json,
            &mut store,
            &owner,
            out.group_id,
            args.offline,
        )
        .await;
    }

    // Unified single-daemon hosting (`G2`, `G8`, `#4665` §3): ensure `hogman-daemon` is
    // installed/started; its debounced `pens/*/shares.json` watcher picks up the share.
    super::service::maybe_auto_setup_daemon_on_share(ctx, args.offline);

    let daemon_running = crate::daemon::is_daemon_running(&ctx.state_dir);

    // Web / Folder shares: strictly validate `0600` + `O_NOFOLLOW` + owner-UID `cert_status.json`.
    let cert_status_path = default_cert_status_path(&out.shares_file);
    let waited = !args.offline && daemon_running && !args.no_wait;
    let cert_status: Option<ShareCertStatus> = if waited {
        if !ctx.json {
            println!("Waiting for HTTPS certificate...");
            let _ = std::io::stdout().flush();
        }
        poll_share_cert_status(
            &cert_status_path,
            &out.fqdn,
            effective_cert_wait_timeout(),
            CERT_WAIT_POLL_INTERVAL,
        )
        .await?
    } else {
        load_cert_status_file_optional(&cert_status_path)?
            .and_then(|file| file.shares.get(&out.fqdn).cloned())
    };

    if ctx.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "group_id": out.group_id.to_hex(),
                "pen_slug": out.pen_slug,
                "slug": out.slug,
                "fqdn": out.fqdn,
                "url": out.url,
                "kind": out.kind,
                "direct_only": out.direct_only,
                "shares_file": out.shares_file,
                "shares_seq": out.shares_seq,
                "gmk_epoch": out.gmk_epoch,
                "registry_synced": out.registry_synced,
                "cert_status": cert_status,
            }))?
        );
        return Ok(());
    }

    let safe_name = sanitize_cli_display(&out.slug);
    let safe_fqdn = sanitize_cli_display(&out.fqdn);
    match cert_status {
        Some(ShareCertStatus::Ready { .. }) => {
            let use_color = super::style::stdout_color(ctx.json);
            println!(
                "{} {}",
                super::style::ok("Ready:", use_color),
                super::style::url(&format!("https://{safe_fqdn}/"), use_color)
            );
        }
        Some(ShareCertStatus::RateLimited {
            retry_after_unix,
            scope,
        }) => {
            let wait_mins = compute_retry_wait_minutes(retry_after_unix, unix_now_secs());
            let use_color = super::style::stdout_color(ctx.json);
            println!(
                "Share '{safe_name}' saved — waiting for an HTTPS certificate slot ({}; next automatic retry in ~{wait_mins} min).",
                sanitize_cli_display(&scope),
            );
            println!(
                "  You can close this terminal; hogman daemon will bring it online automatically."
            );
            println!(
                "  Check status with: {}",
                super::style::code("hogman share list", use_color)
            );
        }
        Some(ShareCertStatus::Error { message }) => {
            let use_color = super::style::stdout_color(ctx.json);
            println!(
                "Share '{safe_name}' saved — HTTPS certificate status: {}",
                sanitize_cli_display(&message),
            );
            println!(
                "  Check status with: {}",
                super::style::code("hogman share list", use_color)
            );
        }
        Some(ShareCertStatus::Minting { .. }) | None if waited => {
            let use_color = super::style::stdout_color(ctx.json);
            println!(
                "Share '{safe_name}' saved — HTTPS certificate is still issuing in the background."
            );
            println!(
                "  Check status with: {}",
                super::style::code("hogman share list", use_color)
            );
        }
        _ => {
            let use_color = super::style::stdout_color(ctx.json);
            println!(
                "Share '{safe_name}' saved ({}).",
                super::style::url(&format!("https://{safe_fqdn}/"), use_color)
            );
            if !daemon_running {
                println!(
                    "  Note: hogman daemon is not running; start it with `hogman daemon` (or `hogman service start`) to serve this share."
                );
            }
        }
    }

    Ok(())
}

pub(super) async fn run_unshare(
    ctx: &CliContext,
    name: String,
    pen: Option<String>,
    offline: bool,
) -> anyhow::Result<()> {
    let mut store = ClientStore::open(ctx.state_dir.clone())?;
    let keychain = open_hot_keychain(&ctx.state_dir)?;
    let pen_target = resolve_host_pen_target(ctx, &store, pen.as_deref())?;

    let out = remove_host_share(
        &mut store,
        &keychain,
        &pen_target,
        &name,
        None,
        offline,
        ctx.allow_insecure_http,
    )
    .await?;

    if ctx.json {
        println!("{}", serde_json::to_string_pretty(&out)?);
    } else if ctx.verbose {
        println!(
            "Unshared '{}' ({}) from '{}' (shares_seq={}, registry_synced={}).",
            sanitize_cli_display(&out.slug),
            sanitize_cli_display(&out.fqdn),
            sanitize_cli_display(&pen_target.display_target()),
            out.shares_seq,
            out.registry_synced,
        );
    } else {
        let offline_note = if out.registry_synced {
            ""
        } else {
            " (offline)"
        };
        println!(
            "Unshared '{}' ({}) from '{}'{offline_note}.",
            sanitize_cli_display(&out.slug),
            sanitize_cli_display(&out.fqdn),
            sanitize_cli_display(&pen_target.display_target()),
        );
    }
    Ok(())
}

async fn run_share_subcommand(ctx: &CliContext, action: ShareCommand) -> anyhow::Result<()> {
    match action {
        ShareCommand::Url { pen, share, apex } => {
            crate::dev_guard::reject_prod_domain_in_dev_client("apex", &apex)?;
            let parsed = parse_pen_target(&pen)?;
            let label = ShareLabel::new(&share, &parsed.pen_slug)?;
            let fqdn = label.to_fqdn(&apex)?;
            let url = format!("https://{fqdn}/");
            if ctx.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "fqdn": fqdn,
                        "url": url,
                    }))?
                );
            } else {
                println!("{url}");
            }
            Ok(())
        }
        ShareCommand::Assign {
            slug,
            device,
            pen,
            display_name,
            offline,
        } => {
            let mut store = ClientStore::open(ctx.state_dir.clone())?;
            let hot = open_hot_keychain(&ctx.state_dir)?;
            let owner =
                open_owner_vault_with_cache(&ctx.state_dir, Arc::new(OwnerUnlockCache::new()))?;
            let resolved = ctx.resolve_effective_pen_or_pick(&store, pen.as_deref(), true)?;
            note_implicit_pen(ctx, &resolved);
            if let Ok(rec) = resolve_pen(&store, &resolved.pen) {
                let gid = rec.group_id;
                let pw_source = super::owner_unlock::PasswordSource::from_cli(
                    ctx.password_file.as_deref(),
                    ctx.json,
                );
                super::owner_unlock::reconcile_and_unlock_pen_record(
                    &mut store,
                    &owner,
                    gid,
                    true,
                    &pw_source,
                )?;
            }
            let out = assign_share(
                &mut store,
                &hot,
                &owner,
                &resolved.pen,
                &slug,
                &device,
                display_name,
                offline,
                ctx.allow_insecure_http,
            )
            .await?;
            super::grant::maybe_renew_expiring_cert_grants_opportunistically(
                ctx.allow_insecure_http,
                ctx.json,
                &mut store,
                &owner,
                out.group_id,
                offline,
            )
            .await;

            if ctx.json {
                println!("{}", serde_json::to_string_pretty(&out)?);
            } else {
                let target_desc = match (&out.host_device_name, &out.host_handle) {
                    (Some(dn), Some(h)) => format!(
                        "'{}' ({}) [{}]",
                        sanitize_cli_display(dn),
                        sanitize_cli_display(h),
                        super::style::short_hex_fingerprint(&out.host_pubkey.to_hex())
                    ),
                    (Some(dn), None) => format!(
                        "'{}' [{}]",
                        sanitize_cli_display(dn),
                        super::style::short_hex_fingerprint(&out.host_pubkey.to_hex())
                    ),
                    _ => format!(
                        "[{}]",
                        super::style::short_hex_fingerprint(&out.host_pubkey.to_hex())
                    ),
                };
                let orphan_note = if out.was_orphaned {
                    " (cleared orphaned pin)"
                } else {
                    ""
                };
                if ctx.verbose {
                    println!(
                        "Assigned share '{}' ({}) to {target_desc} (host_pubkey={}, owner_epoch={}, gmk_epoch={}, dir_seq={}, registry_synced={}){orphan_note}.",
                        sanitize_cli_display(&out.share_key),
                        sanitize_cli_display(&out.url),
                        out.host_pubkey.to_hex(),
                        out.owner_epoch,
                        out.gmk_epoch,
                        out.dir_seq,
                        out.registry_synced,
                    );
                } else {
                    let offline_note = if out.registry_synced {
                        ""
                    } else {
                        " (offline)"
                    };
                    println!(
                        "Assigned share '{}' ({}) to {target_desc}{orphan_note}{offline_note}.",
                        sanitize_cli_display(&out.share_key),
                        sanitize_cli_display(&out.url),
                    );
                }
                if !out.has_active_cert_grant {
                    eprintln!(
                        "note: assigned server does not currently hold an active CertGrant; clients will route once a grant is active (`hogman issue-grant --pen {}`).",
                        sanitize_cli_display(&out.pen_slug)
                    );
                }
            }
            Ok(())
        }
        ShareCommand::List { pen } => run_share_list(ctx, pen),
        ShareCommand::Remove { name, pen, offline } => run_unshare(ctx, name, pen, offline).await,
    }
}

struct ShareListItem {
    share_key: String,
    share_slug: String,
    fqdn: String,
    url: String,
    display_name: String,
    kind: HostShareKind,
    host_pubkey: hogman_dag::Ed25519PublicKey,
    grant_active: bool,
}

struct ShareListState {
    items: Vec<ShareListItem>,
    orphaned_list: Vec<String>,
    conflicts: Vec<crate::ops::ShareSlugConflict>,
    stream_services: Vec<crate::ops::ResolvedStreamService>,
    cert_file: Option<crate::ops::CertStatusFile>,
    local_shares_direct_only: std::collections::HashMap<String, bool>,
}

fn collect_share_list_state(
    store: &mut ClientStore,
    state_dir: &Path,
    rec: &crate::state::PenClientRecord,
) -> anyhow::Result<ShareListState> {
    let shares_path = default_shares_file_path(state_dir, &rec.group_id);
    let cert_status_path = default_cert_status_path(&shares_path);
    let cert_file = load_cert_status_file_optional(&cert_status_path)?;
    let local_shares_direct_only: std::collections::HashMap<String, bool> =
        crate::ops::load_local_shares_file_optional(&shares_path)?
            .map(|file| {
                file.shares
                    .into_iter()
                    .map(|s| (s.slug, s.direct_only))
                    .collect()
            })
            .unwrap_or_default();

    let mut by_fqdn: std::collections::BTreeMap<String, ShareListItem> =
        std::collections::BTreeMap::new();

    for r in list_effective_shares(store, &rec.pen_slug)? {
        let share_key = ShareLabel::new(&r.share_slug, &rec.pen_slug)
            .map(|l| l.as_label().to_owned())
            .unwrap_or_else(|_| r.scope_key.clone());
        by_fqdn.insert(
            r.fqdn.clone(),
            ShareListItem {
                share_key,
                share_slug: r.share_slug,
                fqdn: r.fqdn,
                url: r.url,
                display_name: r.display_name,
                kind: r.kind,
                host_pubkey: r.host_pubkey,
                grant_active: true,
            },
        );
    }

    let auth_state = store
        .load_pen_authority_log_readonly(&rec.group_id)
        .ok()
        .flatten();
    let mut orphaned_slugs = rec.orphaned_share_slugs.clone();

    // Also include Owner-signed directory catalog entries whose CertGrant is not yet active
    // so `hogman share list` never hides configured catalog shares. Exclude entries whose
    // host is no longer active or whose slug is orphaned so they appear clearly as orphaned.
    for s in list_shares(store, &rec.pen_slug)? {
        let scope_key = canonical_share_scope_key(&s.share_slug);
        let host_inactive = auth_state
            .as_ref()
            .is_some_and(|st| !st.is_host_active(&s.host_pubkey));
        if orphaned_slugs.contains(&scope_key) || host_inactive {
            orphaned_slugs.insert(scope_key);
            continue;
        }
        by_fqdn.entry(s.fqdn.clone()).or_insert(ShareListItem {
            share_key: s.share_key,
            share_slug: s.share_slug,
            fqdn: s.fqdn,
            url: s.url,
            display_name: s.display_name,
            kind: HostShareKind::Web,
            host_pubkey: s.host_pubkey,
            grant_active: false,
        });
    }

    let items: Vec<ShareListItem> = by_fqdn.into_values().collect();
    let orphaned_list: Vec<String> = orphaned_slugs.into_iter().collect();
    let conflicts = auth_state
        .as_ref()
        .map(|st| crate::ops::detect_share_slug_conflicts(st, rec, unix_now_secs()))
        .unwrap_or_default();
    let stream_services = auth_state
        .as_ref()
        .map(|st| crate::ops::resolve_effective_stream_services(st, rec))
        .unwrap_or_default();

    Ok(ShareListState {
        items,
        orphaned_list,
        conflicts,
        stream_services,
        cert_file,
        local_shares_direct_only,
    })
}

fn build_share_list_json_value(
    rec: &crate::state::PenClientRecord,
    state: &ShareListState,
    now_unix: i64,
) -> serde_json::Value {
    let rows: Vec<serde_json::Value> = state
        .items
        .iter()
        .map(|r| {
            let local_owned = r.host_pubkey == rec.device_pubkey;
            // Gate local `cert_status.json` lookup strictly on `local_owned` so stale
            // local cert status entries can never attach to remote shares.
            let cs = if !local_owned || !r.kind.requires_cert_grant() {
                None
            } else {
                state
                    .cert_file
                    .as_ref()
                    .and_then(|f| f.shares.get(&r.fqdn))
                    .cloned()
            };
            let cs_summary = cs.as_ref().map(|s| s.display_summary(now_unix));
            let cert_ready = matches!(cs, Some(ShareCertStatus::Ready { .. }));
            // `direct_only` is host-local policy: emit ONLY for `local_owned == true`
            // shares and omit completely on remote shares.
            let direct_only: Option<bool> = if local_owned {
                match r.kind {
                    HostShareKind::Web | HostShareKind::Folder => Some(
                        state
                            .local_shares_direct_only
                            .get(&r.share_slug)
                            .copied()
                            .unwrap_or(false),
                    ),
                    HostShareKind::Stream => None,
                }
            } else {
                None
            };
            let mut row = serde_json::json!({
                "share_key": r.share_key,
                "share_slug": r.share_slug,
                "fqdn": r.fqdn,
                "url": r.url,
                "display_name": r.display_name,
                "kind": r.kind,
                "host_pubkey": r.host_pubkey.to_hex(),
                "grant_active": r.grant_active,
                "cert_ready": cert_ready,
                "local_owned": local_owned,
                "cert_status": cs,
                "cert_status_summary": cs_summary,
            });
            if let Some(direct_only_val) = direct_only
                && let Some(obj) = row.as_object_mut()
            {
                obj.insert(
                    "direct_only".to_owned(),
                    serde_json::Value::Bool(direct_only_val),
                );
            }
            row
        })
        .collect();
    let orphaned_rows: Vec<serde_json::Value> = state
        .orphaned_list
        .iter()
        .map(|slug| {
            let share_key = ShareLabel::new(slug, &rec.pen_slug)
                .map(|l| l.as_label().to_owned())
                .unwrap_or_else(|_| slug.clone());
            let fqdn = ShareLabel::new(slug, &rec.pen_slug)
                .and_then(|l| l.to_fqdn(&rec.pen_apex))
                .ok();
            serde_json::json!({
                "share_key": share_key,
                "share_slug": slug,
                "fqdn": fqdn,
                "status": "orphaned",
                "remediation": format!(
                    "hogman share assign {} --device <host> --pen {}",
                    slug, rec.pen_slug
                ),
            })
        })
        .collect();
    serde_json::json!({
        "pen": rec.pen_slug,
        "shares": rows,
        "orphaned_shares": orphaned_rows,
        "share_slug_conflicts": &state.conflicts,
        "stream_services": &state.stream_services,
    })
}

#[cfg(test)]
pub(super) fn build_share_list_json_for_test(
    store: &mut ClientStore,
    state_dir: &Path,
    rec: &crate::state::PenClientRecord,
    now_unix: i64,
) -> anyhow::Result<serde_json::Value> {
    let state = collect_share_list_state(store, state_dir, rec)?;
    Ok(build_share_list_json_value(rec, &state, now_unix))
}

fn run_share_list(ctx: &CliContext, pen: Option<String>) -> anyhow::Result<()> {
    let mut store = ClientStore::open(ctx.state_dir.clone())?;
    let pen_sel = resolve_list_pen_target(ctx, &store, pen.as_deref())?;
    let rec = resolve_pen(&store, &pen_sel)?.clone();
    let now_unix = unix_now_secs();

    let state = collect_share_list_state(&mut store, &ctx.state_dir, &rec)?;

    if ctx.json {
        let json_val = build_share_list_json_value(&rec, &state, now_unix);
        println!("{}", serde_json::to_string_pretty(&json_val)?);
    } else if state.items.is_empty()
        && state.orphaned_list.is_empty()
        && state.conflicts.is_empty()
        && state.stream_services.is_empty()
    {
        println!(
            "No shares configured in pen '{}'.",
            sanitize_cli_display(&rec.pen_slug)
        );
    } else {
        for r in &state.items {
            let local_owned = r.host_pubkey == rec.device_pubkey;
            let cert_status = if local_owned && r.kind.requires_cert_grant() {
                state.cert_file.as_ref().and_then(|f| f.shares.get(&r.fqdn))
            } else {
                None
            };
            let local_direct_only = local_owned
                && matches!(r.kind, HostShareKind::Web | HostShareKind::Folder)
                && state
                    .local_shares_direct_only
                    .get(&r.share_slug)
                    .copied()
                    .unwrap_or(false);
            println!(
                "{}",
                format_share_list_line_with_direct_only(
                    &r.share_key,
                    &r.url,
                    &r.host_pubkey.to_hex(),
                    r.kind,
                    r.grant_active,
                    cert_status,
                    now_unix,
                    &r.display_name,
                    local_direct_only,
                )
            );
        }
        for slug in &state.orphaned_list {
            println!(
                "{}",
                format_orphaned_share_line(slug, &rec.pen_slug, &rec.pen_apex)
            );
        }
        for conflict in &state.conflicts {
            let safe_slug = sanitize_cli_display(&conflict.share_slug);
            let safe_pen = sanitize_cli_display(&rec.pen_slug);
            let hosts: Vec<String> = conflict
                .competing_hosts
                .iter()
                .map(|pk| {
                    let fp = super::style::short_hex_fingerprint(&pk.to_hex());
                    match rec.directory.as_ref().and_then(|d| d.members.get(pk)) {
                        Some(p) => format!(
                            "@{}/{} [{fp}]",
                            sanitize_cli_display(&p.handle),
                            sanitize_cli_display(&p.device_name)
                        ),
                        None => format!("[{fp}]"),
                    }
                })
                .collect();
            if conflict.pinned_host.is_none() && !conflict.orphaned {
                println!(
                    "! CONFLICT  {safe_slug}  advertised by multiple hosts: {}  (Owner: `hogman share assign {safe_slug} --device <host> --pen {safe_pen}`)",
                    hosts.join(", ")
                );
            } else if let Some(pinned_pk) = conflict.pinned_host {
                let pinned_fp = super::style::short_hex_fingerprint(&pinned_pk.to_hex());
                println!(
                    "! SHADOWED  {safe_slug}  pinned to [{pinned_fp}], also advertised by {} (ignored)",
                    hosts.join(", ")
                );
            }
        }
        if !state.stream_services.is_empty() {
            if !state.items.is_empty() || !state.orphaned_list.is_empty() {
                println!();
            }
            println!("Stream services (ALPN_STREAM):");
            for svc in &state.stream_services {
                let host_fp = super::style::short_hex_fingerprint(&svc.host_peer_id.to_hex());
                let host_label = match (&svc.host_handle, &svc.host_device_name) {
                    (Some(h), Some(d)) => format!(
                        "@{}/{} [{host_fp}]",
                        sanitize_cli_display(h),
                        sanitize_cli_display(d),
                    ),
                    _ => format!("[{host_fp}]"),
                };
                let mut hints = Vec::new();
                if svc.http_identity {
                    hints.push("http-identity");
                }
                if svc.allow_relay {
                    hints.push("relay-ok (hint)");
                }
                if svc.local_owned {
                    hints.push("this device");
                }
                let hint_suffix = if hints.is_empty() {
                    String::new()
                } else {
                    format!("  [{}]", hints.join(", "))
                };
                println!(
                    "  [STR] {}  host={}{hint_suffix}",
                    sanitize_cli_display(&svc.slug),
                    host_label,
                );
            }
        }
    }
    Ok(())
}

pub(crate) fn format_orphaned_share_line(slug: &str, pen_slug: &str, pen_apex: &str) -> String {
    let share_key = ShareLabel::new(slug, pen_slug)
        .map(|l| l.as_label().to_owned())
        .unwrap_or_else(|_| slug.to_owned());
    let url_col = ShareLabel::new(slug, pen_slug)
        .and_then(|l| l.to_fqdn(pen_apex))
        .map(|fqdn| format!("https://{fqdn}/"))
        .unwrap_or_else(|_| slug.to_owned());
    format!(
        "{}  {}  [orphaned: pinned host inactive]  (Owner: `hogman share assign {} --device <host> --pen {}`)",
        sanitize_cli_display(&share_key),
        sanitize_cli_display(&url_col),
        sanitize_cli_display(slug),
        sanitize_cli_display(pen_slug),
    )
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn format_share_list_line(
    share_key: &str,
    url: &str,
    host_pubkey_hex: &str,
    kind: HostShareKind,
    grant_active: bool,
    cert_status: Option<&ShareCertStatus>,
    now_unix: i64,
    display_name: &str,
) -> String {
    format_share_list_line_with_direct_only(
        share_key,
        url,
        host_pubkey_hex,
        kind,
        grant_active,
        cert_status,
        now_unix,
        display_name,
        false,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn format_share_list_line_with_direct_only(
    share_key: &str,
    url: &str,
    host_pubkey_hex: &str,
    kind: HostShareKind,
    grant_active: bool,
    cert_status: Option<&ShareCertStatus>,
    now_unix: i64,
    display_name: &str,
    local_direct_only: bool,
) -> String {
    let status_tag = match kind {
        HostShareKind::Stream => Some("stream (ALPN_STREAM)".to_owned()),
        HostShareKind::Web | HostShareKind::Folder => {
            if let Some(cs) = cert_status {
                Some(format!("cert={}", cs.display_summary(now_unix)))
            } else if !grant_active {
                Some("cert=pending_grant".to_owned())
            } else {
                None
            }
        }
    };

    let direct_badge =
        local_direct_only && matches!(kind, HostShareKind::Web | HostShareKind::Folder);
    let host_fp = super::style::short_hex_fingerprint(host_pubkey_hex);
    let mut badges = String::new();
    if let Some(tag) = status_tag {
        badges.push_str(&format!("  [{}]", sanitize_cli_display(&tag)));
    }
    if direct_badge {
        badges.push_str("  [direct-only]");
    }
    format!(
        "{}  {}  host={host_fp}{badges}  ({})",
        sanitize_cli_display(share_key),
        sanitize_cli_display(url),
        sanitize_cli_display(display_name),
    )
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;
    use hogman_hostd::config::LocalShareSpec;

    fn sample_web_target() -> PublishShareTarget {
        PublishShareTarget::Web {
            url: "http://127.0.0.1:8080".to_owned(),
            tls_pin: None,
        }
    }

    fn sample_folder_target() -> PublishShareTarget {
        PublishShareTarget::Folder {
            root_dir: PathBuf::from("/tmp/example"),
        }
    }

    #[test]
    fn share_overwrite_loosening_warnings_detect_direct_only_and_forwarded_headers_only_when_loosened()
    {
        // 1. Fresh share (no existing spec) -> silent.
        assert!(
            collect_share_overwrite_loosening_warnings(None, "app", &sample_web_target(), false)
                .is_empty()
        );

        // 2. Existing `direct_only: true` replaced with `direct_only: false` -> warns.
        let existing_direct =
            LocalShareSpec::web("app", "http://127.0.0.1:8080").with_direct_only(true);
        let warns = collect_share_overwrite_loosening_warnings(
            Some(&existing_direct),
            "app",
            &sample_web_target(),
            false,
        );
        assert_eq!(warns.len(), 1);
        assert!(warns[0].contains("direct_only = true"));
        assert!(warns[0].contains("--direct-only"));
        assert!(warns[0].contains("hogman apply"));

        // 3. Existing `direct_only: true` preserved with `--direct-only` -> silent.
        assert!(
            collect_share_overwrite_loosening_warnings(
                Some(&existing_direct),
                "app",
                &sample_web_target(),
                true
            )
            .is_empty()
        );

        // 4. Existing folder `direct_only: true` replaced with folder `direct_only: false` -> warns.
        let existing_folder_direct =
            LocalShareSpec::folder("docs", Path::new("/tmp/example")).with_direct_only(true);
        let folder_warns = collect_share_overwrite_loosening_warnings(
            Some(&existing_folder_direct),
            "docs",
            &sample_folder_target(),
            false,
        );
        assert_eq!(folder_warns.len(), 1);
        assert!(folder_warns[0].contains("direct_only = true"));

        // 5. Existing web share with default `direct_only: false` -> silent.
        let existing_default = LocalShareSpec::web("app", "http://127.0.0.1:8080");
        assert!(
            collect_share_overwrite_loosening_warnings(
                Some(&existing_default),
                "app",
                &sample_web_target(),
                false
            )
            .is_empty()
        );
    }

    #[test]
    fn v0215_ct_log_visibility_notice_exact_copy_and_once_per_pen_https_only() {
        use crate::ops::{
            LOCAL_SHARES_FILE_VERSION, LocalShareSpec, LocalSharesFile, save_local_shares_file,
        };
        use crate::state::PenClientRecord;
        use hogman_dag::{Ed25519SecretKey, EntryHash, GroupId};
        use url::Url;

        // 1. Exact locked copy (`v0.2.15` §3.6, `#6417`/`#6418`/`#6420`).
        assert_eq!(
            format_ct_log_visibility_notice("photos--myfarm.p.hogpen.network"),
            "Note: HTTPS share names like photos--myfarm.p.hogpen.network appear in public certificate logs. Share contents stay encrypted between viewers and your device."
        );

        let mut rnd = [0u8; 8];
        aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd)
            .unwrap();
        let state_dir = std::env::temp_dir().join(format!("hm-ct-notice-{}", hex::encode(rnd)));
        std::fs::create_dir_all(&state_dir).unwrap();
        let mut store = ClientStore::open(state_dir.clone()).unwrap();
        let gid = GroupId::generate().unwrap();
        let dev = Ed25519SecretKey::generate().unwrap().public_key();
        let owner = Ed25519SecretKey::generate().unwrap().public_key();
        let rec_pk = Ed25519SecretKey::generate().unwrap().public_key();
        let rec = PenClientRecord::new_active(
            gid,
            EntryHash([0x11; 32]),
            "myfarm".to_owned(),
            hogman_dag::DEFAULT_PEN_APEX.to_owned(),
            dev,
            owner,
            rec_pk,
            1,
            1,
            1,
            1,
            EntryHash([0x22; 32]),
            Url::parse("https://registry.example").unwrap(),
            Vec::new(),
            None,
        );
        store.upsert_pen(rec).unwrap();

        // 2. Zero shares -> notice SHOULD emit!
        assert!(should_emit_ct_log_notice_before_write(
            &store, &state_dir, &gid
        ));

        // 3. Empty shares.json -> notice STILL SHOULD emit on first HTTPS share!
        let shares_path = default_shares_file_path(&state_dir, &gid);
        save_local_shares_file(
            &shares_path,
            &LocalSharesFile {
                version: LOCAL_SHARES_FILE_VERSION,
                pen_slug: Some("myfarm".to_owned()),
                shares: Vec::new(),
            },
        )
        .unwrap();
        assert!(should_emit_ct_log_notice_before_write(
            &store, &state_dir, &gid
        ));

        // 4. After emitting once -> `ct_log_notice_shown = true`, never spammed again!
        emit_ct_log_notice_once(&mut store, &gid, "photos--myfarm.p.hogpen.network", false);
        assert!(store.get_pen(&gid).unwrap().ct_log_notice_shown);
        assert!(!should_emit_ct_log_notice_before_write(
            &store, &state_dir, &gid
        ));

        // 5. Even if `ct_log_notice_shown` is false (upgraded pen with existing HTTPS share),
        //    existing HTTPS share in `shares.json` suppresses the first-share notice.
        store
            .mutate_pen_atomic(&gid, |r| {
                r.ct_log_notice_shown = false;
                Ok(())
            })
            .unwrap();
        save_local_shares_file(
            &shares_path,
            &LocalSharesFile {
                version: LOCAL_SHARES_FILE_VERSION,
                pen_slug: Some("myfarm".to_owned()),
                shares: vec![LocalShareSpec::web("photos", "http://127.0.0.1:8080")],
            },
        )
        .unwrap();
        assert!(!should_emit_ct_log_notice_before_write(
            &store, &state_dir, &gid
        ));

        let _ = std::fs::remove_dir_all(&state_dir);
    }
}
