//! 1-command host share publishing (`hogman share <name> <target>`), `hogman unshare`,
//! share listing with validated `cert_status.json` (`#4393`, `#4434`, `#4441`, `#4442`,
//! `#4447`, `#4450`), share URL / static PAC, Owner directory catalog commands, and `hostd`
//! configuration CLI handlers.

use std::io::Write as _;
use std::net::SocketAddr;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, bail};

use hogman_dag::HostShareKind;
use hogman_dag::names::ShareLabel;

use crate::config::resolve_effective_pen_arg;
use crate::ops::{
    InitHostdConfigRequest, PenTarget, PublishHostShareRequest, PublishHostdSharesOutcome,
    PublishHostdSharesRequest, PublishShareTarget, ShareCertStatus, add_share, assign_share,
    compute_retry_wait_minutes, default_acme_ns1_for_init_config, default_cert_status_path,
    default_shares_file_path, init_hostd_config, list_effective_shares, list_shares,
    load_cert_status_file_optional, parse_pen_target, poll_share_cert_status, publish_host_share,
    publish_hostd_shares, remove_host_share, remove_share, resolve_pen, unix_now_secs,
};
use crate::pac::{PacPenEntry, generate_static_pac};
use crate::state::{
    ClientStore, SessionDeviceKeychains, canonical_share_scope_key, open_device_keychains,
    open_hot_keychain,
};

use super::args::{CliGameProto, ShareArgs};
use super::terminal::sanitize_cli_display;
use super::{CliContext, HostdCommand, ShareCommand, note_implicit_pen};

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

/// Infers [`PublishShareTarget`] from positional `<target>` plus optional `--game`.
pub(crate) fn infer_publish_target(
    raw_target: &str,
    game: Option<CliGameProto>,
) -> anyhow::Result<PublishShareTarget> {
    infer_publish_target_inner(raw_target, game, None)
}

/// Lexically resolves a CLI folder share target against `base_dir` without calling
/// `std::fs::canonicalize` (preserving symlink checks in `validate_folder_target`) and without
/// creating any directories. Rejects interior NUL bytes and any `..` parent directory components
/// fail-closed before joining.
fn resolve_cli_folder_target(raw: &str, base_dir: &Path) -> anyhow::Result<PathBuf> {
    if raw.contains('\0') {
        bail!(
            "folder target '{}' must not contain NUL bytes",
            sanitize_cli_display(raw)
        );
    }
    if raw.split(['/', '\\']).any(|seg| seg == "..")
        || Path::new(raw)
            .components()
            .any(|c| matches!(c, Component::ParentDir))
    {
        bail!(
            "folder target '{}' must not contain '..' parent directory components",
            sanitize_cli_display(raw)
        );
    }

    let raw_path = Path::new(raw);
    let joined = if raw_path.is_absolute() {
        raw_path.to_path_buf()
    } else {
        base_dir.join(raw_path)
    };

    let mut normalized = PathBuf::new();
    for comp in joined.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                bail!(
                    "folder target '{}' must not contain '..' parent directory components",
                    sanitize_cli_display(raw)
                );
            }
            Component::Prefix(_) | Component::RootDir | Component::Normal(_) => {
                normalized.push(comp.as_os_str());
            }
        }
    }
    if !normalized.is_absolute() {
        bail!(
            "folder target '{}' could not be resolved to an absolute path",
            sanitize_cli_display(raw)
        );
    }
    Ok(normalized)
}

#[cfg(test)]
pub(crate) fn infer_publish_target_with_base_dir(
    raw_target: &str,
    game: Option<CliGameProto>,
    base_dir: &Path,
) -> anyhow::Result<PublishShareTarget> {
    infer_publish_target_inner(raw_target, game, Some(base_dir))
}

fn infer_publish_target_inner(
    raw_target: &str,
    game: Option<CliGameProto>,
    base_dir_override: Option<&Path>,
) -> anyhow::Result<PublishShareTarget> {
    let trimmed = raw_target.trim();
    if trimmed.is_empty() {
        bail!("share target must not be empty");
    }

    if let Some(proto) = game {
        return Ok(PublishShareTarget::Game {
            proto: proto.into(),
            backend_addr: trimmed.to_owned(),
            default_port: None,
        });
    }

    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("http://") || lower.starts_with("https://") {
        return Ok(PublishShareTarget::Web {
            url: trimmed.to_owned(),
            upstream_host: None,
            upstream_ca_pem: None,
            upstream_cert_sha256: None,
            upstream_server_name: None,
            identity_headers: false,
            allow_lan_identity_headers: false,
        });
    }

    // Bare `host:port` web target (e.g. `127.0.0.1:2283`, `[::1]:8080`, `localhost:3000`).
    if is_bare_host_port(trimmed) {
        let normalized_url = format!("http://{trimmed}");
        return Ok(PublishShareTarget::Web {
            url: normalized_url,
            upstream_host: None,
            upstream_ca_pem: None,
            upstream_cert_sha256: None,
            upstream_server_name: None,
            identity_headers: false,
            allow_lan_identity_headers: false,
        });
    }

    // Folder share detection (excluding other URL schemes such as `ftp://` or `ws://`):
    // - Explicit filesystem paths (absolute, containing `/` or `\`, or `.`/`..`) resolve lexically
    //   against `base_dir` without canonicalizing symlinks; on Unix missing targets report a clear
    //   "does not exist" error without creating directories, while non-Unix flows directly to the
    //   fail-fast unsupported-folder-share error in `run_share` (`FRIC-028`).
    // - Bare tokens (e.g. `myfolder`) infer a folder share only if an entry exists at
    //   `base_dir.join(trimmed)` via `symlink_metadata` (preserving symlink rejection downstream).
    // Folder shares default to `allow_directory_listing: true`, `download_only: false`,
    // and `trusted_site: false` (sandboxed static site).
    let is_url_like = trimmed.contains("://");
    let has_path_sep = trimmed.contains('/') || trimmed.contains('\\');
    let is_dot_ref = trimmed == "." || trimmed == "..";
    if !is_url_like {
        let resolve_base_dir = || -> anyhow::Result<PathBuf> {
            match base_dir_override {
                Some(dir) => Ok(dir.to_path_buf()),
                None => std::env::current_dir().context(
                    "failed determining current working directory to resolve relative folder target",
                ),
            }
        };
        if Path::new(trimmed).is_absolute() || has_path_sep || is_dot_ref {
            let base_dir = if Path::new(trimmed).is_absolute() {
                PathBuf::new()
            } else {
                resolve_base_dir()?
            };
            let resolved = resolve_cli_folder_target(trimmed, &base_dir)?;
            #[cfg(unix)]
            if let Err(err) = std::fs::symlink_metadata(&resolved)
                && err.kind() == std::io::ErrorKind::NotFound
            {
                bail!("folder '{}' does not exist", sanitize_cli_display(trimmed));
            }
            return Ok(PublishShareTarget::Folder {
                root_dir: resolved,
                allow_directory_listing: true,
                download_only: false,
                trusted_site: false,
            });
        }

        let base_dir = resolve_base_dir()?;
        let candidate = base_dir.join(trimmed);
        if std::fs::symlink_metadata(&candidate).is_ok() {
            let resolved = resolve_cli_folder_target(trimmed, &base_dir)?;
            return Ok(PublishShareTarget::Folder {
                root_dir: resolved,
                allow_directory_listing: true,
                download_only: false,
                trusted_site: false,
            });
        }
    }

    bail!(
        "could not infer share type for target '{}': pass an http(s):// URL, host:port, existing directory path, or --game <tcp|udp|tcp_udp> <host:port>",
        sanitize_cli_display(trimmed)
    )
}

fn is_bare_host_port(s: &str) -> bool {
    if s.parse::<SocketAddr>().is_ok() {
        return true;
    }
    if let Some((host, port_str)) = s.rsplit_once(':')
        && host.eq_ignore_ascii_case("localhost")
        && !port_str.is_empty()
        && port_str.bytes().all(|b| b.is_ascii_digit())
        && port_str.parse::<u16>().is_ok()
    {
        return true;
    }
    false
}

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

/// Exact locked one-time Certificate-Log visibility notice printed to stderr on a host's
/// first HTTPS (`Web`/`Folder`) share in a pen (`v0.2.15` §3.6, `#6417`/`#6418`/`#6420`).
pub(crate) fn format_ct_log_visibility_notice(fqdn: &str) -> String {
    format!(
        "Note: HTTPS share names like {} appear in public certificate logs. Share contents stay encrypted between viewers and your device.",
        sanitize_cli_display(fqdn)
    )
}

/// Checks whether a pen had zero existing local HTTPS (`Web`/`Folder`) shares BEFORE a share
/// write and has not yet shown the one-time CT-log notice.
pub(crate) fn should_emit_ct_log_notice_before_write(
    store: &ClientStore,
    state_dir: &Path,
    group_id: &hogman_dag::GroupId,
) -> bool {
    let Some(rec) = store.get_pen(group_id) else {
        return false;
    };
    if rec.ct_log_notice_shown {
        return false;
    }
    let shares_path = default_shares_file_path(state_dir, group_id);
    let had_https = crate::ops::load_local_shares_file_optional(&shares_path)
        .ok()
        .flatten()
        .is_some_and(|file| {
            file.shares.iter().any(|s| {
                matches!(
                    s.kind,
                    crate::ops::LocalShareKind::Web | crate::ops::LocalShareKind::Folder
                )
            })
        });
    !had_https
}

/// Prints the one-time CT-log notice to stderr (never in `--json` mode) and atomically marks
/// `rec.ct_log_notice_shown = true`.
pub(crate) fn emit_ct_log_notice_once(
    store: &mut ClientStore,
    group_id: &hogman_dag::GroupId,
    fqdn: &str,
    json: bool,
) {
    if json {
        return;
    }
    eprintln!("{}", format_ct_log_visibility_notice(fqdn));
    let _ = store.mutate_pen_atomic(group_id, |rec| {
        rec.ct_log_notice_shown = true;
        Ok(())
    });
}

/// Returns clear 1-line stderr warnings when an imperative `hogman share` command replaces an
/// existing local share in `shares.json` and loosens its host-local `hogman.toml` settings
/// (`direct_only: true -> false` or web `forwarded_headers: Some(false) -> default true`, `#6289`).
pub(crate) fn collect_share_overwrite_loosening_warnings(
    existing: Option<&hogman_hostd::config::LocalShareSpec>,
    slug: &str,
    new_target: &PublishShareTarget,
    new_direct_only: bool,
) -> Vec<String> {
    let Some(existing) = existing else {
        return Vec::new();
    };
    let safe_slug = sanitize_cli_display(slug);
    let mut warnings = Vec::new();
    if existing.direct_only
        && !new_direct_only
        && !matches!(new_target, PublishShareTarget::Game { .. })
    {
        warnings.push(format!(
            "Warning: replacing share '{safe_slug}' clears its existing direct_only = true setting (pass --direct-only or use 'hogman apply' to preserve hogman.toml settings)."
        ));
    }
    if existing.forwarded_headers == Some(false)
        && matches!(new_target, PublishShareTarget::Web { .. })
    {
        warnings.push(format!(
            "Warning: replacing share '{safe_slug}' resets forwarded_headers to default true (use 'hogman apply' to preserve hogman.toml settings)."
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
            "usage: `hogman share <name> <target> [--pen <pen>]` or `hogman share <list|assign>`"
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

    if args.direct_only && args.game.is_some() {
        bail!("game shares are already direct-only");
    }

    let target = infer_publish_target(&raw_target, args.game)?;

    #[cfg(not(unix))]
    if matches!(target, PublishShareTarget::Folder { .. }) {
        bail!(
            "folder shares are not yet supported on non-Unix platforms (pending native reparse-point confinement)"
        );
    }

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
    // `hogman share` warns if it loosens `direct_only = true` or `forwarded_headers = false`
    // (`@swinherd` `#6289` nit).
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

    let mut out = publish_host_share(
        &mut store,
        &keychain,
        PublishHostShareRequest {
            pen_target: pen_target.clone(),
            slug: name.clone(),
            target,
            display_name: None,
            direct_only: args.direct_only,
            shares_file_override: None,
            pid_file_override: None,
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

    // Unified single-daemon hosting (`G2`, `G8`, `#4665` §3): never write plaintext workstation
    // `hostd.json` / `hostd.key` or install `ServiceKind::Hostd`. Ensure `hogman-daemon` is
    // installed/started instead; its debounced `pens/*/shares.json` watcher picks up the share.
    super::service::maybe_auto_setup_daemon_on_share(ctx, args.offline);

    let daemon_running = crate::daemon::is_daemon_running(&ctx.state_dir);
    if daemon_running && !out.hostd_signaled && out.hostd_pid.is_none() {
        out.hostd_signal_note = Some(crate::ops::DAEMON_AUTO_RELOAD_NOTE.to_owned());
    }

    // Non-TLS share kinds (`Game`, `Stream`) NEVER wait for HTTPS certificates (#4441, RT-9).
    if !out.kind.requires_cert_grant() {
        let connect_cmd = format!(
            "hogman game connect --pen {} {}",
            sanitize_cli_display(&pen_target.display_target()),
            sanitize_cli_display(&out.slug),
        );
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
                    "shares_file": out.shares_file,
                    "shares_seq": out.shares_seq,
                    "gmk_epoch": out.gmk_epoch,
                    "registry_synced": out.registry_synced,
                    "hostd_signaled": out.hostd_signaled,
                    "hostd_pid": out.hostd_pid,
                    "hostd_signal_note": out.hostd_signal_note,
                    "connect_command": connect_cmd,
                    "cert_status": serde_json::Value::Null,
                }))?
            );
        } else {
            let use_color = super::style::stdout_color(ctx.json);
            println!(
                "{} {}",
                super::style::ok("Ready:", use_color),
                super::style::code(&connect_cmd, use_color)
            );
        }
        return Ok(());
    }

    // Web / Folder shares: strictly validate `0600` + `O_NOFOLLOW` + owner-UID `cert_status.json`.
    let cert_status_path = default_cert_status_path(&out.shares_file);
    let waited = !args.offline && (out.hostd_signaled || daemon_running) && !args.no_wait;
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
                "hostd_signaled": out.hostd_signaled,
                "hostd_pid": out.hostd_pid,
                "hostd_signal_note": out.hostd_signal_note,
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
            if (!daemon_running || ctx.verbose)
                && let Some(ref note) = out.hostd_signal_note
            {
                println!("  Note: {}", sanitize_cli_display(note));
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
        None,
        offline,
        ctx.allow_insecure_http,
    )
    .await?;

    if ctx.json {
        println!("{}", serde_json::to_string_pretty(&out)?);
    } else if ctx.verbose {
        println!(
            "Unshared '{}' ({}) from '{}' (shares_seq={}, registry_synced={}, hostd_signaled={}).",
            sanitize_cli_display(&out.slug),
            sanitize_cli_display(&out.fqdn),
            sanitize_cli_display(&pen_target.display_target()),
            out.shares_seq,
            out.registry_synced,
            out.hostd_signaled,
        );
        if let Some(ref note) = out.hostd_signal_note {
            println!("  Note: {}", sanitize_cli_display(note));
        }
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
        ShareCommand::Pac {
            pen,
            port,
            apex,
            no_fail_closed,
        } => {
            crate::dev_guard::reject_prod_domain_in_dev_client("apex", &apex)?;
            let entry = PacPenEntry::new(pen, apex, port)?;
            let script = generate_static_pac(&[entry], !no_fail_closed)?;
            print!("{script}");
            Ok(())
        }
        ShareCommand::Add {
            pen,
            share,
            host_pubkey,
            display_name,
            grant_id,
            offline,
        } => {
            let mut store = ClientStore::open(ctx.state_dir.clone())?;
            let keychain = SessionDeviceKeychains::open(&ctx.state_dir)?;
            if let Ok(rec) = resolve_pen(&store, &pen) {
                let gid = rec.group_id;
                let pw_source = super::owner_unlock::PasswordSource::from_cli(
                    ctx.password_file.as_deref(),
                    ctx.json,
                );
                super::owner_unlock::reconcile_and_unlock_pen_record(
                    &mut store,
                    &keychain,
                    gid,
                    true,
                    &pw_source,
                )?;
            }
            let out = add_share(
                &mut store,
                &keychain,
                &pen,
                &share,
                &host_pubkey,
                display_name,
                grant_id,
                offline,
                ctx.allow_insecure_http,
            )
            .await?;

            if ctx.json {
                println!("{}", serde_json::to_string_pretty(&out)?);
            } else if ctx.verbose {
                println!(
                    "Added share '{}' ({}) hosted by {} (dir_seq={}, registry_synced={}).",
                    sanitize_cli_display(&out.share_key),
                    sanitize_cli_display(&out.url),
                    out.host_pubkey.to_hex(),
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
                    "Added share '{}' ({}) hosted by [{}]{offline_note}.",
                    sanitize_cli_display(&out.share_key),
                    sanitize_cli_display(&out.url),
                    super::style::short_hex_fingerprint(&out.host_pubkey.to_hex()),
                );
            }
            Ok(())
        }
        ShareCommand::Remove {
            pen,
            share,
            offline,
        } => {
            let mut store = ClientStore::open(ctx.state_dir.clone())?;
            let keychain = SessionDeviceKeychains::open(&ctx.state_dir)?;
            if let Ok(rec) = resolve_pen(&store, &pen) {
                let gid = rec.group_id;
                let pw_source = super::owner_unlock::PasswordSource::from_cli(
                    ctx.password_file.as_deref(),
                    ctx.json,
                );
                super::owner_unlock::reconcile_and_unlock_pen_record(
                    &mut store,
                    &keychain,
                    gid,
                    true,
                    &pw_source,
                )?;
            }
            let out = remove_share(
                &mut store,
                &keychain,
                &pen,
                &share,
                offline,
                ctx.allow_insecure_http,
            )
            .await?;

            if ctx.json {
                println!("{}", serde_json::to_string_pretty(&out)?);
            } else if ctx.verbose {
                println!(
                    "Removed share '{}' ({}) from pen '{}' (dir_seq={}, registry_synced={}).",
                    sanitize_cli_display(&out.share_key),
                    sanitize_cli_display(&out.fqdn),
                    sanitize_cli_display(&out.pen_slug),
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
                    "Removed share '{}' ({}) from pen '{}'{offline_note}.",
                    sanitize_cli_display(&out.share_key),
                    sanitize_cli_display(&out.fqdn),
                    sanitize_cli_display(&out.pen_slug),
                );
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
            let keychain = SessionDeviceKeychains::open(&ctx.state_dir)?;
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
                    &keychain,
                    gid,
                    true,
                    &pw_source,
                )?;
            }
            let out = assign_share(
                &mut store,
                &keychain,
                &resolved.pen,
                &slug,
                &device,
                display_name,
                offline,
                ctx.allow_insecure_http,
            )
            .await?;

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
    }
}

struct ShareListItem {
    share_key: String,
    share_slug: String,
    fqdn: String,
    url: String,
    display_name: String,
    kind: HostShareKind,
    game_proto: Option<hogman_dag::GameProtocol>,
    default_port: Option<u16>,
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
                game_proto: r.game_proto,
                default_port: r.default_port,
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
            game_proto: None,
            default_port: None,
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
                    HostShareKind::Game => Some(true),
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
                "game_proto": r.game_proto,
                "default_port": r.default_port,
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
        HostShareKind::Game => Some("game (direct-only)".to_owned()),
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

pub(crate) fn format_publish_hostd_shares_output(
    out: &PublishHostdSharesOutcome,
    json: bool,
    verbose: bool,
) -> anyhow::Result<String> {
    if json {
        return Ok(serde_json::to_string_pretty(out)?);
    }

    let safe_pen = sanitize_cli_display(&out.pen_slug);
    let offline_note = if out.registry_synced {
        ""
    } else {
        " (offline)"
    };
    let host_label = if verbose {
        format!("host_pubkey={}", out.host_pubkey.to_hex())
    } else {
        format!(
            "host [{}]",
            super::style::short_hex_fingerprint(&out.host_pubkey.to_hex())
        )
    };
    let status_verb = if out.changed {
        if out.shares.is_empty() {
            "Published 0 shares (cleared)"
        } else if out.shares.len() == 1 {
            "Published 1 share"
        } else {
            "Published shares"
        }
    } else {
        "Shares unchanged"
    };
    let count_suffix = if out.changed && out.shares.len() > 1 {
        format!(" ({})", out.shares.len())
    } else if !out.changed {
        format!(" ({} share(s))", out.shares.len())
    } else {
        String::new()
    };
    let trailing = if out.shares.is_empty() { "." } else { ":" };
    let mut lines = Vec::with_capacity(out.shares.len() + 1);
    if verbose {
        lines.push(format!(
            "{status_verb}{count_suffix} for pen '{safe_pen}' ({host_label}, gmk_epoch={}, shares_seq={}, changed={}, registry_synced={}){trailing}",
            out.gmk_epoch, out.shares_seq, out.changed, out.registry_synced,
        ));
    } else {
        lines.push(format!(
            "{status_verb}{count_suffix} for pen '{safe_pen}' ({host_label}, gmk_epoch={}, shares_seq={}){offline_note}{trailing}",
            out.gmk_epoch, out.shares_seq,
        ));
    }

    for share in &out.shares {
        let kind_label = match share.kind {
            HostShareKind::Web => "web".to_owned(),
            HostShareKind::Folder => "folder".to_owned(),
            HostShareKind::Game => match (share.game_proto, share.default_port) {
                (Some(proto), Some(port)) => format!("game {}:{}", proto.as_str(), port),
                (Some(proto), None) => format!("game {}", proto.as_str()),
                _ => "game".to_owned(),
            },
            HostShareKind::Stream => "stream".to_owned(),
        };
        lines.push(format!(
            "  {}  [{}]",
            sanitize_cli_display(&share.fqdn),
            sanitize_cli_display(&kind_label),
        ));
    }

    Ok(lines.join("\n"))
}

pub(super) async fn run_hostd(ctx: &CliContext, action: HostdCommand) -> anyhow::Result<()> {
    match action {
        HostdCommand::InitConfig(args) => {
            let super::HostdInitConfigArgs {
                pen,
                out,
                key_out,
                acme_ns1,
                no_acme,
                acme_dir,
                acme_storage_dir,
                acme_contact,
                bind_addrs,
                force,
            } = *args;
            let mut store = ClientStore::open(ctx.state_dir.clone())?;
            let keychain = open_device_keychains(&ctx.state_dir)?;
            let resolved = resolve_effective_pen_arg(&store, &ctx.config, pen.as_deref(), true)?;
            note_implicit_pen(ctx, &resolved);
            let resolved_pen = resolved.pen;
            let out_path = out.unwrap_or_else(|| ctx.state_dir.join("hostd.json"));
            let key_out_path = key_out.unwrap_or_else(|| ctx.state_dir.join("hostd.key"));
            let effective_acme_ns1 = match (acme_ns1, no_acme) {
                (Some(explicit), _) => Some(explicit),
                (None, true) => None,
                (None, false) => {
                    let rec = resolve_pen(&store, &resolved_pen)?;
                    default_acme_ns1_for_init_config(&rec.registry_url, ctx.allow_insecure_http)
                }
            };
            let res = init_hostd_config(
                &mut store,
                &keychain,
                InitHostdConfigRequest {
                    pen: resolved_pen,
                    out_path,
                    key_out_path,
                    acme_ns1: effective_acme_ns1,
                    acme_dir,
                    acme_storage_dir,
                    acme_contact,
                    bind_addrs,
                    allow_insecure_http: ctx.allow_insecure_http,
                    force,
                },
            )?;

            if ctx.json {
                println!("{}", serde_json::to_string_pretty(&res)?);
            } else if ctx.verbose {
                println!(
                    "Wrote 0600 hostd config {} and 0600 key {} for pen '{}' (host_pubkey={}).",
                    res.config_path.display(),
                    res.key_path.display(),
                    sanitize_cli_display(&res.pen_slug),
                    res.host_pubkey.to_hex(),
                );
            } else {
                println!(
                    "Initialized hostd config for pen '{}' (host [{}]):",
                    sanitize_cli_display(&res.pen_slug),
                    super::style::short_hex_fingerprint(&res.host_pubkey.to_hex()),
                );
                println!("  Config: {} (0600)", res.config_path.display());
                println!("  Key:    {} (0600)", res.key_path.display());
            }
            Ok(())
        }
        HostdCommand::PublishShares {
            config,
            pen,
            key_file,
            shares_file,
            streams_file,
            offline,
        } => {
            let mut store = ClientStore::open(ctx.state_dir.clone())?;
            let keychain = open_hot_keychain(&ctx.state_dir)?;
            let out = publish_hostd_shares(
                &mut store,
                &keychain,
                PublishHostdSharesRequest {
                    config_path: config,
                    pen,
                    key_file_override: key_file,
                    shares_file_override: shares_file,
                    streams_file_override: streams_file,
                    offline,
                    allow_insecure_http: ctx.allow_insecure_http,
                },
            )
            .await?;

            let rendered = format_publish_hostd_shares_output(&out, ctx.json, ctx.verbose)?;
            println!("{rendered}");
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hogman_hostd::config::LocalShareSpec;

    fn sample_web_target() -> PublishShareTarget {
        PublishShareTarget::Web {
            url: "http://127.0.0.1:8080".to_owned(),
            upstream_host: None,
            upstream_ca_pem: None,
            upstream_cert_sha256: None,
            upstream_server_name: None,
            identity_headers: false,
            allow_lan_identity_headers: false,
        }
    }

    fn sample_folder_target() -> PublishShareTarget {
        PublishShareTarget::Folder {
            root_dir: PathBuf::from("/tmp/example"),
            allow_directory_listing: true,
            download_only: false,
            trusted_site: false,
        }
    }

    fn sample_game_target() -> PublishShareTarget {
        PublishShareTarget::Game {
            proto: hogman_dag::GameProtocol::Udp,
            backend_addr: "127.0.0.1:2456".to_owned(),
            default_port: None,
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

        // 4. Existing `direct_only: true` replaced with `--game` (always direct-only) -> silent.
        assert!(
            collect_share_overwrite_loosening_warnings(
                Some(&existing_direct),
                "app",
                &sample_game_target(),
                false
            )
            .is_empty()
        );

        // 5. Existing folder `direct_only: true` replaced with folder `direct_only: false` -> warns.
        let existing_folder_direct =
            LocalShareSpec::folder("docs", Path::new("/tmp/example"), true).with_direct_only(true);
        let folder_warns = collect_share_overwrite_loosening_warnings(
            Some(&existing_folder_direct),
            "docs",
            &sample_folder_target(),
            false,
        );
        assert_eq!(folder_warns.len(), 1);
        assert!(folder_warns[0].contains("direct_only = true"));

        // 6. Existing web share with `forwarded_headers: Some(false)` replaced -> warns.
        let existing_no_fwd =
            LocalShareSpec::web("app", "http://127.0.0.1:8080").with_forwarded_headers(false);
        let fwd_warns = collect_share_overwrite_loosening_warnings(
            Some(&existing_no_fwd),
            "app",
            &sample_web_target(),
            false,
        );
        assert_eq!(fwd_warns.len(), 1);
        assert!(fwd_warns[0].contains("forwarded_headers"));
        assert!(fwd_warns[0].contains("hogman apply"));

        // 7. Existing web share with BOTH `direct_only: true` and `forwarded_headers: Some(false)`
        //    replaced with default imperative web share -> emits both warnings.
        let existing_both = LocalShareSpec::web("app", "http://127.0.0.1:8080")
            .with_direct_only(true)
            .with_forwarded_headers(false);
        let both_warns = collect_share_overwrite_loosening_warnings(
            Some(&existing_both),
            "app",
            &sample_web_target(),
            false,
        );
        assert_eq!(both_warns.len(), 2);
        assert!(both_warns.iter().any(|w| w.contains("direct_only = true")));
        assert!(both_warns.iter().any(|w| w.contains("forwarded_headers")));

        // 8. Existing web share with default `forwarded_headers: None` -> silent.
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
        assert!(should_emit_ct_log_notice_before_write(&store, &state_dir, &gid));

        // 3. Only a Game share in shares.json -> notice STILL SHOULD emit on first HTTPS share!
        let shares_path = default_shares_file_path(&state_dir, &gid);
        save_local_shares_file(
            &shares_path,
            &LocalSharesFile {
                version: LOCAL_SHARES_FILE_VERSION,
                pen_slug: Some("myfarm".to_owned()),
                shares: vec![LocalShareSpec::game("mcraft", "tcp", "127.0.0.1:25565")],
            },
        )
        .unwrap();
        assert!(should_emit_ct_log_notice_before_write(&store, &state_dir, &gid));

        // 4. After emitting once -> `ct_log_notice_shown = true`, never spammed again!
        emit_ct_log_notice_once(&mut store, &gid, "photos--myfarm.p.hogpen.network", false);
        assert!(store.get_pen(&gid).unwrap().ct_log_notice_shown);
        assert!(!should_emit_ct_log_notice_before_write(&store, &state_dir, &gid));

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
        assert!(!should_emit_ct_log_notice_before_write(&store, &state_dir, &gid));

        let _ = std::fs::remove_dir_all(&state_dir);
    }
}
