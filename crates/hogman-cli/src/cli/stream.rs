//! CLI handlers and shared peer/target resolution for direct-first `ALPN_STREAM` tunnels:
//! - `hogman listen [--pen <slug>] <service> <target> --allow-peer <peer> [...] [--allow-sensitive-port] [--allow-relay]`
//! - `hogman dial [--pen <slug>] <service> --peer <peer> [--bind <127.0.0.1:0 | /path.sock>] [--http] [--json] [--allow-relay]`

#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::path::{Component, Path, PathBuf};
#[cfg(unix)]
use std::sync::Arc;
#[cfg(unix)]
use std::time::Duration;

use anyhow::bail;
#[cfg(unix)]
use serde::Serialize;

use hogman_dag::{
    AuthorityState, DirectorySnapshot, Ed25519PublicKey, format_device_name_for_render,
    normalize_member_handle, sanitize_device_name_for_render,
};
use hogman_hostd::ssrf::unmap_ip;

use crate::ops::device_name_matches_query;

use super::CliContext;
use super::terminal::sanitize_cli_display;

/// Parsed loopback TCP or absolutized Unix domain socket endpoint argument.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamEndpointArg {
    Tcp(SocketAddr),
    Unix(PathBuf),
}

/// Verified Layer-0 peer resolved once at CLI startup from either a 64-hex `peer_id`
/// or an unambiguous `@handle/device` selector.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedStreamPeer {
    pub peer_id: Ed25519PublicKey,
    pub handle: Option<String>,
    pub device_name: Option<String>,
    pub is_host: bool,
    pub short_fingerprint: String,
}

impl ResolvedStreamPeer {
    /// Human-readable label for startup audit output on stderr.
    pub fn display_label(&self) -> String {
        let hex = self.peer_id.to_hex();
        match (&self.handle, &self.device_name) {
            (Some(h), Some(d)) => format!(
                "{hex} (@{}/{} [{}])",
                sanitize_cli_display(h),
                sanitize_cli_display(d),
                self.short_fingerprint
            ),
            _ => format!("{hex} ([{}])", self.short_fingerprint),
        }
    }
}

fn short_fingerprint(pk: &Ed25519PublicKey) -> String {
    let hex_str = pk.to_hex().to_ascii_uppercase();
    format!("{}-{}", &hex_str[0..4], &hex_str[4..8])
}

/// Resolves a CLI `--allow-peer` / `--peer` argument strictly against verified Layer-0
/// `state.active_devices()` and decrypted `DirectorySnapshot`:
/// - Accepts a 64-hex `Ed25519PublicKey` (verified active in `state`; if `require_host`,
///   verified `state.is_host_active`).
/// - Accepts `@handle/device` or `handle/device` (strips optional single leading `@`, splits
///   on first `/`, matches `normalize_member_handle` + `device_name_matches_query`).
/// - Fails closed on ambiguity, listing every matching active device's `[XXXX-XXXX]`
///   short fingerprint AND full 64-hex `peer_id` so the user can disambiguate cleanly.
pub fn resolve_stream_peer_arg(
    state: &AuthorityState,
    directory: Option<&DirectorySnapshot>,
    raw: &str,
    require_host: bool,
) -> anyhow::Result<ResolvedStreamPeer> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("peer selector must not be empty (expected 64-hex peer_id or @handle/device)");
    }

    // 1. Exact 64-hex Ed25519PublicKey.
    if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        let pk = Ed25519PublicKey::from_hex(&trimmed.to_ascii_lowercase())?;
        pk.validate()?;
        if state.revoked_pubkeys().contains(&pk) {
            bail!("peer {} has been revoked in this pen", pk.to_hex());
        }
        let Some(dev_rec) = state.active_devices().get(&pk) else {
            bail!("peer {} is not an active device in this pen", pk.to_hex());
        };
        let is_host = dev_rec.is_host && state.is_host_active(&pk);
        if require_host && !is_host {
            bail!(
                "peer {} is not an active server (is_host=true) in this pen",
                pk.to_hex()
            );
        }
        let profile = directory.and_then(|d| d.members.get(&pk));
        return Ok(ResolvedStreamPeer {
            peer_id: pk,
            handle: profile.map(|p| sanitize_device_name_for_render(&p.handle)),
            device_name: profile.map(|p| format_device_name_for_render(&p.device_name, &pk)),
            is_host,
            short_fingerprint: short_fingerprint(&pk),
        });
    }

    // 2. `@handle/device` or `handle/device`.
    let stripped = trimmed.strip_prefix('@').unwrap_or(trimmed);
    let Some((raw_handle, raw_device)) = stripped.split_once('/') else {
        bail!(
            "invalid peer selector '{}': expected a 64-hex peer_id or @handle/device",
            sanitize_cli_display(trimmed)
        );
    };
    let dev_query = raw_device.trim();
    if raw_handle.trim().is_empty() || dev_query.is_empty() {
        bail!(
            "invalid peer selector '{}': expected a 64-hex peer_id or @handle/device",
            sanitize_cli_display(trimmed)
        );
    }

    let norm_handle = normalize_member_handle(raw_handle.trim())?;
    let Some(dir) = directory else {
        bail!(
            "no decrypted pen directory available to resolve '{}'; run `hogman sync` or pass a 64-hex peer_id",
            sanitize_cli_display(trimmed)
        );
    };

    let mut matches: Vec<ResolvedStreamPeer> = Vec::new();
    for (pk, dev_rec) in state.active_devices() {
        let Some(profile) = dir.members.get(pk) else {
            continue;
        };
        if normalize_member_handle(&profile.handle).ok().as_deref() != Some(norm_handle.as_str()) {
            continue;
        }
        if !device_name_matches_query(&profile.device_name, dev_query) {
            continue;
        }
        matches.push(ResolvedStreamPeer {
            peer_id: *pk,
            handle: Some(norm_handle.clone()),
            device_name: Some(format_device_name_for_render(&profile.device_name, pk)),
            is_host: dev_rec.is_host && state.is_host_active(pk),
            short_fingerprint: short_fingerprint(pk),
        });
    }
    matches.sort_by_key(|m| *m.peer_id.as_bytes());

    match matches.len() {
        0 => {
            let revoked_match = dir.members.iter().any(|(pk, profile)| {
                state.revoked_pubkeys().contains(pk)
                    && normalize_member_handle(&profile.handle).ok().as_deref()
                        == Some(norm_handle.as_str())
                    && device_name_matches_query(&profile.device_name, dev_query)
            });
            if revoked_match {
                bail!(
                    "peer '@{}/{}' matches a revoked device in this pen",
                    sanitize_cli_display(&norm_handle),
                    sanitize_cli_display(dev_query)
                );
            }
            bail!(
                "no active device matching '@{}/{}' found in pen directory",
                sanitize_cli_display(&norm_handle),
                sanitize_cli_display(dev_query)
            );
        }
        1 => {
            let chosen = matches.remove(0);
            if require_host && !chosen.is_host {
                bail!(
                    "peer '@{}/{}' [{}] ({}) is not an active server (is_host=true) in this pen",
                    sanitize_cli_display(&norm_handle),
                    sanitize_cli_display(chosen.device_name.as_deref().unwrap_or(dev_query)),
                    chosen.short_fingerprint,
                    chosen.peer_id.to_hex()
                );
            }
            Ok(chosen)
        }
        n => {
            let mut lines = String::new();
            for cand in &matches {
                let role = if cand.is_host { "SERVER" } else { "personal" };
                lines.push_str(&format!(
                    "\n  - @{}/{} [{}] ({role}) peer_id={}",
                    sanitize_cli_display(&norm_handle),
                    sanitize_cli_display(cand.device_name.as_deref().unwrap_or(dev_query)),
                    cand.short_fingerprint,
                    cand.peer_id.to_hex()
                ));
            }
            bail!(
                "peer selector '{}' is ambiguous ({n} matching active devices):{lines}\npass an exact 64-hex peer_id to disambiguate",
                sanitize_cli_display(trimmed)
            );
        }
    }
}

/// Resolves the target remote host for `hogman dial <service>` when `--peer` is omitted (`RT-9`).
///
/// Queries [`crate::ops::resolve_effective_stream_services`] excluding `self`
/// (`host_peer_id != rec.device_pubkey`):
/// - **0 matches:** fails closed with guidance to pass `--peer <peer>`.
/// - **1 unique match:** returns that host's verified [`ResolvedStreamPeer`].
/// - **>= 2 matches:** fails closed on ambiguity, listing each competing
///   `@handle/device (<12-hex>)` host and requiring explicit `--peer`.
///
/// Discovery hints (`http_identity`, `allow_relay`) are strictly display-only and NEVER
/// auto-enable `--http` or `--allow-relay`.
/// Formats a sanitized stderr notice identifying the host auto-resolved from
/// `SignedHostShares` discovery when `hogman dial <service>` is invoked without `--peer`
/// (`#5890`). Always emitted on stderr (never stdout) so `--json` pipelines stay clean.
#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) fn format_auto_resolved_stream_peer_notice(
    service: &str,
    peer: &ResolvedStreamPeer,
) -> String {
    let target = match (&peer.handle, &peer.device_name) {
        (Some(handle), Some(dev)) => format!(
            "@{}/{} [{}]",
            sanitize_cli_display(handle),
            sanitize_cli_display(dev),
            sanitize_cli_display(&peer.short_fingerprint),
        ),
        (Some(handle), None) => format!(
            "@{} [{}]",
            sanitize_cli_display(handle),
            sanitize_cli_display(&peer.short_fingerprint),
        ),
        _ => format!("[{}]", sanitize_cli_display(&peer.short_fingerprint)),
    };
    format!(
        "Resolved stream '{}' -> {} (pin --peer for sensitive services)",
        sanitize_cli_display(service),
        target,
    )
}

#[cfg_attr(not(unix), allow(dead_code))]
pub fn resolve_stream_dial_peer_from_discovery(
    state: &AuthorityState,
    rec: &crate::state::PenClientRecord,
    service: &str,
) -> anyhow::Result<ResolvedStreamPeer> {
    let matches: Vec<crate::ops::ResolvedStreamService> =
        crate::ops::resolve_effective_stream_services(state, rec)
            .into_iter()
            .filter(|s| s.slug == service && s.host_peer_id != rec.device_pubkey)
            .collect();

    match matches.len() {
        0 => bail!(
            "no active host advertises stream '{}' in pen '{}'; pass --peer <peer> for unadvertised or ephemeral listeners",
            sanitize_cli_display(service),
            sanitize_cli_display(&rec.pen_slug),
        ),
        1 => {
            let svc = &matches[0];
            Ok(ResolvedStreamPeer {
                peer_id: svc.host_peer_id,
                handle: svc
                    .host_handle
                    .as_deref()
                    .map(sanitize_device_name_for_render),
                device_name: svc
                    .host_device_name
                    .as_deref()
                    .map(|d| format_device_name_for_render(d, &svc.host_peer_id)),
                is_host: true,
                short_fingerprint: short_fingerprint(&svc.host_peer_id),
            })
        }
        n => {
            let mut lines = String::new();
            for svc in &matches {
                let hex = svc.host_peer_id.to_hex();
                let prefix12 = &hex[..12];
                let label = match (&svc.host_handle, &svc.host_device_name) {
                    (Some(h), Some(d)) => format!(
                        "@{}/{} ({prefix12}) peer_id={hex}",
                        sanitize_cli_display(&sanitize_device_name_for_render(h)),
                        sanitize_cli_display(&format_device_name_for_render(d, &svc.host_peer_id)),
                    ),
                    _ => format!("({prefix12}) peer_id={hex}"),
                };
                lines.push_str(&format!("\n  - {label}"));
            }
            bail!(
                "multiple active hosts ({n}) advertise stream '{}' in pen '{}':{lines}\npass --peer <peer> to disambiguate",
                sanitize_cli_display(service),
                sanitize_cli_display(&rec.pen_slug),
            );
        }
    }
}

/// Parses a `<target>` (for `hogman listen`) or `--bind` (for `hogman dial`) argument into
/// either a loopback `SocketAddr` or an absolutized Unix domain socket `PathBuf`.
pub fn parse_stream_endpoint_arg(
    raw: &str,
    allow_port_zero: bool,
) -> anyhow::Result<StreamEndpointArg> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        bail!("endpoint argument must be a non-empty loopback IP:port or Unix socket path");
    }

    if let Ok(addr) = trimmed.parse::<SocketAddr>() {
        let ip = unmap_ip(addr.ip());
        if !ip.is_loopback() {
            bail!("refusing non-loopback TCP address {addr}; loopback (127.0.0.1 or [::1]) ONLY");
        }
        if !allow_port_zero && addr.port() == 0 {
            bail!("TCP target port must be in 1..=65535, got 0");
        }
        return Ok(StreamEndpointArg::Tcp(SocketAddr::new(ip, addr.port())));
    }

    // Reject obvious hostname:port typos (like `localhost:22` or `example.com:80`) rather than
    // treating them as a relative Unix socket filename.
    if !trimmed.contains('/')
        && !trimmed.contains('\\')
        && trimmed.contains(':')
        && !trimmed.ends_with(".sock")
    {
        bail!(
            "invalid TCP address '{}': expected a loopback IP literal (127.0.0.1:<port> or [::1]:<port>) or a Unix socket path",
            sanitize_cli_display(trimmed)
        );
    }

    if trimmed.starts_with('@') {
        bail!("abstract Unix sockets are forbidden; use a filesystem path");
    }
    if trimmed.ends_with('/') {
        bail!("Unix socket path must name a socket file, not a directory");
    }

    let raw_path = Path::new(trimmed);
    if raw_path
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        bail!(
            "Unix socket path '{}' must not contain '..'",
            sanitize_cli_display(trimmed)
        );
    }

    let abs_path = if raw_path.is_absolute() {
        normalize_curdir_components(raw_path)
    } else {
        let cwd = std::env::current_dir()?;
        normalize_curdir_components(&cwd.join(raw_path))
    };
    if abs_path.parent().is_none() || abs_path == Path::new("/") {
        bail!(
            "Unix socket path '{}' must have a parent directory",
            sanitize_cli_display(trimmed)
        );
    }

    Ok(StreamEndpointArg::Unix(abs_path))
}

fn normalize_curdir_components(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        if matches!(comp, Component::CurDir) {
            continue;
        }
        out.push(comp.as_os_str());
    }
    out
}

#[cfg(unix)]
#[derive(Debug, Serialize)]
struct StreamDialBindJson {
    addr: String,
    relayed: bool,
}

#[cfg(unix)]
fn build_standalone_dial_guard(
    state_dir: &Path,
    endpoint: &hogman_net::endpoint::ManagedPenEndpoint,
) -> hogman_hostd::ssrf::DialGuard {
    use hogman_net::transport::PenTransport;

    let mut prefixes = vec![state_dir.to_path_buf()];
    if let Ok(canon) = std::fs::canonicalize(state_dir)
        && !prefixes.contains(&canon)
    {
        prefixes.push(canon);
    }
    let guard = hogman_hostd::ssrf::DialGuard::new().with_forbidden_unix_prefixes(prefixes);
    for addr in endpoint
        .bound_sockets()
        .into_iter()
        .chain(endpoint.local_addr().direct_addrs)
    {
        guard.add_forbidden_port(addr.port());
    }
    guard
}

#[cfg(unix)]
fn build_standalone_registry_http_client(
    state_dir: &Path,
    registry_url: &url::Url,
    allow_insecure_http: bool,
) -> anyhow::Result<reqwest::Client> {
    let proxy = crate::config::load_configured_proxy(state_dir, allow_insecure_http)?;
    let builder = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
        .https_only(!allow_insecure_http);
    let builder = crate::config::apply_proxy_for_upstream(builder, registry_url, proxy.as_ref())?;
    Ok(builder.build()?)
}

#[cfg(unix)]
fn verify_pen_active_and_load_state(
    store: &mut crate::state::ClientStore,
    pen_slug: &str,
) -> anyhow::Result<(crate::state::PenClientRecord, AuthorityState)> {
    let rec = crate::ops::resolve_pen(store, pen_slug)?.clone();
    match rec.status {
        crate::state::PenLifecycleStatus::Active => {}
        crate::state::PenLifecycleStatus::Quarantined { .. } => {
            bail!(
                "pen '{}' is quarantined; run `hogman recover --pen {}` first",
                rec.pen_slug,
                rec.pen_slug
            );
        }
        crate::state::PenLifecycleStatus::PendingDelete { .. } => {
            bail!(
                "pen '{}' is pending deletion; run `hogman pen cancel-delete {}` first",
                rec.pen_slug,
                rec.pen_slug
            );
        }
        crate::state::PenLifecycleStatus::Frozen { .. } => {
            bail!(
                "pen '{}' is frozen due to a security conflict; run `hogman recover --pen {}` with your 24-word recovery phrase",
                rec.pen_slug,
                rec.pen_slug
            );
        }
    }
    let state = store
        .load_pen_authority_log(&rec.group_id)?
        .ok_or_else(|| {
            anyhow::anyhow!(
                "no local pen state found for '{}'; run `hogman sync --pen {}` first",
                rec.pen_slug,
                rec.pen_slug
            )
        })?;
    if state.is_frozen() {
        bail!(
            "pen '{}' is frozen due to a security conflict; run `hogman recover --pen {}` with your 24-word recovery phrase",
            rec.pen_slug,
            rec.pen_slug
        );
    }
    if state.is_pending_delete() {
        bail!(
            "pen '{}' is pending deletion; run `hogman pen cancel-delete {}` first",
            rec.pen_slug,
            rec.pen_slug
        );
    }
    Ok((rec, state))
}

#[cfg(unix)]
#[derive(Debug, Serialize)]
struct StreamListenListJson {
    #[serde(skip_serializing_if = "Option::is_none")]
    pen: Option<String>,
    daemon_running: bool,
    services: Vec<crate::daemon::StreamServiceListEntry>,
}

#[cfg(unix)]
#[derive(Debug, Serialize)]
struct StreamListenPersistJson {
    pen: String,
    group_id: String,
    service: String,
    target: String,
    persistent: bool,
    allowed_peers_count: usize,
    http_identity: bool,
    allow_relay: bool,
    log_requests: bool,
    shares_seq: u64,
    gmk_epoch: u64,
    registry_synced: bool,
    daemon_reloaded: bool,
}

#[cfg(unix)]
#[derive(Debug, Serialize)]
struct StreamListenRemoveJson {
    pen: String,
    group_id: String,
    service: String,
    removed: bool,
    shares_seq: u64,
    gmk_epoch: u64,
    registry_synced: bool,
    daemon_reloaded: bool,
}

#[cfg(unix)]
#[derive(Debug, Serialize)]
struct StreamDialListJson {
    #[serde(skip_serializing_if = "Option::is_none")]
    pen: Option<String>,
    daemon_running: bool,
    dials: Vec<crate::daemon::DialListEntry>,
}

#[cfg(unix)]
#[derive(Debug, Serialize)]
struct StreamDialPersistJson {
    pen: String,
    group_id: String,
    name: String,
    service: String,
    peer_id: String,
    bind: String,
    persistent: bool,
    http_mode: bool,
    allow_relay: bool,
    daemon_reloaded: bool,
}

#[cfg(unix)]
#[derive(Debug, Serialize)]
struct StreamDialRemoveJson {
    pen: String,
    group_id: String,
    name: String,
    removed: bool,
    daemon_reloaded: bool,
}

#[cfg(unix)]
fn build_cli_local_dial_guard(state_dir: &Path) -> hogman_hostd::ssrf::DialGuard {
    let mut prefixes = vec![state_dir.to_path_buf()];
    if let Ok(canon) = std::fs::canonicalize(state_dir)
        && !prefixes.contains(&canon)
    {
        prefixes.push(canon);
    }
    let api_dir = crate::daemon::default_api_socket_dir(state_dir);
    let api_sock = crate::daemon::default_api_socket_path(state_dir);
    let api_dial_sock = crate::daemon::default_api_dial_socket_path(state_dir);
    for p in [api_dir, api_sock, api_dial_sock] {
        if !prefixes.contains(&p) {
            prefixes.push(p);
        }
    }
    hogman_hostd::ssrf::DialGuard::new().with_forbidden_unix_prefixes(prefixes)
}

#[cfg(unix)]
fn remove_regular_file_if_exists(path: &Path) -> anyhow::Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_file() => {
            std::fs::remove_file(path)?;
            Ok(())
        }
        Ok(_) => bail!(
            "refusing to remove non-regular/symlink path '{}'",
            sanitize_cli_display(&path.display().to_string())
        ),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err.into()),
    }
}

#[cfg(unix)]
fn format_stream_request_log_line(
    service: &str,
    peer_prefix: &str,
    outcome: &str,
    status: Option<u16>,
) -> String {
    match status {
        Some(code) => format!(
            "[stream] service={} peer={} outcome={} status={code}",
            sanitize_cli_display(service),
            sanitize_cli_display(peer_prefix),
            sanitize_cli_display(outcome),
        ),
        None => format!(
            "[stream] service={} peer={} outcome={}",
            sanitize_cli_display(service),
            sanitize_cli_display(peer_prefix),
            sanitize_cli_display(outcome),
        ),
    }
}

#[cfg(unix)]
fn format_stream_dial_ipc_error(
    ipc_sock: &Path,
    peer_prefix: &str,
    service: &str,
    err: crate::daemon::DaemonIpcError,
) -> anyhow::Error {
    match err {
        crate::daemon::DaemonIpcError::DaemonRejected(reason) => anyhow::anyhow!(
            "stream dial to peer {peer_prefix} service '{}' failed: {reason}",
            sanitize_cli_display(service)
        ),
        crate::daemon::DaemonIpcError::LocalIpc(local_err) => anyhow::anyhow!(
            "hogman daemon (or another standalone tunnel session) holds the state lock, and local daemon IPC via '{}' failed (refusing to bind a conflicting second pen endpoint): {local_err}",
            sanitize_cli_display(&ipc_sock.display().to_string())
        ),
    }
}

#[cfg(unix)]
fn format_stream_listen_ipc_error(
    ipc_sock: &Path,
    service: &str,
    err: crate::daemon::DaemonIpcError,
) -> anyhow::Error {
    match err {
        crate::daemon::DaemonIpcError::DaemonRejected(reason) => anyhow::anyhow!(
            "stream listener registration for service '{}' failed: {reason}",
            sanitize_cli_display(service)
        ),
        crate::daemon::DaemonIpcError::LocalIpc(local_err) => anyhow::anyhow!(
            "hogman daemon (or another standalone tunnel session) holds the state lock, and local daemon IPC via '{}' failed (refusing to bind a conflicting second pen endpoint): {local_err}",
            sanitize_cli_display(&ipc_sock.display().to_string())
        ),
    }
}

#[cfg_attr(not(unix), allow(dead_code))]
fn format_listen_not_host_error(
    rec: &crate::state::PenClientRecord,
    state: &AuthorityState,
    is_owner: bool,
) -> String {
    let profile = rec
        .directory
        .as_ref()
        .and_then(|d| d.members.get(&rec.device_pubkey));
    let device_display = profile
        .map(|p| format_device_name_for_render(&p.device_name, &rec.device_pubkey))
        .unwrap_or_else(|| short_fingerprint(&rec.device_pubkey));
    let handle_display = profile
        .map(|p| sanitize_device_name_for_render(&p.handle))
        .unwrap_or_else(|| "<handle>".to_owned());
    let pen_display = sanitize_cli_display(&rec.pen_slug);
    let cmd = format!(
        "hogman server enable {} {} --pen {}",
        sanitize_cli_display(&handle_display),
        sanitize_cli_display(&device_display),
        pen_display
    );
    if is_owner {
        format!(
            "this device ({}) is not an active server (is_host=true) in pen '{pen_display}'; \
             `hogman listen` requires `is_host=true` on this device (only the pen owner can enable hosting) — \
             run `{cmd}` first",
            sanitize_cli_display(&device_display),
        )
    } else {
        let (owner_handle, _) =
            super::status::resolve_pen_owner_info(Some(state), rec, &state.pk_owner(), false);
        let owner_who = match owner_handle {
            Some(h) => format!(" (@{h})"),
            None => String::new(),
        };
        format!(
            "this device ({}) is not an active server (is_host=true) in pen '{pen_display}'; \
             `hogman listen` requires `is_host=true` on this device, and only the pen owner can enable hosting — \
             ask the pen owner{owner_who} to run `{cmd}`",
            sanitize_cli_display(&device_display),
        )
    }
}

#[cfg(unix)]
async fn run_listen_list(ctx: &CliContext, pen: Option<String>) -> anyhow::Result<()> {
    use crate::daemon::{
        DaemonIpcError, StreamServiceListEntry, default_ipc_socket_path, is_daemon_lock_held,
        list_stream_services_via_daemon_ipc,
    };
    use crate::ops::{LocalStreamsFile, default_streams_file_path, parse_pen_target, resolve_pen};
    use crate::state::{ClientStore, PenLifecycleStatus};

    let (pen_filter_slug, group_id_hex) = if let Some(raw_pen) = pen {
        let store = ClientStore::open_readonly(ctx.state_dir.clone())?;
        let pen_target = parse_pen_target(&raw_pen)?;
        let rec = resolve_pen(&store, &pen_target.pen_slug)?;
        (Some(rec.pen_slug.clone()), Some(rec.group_id.to_hex()))
    } else {
        (None, None)
    };

    let ipc_sock = default_ipc_socket_path(&ctx.state_dir);
    let sock_missing = matches!(
        std::fs::symlink_metadata(&ipc_sock),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound
    );

    let (daemon_running, services) = if sock_missing {
        if is_daemon_lock_held(&ctx.state_dir) {
            bail!(
                "another standalone tunnel session holds daemon.lock without '{}'; cannot query registered listeners",
                sanitize_cli_display(&ipc_sock.display().to_string())
            );
        }
        // Daemon is stopped: read persisted `streams.json` entries across matching active pens.
        let store = ClientStore::open_readonly(ctx.state_dir.clone())?;
        let mut offline_services = Vec::new();
        for rec in store.list_pens() {
            if !matches!(rec.status, PenLifecycleStatus::Active) {
                continue;
            }
            if let Some(ref want_gid) = group_id_hex
                && rec.group_id.to_hex() != *want_gid
            {
                continue;
            }
            let streams_path = default_streams_file_path(&ctx.state_dir, &rec.group_id);
            if let Some(file) = LocalStreamsFile::load_from_file_optional(&streams_path)? {
                for spec in file.streams {
                    let target = spec
                        .target_tcp
                        .map(|a| a.to_string())
                        .or(spec.target_unix)
                        .unwrap_or_default();
                    offline_services.push(StreamServiceListEntry {
                        pen_slug: rec.pen_slug.clone(),
                        group_id: rec.group_id.to_hex(),
                        service: spec.service,
                        target,
                        persistent: true,
                        http_identity: spec.http_identity,
                        allow_relay: spec.allow_relay,
                        log_requests: spec.log_requests,
                        allowed_peers_count: spec.allowed_peers.len(),
                        active_streams: 0,
                        max_concurrent_streams: spec.max_concurrent_streams,
                        max_streams_per_peer: spec.max_streams_per_peer,
                    });
                }
            }
        }
        offline_services.sort_by(|a, b| {
            a.pen_slug
                .cmp(&b.pen_slug)
                .then_with(|| a.service.cmp(&b.service))
        });
        (false, offline_services)
    } else {
        let list = list_stream_services_via_daemon_ipc(&ipc_sock, group_id_hex)
            .await
            .map_err(|err| match err {
                DaemonIpcError::DaemonRejected(reason) => {
                    anyhow::anyhow!("failed listing stream listeners: {reason}")
                }
                DaemonIpcError::LocalIpc(local_err) => anyhow::anyhow!(
                    "failed querying hogman daemon via '{}': {local_err}",
                    sanitize_cli_display(&ipc_sock.display().to_string())
                ),
            })?;
        (true, list)
    };

    if ctx.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&StreamListenListJson {
                pen: pen_filter_slug,
                daemon_running,
                services,
            })?
        );
        return Ok(());
    }

    if services.is_empty() {
        if !daemon_running {
            println!("No stream listeners configured (hogman daemon is not running).");
        } else {
            match pen_filter_slug {
                Some(slug) => println!(
                    "No active stream listeners in pen '{}'.",
                    sanitize_cli_display(&slug)
                ),
                None => println!("No active stream listeners."),
            }
        }
        return Ok(());
    }

    if daemon_running {
        println!("Stream listeners:");
    } else {
        println!("Persistent stream listeners (hogman daemon is not running):");
    }
    for entry in &services {
        let kind = if entry.persistent {
            "persistent"
        } else {
            "ephemeral"
        };
        let mode = if entry.http_identity {
            "http-identity"
        } else {
            "raw"
        };
        let path = if entry.allow_relay { "relay-ok" } else { "direct" };
        let log_tag = if entry.log_requests { " log-requests" } else { "" };
        println!(
            "  {} (pen {}) -> {}  [{kind}, {mode}, {path}{log_tag}, peers={}, streams={}/{} (per-peer max {})]",
            sanitize_cli_display(&entry.service),
            sanitize_cli_display(&entry.pen_slug),
            sanitize_cli_display(&entry.target),
            entry.allowed_peers_count,
            entry.active_streams,
            entry.max_concurrent_streams,
            entry.max_streams_per_peer,
        );
    }
    Ok(())
}

#[cfg(unix)]
async fn run_listen_remove(
    ctx: &CliContext,
    pen: Option<String>,
    service: String,
) -> anyhow::Result<()> {
    use hogman_net::stream::validate_stream_service_slug;

    use crate::daemon::{
        DaemonIpcError, default_ipc_socket_path, reload_streams_via_daemon_ipc,
    };
    use crate::ops::{parse_pen_target, remove_host_stream_service};
    use crate::state::{ClientStore, open_hot_keychain};

    let service = validate_stream_service_slug(&service)?;
    let mut store = ClientStore::open(ctx.state_dir.clone())?;
    let keychain = open_hot_keychain(&ctx.state_dir)?;
    let resolved_pen = ctx.resolve_effective_pen_or_pick(&store, pen.as_deref(), true)?;
    let pen_target = parse_pen_target(&resolved_pen.pen)?;
    let (_rec, _state) = verify_pen_active_and_load_state(&mut store, &pen_target.pen_slug)?;

    let out = remove_host_stream_service(
        &mut store,
        &keychain,
        &pen_target,
        &service,
        false,
        ctx.allow_insecure_http,
    )
    .await?;
    drop(store);

    let ipc_sock = default_ipc_socket_path(&ctx.state_dir);
    let daemon_reloaded = if std::fs::symlink_metadata(&ipc_sock).is_ok() {
        match reload_streams_via_daemon_ipc(&ipc_sock, out.group_id.to_hex()).await {
            Ok(()) => true,
            Err(DaemonIpcError::LocalIpc(_)) => false,
            Err(DaemonIpcError::DaemonRejected(reason)) => {
                bail!("removed from streams.json, but daemon reload failed: {reason}");
            }
        }
    } else {
        false
    };

    if ctx.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&StreamListenRemoveJson {
                pen: out.pen_slug,
                group_id: out.group_id.to_hex(),
                service: out.service,
                removed: true,
                shares_seq: out.shares_seq,
                gmk_epoch: out.gmk_epoch,
                registry_synced: out.registry_synced,
                daemon_reloaded,
            })?
        );
    } else {
        println!(
            "Removed persistent stream listener '{}' from pen '{}'{}.",
            sanitize_cli_display(&out.service),
            sanitize_cli_display(&out.pen_slug),
            if daemon_reloaded {
                " (reloaded in hogman daemon)"
            } else {
                ""
            }
        );
    }
    Ok(())
}

#[cfg_attr(not(unix), allow(dead_code))]
pub(super) struct StreamListenArgs {
    pub(super) pen: Option<String>,
    pub(super) list: bool,
    pub(super) persist: bool,
    pub(super) remove: Option<String>,
    pub(super) service: Option<String>,
    pub(super) target: Option<String>,
    pub(super) allow_peers: Vec<String>,
    pub(super) allow_sensitive_port: bool,
    pub(super) allow_relay: bool,
    pub(super) http_identity: bool,
    pub(super) allow_loopback_identity_headers: bool,
    pub(super) max_body_bytes: u64,
    pub(super) max_streams_per_peer: usize,
    pub(super) max_concurrent_streams: usize,
    pub(super) response_header_timeout_secs: u64,
    pub(super) log_requests: bool,
}

#[cfg(unix)]
pub(super) async fn run_listen(ctx: &CliContext, args: StreamListenArgs) -> anyhow::Result<()> {
    use std::collections::HashSet;

    use hogman_dag::derive_pen_transport_key;
    use hogman_dag::names::validate_share_slug;
    use hogman_hostd::acl::spawn_registry_watch_loop;
    use hogman_hostd::config::{
        DEFAULT_MAX_REQUESTS_PER_SHARE, DEFAULT_MAX_STREAMS_PER_PEER, HostdConfig,
        RegistryWatchConfig,
    };
    use hogman_hostd::http_proxy::ShareCertResolver;
    use hogman_hostd::sidecar::CaBundleConfig;
    use hogman_hostd::ssrf::UpstreamPolicy;
    use hogman_hostd::stream_host::{
        DEFAULT_STREAM_IDLE_TIMEOUT, MAX_STREAM_MAX_BODY_BYTES, MAX_STREAM_MAX_CONCURRENT,
        MAX_STREAM_MAX_PER_PEER, MAX_STREAM_UPSTREAM_RESPONSE_HEADER_TIMEOUT_SECS,
        MIN_STREAM_UPSTREAM_RESPONSE_HEADER_TIMEOUT_SECS, StreamHostRegistry, StreamServiceSpec,
        StreamTarget,
    };
    use hogman_hostd::{EmbeddedHostdOptions, HostdServer};
    use hogman_net::endpoint::{ManagedPenEndpoint, PenEndpointConfig};
    use tokio_util::sync::CancellationToken;

    use crate::daemon::{
        DaemonIpcError, DaemonIpcRequest, DaemonLockGuard, LocalDialsFile,
        connect_stream_listen_via_daemon_ipc, default_dials_file_path, default_ipc_socket_path,
        list_stream_services_via_daemon_ipc, reload_streams_via_daemon_ipc,
    };
    use crate::ops::{
        LocalStreamSpec, PublishHostStreamRequest, parse_pen_target,
        publish_host_stream_service_with_validator, restore_host_streams_file,
    };
    use crate::state::{
        ClientStore, PenLifecycleStatus, open_hot_keychain, validate_control_plane_url,
    };

    let StreamListenArgs {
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
        response_header_timeout_secs,
        log_requests,
    } = args;

    if list {
        return run_listen_list(ctx, pen).await;
    }
    if let Some(remove_svc) = remove {
        return run_listen_remove(ctx, pen, remove_svc).await;
    }

    let service = service
        .ok_or_else(|| anyhow::anyhow!("missing required <SERVICE> argument (or pass --list / --remove)"))?;
    let target = target
        .ok_or_else(|| anyhow::anyhow!("missing required <TARGET> argument (or pass --list / --remove)"))?;

    validate_share_slug(&service).map_err(|err| {
        anyhow::anyhow!(
            "invalid stream service name '{}': {err} (must be 3-20 lowercase letters, digits, or single hyphens, starting and ending with a letter or digit, and not reserved)",
            sanitize_cli_display(&service)
        )
    })?;
    let parsed_target = parse_stream_endpoint_arg(&target, false)?;
    if allow_peers.is_empty() {
        bail!("at least one --allow-peer <64-hex | @handle/device> is required (default-deny)");
    }
    if allow_loopback_identity_headers && !http_identity {
        bail!("--allow-loopback-identity-headers requires --http-identity");
    }
    if max_body_bytes == 0 || max_body_bytes > MAX_STREAM_MAX_BODY_BYTES {
        bail!(
            "--max-body-bytes must be in 1..={MAX_STREAM_MAX_BODY_BYTES}, got {max_body_bytes}"
        );
    }
    if max_streams_per_peer == 0 || max_streams_per_peer > MAX_STREAM_MAX_PER_PEER {
        bail!(
            "--max-streams-per-peer must be in 1..={MAX_STREAM_MAX_PER_PEER}, got {max_streams_per_peer}"
        );
    }
    if max_concurrent_streams == 0 || max_concurrent_streams > MAX_STREAM_MAX_CONCURRENT {
        bail!(
            "--max-concurrent-streams must be in 1..={MAX_STREAM_MAX_CONCURRENT}, got {max_concurrent_streams}"
        );
    }
    if max_streams_per_peer > max_concurrent_streams {
        bail!(
            "--max-streams-per-peer ({max_streams_per_peer}) must not exceed --max-concurrent-streams ({max_concurrent_streams})"
        );
    }
    if !(MIN_STREAM_UPSTREAM_RESPONSE_HEADER_TIMEOUT_SECS
        ..=MAX_STREAM_UPSTREAM_RESPONSE_HEADER_TIMEOUT_SECS)
        .contains(&response_header_timeout_secs)
    {
        bail!(
            "--response-header-timeout must be in {MIN_STREAM_UPSTREAM_RESPONSE_HEADER_TIMEOUT_SECS}..={MAX_STREAM_UPSTREAM_RESPONSE_HEADER_TIMEOUT_SECS}, got {response_header_timeout_secs}"
        );
    }
    if std::time::Duration::from_secs(response_header_timeout_secs) > DEFAULT_STREAM_IDLE_TIMEOUT {
        bail!(
            "--response-header-timeout ({response_header_timeout_secs}s) must not exceed idle_timeout ({}s)",
            DEFAULT_STREAM_IDLE_TIMEOUT.as_secs()
        );
    }
    if http_identity
        && matches!(parsed_target, StreamEndpointArg::Tcp(_))
        && !allow_loopback_identity_headers
    {
        bail!(
            "--http-identity over a loopback TCP target fails closed unless --allow-loopback-identity-headers is passed \
             (same-host processes can connect directly to loopback and spoof identity headers; prefer a 0700 owner-only Unix socket target)"
        );
    }

    let mut store = ClientStore::open(ctx.state_dir.clone())?;
    let resolved_pen = ctx.resolve_effective_pen_or_pick(&store, pen.as_deref(), true)?;
    let pen_target = parse_pen_target(&resolved_pen.pen)?;
    let (rec, state) = verify_pen_active_and_load_state(&mut store, &pen_target.pen_slug)?;

    if !state.is_host_active(&rec.device_pubkey) {
        let is_owner = super::status::check_local_owner_readonly(
            &ctx.state_dir,
            rec.group_id,
            &state.pk_owner(),
        )
        .unwrap_or(false);
        bail!("{}", format_listen_not_host_error(&rec, &state, is_owner));
    }

    // Resolve all `--allow-peer` entries ONCE at startup and never re-resolve handles later.
    let mut resolved_peers: Vec<ResolvedStreamPeer> = Vec::with_capacity(allow_peers.len());
    let mut seen_pks: HashSet<Ed25519PublicKey> = HashSet::new();
    for raw_peer in &allow_peers {
        let resolved = resolve_stream_peer_arg(&state, rec.directory.as_ref(), raw_peer, false)?;
        if seen_pks.insert(resolved.peer_id) {
            resolved_peers.push(resolved);
        }
    }

    let allowed_peer_ids_hex: Vec<String> =
        resolved_peers.iter().map(|p| p.peer_id.to_hex()).collect();

    if persist {
        let ipc_sock = default_ipc_socket_path(&ctx.state_dir);
        let ipc_exists = std::fs::symlink_metadata(&ipc_sock).is_ok();
        if ipc_exists
            && let Ok(live) =
                list_stream_services_via_daemon_ipc(&ipc_sock, Some(rec.group_id.to_hex())).await
            && live
                .iter()
                .any(|entry| entry.service == service && !entry.persistent)
        {
            bail!(
                "stream service '{}' is currently running as an ephemeral listener in pen '{}'; stop it before persisting",
                sanitize_cli_display(&service),
                sanitize_cli_display(&rec.pen_slug)
            );
        }

        let mut spec = match &parsed_target {
            StreamEndpointArg::Tcp(addr) => {
                LocalStreamSpec::tcp(service.clone(), *addr, allowed_peer_ids_hex.clone())
            }
            StreamEndpointArg::Unix(path) => LocalStreamSpec::unix(
                service.clone(),
                path.display().to_string(),
                allowed_peer_ids_hex.clone(),
            ),
        };
        spec.http_identity = http_identity;
        spec.allow_loopback_identity_headers = allow_loopback_identity_headers;
        spec.allow_relay = allow_relay;
        spec.allow_sensitive_port = allow_sensitive_port;
        spec.max_concurrent_streams = max_concurrent_streams;
        spec.max_streams_per_peer = max_streams_per_peer;
        spec.max_body_bytes = max_body_bytes;
        spec.upstream_response_header_timeout_secs = response_header_timeout_secs;
        spec.log_requests = log_requests;

        let active_gids: Vec<hogman_dag::GroupId> = store
            .list_pens()
            .into_iter()
            .filter(|p| matches!(p.status, PenLifecycleStatus::Active))
            .map(|p| p.group_id)
            .collect();

        let keychain = open_hot_keychain(&ctx.state_dir)?;
        let state_dir_for_dg = ctx.state_dir.clone();
        let active_gids_for_dg = active_gids.clone();
        let published = publish_host_stream_service_with_validator(
            &mut store,
            &keychain,
            PublishHostStreamRequest {
                pen_target: pen_target.clone(),
                spec,
                offline: false,
                allow_insecure_http: ctx.allow_insecure_http,
            },
            move |next_file| {
                let local_dg = build_cli_local_dial_guard(&state_dir_for_dg);
                let mut dial_uds_guards = Vec::new();
                for gid in &active_gids_for_dg {
                    let dp = default_dials_file_path(&state_dir_for_dg, gid);
                    if let Ok(Some(df)) = LocalDialsFile::load_from_file_optional(&dp) {
                        for d in df.dials {
                            if let Some(addr) = d.bind_tcp {
                                local_dg.add_forbidden_port(addr.port());
                            }
                            if let Some(u) = d.bind_unix {
                                dial_uds_guards
                                    .push(local_dg.register_forbidden_unix_path(PathBuf::from(u)));
                            }
                        }
                    }
                }
                next_file.to_stream_service_specs(&local_dg, false)?;
                drop(dial_uds_guards);
                Ok(())
            },
        )
        .await?;

        let daemon_reloaded = if std::fs::symlink_metadata(&ipc_sock).is_ok() {
            match reload_streams_via_daemon_ipc(&ipc_sock, published.group_id.to_hex()).await {
                Ok(()) => true,
                Err(DaemonIpcError::LocalIpc(_)) => false,
                Err(DaemonIpcError::DaemonRejected(reason)) => {
                    // Roll back `streams.json` and republish reverted `SignedHostShares` cleanly
                    // if the running daemon rejected it (e.g. race with a live ephemeral listener
                    // or live ephemeral dial in DialGuard).
                    let _ = restore_host_streams_file(
                        &mut store,
                        &keychain,
                        &pen_target,
                        published.prev_streams_file,
                        false,
                        ctx.allow_insecure_http,
                    )
                    .await;
                    bail!("hogman daemon rejected persistent stream listener: {reason}");
                }
            }
        } else {
            false
        };
        drop(store);

        let target_display = match &parsed_target {
            StreamEndpointArg::Tcp(a) => a.to_string(),
            StreamEndpointArg::Unix(p) => p.display().to_string(),
        };
        if ctx.json {
            println!(
                "{}",
                serde_json::to_string_pretty(&StreamListenPersistJson {
                    pen: published.pen_slug,
                    group_id: published.group_id.to_hex(),
                    service,
                    target: target_display,
                    persistent: true,
                    allowed_peers_count: allowed_peer_ids_hex.len(),
                    http_identity,
                    allow_relay,
                    log_requests,
                    shares_seq: published.shares_seq,
                    gmk_epoch: published.gmk_epoch,
                    registry_synced: published.registry_synced,
                    daemon_reloaded,
                })?
            );
        } else {
            println!(
                "Persisted stream listener '{}' -> {} in pen '{}' ({} allowlisted peer(s){}).",
                sanitize_cli_display(&service),
                sanitize_cli_display(&target_display),
                sanitize_cli_display(&published.pen_slug),
                allowed_peer_ids_hex.len(),
                if daemon_reloaded {
                    ", live in hogman daemon"
                } else {
                    ", will activate when hogman daemon starts"
                }
            );
        }
        return Ok(());
    }

    eprintln!(
        "Allowlisted peer_id(s) for stream service '{}' (pen '{}'):",
        sanitize_cli_display(&service),
        sanitize_cli_display(&rec.pen_slug)
    );
    for peer in &resolved_peers {
        eprintln!("  - {}", peer.display_label());
    }
    if http_identity && matches!(parsed_target, StreamEndpointArg::Tcp(_)) {
        eprintln!(
            "WARNING: --http-identity with --allow-loopback-identity-headers is active on loopback TCP target {}; any same-host process connecting directly to loopback can spoof X-Hogman-* identity headers.",
            sanitize_cli_display(&target)
        );
    }
    if allow_relay {
        eprintln!(
            "WARNING: RELAYED — --allow-relay is enabled; stream traffic may traverse hogman-relay and count toward pen relay limits."
        );
    }

    let (target_tcp, target_unix) = match &parsed_target {
        StreamEndpointArg::Tcp(addr) => (Some(*addr), None),
        StreamEndpointArg::Unix(path) => (None, Some(path.clone())),
    };

    // Acquire `daemon.lock` when entering standalone mode; if already held, coordinate over `ipc.sock`!
    let Some(standalone_lock) = DaemonLockGuard::try_acquire_for_standalone_stream(&ctx.state_dir)?
    else {
        let ipc_sock = default_ipc_socket_path(&ctx.state_dir);
        let req = DaemonIpcRequest::StreamListen {
            group_id_hex: rec.group_id.to_hex(),
            service: service.clone(),
            target_tcp,
            target_unix,
            allowed_peer_ids_hex,
            allow_sensitive_port,
            allow_relay,
            http_identity,
            allow_loopback_identity_headers,
            max_body_bytes,
            max_concurrent_streams,
            max_streams_per_peer,
            upstream_response_header_timeout_secs: response_header_timeout_secs,
            log_requests,
        };
        let mut session = connect_stream_listen_via_daemon_ipc(&ipc_sock, &req)
            .await
            .map_err(|err| format_stream_listen_ipc_error(&ipc_sock, &service, err))?;
        eprintln!(
            "Listening for stream service '{}' -> {} (via hogman daemon). Press Ctrl-C to stop.",
            sanitize_cli_display(&service),
            sanitize_cli_display(&target)
        );
        let shutdown = super::runtime::wait_for_shutdown_signal();
        tokio::pin!(shutdown);
        loop {
            tokio::select! {
                _ = &mut shutdown => break,
                notice = session.next_notice() => {
                    match notice {
                        Some(n) if n.event == "request_log" => {
                            let peer = n.peer_prefix.as_deref().unwrap_or("unknown");
                            let svc = n.service.as_deref().unwrap_or(service.as_str());
                            let outcome = n.outcome.as_deref().unwrap_or("unknown");
                            eprintln!(
                                "{}",
                                format_stream_request_log_line(svc, peer, outcome, n.status)
                            );
                        }
                        Some(n) if n.event == "closed" => {
                            eprintln!(
                                "Stream listener '{}' closed ({}).",
                                sanitize_cli_display(&service),
                                sanitize_cli_display(&n.reason)
                            );
                            break;
                        }
                        Some(_) => {}
                        None => {
                            eprintln!(
                                "Stream listener '{}' closed (daemon disconnected).",
                                sanitize_cli_display(&service)
                            );
                            break;
                        }
                    }
                }
            }
        }
        drop(session);
        return Ok(());
    };

    // Standalone mode: daemon is NOT running and we hold `daemon.lock`.
    crate::service::ensure_no_live_legacy_hostd(&ctx.state_dir)?;
    for relay in &rec.allowed_relay_urls {
        validate_control_plane_url("relay", relay, ctx.allow_insecure_http)?;
    }
    validate_control_plane_url("registry", &rec.registry_url, ctx.allow_insecure_http)?;

    let keychain = open_hot_keychain(&ctx.state_dir)?;
    let master_seed = super::load_or_init_master_seed(&keychain)?;
    let sk_transport = derive_pen_transport_key(&master_seed, &rec.group_id);
    if sk_transport.public_key() != rec.device_pubkey {
        drop(standalone_lock);
        bail!("derived device transport key does not match stored device_pubkey");
    }

    let mut ep_cfg = PenEndpointConfig::new(
        *rec.group_id.as_bytes(),
        *sk_transport.as_bytes(),
        rec.allowed_relay_urls.clone(),
    );
    ep_cfg.alpns = Vec::new();
    ep_cfg.allow_insecure_http = ctx.allow_insecure_http;
    if ep_cfg.allowed_relay_urls.is_empty() {
        ep_cfg.allow_relay_disabled = true;
    }
    let endpoint = ManagedPenEndpoint::bind(ep_cfg).await?;
    let dial_guard = build_standalone_dial_guard(&ctx.state_dir, &endpoint);

    let stream_registry = StreamHostRegistry::new();
    let stream_target = match parsed_target {
        StreamEndpointArg::Tcp(addr) => StreamTarget::LoopbackTcp(addr),
        StreamEndpointArg::Unix(path) => StreamTarget::UnixSocket(path),
    };
    let mut standalone_log_rx: Option<
        tokio::sync::mpsc::Receiver<hogman_hostd::stream_host::StreamRequestLogEvent>,
    > = None;
    let mut spec = StreamServiceSpec::new(service.clone(), stream_target, seen_pks);
    spec.allow_relay = allow_relay;
    spec.allow_sensitive_port = allow_sensitive_port;
    spec.http_identity = http_identity;
    spec.allow_loopback_identity_headers = allow_loopback_identity_headers;
    spec.max_body_bytes = max_body_bytes;
    spec.max_concurrent_streams = max_concurrent_streams;
    spec.max_streams_per_peer = max_streams_per_peer;
    spec.upstream_response_header_timeout_secs = response_header_timeout_secs;
    spec.log_requests = log_requests;
    if log_requests {
        let (tx, rx) = tokio::sync::mpsc::channel(128);
        spec.request_log_tx = Some(tx);
        standalone_log_rx = Some(rx);
    }
    let registration = match stream_registry.register(spec, &dial_guard) {
        Ok(reg) => reg,
        Err(err) => {
            endpoint.shutdown().await;
            drop(standalone_lock);
            return Err(err.into());
        }
    };

    let hostd_cfg = HostdConfig {
        group_id: rec.group_id,
        pen_apex: rec.pen_apex.clone(),
        host_secret_key_hex: String::new(),
        host_secret_key_file: None,
        pinned_genesis_hash: Some(rec.genesis_hash),
        pinned_pk_owner: Some(rec.genesis_pk_owner),
        min_owner_epoch: rec.min_owner_epoch.max(rec.owner_epoch).max(1),
        allowed_relay_urls: rec.allowed_relay_urls.clone(),
        allow_relay_disabled: rec.allowed_relay_urls.is_empty(),
        allow_insecure_http: ctx.allow_insecure_http,
        bind_addrs: Vec::new(),
        authority_log_path: None,
        acme_storage_dir: None,
        acme: None,
        pen_slug_binding: rec.pen_slug_binding.clone(),
        admission_voucher: rec.admission_voucher.clone(),
        registry_watch: None,
        ca_bundle: CaBundleConfig::default(),
        sealed_sidecar: false,
        upstream_policy: UpstreamPolicy::default(),
        shares: Vec::new(),
        config_path: None,
        shares_file: None,
        streams_file: None,
        pid_file: None,
        cert_status_file: None,
        max_streams_per_peer: DEFAULT_MAX_STREAMS_PER_PEER,
        max_requests_per_share: DEFAULT_MAX_REQUESTS_PER_SHARE,
        tls_handshake_timeout_ms: 5_000,
        http_header_timeout_ms: 10_000,
    };

    let mut opts = EmbeddedHostdOptions::new(Arc::clone(&endpoint));
    opts.dial_guard = dial_guard;
    opts.host_secret_key = Some(sk_transport);
    opts.stream_registry = Some(Arc::clone(&stream_registry));

    let server =
        match HostdServer::start_embedded(hostd_cfg, state, ShareCertResolver::new(), opts).await {
            Ok(srv) => srv,
            Err(err) => {
                drop(registration);
                endpoint.shutdown().await;
                drop(standalone_lock);
                return Err(err.into());
            }
        };

    let host_cancel = CancellationToken::new();
    let watch_cfg = RegistryWatchConfig {
        registry_url: rec.registry_url.clone(),
        initial_backoff_ms: 1_000,
        max_backoff_ms: 30_000,
        allow_insecure_http: ctx.allow_insecure_http,
    };
    let watch_handle = match build_standalone_registry_http_client(
        &ctx.state_dir,
        &rec.registry_url,
        ctx.allow_insecure_http,
    ) {
        Ok(http_client) => Some(spawn_registry_watch_loop(
            Arc::clone(server.acl()),
            watch_cfg,
            http_client,
            host_cancel.clone(),
        )),
        Err(err) => {
            drop(registration);
            endpoint.shutdown().await;
            drop(standalone_lock);
            return Err(err);
        }
    };

    let run_srv = Arc::clone(&server);
    let run_cancel = host_cancel.clone();
    let mut server_task = tokio::spawn(async move { run_srv.run(run_cancel).await });
    let reg_cancel = registration.cancel_token();

    eprintln!(
        "Listening for stream service '{}' -> {} (standalone mode). Press Ctrl-C to stop.",
        sanitize_cli_display(&service),
        sanitize_cli_display(&target)
    );

    let shutdown = super::runtime::wait_for_shutdown_signal();
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            _ = &mut shutdown => break,
            _ = reg_cancel.cancelled() => {
                eprintln!(
                    "Stream listener '{}' stopped (host demoted or revoked).",
                    sanitize_cli_display(&service)
                );
                break;
            }
            res = &mut server_task => {
                if let Ok(Err(err)) = res {
                    eprintln!(
                        "Stream standalone host exited with error: {}",
                        sanitize_cli_display(&err.to_string())
                    );
                }
                break;
            }
            maybe_ev = async {
                match standalone_log_rx.as_mut() {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                let Some(ev) = maybe_ev else {
                    standalone_log_rx = None;
                    continue;
                };
                eprintln!(
                    "{}",
                    format_stream_request_log_line(
                        &ev.service,
                        &ev.peer_prefix,
                        &ev.outcome,
                        ev.status
                    )
                );
            }
        }
    }

    host_cancel.cancel();
    drop(registration);
    if let Some(h) = watch_handle {
        h.abort();
    }
    if tokio::time::timeout(Duration::from_secs(3), &mut server_task)
        .await
        .is_err()
    {
        server_task.abort();
    }
    endpoint.shutdown().await;
    drop(standalone_lock);
    Ok(())
}

#[cfg(not(unix))]
pub(super) async fn run_listen(
    _ctx: &CliContext,
    _args: StreamListenArgs,
) -> anyhow::Result<()> {
    bail!(
        "`hogman listen` is not yet supported on Windows (named-pipe IPC and loopback peer-UID verification are tracked in I-156)"
    )
}

#[cfg_attr(not(unix), allow(dead_code))]
pub(super) struct StreamDialArgs {
    pub(super) pen: Option<String>,
    pub(super) list: bool,
    pub(super) persist: bool,
    pub(super) remove: Option<String>,
    pub(super) name: Option<String>,
    pub(super) service: Option<String>,
    pub(super) peer: Option<String>,
    pub(super) bind: Option<String>,
    pub(super) http: bool,
    pub(super) allow_relay: bool,
}

#[cfg(unix)]
async fn run_dial_list(ctx: &CliContext, pen: Option<String>) -> anyhow::Result<()> {
    use crate::daemon::{
        DaemonIpcError, DialListEntry, LocalDialsFile, default_dials_file_path,
        default_ipc_socket_path, is_daemon_lock_held, list_dials_via_daemon_ipc,
    };
    use crate::ops::{parse_pen_target, resolve_pen};
    use crate::state::{ClientStore, PenLifecycleStatus};

    let (pen_filter_slug, group_id_hex) = if let Some(raw_pen) = pen {
        let store = ClientStore::open_readonly(ctx.state_dir.clone())?;
        let pen_target = parse_pen_target(&raw_pen)?;
        let rec = resolve_pen(&store, &pen_target.pen_slug)?;
        (Some(rec.pen_slug.clone()), Some(rec.group_id.to_hex()))
    } else {
        (None, None)
    };

    let ipc_sock = default_ipc_socket_path(&ctx.state_dir);
    let sock_missing = matches!(
        std::fs::symlink_metadata(&ipc_sock),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound
    );

    let (daemon_running, dials) = if sock_missing {
        if is_daemon_lock_held(&ctx.state_dir) {
            bail!(
                "another standalone tunnel session holds daemon.lock without '{}'; cannot query active dials",
                sanitize_cli_display(&ipc_sock.display().to_string())
            );
        }
        let store = ClientStore::open_readonly(ctx.state_dir.clone())?;
        let mut offline_dials = Vec::new();
        for rec in store.list_pens() {
            if !matches!(rec.status, PenLifecycleStatus::Active) {
                continue;
            }
            if let Some(ref want_gid) = group_id_hex
                && rec.group_id.to_hex() != *want_gid
            {
                continue;
            }
            let dials_path = default_dials_file_path(&ctx.state_dir, &rec.group_id);
            if let Some(file) = LocalDialsFile::load_from_file_optional(&dials_path)? {
                for spec in file.dials {
                    let bind = spec
                        .bind_tcp
                        .map(|a| a.to_string())
                        .or(spec.bind_unix)
                        .unwrap_or_default();
                    offline_dials.push(DialListEntry {
                        pen_slug: rec.pen_slug.clone(),
                        group_id: rec.group_id.to_hex(),
                        name: spec.name,
                        service: spec.service,
                        peer_id: spec.peer_id,
                        bind,
                        state: "stopped".to_owned(),
                        last_error_reason: None,
                        persistent: true,
                        http_mode: spec.http_mode,
                        allow_relay: spec.allow_relay,
                    });
                }
            }
        }
        offline_dials.sort_by(|a, b| {
            a.pen_slug
                .cmp(&b.pen_slug)
                .then_with(|| a.name.cmp(&b.name))
        });
        (false, offline_dials)
    } else {
        let list = list_dials_via_daemon_ipc(&ipc_sock, group_id_hex)
            .await
            .map_err(|err| match err {
                DaemonIpcError::DaemonRejected(reason) => {
                    anyhow::anyhow!("failed listing stream dials: {reason}")
                }
                DaemonIpcError::LocalIpc(local_err) => anyhow::anyhow!(
                    "failed querying hogman daemon via '{}': {local_err}",
                    sanitize_cli_display(&ipc_sock.display().to_string())
                ),
            })?;
        (true, list)
    };

    if ctx.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&StreamDialListJson {
                pen: pen_filter_slug,
                daemon_running,
                dials,
            })?
        );
        return Ok(());
    }

    if dials.is_empty() {
        if !daemon_running {
            println!("No stream dials configured (hogman daemon is not running).");
        } else {
            match pen_filter_slug {
                Some(slug) => println!(
                    "No active or persistent stream dials in pen '{}'.",
                    sanitize_cli_display(&slug)
                ),
                None => println!("No active or persistent stream dials."),
            }
        }
        return Ok(());
    }

    if daemon_running {
        println!("Stream dials:");
    } else {
        println!("Persistent stream dials (hogman daemon is not running):");
    }
    for entry in &dials {
        let kind = if entry.persistent {
            "persistent"
        } else {
            "ephemeral"
        };
        let http_tag = if entry.http_mode { ", http" } else { "" };
        let relay_tag = if entry.allow_relay {
            ", relay-ok"
        } else {
            ", direct"
        };
        let peer_short: String = entry.peer_id.chars().take(12).collect();
        let err_part = entry
            .last_error_reason
            .as_deref()
            .map(|r| format!(" ({})", sanitize_cli_display(r)))
            .unwrap_or_default();
        println!(
            "  {} (pen {}, service={}, peer=[{}]) -> {}  [{kind}{http_tag}{relay_tag}, state={}{err_part}]",
            sanitize_cli_display(&entry.name),
            sanitize_cli_display(&entry.pen_slug),
            sanitize_cli_display(&entry.service),
            sanitize_cli_display(&peer_short),
            sanitize_cli_display(&entry.bind),
            sanitize_cli_display(&entry.state),
        );
    }
    Ok(())
}

#[cfg(unix)]
async fn run_dial_remove(
    ctx: &CliContext,
    pen: Option<String>,
    name: String,
) -> anyhow::Result<()> {
    use hogman_net::stream::validate_stream_service_slug;

    use crate::daemon::{
        DaemonIpcError, LocalDialsFile, default_dials_file_path, default_ipc_socket_path,
        reload_dials_via_daemon_ipc,
    };
    use crate::ops::parse_pen_target;
    use crate::state::{ClientStore, acquire_state_lock_exclusive};

    let name = validate_stream_service_slug(&name)?;
    let mut store = ClientStore::open(ctx.state_dir.clone())?;
    let resolved_pen = ctx.resolve_effective_pen_or_pick(&store, pen.as_deref(), true)?;
    let pen_target = parse_pen_target(&resolved_pen.pen)?;
    let (rec, _state) = verify_pen_active_and_load_state(&mut store, &pen_target.pen_slug)?;
    drop(store);

    let dials_path = default_dials_file_path(&ctx.state_dir, &rec.group_id);
    {
        let _lock = acquire_state_lock_exclusive(&ctx.state_dir)?;
        let Some(mut file) = LocalDialsFile::load_from_file_optional(&dials_path)? else {
            bail!(
                "no persistent stream dial named '{}' in pen '{}'",
                sanitize_cli_display(&name),
                sanitize_cli_display(&rec.pen_slug)
            );
        };
        if !file.remove_dial(&name) {
            bail!(
                "no persistent stream dial named '{}' in pen '{}'",
                sanitize_cli_display(&name),
                sanitize_cli_display(&rec.pen_slug)
            );
        }
        if file.dials.is_empty() {
            remove_regular_file_if_exists(&dials_path)?;
        } else {
            file.save_to_file(&dials_path)?;
        }
    }

    let ipc_sock = default_ipc_socket_path(&ctx.state_dir);
    let daemon_reloaded = if std::fs::symlink_metadata(&ipc_sock).is_ok() {
        match reload_dials_via_daemon_ipc(&ipc_sock, rec.group_id.to_hex()).await {
            Ok(()) => true,
            Err(DaemonIpcError::LocalIpc(_)) => false,
            Err(DaemonIpcError::DaemonRejected(reason)) => {
                bail!("removed from dials.json, but daemon reload failed: {reason}");
            }
        }
    } else {
        false
    };

    if ctx.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&StreamDialRemoveJson {
                pen: rec.pen_slug,
                group_id: rec.group_id.to_hex(),
                name,
                removed: true,
                daemon_reloaded,
            })?
        );
    } else {
        println!(
            "Removed persistent stream dial '{}' from pen '{}'{}.",
            sanitize_cli_display(&name),
            sanitize_cli_display(&rec.pen_slug),
            if daemon_reloaded {
                " (reloaded in hogman daemon)"
            } else {
                ""
            }
        );
    }
    Ok(())
}

/// Pre-validates a `hogman dial --persist --bind <unix-path>` target BEFORE writing `dials.json`
/// (`FRIC-020`), failing closed on anything `DialSupervisor` will refuse with `bind_error`:
/// - invalid Unix socket path (length/relative/traversal)
/// - symlinked, missing, foreign-owned, or non-`0700` parent directory
/// - existing symlink at the target path
/// - existing non-socket file/directory at the target path
/// - existing foreign-owned socket at the target path
/// - existing live same-UID socket at the target path (unless `allow_live_same_uid_socket` is
///   set for an in-place idempotent upsert of the exact same persistent dial)
#[cfg(unix)]
fn validate_persist_dial_unix_bind_target(
    path: &Path,
    allow_live_same_uid_socket: bool,
) -> anyhow::Result<PathBuf> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};

    use hogman_hostd::sidecar::{
        UnixSocketAccessMode, validate_unix_socket_path, verify_unix_socket_parent_nofollow,
    };

    let raw = path
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("--bind Unix socket path must be valid UTF-8"))?;
    let validated = validate_unix_socket_path(raw)?;
    let parent = validated.parent().ok_or_else(|| {
        anyhow::anyhow!(
            "--bind Unix socket path '{}' has no parent directory",
            sanitize_cli_display(&validated.display().to_string())
        )
    })?;
    verify_unix_socket_parent_nofollow(parent, UnixSocketAccessMode::PrivateOwnerOnly)?;

    let expected_uid = crate::peer_uid::current_uid()
        .map_err(|err| anyhow::anyhow!("failed determining current UID: {err}"))?;

    match std::fs::symlink_metadata(&validated) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(validated),
        Err(err) => bail!(
            "failed inspecting --bind Unix socket path '{}': {err}",
            sanitize_cli_display(&validated.display().to_string())
        ),
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                bail!(
                    "refusing to persist --bind Unix socket at symlink '{}'",
                    sanitize_cli_display(&validated.display().to_string())
                );
            }
            if !meta.file_type().is_socket() {
                bail!(
                    "refusing to persist --bind Unix socket over existing non-socket path '{}'",
                    sanitize_cli_display(&validated.display().to_string())
                );
            }
            if meta.uid() != expected_uid {
                bail!(
                    "refusing to persist --bind Unix socket '{}' owned by uid {} (expected uid {expected_uid})",
                    sanitize_cli_display(&validated.display().to_string()),
                    meta.uid()
                );
            }
            if !allow_live_same_uid_socket {
                match std::os::unix::net::UnixStream::connect(&validated) {
                    Ok(_) => bail!(
                        "refusing to persist --bind Unix socket over existing live Unix socket '{}'",
                        sanitize_cli_display(&validated.display().to_string())
                    ),
                    Err(err) if err.kind() == std::io::ErrorKind::ConnectionRefused => {}
                    Err(err) => bail!(
                        "refusing to persist --bind Unix socket '{}': could not confirm existing socket is stale: {err}",
                        sanitize_cli_display(&validated.display().to_string())
                    ),
                }
            }
            Ok(validated)
        }
    }
}

#[cfg(unix)]
pub(super) async fn run_dial(ctx: &CliContext, args: StreamDialArgs) -> anyhow::Result<()> {
    use hogman_dag::derive_pen_transport_key;
    use hogman_net::endpoint::{ManagedPenEndpoint, PenEndpointConfig};
    use hogman_net::stream::validate_stream_service_slug;
    use hogman_net::transport::PeerEndpointAddr;
    use tokio_util::sync::CancellationToken;

    use crate::config::resolve_effective_pen_arg;
    use crate::daemon::{
        DaemonIpcError, DaemonIpcRequest, DaemonLockGuard, LocalDialSpec, LocalDialsFile,
        MAX_DAEMON_GOSSIP_ENTRIES, MAX_PERSISTENT_DIALS_PER_PEN, MAX_PERSISTENT_DIALS_TOTAL,
        connect_stream_dial_bind_via_daemon_ipc, connect_stream_dial_stdio_via_daemon_ipc,
        default_dials_file_path, default_ipc_socket_path, extract_recent_gossip_cbor,
        reload_dials_via_daemon_ipc,
    };
    use crate::game_client::DEFAULT_HOST_ACTIVITY_CHECK_INTERVAL;
    use crate::ops::{LocalStreamsFile, default_streams_file_path, parse_pen_target};
    use crate::state::{
        ClientStore, PenLifecycleStatus, acquire_state_lock_exclusive, open_hot_keychain,
        validate_control_plane_url,
    };
    use crate::stream_forward::{
        StreamClientConnection, StreamLocalForwarder, build_stream_bind_preamble,
        splice_quic_and_stream,
    };

    let StreamDialArgs {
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
    } = args;

    if list {
        return run_dial_list(ctx, pen).await;
    }
    if let Some(remove_name) = remove {
        return run_dial_remove(ctx, pen, remove_name).await;
    }

    let service = service
        .ok_or_else(|| anyhow::anyhow!("missing required <SERVICE> argument (or pass --list / --remove)"))?;

    let service = validate_stream_service_slug(&service)?;
    let parsed_bind = match bind.as_deref() {
        Some(raw) => Some(parse_stream_endpoint_arg(raw, !persist)?),
        None => None,
    };

    if persist {
        let Some(ref b) = parsed_bind else {
            bail!("--persist requires --bind <127.0.0.1:<port> | /path/to.sock>");
        };
        match b {
            StreamEndpointArg::Tcp(addr) => {
                if addr.port() < 1024 {
                    bail!(
                        "--persist requires a fixed loopback TCP port >= 1024, got {}",
                        addr.port()
                    );
                }
            }
            StreamEndpointArg::Unix(path) => {
                // Pre-check parent (`O_NOFOLLOW` + `0700` owner-only) and target `symlink_metadata`
                // (reject symlinks, regular files, directories, and foreign-owned sockets) before
                // persisting (`FRIC-020`). Live-socket liveness is enforced inside the state lock
                // once we know whether this is an in-place upsert of the exact same dial.
                validate_persist_dial_unix_bind_target(path, true)?;
            }
        }
    }

    if http && parsed_bind.is_none() {
        bail!(
            "--http requires --bind <127.0.0.1:PORT | /path/to.sock> (not supported in stdio mode)"
        );
    }
    if ctx.json && parsed_bind.is_none() {
        bail!(
            "--json cannot be used in stdio mode (stdout is reserved for raw stream bytes); pass --bind <127.0.0.1:0 | /path.sock>"
        );
    }

    let mut store = ClientStore::open(ctx.state_dir.clone())?;
    let resolved_pen = if parsed_bind.is_some() {
        ctx.resolve_effective_pen_or_pick(&store, pen.as_deref(), true)?
    } else {
        resolve_effective_pen_arg(&store, &ctx.config, pen.as_deref(), true)?
    };
    let pen_target = parse_pen_target(&resolved_pen.pen)?;
    let (rec, state) = verify_pen_active_and_load_state(&mut store, &pen_target.pen_slug)?;

    let resolved_peer = match peer.as_deref() {
        Some(raw_peer) => {
            let p = resolve_stream_peer_arg(&state, rec.directory.as_ref(), raw_peer, true)?;
            if p.peer_id == rec.device_pubkey {
                bail!("refusing self-dial to local device; connect directly to the local service instead");
            }
            p
        }
        None => {
            let p = resolve_stream_dial_peer_from_discovery(&state, &rec, &service)?;
            eprintln!("{}", format_auto_resolved_stream_peer_notice(&service, &p));
            p
        }
    };

    let peer_hex = resolved_peer.peer_id.to_hex();

    if persist {
        let dial_name = validate_stream_service_slug(name.as_deref().unwrap_or(&service))?;
        let mut spec = match parsed_bind.as_ref().expect("checked Some above") {
            StreamEndpointArg::Tcp(addr) => {
                LocalDialSpec::tcp(dial_name.clone(), service.clone(), peer_hex.clone(), *addr)
            }
            StreamEndpointArg::Unix(path) => LocalDialSpec::unix(
                dial_name.clone(),
                service.clone(),
                peer_hex.clone(),
                path.display().to_string(),
            ),
        };
        spec.http_mode = http;
        spec.allow_relay = allow_relay;

        let local_dg = build_cli_local_dial_guard(&ctx.state_dir);
        let validated_new = spec.validate(&rec.device_pubkey, &local_dg)?;

        let active_gids: Vec<hogman_dag::GroupId> = store
            .list_pens()
            .into_iter()
            .filter(|p| matches!(p.status, PenLifecycleStatus::Active))
            .map(|p| p.group_id)
            .collect();
        drop(store);

        let dials_path = default_dials_file_path(&ctx.state_dir, &rec.group_id);
        let prev_file = {
            let _lock = acquire_state_lock_exclusive(&ctx.state_dir)?;

            // Enforce cross-pen global cap (`64`), cross-pen unique bind targets, and
            // non-collision with local persisted `streams.json` targets (`RT-5`, `RT-8`).
            let mut total_count: usize = 0;
            let mut other_tcp_binds = std::collections::HashSet::new();
            let other_uds_dg = hogman_hostd::ssrf::DialGuard::new();
            let mut other_uds_guards = Vec::new();
            for gid in &active_gids {
                let dp = default_dials_file_path(&ctx.state_dir, gid);
                if let Ok(Some(df)) = LocalDialsFile::load_from_file_optional(&dp) {
                    for d in df.dials {
                        if *gid == rec.group_id && d.name == dial_name {
                            continue;
                        }
                        total_count += 1;
                        if let Some(a) = d.bind_tcp {
                            other_tcp_binds.insert(SocketAddr::new(unmap_ip(a.ip()), a.port()));
                        }
                        if let Some(u) = d.bind_unix {
                            other_uds_guards
                                .push(other_uds_dg.register_forbidden_unix_path(PathBuf::from(u)));
                        }
                    }
                }
                let sp = default_streams_file_path(&ctx.state_dir, gid);
                if let Ok(Some(sf)) = LocalStreamsFile::load_from_file_optional(&sp) {
                    for s in sf.streams {
                        if let Some(a) = s.target_tcp {
                            other_tcp_binds.insert(SocketAddr::new(unmap_ip(a.ip()), a.port()));
                        }
                        if let Some(u) = s.target_unix {
                            other_uds_guards
                                .push(other_uds_dg.register_forbidden_unix_path(PathBuf::from(u)));
                        }
                    }
                }
            }
            if total_count + 1 > MAX_PERSISTENT_DIALS_TOTAL {
                bail!(
                    "global persistent dial limit ({MAX_PERSISTENT_DIALS_TOTAL}) reached across pens"
                );
            }
            match &validated_new.bind {
                crate::daemon::DialBindTarget::Tcp(addr) => {
                    if other_tcp_binds.contains(addr) {
                        bail!(
                            "bind target {addr} is already claimed by another persistent dial or listener"
                        );
                    }
                }
                crate::daemon::DialBindTarget::Unix(path) => {
                    if other_uds_dg.is_forbidden_unix_path(path) {
                        bail!(
                            "bind target '{}' is already claimed by another persistent dial or listener",
                            sanitize_cli_display(&path.display().to_string())
                        );
                    }
                }
            }

            let existing = LocalDialsFile::load_from_file_optional(&dials_path)?;
            if let crate::daemon::DialBindTarget::Unix(ref uds_path) = validated_new.bind {
                let uds_display = uds_path.display().to_string();
                let is_same_dial_same_uds = existing.as_ref().is_some_and(|f| {
                    f.dials
                        .iter()
                        .any(|d| d.name == dial_name && d.bind_unix.as_deref() == Some(&uds_display))
                });
                validate_persist_dial_unix_bind_target(uds_path, is_same_dial_same_uds)?;
            }
            let mut next_file = existing.clone().unwrap_or_else(LocalDialsFile::empty);
            next_file.upsert_dial(spec);
            if next_file.dials.len() > MAX_PERSISTENT_DIALS_PER_PEN {
                bail!(
                    "persistent dial count exceeds maximum ({MAX_PERSISTENT_DIALS_PER_PEN}) for pen '{}'",
                    sanitize_cli_display(&rec.pen_slug)
                );
            }
            next_file.validate_entries(&rec.device_pubkey, &local_dg)?;
            next_file.save_to_file(&dials_path)?;
            drop(other_uds_guards);
            existing
        };

        let ipc_sock = default_ipc_socket_path(&ctx.state_dir);
        let daemon_reloaded = if std::fs::symlink_metadata(&ipc_sock).is_ok() {
            match reload_dials_via_daemon_ipc(&ipc_sock, rec.group_id.to_hex()).await {
                Ok(()) => true,
                Err(DaemonIpcError::LocalIpc(_)) => false,
                Err(DaemonIpcError::DaemonRejected(reason)) => {
                    if let Ok(_lock) = acquire_state_lock_exclusive(&ctx.state_dir) {
                        match prev_file {
                            Some(old) => {
                                let _ = old.save_to_file(&dials_path);
                            }
                            None => {
                                let _ = remove_regular_file_if_exists(&dials_path);
                            }
                        }
                    }
                    bail!("hogman daemon rejected persistent dial: {reason}");
                }
            }
        } else {
            false
        };

        let bind_display = validated_new.bind.display_string();
        if ctx.json {
            println!(
                "{}",
                serde_json::to_string_pretty(&StreamDialPersistJson {
                    pen: rec.pen_slug,
                    group_id: rec.group_id.to_hex(),
                    name: dial_name,
                    service,
                    peer_id: peer_hex,
                    bind: bind_display,
                    persistent: true,
                    http_mode: http,
                    allow_relay,
                    daemon_reloaded,
                })?
            );
        } else {
            println!(
                "Persisted stream dial '{}' (service '{}' -> peer {}) bound at {} in pen '{}'{}.",
                sanitize_cli_display(&dial_name),
                sanitize_cli_display(&service),
                &peer_hex[..12],
                sanitize_cli_display(&bind_display),
                sanitize_cli_display(&rec.pen_slug),
                if daemon_reloaded {
                    " (bound in hogman daemon)"
                } else {
                    " (will bind when hogman daemon starts)"
                }
            );
        }
        return Ok(());
    }

    let (bind_tcp, bind_unix) = match &parsed_bind {
        Some(StreamEndpointArg::Tcp(addr)) => (Some(*addr), None),
        Some(StreamEndpointArg::Unix(path)) => (None, Some(path.clone())),
        None => (None, None),
    };

    let emit_relay_warning = |relayed: bool| {
        if relayed {
            eprintln!(
                "WARNING: RELAYED — stream traffic is traversing hogman-relay and counts toward pen relay limits."
            );
        } else if allow_relay {
            eprintln!(
                "WARNING: RELAYED fallback enabled (--allow-relay) — currently direct, may fall back to hogman-relay."
            );
        }
    };

    let print_bound_output = |addr_str: &str, relayed: bool| -> anyhow::Result<()> {
        if ctx.json {
            println!(
                "{}",
                serde_json::to_string(&StreamDialBindJson {
                    addr: addr_str.to_owned(),
                    relayed,
                })?
            );
        } else {
            println!("{addr_str}");
        }
        Ok(())
    };

    let peer_prefix = &peer_hex[..12];

    // Acquire `daemon.lock` when entering standalone mode; if already held, coordinate over `ipc.sock`!
    let Some(standalone_lock) = DaemonLockGuard::try_acquire_for_standalone_stream(&ctx.state_dir)?
    else {
        let ipc_sock = default_ipc_socket_path(&ctx.state_dir);
        let req = DaemonIpcRequest::StreamDial {
            group_id_hex: rec.group_id.to_hex(),
            service: service.clone(),
            target_peer_hex: peer_hex.clone(),
            bind_tcp,
            bind_unix,
            http_mode: http,
            allow_relay,
        };

        if parsed_bind.is_none() {
            let session = connect_stream_dial_stdio_via_daemon_ipc(&ipc_sock, &req)
                .await
                .map_err(|err| format_stream_dial_ipc_error(&ipc_sock, peer_prefix, &service, err))?;
            emit_relay_warning(session.relayed());
            let cancel = CancellationToken::new();
            let sig_cancel = cancel.clone();
            let sig_task = tokio::spawn(async move {
                super::runtime::wait_for_shutdown_signal().await;
                sig_cancel.cancel();
            });
            let res = session
                .splice(tokio::io::stdin(), tokio::io::stdout(), cancel)
                .await;
            sig_task.abort();
            return res;
        }

        let mut session = connect_stream_dial_bind_via_daemon_ipc(&ipc_sock, &req)
            .await
            .map_err(|err| format_stream_dial_ipc_error(&ipc_sock, peer_prefix, &service, err))?;
        emit_relay_warning(session.relayed());
        let bound_str = if let Some(tcp) = session.local_tcp_addr() {
            tcp.to_string()
        } else if let Some(unix) = session.local_unix_path() {
            unix.display().to_string()
        } else {
            bail!("daemon IPC response omitted bound address");
        };
        print_bound_output(&bound_str, session.relayed())?;

        tokio::select! {
            _ = super::runtime::wait_for_shutdown_signal() => {}
            closed_reason = session.wait_closed() => {
                match closed_reason {
                    Some(reason) => eprintln!(
                        "Stream forwarder closed ({}).",
                        sanitize_cli_display(&reason)
                    ),
                    None => eprintln!("Stream forwarder closed."),
                }
            }
        }
        drop(session);
        return Ok(());
    };

    // Standalone mode: daemon is NOT running and we hold `daemon.lock`.
    crate::service::ensure_no_live_legacy_hostd(&ctx.state_dir)?;
    for relay in &rec.allowed_relay_urls {
        validate_control_plane_url("relay", relay, ctx.allow_insecure_http)?;
    }

    let keychain = open_hot_keychain(&ctx.state_dir)?;
    let master_seed = super::load_or_init_master_seed(&keychain)?;
    let sk_transport = derive_pen_transport_key(&master_seed, &rec.group_id);
    if sk_transport.public_key() != rec.device_pubkey {
        drop(standalone_lock);
        bail!("derived device transport key does not match stored device_pubkey");
    }

    let mut ep_cfg = PenEndpointConfig::new(
        *rec.group_id.as_bytes(),
        *sk_transport.as_bytes(),
        rec.allowed_relay_urls.clone(),
    );
    ep_cfg.alpns = Vec::new();
    ep_cfg.allow_insecure_http = ctx.allow_insecure_http;
    if ep_cfg.allowed_relay_urls.is_empty() {
        ep_cfg.allow_relay_disabled = true;
    }
    let endpoint = ManagedPenEndpoint::bind(ep_cfg).await?;
    let dial_guard = build_standalone_dial_guard(&ctx.state_dir, &endpoint);

    let mut peer_addr = PeerEndpointAddr::new(*resolved_peer.peer_id.as_bytes());
    for relay in &rec.allowed_relay_urls {
        peer_addr = peer_addr.with_relay_url(relay.clone());
    }
    let gossip = extract_recent_gossip_cbor(&state, MAX_DAEMON_GOSSIP_ENTRIES);
    let preamble = build_stream_bind_preamble(&service, &gossip)?;

    let stream_conn =
        match StreamClientConnection::connect(&endpoint, &peer_addr, allow_relay).await {
            Ok(c) => Arc::new(c),
            Err(err) => {
                endpoint.shutdown().await;
                drop(standalone_lock);
                bail!(
                    "stream dial to peer {peer_prefix} service '{}' failed: {err}",
                    sanitize_cli_display(&service)
                );
            }
        };
    let relayed = stream_conn.is_relayed();
    let direct_loss = stream_conn.direct_loss_token();

    // Periodic local Layer-0 authority re-check so offline/synced host demotion tears down standalone dial.
    let session_cancel = CancellationToken::new();
    let mon_cancel = session_cancel.clone();
    let mon_dir = ctx.state_dir.clone();
    let mon_pen = pen_target.pen_slug.clone();
    let mon_target = resolved_peer.peer_id;
    let mon_direct = direct_loss.clone();
    let monitor_task = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(DEFAULT_HOST_ACTIVITY_CHECK_INTERVAL);
        ticker.tick().await;
        loop {
            tokio::select! {
                biased;
                _ = mon_cancel.cancelled() => break,
                _ = mon_direct.cancelled() => {
                    mon_cancel.cancel();
                    break;
                }
                _ = ticker.tick() => {
                    let dir_c = mon_dir.clone();
                    let pen_c = mon_pen.clone();
                    let still_active = tokio::task::spawn_blocking(move || {
                        let Ok(mut st) = ClientStore::open(dir_c) else {
                            return false;
                        };
                        verify_pen_active_and_load_state(&mut st, &pen_c)
                            .is_ok_and(|(_, auth)| auth.is_host_active(&mon_target))
                    })
                    .await
                    .unwrap_or(false);
                    if !still_active {
                        mon_cancel.cancel();
                        break;
                    }
                }
            }
        }
    });

    let outcome: anyhow::Result<()> = match parsed_bind {
        None => match stream_conn.open_bound_stream(&preamble).await {
            Ok((send, recv)) => {
                emit_relay_warning(relayed);
                let sig_cancel = session_cancel.clone();
                let sig_task = tokio::spawn(async move {
                    super::runtime::wait_for_shutdown_signal().await;
                    sig_cancel.cancel();
                });
                splice_quic_and_stream(
                    send,
                    recv,
                    tokio::io::stdin(),
                    tokio::io::stdout(),
                    Vec::new(),
                    session_cancel.clone(),
                )
                .await;
                sig_task.abort();
                Ok(())
            }
            Err(err) => Err(anyhow::anyhow!(
                "stream dial to peer {peer_prefix} service '{}' failed: {err}",
                sanitize_cli_display(&service)
            )),
        },
        Some(StreamEndpointArg::Tcp(addr)) => {
            let fwd_res = StreamLocalForwarder::start_tcp(
                addr,
                http,
                Arc::clone(&stream_conn),
                preamble,
                |bound| {
                    dial_guard.add_forbidden_port(bound.port());
                },
            )
            .await;
            match fwd_res {
                Ok(forwarder) => {
                    emit_relay_warning(relayed);
                    let bound = forwarder.local_tcp_addr().expect("TCP bound addr");
                    print_bound_output(&bound.to_string(), relayed)?;
                    tokio::select! {
                        _ = super::runtime::wait_for_shutdown_signal() => {}
                        _ = session_cancel.cancelled() => {}
                        _ = stream_conn.connection().closed() => {}
                    }
                    forwarder.shutdown().await;
                    dial_guard.remove_forbidden_port(bound.port());
                    Ok(())
                }
                Err(err) => Err(err),
            }
        }
        Some(StreamEndpointArg::Unix(path)) => {
            match StreamLocalForwarder::start_unix(
                &path,
                &dial_guard,
                http,
                Arc::clone(&stream_conn),
                preamble,
            ) {
                Ok(forwarder) => {
                    emit_relay_warning(relayed);
                    let bound = forwarder.local_unix_path().expect("Unix bound path");
                    print_bound_output(&bound.display().to_string(), relayed)?;
                    tokio::select! {
                        _ = super::runtime::wait_for_shutdown_signal() => {}
                        _ = session_cancel.cancelled() => {}
                        _ = stream_conn.connection().closed() => {}
                    }
                    forwarder.shutdown().await;
                    Ok(())
                }
                Err(err) => Err(err),
            }
        }
    };

    session_cancel.cancel();
    monitor_task.abort();
    stream_conn.close(b"standalone stream dial ended");
    endpoint.shutdown().await;
    drop(standalone_lock);
    outcome
}

#[cfg(not(unix))]
pub(super) async fn run_dial(
    _ctx: &CliContext,
    _args: StreamDialArgs,
) -> anyhow::Result<()> {
    bail!(
        "`hogman dial` is not yet supported on Windows (named-pipe IPC and loopback peer-UID verification are tracked in I-156)"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;
    use hogman_dag::{
        AddDeviceOp, AuthorityState, DirectorySnapshot, Ed25519SecretKey, EntryHash,
        GeneratedRecoveryBundle, GenesisOp, Gmk, HybridKemKeyPair, LogOp, MemberProfile,
        PROTOCOL_VERSION, SigAlg, UnsignedLogEntry, WrapAlg, compute_key_commit, encrypt_directory,
        sign_device_pop, sign_genesis_freshness_attestation, wrap_gmk,
    };

    use crate::cli::{Cli, Commands};

    fn build_test_pen_with_devices(
        specs: &[(&str, &str, bool)],
    ) -> (AuthorityState, DirectorySnapshot, Vec<Ed25519PublicKey>) {
        let sk_owner = Ed25519SecretKey::generate().unwrap();
        let (gid, rb) = GeneratedRecoveryBundle::generate_for_genesis(
            &sk_owner.public_key(),
            WrapAlg::X25519MlKem768,
        )
        .unwrap();
        let gmk = Gmk::generate().unwrap();
        let now = crate::ops::unix_now_secs();

        let mut keys = Vec::new();
        let mut dir = DirectorySnapshot {
            pen_name: "Stream Pen".to_owned(),
            pen_slug: "streampen".to_owned(),
            ..Default::default()
        };

        let first_sk = Ed25519SecretKey::generate().unwrap();
        let first_kem = HybridKemKeyPair::generate().unwrap();
        let first_ek = first_kem.public_key().unwrap();
        keys.push(first_sk.public_key());
        dir.members.insert(
            first_sk.public_key(),
            MemberProfile {
                handle: specs[0].0.to_owned(),
                device_name: specs[0].1.to_owned(),
                member_id: None,
            },
        );

        let genesis = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: gid,
            seq: 1,
            prev_hash: EntryHash::ZERO,
            owner_epoch: 1,
            recovery_epoch: 1,
            author: sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::Genesis(Box::new(GenesisOp {
                pk_owner: sk_owner.public_key(),
                owner_key_alg: SigAlg::Ed25519,
                pk_recovery: rb.pk_recovery,
                recovery_key_alg: SigAlg::Ed25519,
                ek_recovery: rb.ek_recovery.clone(),
                enc_dk_recovery: rb.enc_dk_recovery.clone(),
                initial_device_pubkey: first_sk.public_key(),
                initial_device_key_alg: SigAlg::Ed25519,
                initial_device_ek: first_ek.clone(),
                initial_device_pop: sign_device_pop(&first_sk, &gid, &first_ek).unwrap(),
                initial_device_is_host: specs[0].2,
                initial_device_wrap: wrap_gmk(&gmk, &first_ek, &gid, 1, 1, &first_sk.public_key())
                    .unwrap(),
                recovery_wrap: wrap_gmk(&gmk, &rb.ek_recovery, &gid, 1, 1, &rb.pk_recovery)
                    .unwrap(),
                key_commit: compute_key_commit(&gid, 1, 1, &gmk),
                directory: encrypt_directory(&gmk, &gid, 1, 1, 1, &sk_owner.public_key(), &dir)
                    .unwrap(),
                min_sig_alg: SigAlg::Ed25519,
                min_wrap_alg: WrapAlg::X25519MlKem768,
                freshness_attestation: sign_genesis_freshness_attestation(
                    &rb.sk_recovery,
                    gid,
                    now - 10,
                )
                .unwrap(),
                owner_ek_hash: None,
            })),
        }
        .sign(&sk_owner)
        .unwrap();
        let mut state = AuthorityState::from_genesis(genesis).unwrap();

        for &(handle, dev_name, is_host) in &specs[1..] {
            let sk = Ed25519SecretKey::generate().unwrap();
            let kem = HybridKemKeyPair::generate().unwrap();
            let ek = kem.public_key().unwrap();
            let add = UnsignedLogEntry {
                protocol_version: PROTOCOL_VERSION,
                group_id: gid,
                seq: state.head_seq() + 1,
                prev_hash: state.head_hash(),
                owner_epoch: 1,
                recovery_epoch: 1,
                author: sk_owner.public_key(),
                co_signer: None,
                sig_alg: SigAlg::Ed25519,
                wrap_alg: Some(WrapAlg::X25519MlKem768),
                op: LogOp::AddDevice(Box::new(AddDeviceOp {
                    device_pubkey: sk.public_key(),
                    device_key_alg: SigAlg::Ed25519,
                    device_ek: ek.clone(),
                    device_pop: sign_device_pop(&sk, &gid, &ek).unwrap(),
                    is_host,
                    device_wrap: wrap_gmk(&gmk, &ek, &gid, 1, 1, &sk.public_key()).unwrap(),
                })),
            }
            .sign(&sk_owner)
            .unwrap();
            state.apply_entry(add, None).unwrap();
            keys.push(sk.public_key());
            dir.members.insert(
                sk.public_key(),
                MemberProfile {
                    handle: handle.to_owned(),
                    device_name: dev_name.to_owned(),
                    member_id: None,
                },
            );
        }

        (state, dir, keys)
    }

    #[test]
    fn resolve_stream_peer_arg_handles_at_prefix_64hex_and_ambiguity_fail_closed() {
        let (state, dir, keys) = build_test_pen_with_devices(&[
            ("alice", "gpu-box", true),
            ("alice", "laptop", false),
            ("bob", "workstation", true),
            ("bob", "workstation", false),
        ]);

        // Optional `@` prefix both accepted
        let r1 = resolve_stream_peer_arg(&state, Some(&dir), "@alice/gpu-box", true).unwrap();
        let r2 = resolve_stream_peer_arg(&state, Some(&dir), "alice/GPU-BOX", true).unwrap();
        assert_eq!(r1.peer_id, keys[0]);
        assert_eq!(r2.peer_id, keys[0]);

        // Exact 64-hex peer_id accepted (case-insensitive)
        let r_hex =
            resolve_stream_peer_arg(&state, Some(&dir), &keys[1].to_hex().to_uppercase(), false)
                .unwrap();
        assert_eq!(r_hex.peer_id, keys[1]);

        // Non-host rejected when require_host == true
        assert!(resolve_stream_peer_arg(&state, Some(&dir), "@alice/laptop", true).is_err());
        assert!(resolve_stream_peer_arg(&state, Some(&dir), &keys[1].to_hex(), true).is_err());
        // Non-host allowed when require_host == false (e.g. `hogman listen --allow-peer`)
        assert_eq!(
            resolve_stream_peer_arg(&state, Some(&dir), "@alice/laptop", false)
                .unwrap()
                .peer_id,
            keys[1]
        );

        // Ambiguous `@bob/workstation` MUST fail closed listing BOTH [XXXX-XXXX] fingerprints
        // AND BOTH full 64-hex peer_ids!
        let ambig = resolve_stream_peer_arg(&state, Some(&dir), "@bob/workstation", false)
            .unwrap_err()
            .to_string();
        assert!(ambig.contains("ambiguous"), "err={ambig}");
        assert!(ambig.contains(&short_fingerprint(&keys[2])), "err={ambig}");
        assert!(ambig.contains(&short_fingerprint(&keys[3])), "err={ambig}");
        assert!(ambig.contains(&keys[2].to_hex()), "err={ambig}");
        assert!(ambig.contains(&keys[3].to_hex()), "err={ambig}");

        // Invalid syntax rejected
        assert!(resolve_stream_peer_arg(&state, Some(&dir), "@alice", false).is_err());
        assert!(resolve_stream_peer_arg(&state, Some(&dir), "@alice/", false).is_err());
        assert!(resolve_stream_peer_arg(&state, Some(&dir), "/laptop", false).is_err());
    }

    #[test]
    fn parse_stream_endpoint_arg_validates_loopback_and_absolutizes_relative_unix_paths() {
        assert_eq!(
            parse_stream_endpoint_arg("127.0.0.1:22", false).unwrap(),
            StreamEndpointArg::Tcp("127.0.0.1:22".parse().unwrap())
        );
        assert_eq!(
            parse_stream_endpoint_arg("[::1]:0", true).unwrap(),
            StreamEndpointArg::Tcp("[::1]:0".parse().unwrap())
        );
        // Port 0 forbidden when allow_port_zero == false
        assert!(parse_stream_endpoint_arg("127.0.0.1:0", false).is_err());
        // Non-loopback IP rejected
        assert!(parse_stream_endpoint_arg("192.168.1.10:22", false).is_err());
        // Hostname:port typo rejected
        assert!(parse_stream_endpoint_arg("localhost:22", false).is_err());
        // Parent traversal rejected
        assert!(parse_stream_endpoint_arg("../escape.sock", false).is_err());
        // Relative Unix path absolutized against cwd
        match parse_stream_endpoint_arg("./my.sock", true).unwrap() {
            StreamEndpointArg::Unix(p) => {
                assert!(p.is_absolute(), "expected absolute path, got {p:?}");
                assert_eq!(p.file_name().and_then(|s| s.to_str()), Some("my.sock"));
            }
            other => panic!("expected Unix, got {other:?}"),
        }
    }

    #[test]
    fn clap_parses_listen_and_dial_subcommands() {
        // `hogman listen` requires `--allow-peer`
        assert!(Cli::try_parse_from(["hogman", "listen", "box-ssh", "127.0.0.1:22"]).is_err());

        let parsed = Cli::try_parse_from([
            "hogman",
            "listen",
            "--pen",
            "dev-lab",
            "box-ssh",
            "127.0.0.1:22",
            "--allow-peer",
            "@alice/laptop",
            "--allow-peer",
            "@bob/box",
            "--allow-sensitive-port",
            "--allow-relay",
        ])
        .expect("parse hogman listen");
        match parsed.command {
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
            } => {
                assert_eq!(pen.as_deref(), Some("dev-lab"));
                assert!(!list);
                assert!(!persist);
                assert!(remove.is_none());
                assert_eq!(service.as_deref(), Some("box-ssh"));
                assert_eq!(target.as_deref(), Some("127.0.0.1:22"));
                assert_eq!(allow_peers, vec!["@alice/laptop", "@bob/box"]);
                assert!(allow_sensitive_port);
                assert!(allow_relay);
                assert!(!http_identity);
                assert!(!allow_loopback_identity_headers);
                assert!(!log_requests);
                assert_eq!(
                    response_header_timeout,
                    hogman_hostd::stream_host::DEFAULT_STREAM_UPSTREAM_RESPONSE_HEADER_TIMEOUT_SECS
                );
                assert_eq!(
                    max_body_bytes,
                    hogman_hostd::stream_host::DEFAULT_STREAM_MAX_BODY_BYTES
                );
                assert_eq!(
                    max_streams_per_peer,
                    hogman_hostd::stream_host::DEFAULT_STREAM_MAX_PER_PEER
                );
                assert_eq!(
                    max_concurrent_streams,
                    hogman_hostd::stream_host::DEFAULT_STREAM_MAX_CONCURRENT
                );
            }
            other => panic!("expected Listen, got {other:?}"),
        }

        // `hogman listen --list [--pen <slug>] [--json]` parses cleanly without service/target/--allow-peer.
        let list_parsed =
            Cli::try_parse_from(["hogman", "listen", "--list", "--pen", "dev-lab", "--json"])
                .expect("parse hogman listen --list");
        assert!(list_parsed.json);
        match list_parsed.command {
            Commands::Listen {
                pen,
                list,
                service,
                target,
                allow_peers,
                log_requests,
                ..
            } => {
                assert!(list);
                assert_eq!(pen.as_deref(), Some("dev-lab"));
                assert!(service.is_none());
                assert!(target.is_none());
                assert!(allow_peers.is_empty());
                assert!(!log_requests);
            }
            other => panic!("expected Listen --list, got {other:?}"),
        }
        // `--list` conflicts with `<SERVICE>` / `--allow-peer` / `--log-requests`.
        assert!(Cli::try_parse_from(["hogman", "listen", "--list", "api"]).is_err());
        assert!(Cli::try_parse_from(["hogman", "listen", "--list", "--log-requests"]).is_err());

        // `--allow-loopback-identity-headers` without `--http-identity` fails clap parsing.
        assert!(
            Cli::try_parse_from([
                "hogman",
                "listen",
                "api",
                "127.0.0.1:18080",
                "--allow-peer",
                "@alice/laptop",
                "--allow-loopback-identity-headers",
            ])
            .is_err()
        );

        // Bounds on `--max-body-bytes`, `--max-streams-per-peer`, `--max-concurrent-streams`.
        assert!(
            Cli::try_parse_from([
                "hogman",
                "listen",
                "api",
                "/tmp/a.sock",
                "--allow-peer",
                "@alice/laptop",
                "--http-identity",
                "--max-body-bytes",
                "0",
            ])
            .is_err()
        );
        assert!(
            Cli::try_parse_from([
                "hogman",
                "listen",
                "api",
                "/tmp/a.sock",
                "--allow-peer",
                "@alice/laptop",
                "--max-streams-per-peer",
                "65",
            ])
            .is_err()
        );
        assert!(
            Cli::try_parse_from([
                "hogman",
                "listen",
                "api",
                "/tmp/a.sock",
                "--allow-peer",
                "@alice/laptop",
                "--max-concurrent-streams",
                "257",
            ])
            .is_err()
        );

        let id_parsed = Cli::try_parse_from([
            "hogman",
            "listen",
            "api",
            "127.0.0.1:18080",
            "--allow-peer",
            "@alice/laptop",
            "--http-identity",
            "--allow-loopback-identity-headers",
            "--max-body-bytes",
            "4096",
            "--max-streams-per-peer",
            "16",
            "--max-concurrent-streams",
            "64",
            "--log-requests",
        ])
        .expect("parse hogman listen --http-identity --log-requests");
        match id_parsed.command {
            Commands::Listen {
                http_identity,
                allow_loopback_identity_headers,
                max_body_bytes,
                max_streams_per_peer,
                max_concurrent_streams,
                log_requests,
                ..
            } => {
                assert!(http_identity);
                assert!(allow_loopback_identity_headers);
                assert_eq!(max_body_bytes, 4096);
                assert_eq!(max_streams_per_peer, 16);
                assert_eq!(max_concurrent_streams, 64);
                assert!(log_requests);
            }
            other => panic!("expected Listen, got {other:?}"),
        }

        let dial_parsed = Cli::try_parse_from([
            "hogman",
            "dial",
            "--pen",
            "dev-lab",
            "ollama",
            "--peer",
            "@alice/gpu-box",
            "--bind",
            "127.0.0.1:0",
            "--http",
            "--json",
            "--allow-relay",
        ])
        .expect("parse hogman dial");
        assert!(dial_parsed.json);
        match dial_parsed.command {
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
            } => {
                assert_eq!(pen.as_deref(), Some("dev-lab"));
                assert!(!list);
                assert!(!persist);
                assert!(remove.is_none());
                assert!(name.is_none());
                assert_eq!(service.as_deref(), Some("ollama"));
                assert_eq!(peer.as_deref(), Some("@alice/gpu-box"));
                assert_eq!(bind.as_deref(), Some("127.0.0.1:0"));
                assert!(http);
                assert!(allow_relay);
            }
            other => panic!("expected Dial, got {other:?}"),
        }

        // RT-10 clap rules for `listen --persist` / `--remove` / `--list` mutual exclusions.
        assert!(
            Cli::try_parse_from([
                "hogman",
                "listen",
                "--persist",
                "tickets",
                "/tmp/t.sock",
                "--allow-peer",
                "@alice/box",
            ])
            .is_ok()
        );
        assert!(Cli::try_parse_from(["hogman", "listen", "--remove", "tickets"]).is_ok());
        assert!(
            Cli::try_parse_from(["hogman", "listen", "--remove", "tickets", "--pen", "dev-lab"])
                .is_ok()
        );
        assert!(Cli::try_parse_from(["hogman", "listen", "--list", "--persist"]).is_err());
        assert!(Cli::try_parse_from(["hogman", "listen", "--list", "--remove", "tickets"]).is_err());
        assert!(
            Cli::try_parse_from(["hogman", "listen", "--persist", "--remove", "tickets"]).is_err()
        );
        assert!(
            Cli::try_parse_from([
                "hogman",
                "listen",
                "--remove",
                "tickets",
                "127.0.0.1:8080",
            ])
            .is_err()
        );

        // RT-10 clap rules for `dial --persist` / `--remove` / `--list` / `--name` mutual exclusions.
        assert!(
            Cli::try_parse_from([
                "hogman",
                "dial",
                "--persist",
                "tickets",
                "--peer",
                "@alice/box",
                "--bind",
                "127.0.0.1:18080",
                "--name",
                "tickets-prod",
            ])
            .is_ok()
        );
        assert!(Cli::try_parse_from(["hogman", "dial", "--list", "--json"]).is_ok());
        assert!(Cli::try_parse_from(["hogman", "dial", "--remove", "tickets-prod"]).is_ok());
        // `--persist` requires `--bind`.
        assert!(
            Cli::try_parse_from([
                "hogman",
                "dial",
                "--persist",
                "tickets",
                "--peer",
                "@alice/box",
            ])
            .is_err()
        );
        // `--name` requires `--persist`.
        assert!(
            Cli::try_parse_from([
                "hogman",
                "dial",
                "tickets",
                "--peer",
                "@alice/box",
                "--bind",
                "127.0.0.1:18080",
                "--name",
                "alias",
            ])
            .is_err()
        );
        // `--list` and `--remove` conflict with `--persist`, `<SERVICE>`, `--peer`, `--bind`, `--name`.
        assert!(Cli::try_parse_from(["hogman", "dial", "--list", "--persist"]).is_err());
        assert!(Cli::try_parse_from(["hogman", "dial", "--list", "--remove", "foo"]).is_err());
        assert!(Cli::try_parse_from(["hogman", "dial", "--list", "tickets"]).is_err());
        assert!(
            Cli::try_parse_from(["hogman", "dial", "--remove", "foo", "--peer", "@a/b"]).is_err()
        );
        assert!(
            Cli::try_parse_from(["hogman", "dial", "--persist", "--remove", "foo"]).is_err()
        );
    }

    #[cfg(unix)]
    #[test]
    fn fric010_stream_dial_error_separates_daemon_remote_error_from_local_ipc() {
        use crate::daemon::DaemonIpcError;

        let sock = PathBuf::from("/tmp/fake/ipc.sock");
        let remote_err = format_stream_dial_ipc_error(
            &sock,
            "a1b2c3d4e5f6",
            "my-api",
            DaemonIpcError::DaemonRejected(
                "direct-only path barrier timed out (zero stream bytes relayed; ensure remote peer is online and listening)".to_owned(),
            ),
        )
        .to_string();
        assert!(
            remote_err.contains("stream dial to peer a1b2c3d4e5f6 service 'my-api' failed:"),
            "err={remote_err}"
        );
        assert!(remote_err.contains("zero stream bytes relayed"), "err={remote_err}");
        assert!(
            !remote_err.contains("state lock"),
            "remote dial error must never blame state lock: {remote_err}"
        );
        assert!(
            !remote_err.contains("game bytes"),
            "ALPN_STREAM error must never mention game bytes: {remote_err}"
        );

        let local_err = format_stream_dial_ipc_error(
            &sock,
            "a1b2c3d4e5f6",
            "my-api",
            DaemonIpcError::LocalIpc("Connection refused".to_owned()),
        )
        .to_string();
        assert!(local_err.contains("holds the state lock"), "err={local_err}");
        assert!(local_err.contains("local daemon IPC"), "err={local_err}");
    }

    #[test]
    fn fric012_listen_not_host_error_explains_owner_only_and_real_command() {
        let (state, dir, keys) = build_test_pen_with_devices(&[
            ("alice", "owner-box", true),
            ("bob", "worker-box", false),
        ]);
        let mut bob_rec = crate::state::PenClientRecord::new_active(
            state.group_id(),
            state.genesis_hash(),
            "dev-lab".to_owned(),
            "pens.example".to_owned(),
            keys[1],
            state.pk_owner(),
            state.pk_recovery(),
            state.owner_epoch(),
            state.recovery_epoch(),
            state.gmk_epoch(),
            state.head_seq(),
            state.head_hash(),
            url::Url::parse("https://registry.example").unwrap(),
            vec![],
            None,
        );
        bob_rec.directory = Some(dir);

        let non_owner_msg = format_listen_not_host_error(&bob_rec, &state, false);
        assert!(non_owner_msg.contains("is_host=true"), "msg={non_owner_msg}");
        assert!(
            non_owner_msg.contains("only the pen owner can enable hosting"),
            "msg={non_owner_msg}"
        );
        assert!(non_owner_msg.contains("@alice"), "msg={non_owner_msg}");
        assert!(
            non_owner_msg.contains("hogman server enable bob worker-box --pen dev-lab"),
            "msg={non_owner_msg}"
        );

        let owner_msg = format_listen_not_host_error(&bob_rec, &state, true);
        assert!(owner_msg.contains("is_host=true"), "msg={owner_msg}");
        assert!(
            owner_msg.contains("run `hogman server enable bob worker-box --pen dev-lab`"),
            "msg={owner_msg}"
        );
    }

    #[test]
    fn pr3_dial_optional_peer_clap_and_fail_closed_discovery_resolution() {
        use hogman_dag::{HostShareEntry, HostShareKind};

        // Clap allows omitting `--peer` on foreground and `--persist` dial while preserving
        // `--list`/`--remove` conflicts.
        assert!(Cli::try_parse_from(["hogman", "dial", "tickets"]).is_ok());
        assert!(
            Cli::try_parse_from([
                "hogman",
                "dial",
                "--persist",
                "tickets",
                "--bind",
                "127.0.0.1:18080",
            ])
            .is_ok()
        );
        assert!(
            Cli::try_parse_from(["hogman", "dial", "--list", "--peer", "@a/b"]).is_err()
        );
        assert!(
            Cli::try_parse_from(["hogman", "dial", "--remove", "foo", "--peer", "@a/b"]).is_err()
        );

        let (state, dir, keys) = build_test_pen_with_devices(&[
            ("alice", "srv-a", true),
            ("bob", "srv-b", true),
            ("carol", "client-box", false),
        ]);
        let host_a = keys[0];
        let host_b = keys[1];
        let carol = keys[2];

        let mut rec = crate::state::PenClientRecord::new_active(
            state.group_id(),
            state.genesis_hash(),
            "streampen".to_owned(),
            "pens.example".to_owned(),
            carol,
            state.pk_owner(),
            state.pk_recovery(),
            state.owner_epoch(),
            state.recovery_epoch(),
            state.gmk_epoch(),
            state.head_seq(),
            state.head_hash(),
            url::Url::parse("https://registry.example").unwrap(),
            vec![],
            Some(dir),
        );

        // 0 matches -> fail closed with guidance to pass `--peer`.
        let err0 = resolve_stream_dial_peer_from_discovery(&state, &rec, "tickets")
            .expect_err("0 matches must fail closed");
        let msg0 = err0.to_string();
        assert!(
            msg0.contains("no active host advertises stream 'tickets'")
                && msg0.contains("pass --peer"),
            "msg0={msg0}"
        );

        // Advertise `tickets` on Host A only (with display hints true).
        rec.host_shares_pins.insert(host_a, (state.gmk_epoch(), 1));
        rec.cached_host_shares.insert(
            host_a,
            vec![HostShareEntry {
                slug: "tickets".to_owned(),
                kind: HostShareKind::Stream,
                display_name: None,
                game_proto: None,
                default_port: None,
                stream_http_identity: true,
                stream_allow_relay: true,
            }],
        );
        let resolved = resolve_stream_dial_peer_from_discovery(&state, &rec, "tickets")
            .expect("unique non-self host must resolve");
        assert_eq!(resolved.peer_id, host_a);
        assert_eq!(resolved.handle.as_deref(), Some("alice"));
        assert!(resolved.is_host);
        let notice = format_auto_resolved_stream_peer_notice("tickets", &resolved);
        assert!(
            notice.contains("@alice/srv-a")
                && notice.contains(&resolved.short_fingerprint)
                && notice.contains("pin --peer"),
            "notice={notice}"
        );
        let mut unlabeled = resolved.clone();
        unlabeled.handle = None;
        unlabeled.device_name = None;
        let unlabeled_notice = format_auto_resolved_stream_peer_notice("tick\x1b[31mets", &unlabeled);
        assert!(
            !unlabeled_notice.contains('\x1b')
                && unlabeled_notice.contains(&unlabeled.short_fingerprint)
                && unlabeled_notice.contains("pin --peer"),
            "unlabeled_notice={unlabeled_notice}"
        );

        // Self-exclusion: if local device is Host A, Host A's own stream is excluded (0 matches).
        let mut self_rec = rec.clone();
        self_rec.device_pubkey = host_a;
        assert!(
            resolve_stream_dial_peer_from_discovery(&state, &self_rec, "tickets").is_err(),
            "self-hosted stream must be excluded from discovery resolution"
        );

        // 2 competing hosts advertise `tickets` -> fail closed listing BOTH hosts!
        rec.host_shares_pins.insert(host_b, (state.gmk_epoch(), 1));
        rec.cached_host_shares.insert(
            host_b,
            vec![HostShareEntry {
                slug: "tickets".to_owned(),
                kind: HostShareKind::Stream,
                display_name: None,
                game_proto: None,
                default_port: None,
                stream_http_identity: false,
                stream_allow_relay: false,
            }],
        );
        let err2 = resolve_stream_dial_peer_from_discovery(&state, &rec, "tickets")
            .expect_err("ambiguous >= 2 matches must fail closed");
        let msg2 = err2.to_string();
        assert!(
            msg2.contains("@alice/srv-a")
                && msg2.contains(&host_a.to_hex()[..12])
                && msg2.contains("@bob/srv-b")
                && msg2.contains(&host_b.to_hex()[..12])
                && msg2.contains("pass --peer"),
            "ambiguity error must list both hosts and require --peer: {msg2}"
        );
    }

    #[test]
    fn pr1_listen_cli_parses_response_header_timeout_and_enforces_share_slug_bounds() {
        use clap::Parser;
        use hogman_dag::names::validate_share_slug;
        use hogman_net::stream::validate_stream_service_slug;

        use crate::cli::{Cli, Commands};

        // Valid --response-header-timeout parsed cleanly.
        let parsed = Cli::try_parse_from([
            "hogman",
            "listen",
            "ollama",
            "127.0.0.1:11434",
            "--allow-peer",
            "@alice/laptop",
            "--http-identity",
            "--allow-loopback-identity-headers",
            "--response-header-timeout",
            "300",
        ])
        .expect("valid listen args with --response-header-timeout");
        match parsed.command {
            Commands::Listen {
                response_header_timeout,
                ..
            } => assert_eq!(response_header_timeout, 300),
            other => panic!("expected Listen, got {other:?}"),
        }

        // Out-of-range --response-header-timeout (0 and 601) rejected at parse time!
        for bad in ["0", "601"] {
            assert!(
                Cli::try_parse_from([
                    "hogman",
                    "listen",
                    "ollama",
                    "127.0.0.1:11434",
                    "--allow-peer",
                    "@alice/laptop",
                    "--response-header-timeout",
                    bad,
                ])
                .is_err(),
                "response-header-timeout {bad} must fail CLI parsing"
            );
        }

        // New `hogman listen` CLI invocations enforce `validate_share_slug` (`3..=20`, no `--`,
        // not reserved), while wire `StreamBindPreamble` / `LocalDialSpec` retain `3..=32`.
        let long_32 = "a-very-long-service-slug-28c";
        assert!(validate_share_slug(long_32).is_err());
        assert!(validate_stream_service_slug(long_32).is_ok());
        assert!(validate_share_slug("foo--bar").is_err());
        assert!(validate_share_slug("admin").is_err());
        assert!(validate_share_slug("ollama").is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn fric020_persist_dial_unix_bind_rejects_symlink_non_socket_and_live_socket() {
        use std::os::unix::fs::PermissionsExt;

        let mut rnd = [0u8; 6];
        aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd)
            .unwrap();
        let base = std::env::temp_dir().join(format!("hm-fric020-{}", hex::encode(rnd)));
        let good_dir = base.join("egress");
        std::fs::create_dir_all(&good_dir).unwrap();
        std::fs::set_permissions(&good_dir, std::fs::Permissions::from_mode(0o700)).unwrap();

        // 1. Non-existent socket inside a valid 0700 non-symlink directory -> OK.
        let clean_sock = good_dir.join("ok.sock");
        validate_persist_dial_unix_bind_target(&clean_sock, false)
            .expect("non-existent path in 0700 parent must be accepted");

        // 2. Existing regular file at target -> rejected before writing dials.json.
        let reg_file = good_dir.join("regular.sock");
        std::fs::write(&reg_file, b"not a socket").unwrap();
        let err_reg = validate_persist_dial_unix_bind_target(&reg_file, false)
            .expect_err("regular file target must be rejected");
        assert!(
            err_reg.to_string().contains("non-socket"),
            "err_reg={err_reg}"
        );

        // 3. Existing directory at target -> rejected.
        let sub_dir = good_dir.join("dir.sock");
        std::fs::create_dir(&sub_dir).unwrap();
        let err_dir = validate_persist_dial_unix_bind_target(&sub_dir, false)
            .expect_err("directory target must be rejected");
        assert!(
            err_dir.to_string().contains("non-socket"),
            "err_dir={err_dir}"
        );

        // 4. Existing symlink at target (even dangling or pointing to a socket) -> rejected.
        let sym_target = good_dir.join("sym.sock");
        std::os::unix::fs::symlink(&clean_sock, &sym_target).unwrap();
        let err_sym = validate_persist_dial_unix_bind_target(&sym_target, true)
            .expect_err("symlink target must always be rejected");
        assert!(
            err_sym.to_string().contains("symlink"),
            "err_sym={err_sym}"
        );

        // 5. Symlink parent directory -> rejected by O_NOFOLLOW parent check.
        let sym_parent = base.join("egress-link");
        std::os::unix::fs::symlink(&good_dir, &sym_parent).unwrap();
        let err_sym_parent = validate_persist_dial_unix_bind_target(&sym_parent.join("a.sock"), false)
            .expect_err("symlink parent dir must be rejected");
        assert!(
            err_sym_parent.to_string().contains("O_NOFOLLOW")
                || err_sym_parent.to_string().contains("symlink")
                || err_sym_parent.to_string().contains("refusing"),
            "err_sym_parent={err_sym_parent}"
        );

        // 6. Live Unix socket at target -> rejected for a new dial, allowed for in-place upsert,
        //    and stale socket (ECONNREFUSED after listener drop) -> allowed.
        let live_sock = good_dir.join("live.sock");
        let listener = std::os::unix::net::UnixListener::bind(&live_sock).unwrap();
        let err_live = validate_persist_dial_unix_bind_target(&live_sock, false)
            .expect_err("live unrelated socket must be rejected");
        assert!(
            err_live.to_string().contains("live Unix socket"),
            "err_live={err_live}"
        );
        validate_persist_dial_unix_bind_target(&live_sock, true)
            .expect("in-place upsert of same dial over its own live same-UID socket must be allowed");
        drop(listener);
        validate_persist_dial_unix_bind_target(&live_sock, false)
            .expect("stale same-UID socket returning ECONNREFUSED must be allowed");

        let _ = std::fs::remove_dir_all(&base);
    }
}
