//! CLI handlers and shared peer/target resolution for unified tunneling:
//! - `hogman listen <name> <target> --allow <all|@handle/device|64-hex> [--proto tcp|udp|tcp_udp] [--pen <slug>]`
//! - `hogman listen list [--pen <slug>] [--json]`
//! - `hogman listen remove <name> [--pen <slug>] [--json]`
//! - `hogman connect <name> [--pen <slug>] [--port <local_port>] [--stdio] [--json]`
//! - `hogman connect list [--pen <slug>] [--json]`
//! - `hogman connect remove <name> [--pen <slug>] [--json]`
//! - `hogman connect trust <name> --peer <64-hex> [--pen <slug>] [--json]`
//!
//! Sensitive ports (`< 1024` or D-92 denylist), `direct_only = false` (relay fallback),
//! `http_identity = true`, Unix domain sockets, and persistent `connects` are configured
//! declaratively via `hogman.toml` + `hogman apply`.

#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::io::{self, IsTerminal, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::bail;
use serde::Serialize;

use hogman_dag::{
    AuthorityState, DirectorySnapshot, Ed25519PublicKey, format_device_name_for_render,
    normalize_member_handle, sanitize_device_name_for_render,
};
use hogman_hostd::acl::AllowedPeers;
use hogman_hostd::config::LocalAllowedPeers;
use hogman_hostd::ssrf::unmap_ip;
use hogman_net::target_validation::is_denied_game_port;

use crate::ops::device_name_matches_query;

use super::CliContext;
use super::args::{ConnectArgs, ConnectCommand, ListenArgs, ListenCommand, StreamArgs, StreamCommand};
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

fn format_short_peer_label(
    directory: Option<&DirectorySnapshot>,
    pk: &Ed25519PublicKey,
) -> String {
    let fp = short_fingerprint(pk);
    match directory.and_then(|d| d.members.get(pk)) {
        Some(profile) => format!(
            "@{}/{} [{}]",
            sanitize_cli_display(&sanitize_device_name_for_render(&profile.handle)),
            sanitize_cli_display(&format_device_name_for_render(&profile.device_name, pk)),
            fp
        ),
        None => format!("[{fp}]"),
    }
}

fn format_peer_handle_device_for_error(
    directory: Option<&DirectorySnapshot>,
    pk: &Ed25519PublicKey,
) -> String {
    match directory.and_then(|d| d.members.get(pk)) {
        Some(profile) => format!(
            "@{}/{}",
            sanitize_cli_display(&sanitize_device_name_for_render(&profile.handle)),
            sanitize_cli_display(&format_device_name_for_render(&profile.device_name, pk)),
        ),
        None => format!("[{}]", short_fingerprint(pk)),
    }
}

pub(crate) fn format_connect_transport_error(
    peer_handle_device: &str,
    peer_prefix: &str,
    service: &str,
    raw_err: &str,
) -> anyhow::Error {
    let safe_svc = sanitize_cli_display(service);
    if crate::stream_forward::is_unadvertised_or_denied_listener_error(raw_err) {
        anyhow::anyhow!(
            "peer {peer_handle_device} has no active listener for '{safe_svc}' (or did not allow this device); check 'hogman connect list' or verify the host is running 'hogman listen'"
        )
    } else {
        anyhow::anyhow!("connect to peer {peer_prefix} service '{safe_svc}' failed: {raw_err}")
    }
}

/// Resolves a CLI `--allow` / `--peer` argument strictly against verified Layer-0
/// `state.active_devices()` and decrypted `DirectorySnapshot`:
/// - Accepts a 64-hex `Ed25519PublicKey` (verified active in `state`; if `require_host`,
///   verified `state.is_host_active`).
/// - Accepts `@handle/device` or `handle/device` (strips optional single leading `@`, splits
///   on first `/`, matches `normalize_member_handle` + `device_name_matches_query`).
/// - Fails closed on bare `@handle` (without `/device`), listing every active device under
///   that handle so the caller can pick an exact `@handle/device`.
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
        // Bare handle guard (§1.1.1): never silently expand `@alice` to all of Alice's devices;
        // list every active device under `@alice` so the user can specify `@alice/<device>`.
        if let Ok(norm_handle) = normalize_member_handle(stripped)
            && let Some(dir) = directory
        {
            let mut active_devs: Vec<(String, String, bool)> = state
                .active_devices()
                .iter()
                .filter_map(|(pk, dev_rec)| {
                    let profile = dir.members.get(pk)?;
                    if normalize_member_handle(&profile.handle).ok().as_deref()
                        != Some(norm_handle.as_str())
                    {
                        return None;
                    }
                    let dev_name = format_device_name_for_render(&profile.device_name, pk);
                    let is_host = dev_rec.is_host && state.is_host_active(pk);
                    Some((dev_name, short_fingerprint(pk), is_host))
                })
                .collect();
            active_devs.sort();
            if !active_devs.is_empty() {
                let mut listing = String::new();
                for (dev_name, fp, is_host) in &active_devs {
                    let host_tag = if *is_host { " (SERVER)" } else { "" };
                    listing.push_str(&format!(
                        "\n  - @{}/{} [{}]{host_tag}",
                        sanitize_cli_display(&norm_handle),
                        sanitize_cli_display(dev_name),
                        fp
                    ));
                }
                bail!(
                    "invalid peer selector '{}': expected a 64-hex peer_id or @handle/device.\nActive devices for @{}:{listing}",
                    sanitize_cli_display(trimmed),
                    sanitize_cli_display(&norm_handle),
                );
            }
        }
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

/// Parses the `<target>` argument for `hogman listen` CLI (`§1.1.1`):
/// - Accepts `127.0.0.1:<port>`, `[::1]:<port>`, or `localhost:<port>` (normalized to `127.0.0.1:<port>`).
/// - Rejects port 0, bare `:port`, non-loopback LAN IPs, and Unix socket paths (directing Unix
///   socket listeners to `hogman.toml` + `hogman apply`).
pub fn parse_listen_cli_tcp_target(raw: &str) -> anyhow::Result<SocketAddr> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        bail!(
            "invalid listener target: expected 127.0.0.1:<port>, [::1]:<port>, or localhost:<port>"
        );
    }

    if trimmed.starts_with('/')
        || trimmed.starts_with("./")
        || trimmed.starts_with("../")
        || trimmed.ends_with(".sock")
    {
        bail!(
            "Unix socket listener target '{}' is not supported on the `hogman listen` CLI; configure it under `[pens.<slug>.listeners.<name>]` in `hogman.toml` and run `hogman apply`",
            sanitize_cli_display(trimmed)
        );
    }

    if trimmed.starts_with(':') {
        bail!(
            "invalid listener target '{}': bare ':port' is rejected; pass 127.0.0.1:<port>, [::1]:<port>, or localhost:<port>",
            sanitize_cli_display(trimmed)
        );
    }

    if let Some((host, port_str)) = trimmed.rsplit_once(':')
        && host.eq_ignore_ascii_case("localhost")
    {
        let port: u16 = port_str.parse().map_err(|_| {
            anyhow::anyhow!(
                "invalid port in listener target '{}': expected 1..=65535",
                sanitize_cli_display(trimmed)
            )
        })?;
        if port == 0 {
            bail!("listener target port must be in 1..=65535, got 0");
        }
        return Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port));
    }

    let addr = trimmed.parse::<SocketAddr>().map_err(|_| {
        anyhow::anyhow!(
            "invalid listener target '{}': expected 127.0.0.1:<port>, [::1]:<port>, or localhost:<port>",
            sanitize_cli_display(trimmed)
        )
    })?;
    let ip = unmap_ip(addr.ip());
    if !ip.is_loopback() {
        bail!(
            "refusing non-loopback listener target {addr}; loopback (127.0.0.1:<port>, [::1]:<port>, or localhost:<port>) ONLY"
        );
    }
    if addr.port() == 0 {
        bail!("listener target port must be in 1..=65535, got 0");
    }
    Ok(SocketAddr::new(ip, addr.port()))
}

/// Parses an endpoint argument into either a loopback `SocketAddr` or an absolutized Unix domain
/// socket `PathBuf`.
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

/// Parsed `--allow` policy for `hogman listen`.
#[derive(Debug, Clone)]
enum ParsedListenAllow {
    All,
    Explicit(Vec<ResolvedStreamPeer>),
}

fn parse_listen_allow_args(
    state: &AuthorityState,
    directory: Option<&DirectorySnapshot>,
    raw_allows: &[String],
) -> anyhow::Result<ParsedListenAllow> {
    if raw_allows.is_empty() {
        bail!("at least one --allow <all | @handle/device | 64-hex> is required (default-deny)");
    }

    let mut saw_all = false;
    let mut explicit_raw: Vec<&str> = Vec::new();
    for raw in raw_allows {
        let trimmed = raw.trim();
        if trimmed.eq_ignore_ascii_case("all") {
            saw_all = true;
            continue;
        }
        if trimmed == "*" || trimmed.eq_ignore_ascii_case("pen") {
            bail!(
                "invalid --allow value '{}': use `--allow all` for all pen members, or `--allow @handle/device` (or 64-hex peer_id)",
                sanitize_cli_display(trimmed)
            );
        }
        explicit_raw.push(trimmed);
    }

    if saw_all {
        if !explicit_raw.is_empty() {
            bail!(
                "`--allow all` cannot be combined with explicit peer selectors; use either `--allow all` alone or explicit `--allow @handle/device` peer(s)"
            );
        }
        return Ok(ParsedListenAllow::All);
    }

    let mut resolved_peers: Vec<ResolvedStreamPeer> = Vec::with_capacity(explicit_raw.len());
    let mut seen_pks: HashSet<Ed25519PublicKey> = HashSet::new();
    for raw_peer in explicit_raw {
        let resolved = resolve_stream_peer_arg(state, directory, raw_peer, false)?;
        if seen_pks.insert(resolved.peer_id) {
            resolved_peers.push(resolved);
        }
    }
    Ok(ParsedListenAllow::Explicit(resolved_peers))
}

#[derive(Debug, Serialize)]
struct StreamConnectBindJson {
    service: String,
    proto: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    addr: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tcp_addr: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    udp_addr: Option<String>,
    relayed: bool,
}

#[derive(Debug, Serialize)]
struct ListenPersistJson {
    pen: String,
    service: String,
    target: String,
    proto: String,
    direct_only: bool,
    allow: serde_json::Value,
    registry_synced: bool,
    connect_command: String,
}

#[derive(Debug, Serialize)]
struct ListenRemoveJson {
    pen: String,
    service: String,
    registry_synced: bool,
}

#[derive(Debug, Serialize)]
struct ConnectRemoveJson {
    pen: String,
    name: String,
}

#[derive(Debug, Serialize)]
struct ConnectTrustJson {
    pen: String,
    service: String,
    peer_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    previous_peer_id: Option<String>,
}

fn build_standalone_dial_guard(
    state_dir: &Path,
    endpoint: &hogman_net::endpoint::ManagedPenEndpoint,
) -> hogman_hostd::ssrf::DialGuard {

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

#[derive(Debug, Serialize)]
struct StreamListenListJson {
    #[serde(skip_serializing_if = "Option::is_none")]
    pen: Option<String>,
    daemon_running: bool,
    services: Vec<crate::daemon::StreamServiceListEntry>,
}

#[derive(Debug, Serialize)]
struct StreamConnectListJson {
    #[serde(skip_serializing_if = "Option::is_none")]
    pen: Option<String>,
    daemon_running: bool,
    connects: Vec<crate::daemon::ConnectListEntry>,
}

fn format_connect_ipc_error(
    ipc_sock: &Path,
    peer_handle_device: &str,
    peer_prefix: &str,
    service: &str,
    err: crate::daemon::DaemonIpcError,
) -> anyhow::Error {
    match err {
        crate::daemon::DaemonIpcError::DaemonRejected(reason) => {
            format_connect_transport_error(peer_handle_device, peer_prefix, service, &reason)
        }
        crate::daemon::DaemonIpcError::LocalIpc(local_err) => anyhow::anyhow!(
            "hogman daemon (or another standalone tunnel session) holds the state lock, and local daemon IPC via '{}' failed (refusing to bind a conflicting second pen endpoint): {local_err}",
            sanitize_cli_display(&ipc_sock.display().to_string())
        ),
    }
}

fn format_stream_listen_ipc_error(
    ipc_sock: &Path,
    service: &str,
    err: crate::daemon::DaemonIpcError,
) -> anyhow::Error {
    match err {
        crate::daemon::DaemonIpcError::DaemonRejected(reason) => anyhow::anyhow!(
            "listener registration for service '{}' failed: {reason}",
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

async fn run_listen_list(ctx: &CliContext, pen: Option<String>) -> anyhow::Result<()> {
    use crate::daemon::{
        DaemonIpcError, StreamServiceListEntry, default_ipc_socket_path, is_daemon_lock_held,
        is_ipc_endpoint_present, list_stream_services_via_daemon_ipc,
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
    let sock_missing = !is_ipc_endpoint_present(&ipc_sock);

    let (daemon_running, services) = if sock_missing {
        if is_daemon_lock_held(&ctx.state_dir) {
            bail!(
                "another standalone tunnel session holds daemon.lock without '{}'; cannot query registered listeners",
                sanitize_cli_display(&ipc_sock.display().to_string())
            );
        }
        // Daemon is stopped: read persisted `streams.json` v2 entries across matching active pens.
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
                        .target_addr
                        .map(|a| a.to_string())
                        .or(spec.target_unix)
                        .unwrap_or_default();
                    let (allow_all, allowed_peers_count) = match &spec.allowed_peers {
                        LocalAllowedPeers::All => (true, 0),
                        LocalAllowedPeers::Explicit(v) => (false, v.len()),
                    };
                    offline_services.push(StreamServiceListEntry {
                        pen_slug: rec.pen_slug.clone(),
                        group_id: rec.group_id.to_hex(),
                        service: spec.service,
                        target,
                        proto: spec.proto.as_str().to_owned(),
                        persistent: true,
                        http_identity: spec.http_identity,
                        direct_only: spec.direct_only,
                        allow_all,
                        allowed_peers_count,
                        active_streams: 0,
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
                    anyhow::anyhow!("failed listing listeners: {reason}")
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
            println!("No listeners configured (hogman daemon is not running).");
        } else {
            match pen_filter_slug {
                Some(slug) => println!(
                    "No active listeners in pen '{}'.",
                    sanitize_cli_display(&slug)
                ),
                None => println!("No active listeners."),
            }
        }
        return Ok(());
    }

    if daemon_running {
        println!("Listeners:");
    } else {
        println!("Persistent listeners (hogman daemon is not running):");
    }
    for entry in &services {
        let kind = if entry.persistent {
            "persistent"
        } else {
            "temp"
        };
        let mode = if entry.http_identity {
            ", http-identity"
        } else {
            ""
        };
        let peers_desc = if entry.allow_all {
            "allow=all".to_owned()
        } else {
            format!("peers={}", entry.allowed_peers_count)
        };
        println!(
            "  {} (pen {}) -> {}  [proto={}, direct_only={}, {kind}{mode}, {peers_desc}, active={}]",
            sanitize_cli_display(&entry.service),
            sanitize_cli_display(&entry.pen_slug),
            sanitize_cli_display(&entry.target),
            sanitize_cli_display(&entry.proto),
            entry.direct_only,
            entry.active_streams,
        );
    }
    Ok(())
}

async fn run_listen_remove(
    ctx: &CliContext,
    name: String,
    pen: Option<String>,
    offline: bool,
) -> anyhow::Result<()> {
    use crate::daemon::{
        default_ipc_socket_path, is_ipc_endpoint_present, reload_streams_via_daemon_ipc,
    };
    use crate::ops::{parse_pen_target, remove_host_stream_service};
    use crate::state::{ClientStore, open_hot_keychain};

    let mut store = ClientStore::open(ctx.state_dir.clone())?;
    let resolved_pen = ctx.resolve_effective_pen_or_pick(&store, pen.as_deref(), true)?;
    let pen_target = parse_pen_target(&resolved_pen.pen)?;
    let (rec, _state) = verify_pen_active_and_load_state(&mut store, &pen_target.pen_slug)?;
    let keychain = open_hot_keychain(&ctx.state_dir)?;

    let out = remove_host_stream_service(
        &mut store,
        &keychain,
        &pen_target,
        &name,
        offline,
        ctx.allow_insecure_http,
    )
    .await?;

    let ipc_sock = default_ipc_socket_path(&ctx.state_dir);
    if is_ipc_endpoint_present(&ipc_sock)
        && let Err(err) = reload_streams_via_daemon_ipc(&ipc_sock, rec.group_id.to_hex()).await
    {
        eprintln!(
            "Warning: updated streams.json, but daemon reload failed: {}",
            sanitize_cli_display(&err.to_string())
        );
    }

    if ctx.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&ListenRemoveJson {
                pen: out.pen_slug,
                service: out.service,
                registry_synced: out.registry_synced,
            })?
        );
    } else {
        let sync_note = if out.registry_synced { "" } else { " (offline)" };
        println!(
            "Removed listener '{}' from pen '{}'{sync_note}.",
            sanitize_cli_display(&out.service),
            sanitize_cli_display(&out.pen_slug),
        );
    }
    Ok(())
}

pub(super) async fn run_listen(ctx: &CliContext, args: ListenArgs) -> anyhow::Result<()> {
    use std::sync::atomic::{AtomicU64, Ordering};

    use hogman_dag::{Ed25519SecretKey, StreamProto, derive_pen_transport_key};
    use hogman_dag::names::validate_share_slug;
    use hogman_hostd::config::{
        DEFAULT_MAX_REQUESTS_PER_SHARE, DEFAULT_MAX_STREAMS_PER_PEER, HostdConfig, LocalStreamSpec,
    };
    use hogman_hostd::http_proxy::ShareCertResolver;
    use hogman_hostd::ssrf::UpstreamPolicy;
    use hogman_hostd::stream_host::{StreamHostRegistry, StreamServiceSpec, StreamTarget};
    use hogman_hostd::{EmbeddedHostdOptions, HostdServer};
    use hogman_net::endpoint::{ManagedPenEndpoint, PenEndpointConfig};
    use tokio::sync::Notify;
    use tokio_util::sync::CancellationToken;

    use crate::daemon::{
        DaemonIpcRequest, DaemonLockGuard, PenSseWatchParams,
        connect_stream_listen_via_daemon_ipc, default_ipc_socket_path, is_ipc_endpoint_present,
        reload_streams_via_daemon_ipc, spawn_pen_sse_watcher,
    };
    use crate::ops::{
        PublishHostStreamRequest, parse_pen_target, publish_host_stream_service,
        restore_host_streams_file, sync_authority_state_from_registry,
    };
    use crate::registry_client::RegistryClient;
    use crate::state::{ClientStore, open_hot_keychain, validate_control_plane_url};

    let ListenArgs {
        action,
        service,
        target,
        allow,
        proto,
        pen,
        temp,
        offline,
    } = args;

    match action {
        Some(ListenCommand::List { pen }) => return run_listen_list(ctx, pen).await,
        Some(ListenCommand::Remove { name, pen, offline }) => {
            return run_listen_remove(ctx, name, pen, offline).await;
        }
        None => {}
    }

    let service = service.ok_or_else(|| {
        anyhow::anyhow!("missing required <SERVICE> argument (or run `hogman listen list`)")
    })?;
    let target = target.ok_or_else(|| {
        anyhow::anyhow!("missing required <TARGET> argument (or run `hogman listen list`)")
    })?;

    validate_share_slug(&service).map_err(|err| {
        anyhow::anyhow!(
            "invalid listener name '{}': {err} (must be 3-20 lowercase letters, digits, or single hyphens, starting and ending with a letter or digit, and not reserved)",
            sanitize_cli_display(&service)
        )
    })?;
    let target_addr = parse_listen_cli_tcp_target(&target)?;
    let dag_proto: StreamProto = proto.into();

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

    // Resolve `--allow` ONCE at startup and never re-resolve handles later.
    let parsed_allow = parse_listen_allow_args(&state, rec.directory.as_ref(), &allow)?;

    // Sensitive-port guard (§1.1.1): CLI never opens `< 1024` or D-92 denylist ports, and
    // `allow = "all"` is unconditionally forbidden on sensitive ports everywhere!
    if is_denied_game_port(target_addr.port()) {
        if matches!(parsed_allow, ParsedListenAllow::All) {
            bail!(
                "listener '{}': allow = \"all\" is forbidden on sensitive port {}; list explicit @handle/device peers in allow (and configure sensitive-port listeners in hogman.toml + `hogman apply`)",
                sanitize_cli_display(&service),
                target_addr.port()
            );
        }
        bail!(
            "listener '{}' targets sensitive port {}; sensitive-port listeners must be configured in `hogman.toml` and applied via `hogman apply` (typed elevation confirmation)",
            sanitize_cli_display(&service),
            target_addr.port()
        );
    }

    let (allow_all, allowed_peer_ids_hex, allowed_pks): (
        bool,
        Vec<String>,
        HashSet<Ed25519PublicKey>,
    ) = match &parsed_allow {
        ParsedListenAllow::All => (true, Vec::new(), HashSet::new()),
        ParsedListenAllow::Explicit(peers) => {
            let hexes = peers.iter().map(|p| p.peer_id.to_hex()).collect();
            let pks = peers.iter().map(|p| p.peer_id).collect();
            (false, hexes, pks)
        }
    };

    // Default mode: persist in `streams.json` v2 + publish `SignedHostShares` + reload daemon!
    if !temp {
        let local_allow = if allow_all {
            LocalAllowedPeers::All
        } else {
            LocalAllowedPeers::Explicit(allowed_peer_ids_hex.clone())
        };
        let mut spec = LocalStreamSpec::tcp(service.clone(), target_addr, local_allow);
        spec.proto = dag_proto;
        spec.direct_only = true;
        spec.http_identity = false;

        let keychain = open_hot_keychain(&ctx.state_dir)?;
        let out = publish_host_stream_service(
            &mut store,
            &keychain,
            PublishHostStreamRequest {
                pen_target: pen_target.clone(),
                spec,
                offline,
                allow_insecure_http: ctx.allow_insecure_http,
            },
        )
        .await?;

        let ipc_sock = default_ipc_socket_path(&ctx.state_dir);
        if is_ipc_endpoint_present(&ipc_sock)
            && let Err(reload_err) =
                reload_streams_via_daemon_ipc(&ipc_sock, rec.group_id.to_hex()).await
        {
            // Roll back `streams.json` + `SignedHostShares` cleanly if the live daemon rejected
            // the new listener (for example, live ephemeral collision or DialGuard conflict).
            let _ = restore_host_streams_file(
                &mut store,
                &keychain,
                &pen_target,
                out.prev_streams_file,
                offline,
                ctx.allow_insecure_http,
            )
            .await;
            return Err(format_stream_listen_ipc_error(&ipc_sock, &service, reload_err));
        }

        super::service::maybe_auto_setup_daemon_on_share(ctx, offline);

        let connect_cmd = format!(
            "hogman connect --pen {} {}",
            sanitize_cli_display(&out.pen_slug),
            sanitize_cli_display(&out.service),
        );
        if ctx.json {
            let allow_json = if allow_all {
                serde_json::Value::String("all".to_owned())
            } else {
                serde_json::Value::Array(
                    allowed_peer_ids_hex
                        .into_iter()
                        .map(serde_json::Value::String)
                        .collect(),
                )
            };
            println!(
                "{}",
                serde_json::to_string_pretty(&ListenPersistJson {
                    pen: out.pen_slug,
                    service: out.service,
                    target: target_addr.to_string(),
                    proto: dag_proto.as_str().to_owned(),
                    direct_only: true,
                    allow: allow_json,
                    registry_synced: out.registry_synced,
                    connect_command: connect_cmd,
                })?
            );
        } else {
            let allow_summary = match &parsed_allow {
                ParsedListenAllow::All => "all pen members".to_owned(),
                ParsedListenAllow::Explicit(peers) => format!("{} peer(s)", peers.len()),
            };
            let offline_note = if out.registry_synced { "" } else { " (offline)" };
            println!(
                "Listening '{}' -> {} in pen '{}' [proto={}, direct_only=true, allow={allow_summary}]{offline_note}",
                sanitize_cli_display(&out.service),
                target_addr,
                sanitize_cli_display(&out.pen_slug),
                dag_proto.as_str(),
            );
            println!("Connect from an allowed peer: {connect_cmd}");
        }
        return Ok(());
    }

    // `--temp` foreground ephemeral mode: tethered to this CLI process (no streams.json write,
    // no SignedHostShares publication).
    match &parsed_allow {
        ParsedListenAllow::All => {
            eprintln!(
                "Temporary listener '{}' (pen '{}', proto={}, direct_only=true): allowing ALL active pen members.",
                sanitize_cli_display(&service),
                sanitize_cli_display(&rec.pen_slug),
                dag_proto.as_str(),
            );
        }
        ParsedListenAllow::Explicit(peers) => {
            eprintln!(
                "Allowlisted peer_id(s) for temporary listener '{}' (pen '{}', proto={}, direct_only=true):",
                sanitize_cli_display(&service),
                sanitize_cli_display(&rec.pen_slug),
                dag_proto.as_str(),
            );
            for peer in peers {
                eprintln!("  - {}", peer.display_label());
            }
        }
    }

    // Acquire `daemon.lock` when entering standalone mode; if already held, coordinate over `ipc.sock`.
    let Some(standalone_lock) = DaemonLockGuard::try_acquire_for_standalone_stream(&ctx.state_dir)?
    else {
        let ipc_sock = default_ipc_socket_path(&ctx.state_dir);
        let req = DaemonIpcRequest::StreamListen {
            group_id_hex: rec.group_id.to_hex(),
            service: service.clone(),
            target_addr: Some(target_addr),
            target_unix: None,
            proto: dag_proto,
            allow_all,
            allowed_peer_ids_hex,
            direct_only: true,
            http_identity: false,
        };
        let mut session = connect_stream_listen_via_daemon_ipc(&ipc_sock, &req)
            .await
            .map_err(|err| format_stream_listen_ipc_error(&ipc_sock, &service, err))?;
        eprintln!(
            "Listening (temporary) for '{}' -> {} [proto={}, direct_only=true] (via hogman daemon). Press Ctrl-C to stop.",
            sanitize_cli_display(&service),
            target_addr,
            dag_proto.as_str(),
        );
        let shutdown = super::runtime::wait_for_shutdown_signal();
        tokio::pin!(shutdown);
        loop {
            tokio::select! {
                _ = &mut shutdown => break,
                notice = session.next_notice() => {
                    match notice {
                        Some(n) if n.event == "closed" => {
                            eprintln!(
                                "Temporary listener '{}' closed ({}).",
                                sanitize_cli_display(&service),
                                sanitize_cli_display(&n.reason)
                            );
                            break;
                        }
                        Some(_) => {}
                        None => {
                            eprintln!(
                                "Temporary listener '{}' closed (daemon disconnected).",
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

    // Standalone `--temp` mode: daemon is NOT running and we hold `daemon.lock`.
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

    let allowed_peers = if allow_all {
        AllowedPeers::AllPenMembers
    } else {
        AllowedPeers::Explicit(allowed_pks)
    };

    let stream_registry = StreamHostRegistry::new();
    let mut spec = StreamServiceSpec::new(
        service.clone(),
        StreamTarget::LoopbackAddr(target_addr),
        allowed_peers,
    );
    spec.proto = dag_proto;
    let stream_reg_guard = match stream_registry.register(spec, &dial_guard) {
        Ok(reg) => reg,
        Err(err) => {
            endpoint.shutdown().await;
            drop(standalone_lock);
            return Err(err.into());
        }
    };
    let reg_cancel = stream_reg_guard.cancel_token();

    let hostd_cfg = HostdConfig {
        group_id: rec.group_id,
        pen_apex: rec.pen_apex.clone(),
        pinned_genesis_hash: Some(rec.genesis_hash),
        pinned_pk_owner: Some(rec.genesis_pk_owner),
        min_owner_epoch: rec.min_owner_epoch.max(rec.owner_epoch).max(1),
        allowed_relay_urls: rec.allowed_relay_urls.clone(),
        allow_relay_disabled: rec.allowed_relay_urls.is_empty(),
        allow_insecure_http: ctx.allow_insecure_http,
        bind_addrs: Vec::new(),
        acme_storage_dir: None,
        acme: None,
        pen_slug_binding: rec.pen_slug_binding.clone(),
        admission_voucher: rec.admission_voucher.clone(),
        upstream_policy: UpstreamPolicy::default(),
        shares: Vec::new(),
        shares_file: None,
        cert_status_file: None,
        max_streams_per_peer: DEFAULT_MAX_STREAMS_PER_PEER,
        max_requests_per_share: DEFAULT_MAX_REQUESTS_PER_SHARE,
        tls_handshake_timeout_ms: 5_000,
        http_header_timeout_ms: 10_000,
    };

    let initial_head_seq = state.head_seq();
    let sk_for_sse = Ed25519SecretKey::from_bytes(*sk_transport.as_bytes());
    let sk_for_sync = Ed25519SecretKey::from_bytes(*sk_transport.as_bytes());
    let mut opts = EmbeddedHostdOptions::new(Arc::clone(&endpoint), sk_transport);
    opts.dial_guard = dial_guard;
    opts.stream_registry = Some(Arc::clone(&stream_registry));

    let server =
        match HostdServer::start_embedded(hostd_cfg, state, ShareCertResolver::new(), opts).await {
            Ok(srv) => srv,
            Err(err) => {
                drop(stream_reg_guard);
                endpoint.shutdown().await;
                drop(standalone_lock);
                return Err(err.into());
            }
        };

    let host_cancel = CancellationToken::new();
    let proxy = match crate::config::load_configured_proxy(&ctx.state_dir, ctx.allow_insecure_http)
    {
        Ok(p) => p,
        Err(err) => {
            drop(stream_reg_guard);
            endpoint.shutdown().await;
            drop(standalone_lock);
            return Err(err.into());
        }
    };
    let reg_client = match RegistryClient::new_with_proxy(
        rec.registry_url.clone(),
        ctx.allow_insecure_http,
        proxy.as_ref(),
    ) {
        Ok(c) => c,
        Err(err) => {
            drop(stream_reg_guard);
            endpoint.shutdown().await;
            drop(standalone_lock);
            return Err(err.into());
        }
    };

    let head_seq = Arc::new(AtomicU64::new(initial_head_seq));
    let sync_notify = Arc::new(Notify::new());
    let sse_handle = spawn_pen_sse_watcher(PenSseWatchParams {
        group_id: rec.group_id,
        registry_url: rec.registry_url.clone(),
        proxy,
        sk_transport: sk_for_sse,
        head_seq: Arc::clone(&head_seq),
        sync_notify: Arc::clone(&sync_notify),
        allow_insecure_http: ctx.allow_insecure_http,
        initial_backoff: Duration::from_secs(1),
        max_backoff: Duration::from_secs(30),
        cancel: host_cancel.clone(),
    });
    let sync_handle = {
        let state_dir = ctx.state_dir.clone();
        let group_id = rec.group_id;
        let own_pk = rec.device_pubkey;
        let acl = Arc::clone(server.acl());
        let head_seq = Arc::clone(&head_seq);
        let sync_notify = Arc::clone(&sync_notify);
        let sync_cancel = host_cancel.clone();
        let reg_cancel_for_sync = reg_cancel.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = sync_cancel.cancelled() => break,
                    _ = sync_notify.notified() => {}
                    _ = tokio::time::sleep(Duration::from_secs(30)) => {}
                }
                if sync_cancel.is_cancelled() {
                    break;
                }
                let Ok(mut watch_store) = ClientStore::open(state_dir.clone()) else {
                    continue;
                };
                match sync_authority_state_from_registry(
                    &mut watch_store,
                    &reg_client,
                    &sk_for_sync,
                    &group_id,
                )
                .await
                {
                    Ok((latest_state, _)) => {
                        let incoming_owner_epoch = latest_state.owner_epoch();
                        let incoming_head_seq = latest_state.head_seq();
                        head_seq.store(incoming_head_seq, Ordering::SeqCst);
                        let should_stop = latest_state.is_frozen()
                            || latest_state.is_pending_delete()
                            || !latest_state.is_host_active(&own_pk);
                        if let Err(err) = acl
                            .replace_verified_authority_state(
                                latest_state,
                                std::collections::BTreeMap::new(),
                            )
                            .await
                        {
                            let error_kind = match err {
                                hogman_hostd::HostdError::Config(_) => "config",
                                hogman_hostd::HostdError::Ssrf(_) => "ssrf",
                                hogman_hostd::HostdError::Forbidden(_) => "forbidden",
                                hogman_hostd::HostdError::Tls(_) => "tls",
                                hogman_hostd::HostdError::Protocol(_) => "protocol",
                                hogman_hostd::HostdError::Upstream(_) => "upstream",
                                hogman_hostd::HostdError::Sidecar(_) => "sidecar",
                                hogman_hostd::HostdError::Acme(_) => "acme",
                                hogman_hostd::HostdError::Net(_) => "net",
                                hogman_hostd::HostdError::Dag(_) => "dag",
                                hogman_hostd::HostdError::Io(_) => "io",
                            };
                            tracing::warn!(
                                group_id = %group_id.to_hex(),
                                incoming_owner_epoch,
                                incoming_head_seq,
                                error_kind,
                                "rejected incoming authority state update"
                            );
                        }
                        if should_stop {
                            reg_cancel_for_sync.cancel();
                            break;
                        }
                    }
                    Err(err) => {
                        tracing::debug!(
                            group_id = %group_id.to_hex(),
                            %err,
                            "standalone listener registry sync tick failed; retrying"
                        );
                    }
                }
            }
        })
    };

    let run_srv = Arc::clone(&server);
    let run_cancel = host_cancel.clone();
    let mut server_task = tokio::spawn(async move { run_srv.run(run_cancel).await });

    eprintln!(
        "Listening (temporary) for '{}' -> {} [proto={}, direct_only=true] (standalone mode). Press Ctrl-C to stop.",
        sanitize_cli_display(&service),
        target_addr,
        dag_proto.as_str(),
    );

    let shutdown = super::runtime::wait_for_shutdown_signal();
    tokio::pin!(shutdown);
    tokio::select! {
        _ = &mut shutdown => {}
        _ = reg_cancel.cancelled() => {
            eprintln!(
                "Temporary listener '{}' stopped (host demoted or revoked).",
                sanitize_cli_display(&service)
            );
        }
        res = &mut server_task => {
            if let Ok(Err(err)) = res {
                eprintln!(
                    "Standalone listener host exited with error: {}",
                    sanitize_cli_display(&err.to_string())
                );
            }
        }
    }

    host_cancel.cancel();
    drop(stream_reg_guard);
    sse_handle.abort();
    sync_handle.abort();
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

async fn run_connect_list(ctx: &CliContext, pen: Option<String>) -> anyhow::Result<()> {
    use crate::daemon::{
        ConnectListEntry, DaemonIpcError, LocalConnectsFile, default_connects_file_path,
        default_ipc_socket_path, is_daemon_lock_held, is_ipc_endpoint_present,
        list_connects_via_daemon_ipc,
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
    let sock_missing = !is_ipc_endpoint_present(&ipc_sock);

    let (daemon_running, connects) = if sock_missing {
        if is_daemon_lock_held(&ctx.state_dir) {
            bail!(
                "another standalone tunnel session holds daemon.lock without '{}'; cannot query active connects",
                sanitize_cli_display(&ipc_sock.display().to_string())
            );
        }
        let store = ClientStore::open_readonly(ctx.state_dir.clone())?;
        let mut offline_connects = Vec::new();
        for rec in store.list_pens() {
            if !matches!(rec.status, PenLifecycleStatus::Active) {
                continue;
            }
            if let Some(ref want_gid) = group_id_hex
                && rec.group_id.to_hex() != *want_gid
            {
                continue;
            }
            let connects_path = default_connects_file_path(&ctx.state_dir, &rec.group_id);
            if let Some(file) = LocalConnectsFile::load_from_file_optional(&connects_path)? {
                for spec in file.connects {
                    let bind = spec
                        .bind_tcp
                        .map(|a| a.to_string())
                        .or(spec.bind_unix)
                        .unwrap_or_default();
                    let peer_id = spec
                        .peer_id
                        .or_else(|| {
                            rec.pinned_stream_hosts
                                .get(&spec.service)
                                .map(Ed25519PublicKey::to_hex)
                        })
                        .unwrap_or_default();
                    offline_connects.push(ConnectListEntry {
                        pen_slug: rec.pen_slug.clone(),
                        group_id: rec.group_id.to_hex(),
                        name: spec.name,
                        service: spec.service,
                        peer_id,
                        proto: "auto".to_owned(),
                        bind,
                        state: "stopped".to_owned(),
                        last_error_reason: None,
                        persistent: true,
                        http_mode: false,
                        direct_only: true,
                    });
                }
            }
        }
        offline_connects.sort_by(|a, b| {
            a.pen_slug
                .cmp(&b.pen_slug)
                .then_with(|| a.name.cmp(&b.name))
        });
        (false, offline_connects)
    } else {
        let list = list_connects_via_daemon_ipc(&ipc_sock, group_id_hex)
            .await
            .map_err(|err| match err {
                DaemonIpcError::DaemonRejected(reason) => {
                    anyhow::anyhow!("failed listing connects: {reason}")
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
            serde_json::to_string_pretty(&StreamConnectListJson {
                pen: pen_filter_slug,
                daemon_running,
                connects,
            })?
        );
        return Ok(());
    }

    if connects.is_empty() {
        if !daemon_running {
            println!("No persistent connects configured (hogman daemon is not running).");
        } else {
            match pen_filter_slug {
                Some(slug) => println!(
                    "No active or persistent connects in pen '{}'.",
                    sanitize_cli_display(&slug)
                ),
                None => println!("No active or persistent connects."),
            }
        }
        return Ok(());
    }

    if daemon_running {
        println!("Connects:");
    } else {
        println!("Persistent connects (hogman daemon is not running):");
    }
    for entry in &connects {
        let kind = if entry.persistent {
            "persistent"
        } else {
            "foreground"
        };
        let http_tag = if entry.http_mode { ", http" } else { "" };
        let path_tag = if entry.direct_only {
            ", direct_only=true"
        } else {
            ", direct_only=false"
        };
        let peer_part = if entry.peer_id.is_empty() {
            "tofu".to_owned()
        } else {
            let peer_short: String = entry.peer_id.chars().take(12).collect();
            format!("[{}]", sanitize_cli_display(&peer_short))
        };
        let err_part = entry
            .last_error_reason
            .as_deref()
            .map(|r| format!(" ({})", sanitize_cli_display(r)))
            .unwrap_or_default();
        println!(
            "  {} (pen {}, service={}, proto={}, peer={peer_part}) -> {}  [{kind}{http_tag}{path_tag}, state={}{err_part}]",
            sanitize_cli_display(&entry.name),
            sanitize_cli_display(&entry.pen_slug),
            sanitize_cli_display(&entry.service),
            sanitize_cli_display(&entry.proto),
            sanitize_cli_display(&entry.bind),
            sanitize_cli_display(&entry.state),
        );
    }
    Ok(())
}

async fn run_connect_remove(
    ctx: &CliContext,
    name: String,
    pen: Option<String>,
) -> anyhow::Result<()> {
    use crate::daemon::{
        LocalConnectsFile, default_connects_file_path, default_ipc_socket_path,
        is_ipc_endpoint_present, reload_connects_via_daemon_ipc,
    };
    use crate::ops::parse_pen_target;
    use crate::state::ClientStore;

    let mut store = ClientStore::open(ctx.state_dir.clone())?;
    let resolved_pen = ctx.resolve_effective_pen_or_pick(&store, pen.as_deref(), true)?;
    let pen_target = parse_pen_target(&resolved_pen.pen)?;
    let (rec, _state) = verify_pen_active_and_load_state(&mut store, &pen_target.pen_slug)?;

    let connects_path = default_connects_file_path(&ctx.state_dir, &rec.group_id);
    let mut file = LocalConnectsFile::load_from_file_optional(&connects_path)?
        .ok_or_else(|| {
            anyhow::anyhow!(
                "no persistent connect '{}' found in pen '{}' (connects.json does not exist)",
                sanitize_cli_display(&name),
                sanitize_cli_display(&rec.pen_slug),
            )
        })?;
    let before = file.connects.len();
    file.connects.retain(|c| c.name != name);
    if file.connects.len() == before {
        bail!(
            "no persistent connect '{}' found in pen '{}'",
            sanitize_cli_display(&name),
            sanitize_cli_display(&rec.pen_slug),
        );
    }
    file.save_to_file(&connects_path)?;

    let ipc_sock = default_ipc_socket_path(&ctx.state_dir);
    if is_ipc_endpoint_present(&ipc_sock)
        && let Err(err) = reload_connects_via_daemon_ipc(&ipc_sock, rec.group_id.to_hex()).await
    {
        eprintln!(
            "Warning: updated connects.json, but daemon reload failed: {}",
            sanitize_cli_display(&err.to_string())
        );
    }

    if ctx.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&ConnectRemoveJson {
                pen: rec.pen_slug,
                name,
            })?
        );
    } else {
        println!(
            "Removed persistent connect '{}' from pen '{}'.",
            sanitize_cli_display(&name),
            sanitize_cli_display(&rec.pen_slug),
        );
    }
    Ok(())
}

fn confirm_connect_trust_tty(
    service: &str,
    pen_slug: &str,
    old_label: Option<(&str, &str)>,
    new_label: &str,
    new_hex: &str,
) -> anyhow::Result<bool> {
    if !io::stdin().is_terminal() || !io::stderr().is_terminal() {
        bail!(
            "non-interactive invocation of `hogman connect trust` requires `--yes` after verifying the host key"
        );
    }
    if let Some((old_disp, old_hex)) = old_label {
        eprintln!(
            "Updating trust pin for listener '{}' in pen '{}':",
            sanitize_cli_display(service),
            sanitize_cli_display(pen_slug),
        );
        eprintln!("  Previous host: {old_disp} (peer_id={old_hex})");
        eprintln!("  New host:      {new_label} (peer_id={new_hex})");
    }
    eprint!(
        "Trust '{}' -> {new_label} (peer_id={new_hex})? [y/N]: ",
        sanitize_cli_display(service),
    );
    io::stderr().flush()?;
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    let answer = line.trim();
    Ok(answer.eq_ignore_ascii_case("y") || answer.eq_ignore_ascii_case("yes"))
}

async fn run_connect_trust(
    ctx: &CliContext,
    name: String,
    peer: String,
    pen: Option<String>,
    yes: bool,
) -> anyhow::Result<()> {
    use hogman_net::stream::validate_stream_service_slug;

    use crate::daemon::{
        default_ipc_socket_path, is_ipc_endpoint_present, reload_connects_via_daemon_ipc,
    };
    use crate::ops::{parse_pen_target, update_stream_host_pin};
    use crate::state::ClientStore;

    let norm_name = validate_stream_service_slug(&name)?;
    let trimmed_peer = peer.trim();
    if trimmed_peer.len() != 64 || !trimmed_peer.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!(
            "invalid --peer '{}': `hogman connect trust` requires an exact 64-hex Ed25519 peer public key",
            sanitize_cli_display(trimmed_peer)
        );
    }
    let new_pk = Ed25519PublicKey::from_hex(&trimmed_peer.to_ascii_lowercase())?;
    new_pk.validate()?;

    let mut store = ClientStore::open(ctx.state_dir.clone())?;
    let resolved_pen = ctx.resolve_effective_pen_or_pick(&store, pen.as_deref(), true)?;
    let pen_target = parse_pen_target(&resolved_pen.pen)?;
    let (rec, state) = verify_pen_active_and_load_state(&mut store, &pen_target.pen_slug)?;

    if new_pk == rec.device_pubkey {
        bail!("refusing to pin this device itself as remote host for '{norm_name}'");
    }
    if !state.is_host_active(&new_pk) {
        bail!(
            "peer {} is not an active host (is_host=true) in verified Layer-0 state for pen '{}'",
            new_pk.to_hex(),
            sanitize_cli_display(&rec.pen_slug),
        );
    }

    let new_label = format_short_peer_label(rec.directory.as_ref(), &new_pk);
    let new_hex = new_pk.to_hex();
    let old_pin = rec.pinned_stream_hosts.get(&norm_name).copied();
    let old_info = old_pin.map(|old_pk| {
        (
            format_short_peer_label(rec.directory.as_ref(), &old_pk),
            old_pk.to_hex(),
        )
    });

    if !yes {
        let confirmed = confirm_connect_trust_tty(
            &norm_name,
            &rec.pen_slug,
            old_info.as_ref().map(|(l, h)| (l.as_str(), h.as_str())),
            &new_label,
            &new_hex,
        )?;
        if !confirmed {
            bail!("aborted trust pin update for '{}'", sanitize_cli_display(&norm_name));
        }
    }

    let prev = update_stream_host_pin(&mut store, &state, &rec.group_id, &norm_name, new_pk)?;

    let ipc_sock = default_ipc_socket_path(&ctx.state_dir);
    if is_ipc_endpoint_present(&ipc_sock) {
        let _ = reload_connects_via_daemon_ipc(&ipc_sock, rec.group_id.to_hex()).await;
    }

    if ctx.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&ConnectTrustJson {
                pen: rec.pen_slug,
                service: norm_name,
                peer_id: new_hex,
                previous_peer_id: prev.map(|p| p.to_hex()),
            })?
        );
    } else {
        println!(
            "Trusted '{}' -> {new_label} in pen '{}'.",
            sanitize_cli_display(&norm_name),
            sanitize_cli_display(&rec.pen_slug),
        );
    }
    Ok(())
}

pub(super) async fn run_connect(ctx: &CliContext, args: ConnectArgs) -> anyhow::Result<()> {
    use hogman_dag::{StreamProto, derive_pen_transport_key};
    use hogman_net::endpoint::{ManagedPenEndpoint, PenEndpointConfig};
    use hogman_net::stream::validate_stream_service_slug;
    use hogman_net::transport::PeerEndpointAddr;
    use tokio_util::sync::CancellationToken;

    use crate::config::resolve_effective_pen_arg;
    use crate::daemon::{
        DaemonIpcRequest, DaemonLockGuard, MAX_DAEMON_GOSSIP_ENTRIES,
        connect_stream_dial_bind_via_daemon_ipc, connect_stream_dial_stdio_via_daemon_ipc,
        default_ipc_socket_path, extract_recent_gossip_cbor,
    };
    use crate::ops::{parse_pen_target, resolve_connect_target_with_tofu};
    use crate::state::{ClientStore, open_hot_keychain, validate_control_plane_url};
    use crate::stream_forward::{
        DEFAULT_HOST_ACTIVITY_CHECK_INTERVAL, DEFAULT_UDP_CLIENT_IDLE_TIMEOUT,
        LiveHostActivityMonitor, StreamClientConnection, StreamLocalForwarder, StreamUdpTunnel,
        StreamUdpTunnelConfig, build_stream_bind_preamble, splice_quic_and_stream,
    };

    let ConnectArgs {
        action,
        service,
        pen,
        port,
        stdio,
        peer,
        direct_addrs,
    } = args;

    match action {
        Some(ConnectCommand::List { pen }) => return run_connect_list(ctx, pen).await,
        Some(ConnectCommand::Remove { name, pen }) => {
            return run_connect_remove(ctx, name, pen).await;
        }
        Some(ConnectCommand::Trust {
            name,
            peer,
            pen,
            yes,
        }) => return run_connect_trust(ctx, name, peer, pen, yes).await,
        None => {}
    }

    let service = service.ok_or_else(|| {
        anyhow::anyhow!("missing required <SERVICE> argument (or run `hogman connect list`)")
    })?;
    let service = validate_stream_service_slug(&service)?;

    if ctx.json && stdio {
        bail!(
            "--json cannot be used in --stdio mode (stdout is reserved for raw stream bytes); omit --stdio for local loopback bind mode"
        );
    }

    if let Some(local_port) = port
        && (local_port < 1024 || is_denied_game_port(local_port))
    {
        bail!(
            "invalid --port {local_port}: local loopback port must be >= 1024 and not in the sensitive-port denylist"
        );
    }

    let mut store = ClientStore::open(ctx.state_dir.clone())?;
    let resolved_pen = if !stdio {
        ctx.resolve_effective_pen_or_pick(&store, pen.as_deref(), true)?
    } else {
        resolve_effective_pen_arg(&store, &ctx.config, pen.as_deref(), true)?
    };
    let pen_target = parse_pen_target(&resolved_pen.pen)?;
    let (rec, state) = verify_pen_active_and_load_state(&mut store, &pen_target.pen_slug)?;

    let explicit_peer_pk = match peer.as_deref() {
        Some(raw_peer) => {
            let p = resolve_stream_peer_arg(&state, rec.directory.as_ref(), raw_peer, true)?;
            if p.peer_id == rec.device_pubkey {
                bail!(
                    "refusing self-connect to local device; connect directly to the local service instead"
                );
            }
            Some(p.peer_id)
        }
        None => None,
    };

    let target = resolve_connect_target_with_tofu(
        Some(&mut store),
        &state,
        &rec,
        &service,
        explicit_peer_pk,
    )?;
    if let Some(notice) = &target.newly_pinned_notice {
        eprintln!("{notice}");
    }
    if let Some(warning) = &target.override_warning {
        eprintln!("{warning}");
    }

    let svc = target.service;
    let host_pk = svc.host_peer_id;
    let peer_hex = host_pk.to_hex();
    let peer_prefix = &peer_hex[..12];
    let host_label = format_short_peer_label(rec.directory.as_ref(), &host_pk);
    let peer_handle_device = format_peer_handle_device_for_error(rec.directory.as_ref(), &host_pk);

    if stdio && svc.proto.allows_udp() {
        bail!(
            "--stdio is supported only for TCP listeners; service '{}' uses {}",
            sanitize_cli_display(&service),
            svc.proto.as_str(),
        );
    }

    let emit_relay_warning = |relayed: bool| {
        if relayed {
            eprintln!(
                "WARNING: RELAYED — stream traffic is traversing hogman-relay and counts toward pen relay limits."
            );
        }
    };

    let http_mode = !stdio && !svc.proto.allows_udp() && svc.http_identity;
    let allow_relay = !svc.proto.allows_udp() && !svc.direct_only;
    let auto_reconnect = svc.proto.allows_udp();
    let advisory_default_port = if port.is_none() {
        svc.default_port
    } else {
        None
    };

    let print_bound = |tcp_addr: Option<SocketAddr>,
                       udp_addr: Option<SocketAddr>,
                       relayed: bool|
     -> anyhow::Result<()> {
        if let Some(adv) = advisory_default_port {
            let primary_addr = if svc.proto.allows_udp() {
                udp_addr.or(tcp_addr)
            } else {
                tcp_addr
            };
            if primary_addr.is_some_and(|a| a.port() != adv) {
                let shown = primary_addr.map(|a| a.to_string()).unwrap_or_default();
                eprintln!("default port {adv} busy locally; listening on {shown}");
            }
        }
        if ctx.json {
            let primary = if svc.proto.allows_udp() {
                udp_addr.or(tcp_addr)
            } else {
                tcp_addr
            }
            .map(|a| a.to_string());
            println!(
                "{}",
                serde_json::to_string(&StreamConnectBindJson {
                    service: service.clone(),
                    proto: svc.proto.as_str().to_owned(),
                    addr: primary,
                    tcp_addr: tcp_addr.map(|a| a.to_string()),
                    udp_addr: udp_addr.map(|a| a.to_string()),
                    relayed,
                })?
            );
        } else if svc.proto == StreamProto::Tcp {
            let shown = tcp_addr.map(|a| a.to_string()).unwrap_or_default();
            println!(
                "Listening on {shown} -> {} ({host_label}, tcp) — Ctrl-C to stop",
                sanitize_cli_display(&service),
            );
        } else {
            let mut parts = Vec::new();
            if let Some(t) = tcp_addr {
                parts.push(format!("tcp {t}"));
            }
            if let Some(u) = udp_addr {
                parts.push(format!("udp {u}"));
            }
            println!(
                "Listening on {} -> {} ({host_label}, {}) — Ctrl-C to stop",
                parts.join(", "),
                sanitize_cli_display(&service),
                svc.proto.as_str(),
            );
        }
        Ok(())
    };

    // Acquire `daemon.lock` when entering standalone mode; if already held, coordinate over `ipc.sock`.
    let Some(standalone_lock) = DaemonLockGuard::try_acquire_for_standalone_stream(&ctx.state_dir)?
    else {
        let ipc_sock = default_ipc_socket_path(&ctx.state_dir);
        if stdio {
            let req = DaemonIpcRequest::StreamDial {
                group_id_hex: rec.group_id.to_hex(),
                service: service.clone(),
                target_peer_hex: peer_hex.clone(),
                proto: StreamProto::Tcp,
                bind_tcp: None,
                bind_unix: None,
                advisory_default_port: None,
                http_mode: false,
                allow_relay,
                auto_reconnect: false,
            };
            let session = connect_stream_dial_stdio_via_daemon_ipc(&ipc_sock, &req)
                .await
                .map_err(|err| {
                    format_connect_ipc_error(
                        &ipc_sock,
                        &peer_handle_device,
                        peer_prefix,
                        &service,
                        err,
                    )
                })?;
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

        // Unified TCP / UDP / TCP+UDP loopback bind over `ipc.sock` (`ALPN_STREAM`).
        let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port.unwrap_or(0));
        let req = DaemonIpcRequest::StreamDial {
            group_id_hex: rec.group_id.to_hex(),
            service: service.clone(),
            target_peer_hex: peer_hex.clone(),
            proto: svc.proto,
            bind_tcp: Some(bind_addr),
            bind_unix: None,
            advisory_default_port,
            http_mode,
            allow_relay,
            auto_reconnect,
        };
        let mut session = connect_stream_dial_bind_via_daemon_ipc(&ipc_sock, &req)
            .await
            .map_err(|err| {
                format_connect_ipc_error(
                    &ipc_sock,
                    &peer_handle_device,
                    peer_prefix,
                    &service,
                    err,
                )
            })?;

        emit_relay_warning(session.relayed());
        if session.local_tcp_addr().is_none() && session.local_udp_addr().is_none() {
            bail!("daemon IPC response omitted bound loopback address");
        }
        print_bound(
            session.local_tcp_addr(),
            session.local_udp_addr(),
            session.relayed(),
        )?;

        tokio::select! {
            _ = super::runtime::wait_for_shutdown_signal() => {}
            closed_reason = session.wait_closed() => {
                match closed_reason {
                    Some(reason) => eprintln!(
                        "Connect forwarder closed ({}).",
                        sanitize_cli_display(&reason)
                    ),
                    None => eprintln!("Connect forwarder closed."),
                }
            }
        }
        drop(session);
        return Ok(());
    };

    // Standalone unified ALPN_STREAM mode: daemon is NOT running and we hold `daemon.lock`.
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

    let mut peer_addr = PeerEndpointAddr::new(*host_pk.as_bytes());
    for addr in &direct_addrs {
        peer_addr = peer_addr.with_direct_addr(*addr);
    }
    for relay in &rec.allowed_relay_urls {
        peer_addr = peer_addr.with_relay_url(relay.clone());
    }
    let gossip = extract_recent_gossip_cbor(&state, MAX_DAEMON_GOSSIP_ENTRIES);

    if svc.proto.allows_udp() {
        let local_tcp_port = if svc.proto.allows_tcp() {
            port.unwrap_or(0)
        } else {
            0
        };
        let local_udp_port = port.unwrap_or(0);
        let mon_dir = ctx.state_dir.clone();
        let mon_pen = pen_target.pen_slug.clone();
        let host_monitor = LiveHostActivityMonitor {
            check_host_active: Arc::new(move || {
                let mut live_store =
                    ClientStore::open(mon_dir.clone()).map_err(|e| e.to_string())?;
                Ok(super::runtime::verify_pen_stream_host(&mut live_store, &mon_pen, &host_pk)
                    .is_ok())
            }),
            check_interval: DEFAULT_HOST_ACTIVITY_CHECK_INTERVAL,
        };

        let tunnel_cfg = StreamUdpTunnelConfig {
            service: service.clone(),
            gossip_entries_cbor: gossip,
            host_addr: peer_addr,
            proto: svc.proto,
            local_tcp_port,
            local_udp_port,
            advisory_default_port,
            auto_reconnect: true,
            client_addr: None,
            udp_client_idle_timeout: DEFAULT_UDP_CLIENT_IDLE_TIMEOUT,
        };

        let tunnel = match StreamUdpTunnel::start_verified(
            Arc::clone(&endpoint),
            tunnel_cfg,
            &state,
            Some(host_monitor),
        )
        .await
        {
            Ok(t) => t,
            Err(err) => {
                endpoint.shutdown().await;
                drop(standalone_lock);
                return Err(format_connect_transport_error(
                    &peer_handle_device,
                    peer_prefix,
                    &service,
                    &err.to_string(),
                ));
            }
        };

        print_bound(tunnel.local_tcp_addr(), tunnel.local_udp_addr(), false)?;
        tokio::select! {
            _ = super::runtime::wait_for_shutdown_signal() => {}
            _ = tunnel.closed() => {
                eprintln!("Connect forwarder closed.");
            }
        }
        tunnel.shutdown().await;
        endpoint.shutdown().await;
        drop(standalone_lock);
        return Ok(());
    }

    let preamble = build_stream_bind_preamble(&service, &gossip)?;

    let stream_conn =
        match StreamClientConnection::connect(&endpoint, &peer_addr, allow_relay).await {
            Ok(c) => Arc::new(c),
            Err(err) => {
                endpoint.shutdown().await;
                drop(standalone_lock);
                return Err(format_connect_transport_error(
                    &peer_handle_device,
                    peer_prefix,
                    &service,
                    &err.to_string(),
                ));
            }
        };
    let relayed = stream_conn.is_relayed();
    let direct_loss = stream_conn.direct_loss_token();

    // Periodic local Layer-0 authority re-check so offline/synced host demotion tears down standalone connect.
    let session_cancel = CancellationToken::new();
    let mon_cancel = session_cancel.clone();
    let mon_dir = ctx.state_dir.clone();
    let mon_pen = pen_target.pen_slug.clone();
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
                            .is_ok_and(|(_, auth)| auth.is_host_active(&host_pk))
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

    let outcome: anyhow::Result<()> = if stdio {
        match stream_conn.open_bound_stream(&preamble).await {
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
            Err(err) => Err(format_connect_transport_error(
                &peer_handle_device,
                peer_prefix,
                &service,
                &err.to_string(),
            )),
        }
    } else {
        let initial_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port.unwrap_or(0));
        match StreamLocalForwarder::start_tcp_with_advisory(
            initial_addr,
            advisory_default_port,
            http_mode,
            Arc::clone(&stream_conn),
            preamble,
            |bound| {
                dial_guard.add_forbidden_port(bound.port());
            },
        )
        .await
        {
            Ok(forwarder) => {
                emit_relay_warning(relayed);
                let bound = forwarder.local_tcp_addr().expect("TCP bound addr");
                print_bound(Some(bound), None, relayed)?;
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
    };

    session_cancel.cancel();
    monitor_task.abort();
    stream_conn.close(b"standalone connect ended");
    endpoint.shutdown().await;
    drop(standalone_lock);
    outcome
}

#[derive(Debug, Serialize)]
struct EphemeralStreamListeningStderrEvent {
    event: &'static str,
    pen: String,
    group_id: String,
    listener_id: String,
    token: String,
    expires_at_unix: i64,
}

#[derive(Debug, Serialize)]
struct EphemeralStreamAcceptedStderrEvent {
    event: &'static str,
    peer_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    handle: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    device_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    member_id: Option<String>,
    relayed: bool,
}

fn emit_stderr_json_line<T: Serialize>(value: &T) -> anyhow::Result<()> {
    let mut line = serde_json::to_vec(value)?;
    line.push(b'\n');
    let mut stderr = io::stderr().lock();
    stderr.write_all(&line)?;
    stderr.flush()?;
    Ok(())
}

/// Splices pure binary bytes between `stdin`/`stdout` and a cross-platform
/// [`hogman_client_core::ephemeral_stream::EphemeralStreamIo`] (raw kernel half-close on Unix;
/// transparent `win_stdio_v1` framing via `FramedWinPipeIo` on Windows).
pub(crate) async fn splice_ephemeral_io_and_stdio<R, W>(
    io: hogman_client_core::ephemeral_stream::EphemeralStreamIo,
    mut stdin: R,
    mut stdout: W,
    cancel: tokio_util::sync::CancellationToken,
) -> anyhow::Result<()>
where
    R: tokio::io::AsyncRead + Unpin + Send,
    W: tokio::io::AsyncWrite + Unpin + Send,
{
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const BUF_BYTES: usize = 32 * 1024;
    let (mut io_read, mut io_write) = tokio::io::split(io);
    let fatal_cancel = tokio_util::sync::CancellationToken::new();

    let fatal_out = fatal_cancel.clone();
    let cancel_out = cancel.clone();
    let io_to_stdout = async move {
        let mut buf = vec![0u8; BUF_BYTES];
        loop {
            let n = tokio::select! {
                biased;
                _ = cancel_out.cancelled() => return Ok::<(), io::Error>(()),
                _ = fatal_out.cancelled() => return Ok(()),
                res = io_read.read(&mut buf) => match res {
                    Ok(n) => n,
                    Err(err) => {
                        fatal_out.cancel();
                        return Err(err);
                    }
                },
            };
            if n == 0 {
                let _ = stdout.flush().await;
                return Ok(());
            }
            if let Err(err) = stdout.write_all(&buf[..n]).await {
                fatal_out.cancel();
                return Err(err);
            }
            if let Err(err) = stdout.flush().await {
                fatal_out.cancel();
                return Err(err);
            }
        }
    };

    let fatal_in = fatal_cancel.clone();
    let cancel_in = cancel.clone();
    let stdin_to_io = async move {
        let mut buf = vec![0u8; BUF_BYTES];
        loop {
            let n = tokio::select! {
                biased;
                _ = cancel_in.cancelled() => return Ok::<(), io::Error>(()),
                _ = fatal_in.cancelled() => return Ok(()),
                res = stdin.read(&mut buf) => res?,
            };
            if n == 0 {
                if let Err(err) = io_write.shutdown().await
                    && !matches!(
                        err.kind(),
                        io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
                    )
                {
                    fatal_in.cancel();
                    return Err(err);
                }
                return Ok(());
            }
            if let Err(err) = io_write.write_all(&buf[..n]).await {
                if matches!(
                    err.kind(),
                    io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
                ) {
                    return Ok(());
                }
                fatal_in.cancel();
                return Err(err);
            }
            if let Err(err) = io_write.flush().await
                && !matches!(
                    err.kind(),
                    io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
                )
            {
                fatal_in.cancel();
                return Err(err);
            }
        }
    };

    let (out_res, in_res) = tokio::join!(io_to_stdout, stdin_to_io);
    out_res?;
    in_res?;
    Ok(())
}

/// Executes `hogman stream <listen|dial>` using Core Primitive #3 (ephemeral peer-authenticated
/// `ALPN_STREAM` via running `hogman daemon`).
pub(super) async fn run_stream(ctx: &CliContext, args: StreamArgs) -> anyhow::Result<()> {
    use hogman_client_core::ephemeral_stream::{
        EPHEMERAL_STREAM_DEFAULT_TTL_SECS, EphemeralDialParams, EphemeralListenParams,
        ephemeral_stream_dial, ephemeral_stream_listen_once,
    };
    use hogman_client_core::ipc_transport::{default_ipc_socket_path, is_ipc_endpoint_present};
    use hogman_net::stream::EphemeralStreamToken;

    let ipc_path = default_ipc_socket_path(&ctx.state_dir);
    if !is_ipc_endpoint_present(&ipc_path) {
        bail!(
            "hogman daemon is not running (missing '{}'); start it with `hogman service start` or `hogman daemon`",
            sanitize_cli_display(&ipc_path.display().to_string())
        );
    }

    match args.action {
        StreamCommand::Listen {
            allow,
            pen,
            ttl,
            allow_relay,
        } => {
            let mut store = crate::state::ClientStore::open_readonly(ctx.state_dir.clone())?;
            let resolved_pen = ctx.resolve_effective_pen_or_pick(&store, pen.as_deref(), false)?;
            let (rec, state) = verify_pen_active_and_load_state(&mut store, &resolved_pen.pen)?;

            let mut allowed_peers = Vec::with_capacity(allow.len());
            let mut seen = HashSet::with_capacity(allow.len());
            for raw_peer in &allow {
                let trimmed = raw_peer.trim();
                if trimmed.eq_ignore_ascii_case("all") || trimmed == "*" {
                    bail!(
                        "`hogman stream listen` requires explicit peer allowlist entries (`--allow @handle/device` or 64-hex peer_id); wildcard `all` is not permitted"
                    );
                }
                let resolved =
                    resolve_stream_peer_arg(&state, rec.directory.as_ref(), trimmed, false)?;
                if resolved.peer_id == rec.device_pubkey {
                    bail!("refusing to allow local device itself on `hogman stream listen`");
                }
                if seen.insert(resolved.peer_id) {
                    allowed_peers.push(resolved.peer_id);
                }
            }
            if allowed_peers.is_empty() {
                bail!("at least one explicit --allow <peer> is required");
            }

            let params = EphemeralListenParams {
                group_id: rec.group_id,
                allowed_peers,
                direct_only: !allow_relay,
                ttl_secs: ttl.unwrap_or(EPHEMERAL_STREAM_DEFAULT_TTL_SECS),
                max_connections: 1,
            };
            let listener = ephemeral_stream_listen_once(&ipc_path, params).await?;
            let token_hex = listener.info().token.to_hex();
            emit_stderr_json_line(&EphemeralStreamListeningStderrEvent {
                event: "listening",
                pen: rec.pen_slug.clone(),
                group_id: rec.group_id.to_hex(),
                listener_id: listener.info().listener_id.clone(),
                token: token_hex.to_string(),
                expires_at_unix: listener.info().expires_at_unix,
            })?;
            drop(token_hex);

            let (remote_peer, stream_io) = tokio::select! {
                biased;
                _ = tokio::signal::ctrl_c() => {
                    return Ok(());
                }
                res = listener.accept() => res?,
            };

            emit_stderr_json_line(&EphemeralStreamAcceptedStderrEvent {
                event: "accepted",
                peer_id: remote_peer.peer_id.to_hex(),
                handle: remote_peer.handle,
                device_name: remote_peer.device_name,
                member_id: remote_peer.member_id.map(hex::encode),
                relayed: remote_peer.relayed,
            })?;

            let cancel = tokio_util::sync::CancellationToken::new();
            let cancel_sig = cancel.clone();
            let sig_task = tokio::spawn(async move {
                let _ = tokio::signal::ctrl_c().await;
                cancel_sig.cancel();
            });
            let res = splice_ephemeral_io_and_stdio(
                stream_io,
                tokio::io::stdin(),
                tokio::io::stdout(),
                cancel,
            )
            .await;
            sig_task.abort();
            res
        }
        StreamCommand::Dial {
            peer,
            token,
            pen,
            timeout,
            allow_relay,
        } => {
            let token_str = zeroize::Zeroizing::new(token);
            let parsed_token = EphemeralStreamToken::from_hex(token_str.trim()).map_err(|_| {
                anyhow::anyhow!("invalid ephemeral stream token: expected 64 hexadecimal chars")
            })?;
            drop(token_str);

            let mut store = crate::state::ClientStore::open_readonly(ctx.state_dir.clone())?;
            let resolved_pen = ctx.resolve_effective_pen_or_pick(&store, pen.as_deref(), false)?;
            let (rec, state) = verify_pen_active_and_load_state(&mut store, &resolved_pen.pen)?;

            let resolved_peer =
                resolve_stream_peer_arg(&state, rec.directory.as_ref(), &peer, false)?;
            if resolved_peer.peer_id == rec.device_pubkey {
                bail!("refusing self-dial to local device");
            }

            let params = EphemeralDialParams {
                group_id: rec.group_id,
                target_peer: resolved_peer.peer_id,
                token: parsed_token,
                allow_relay,
                timeout_secs: timeout,
            };
            let (_info, stream_io) = ephemeral_stream_dial(&ipc_path, params).await?;

            let cancel = tokio_util::sync::CancellationToken::new();
            let cancel_sig = cancel.clone();
            let sig_task = tokio::spawn(async move {
                let _ = tokio::signal::ctrl_c().await;
                cancel_sig.cancel();
            });
            let res = splice_ephemeral_io_and_stdio(
                stream_io,
                tokio::io::stdin(),
                tokio::io::stdout(),
                cancel,
            )
            .await;
            sig_task.abort();
            res
        }
    }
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

    use crate::cli::{Cli, CliGameProto, Commands};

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
        // Non-host allowed when require_host == false (e.g. `hogman listen --allow`)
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

        // Bare handle `@alice` MUST fail closed AND list every active device under `@alice` (§1.1.1)!
        let bare_err = resolve_stream_peer_arg(&state, Some(&dir), "@alice", false)
            .unwrap_err()
            .to_string();
        assert!(bare_err.contains("@alice/gpu-box"), "err={bare_err}");
        assert!(bare_err.contains("@alice/laptop"), "err={bare_err}");
        assert!(bare_err.contains(&short_fingerprint(&keys[0])), "err={bare_err}");
        assert!(bare_err.contains(&short_fingerprint(&keys[1])), "err={bare_err}");

        // Invalid syntax rejected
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
        // Hostname:port typo rejected by parse_stream_endpoint_arg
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

        // `parse_listen_cli_tcp_target` accepts localhost:<port>, rejects :port, LAN, and UDS!
        assert_eq!(
            parse_listen_cli_tcp_target("localhost:25565").unwrap(),
            "127.0.0.1:25565".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(
            parse_listen_cli_tcp_target("[::1]:2456").unwrap(),
            "[::1]:2456".parse::<SocketAddr>().unwrap()
        );
        assert!(parse_listen_cli_tcp_target(":25565").is_err());
        assert!(parse_listen_cli_tcp_target("192.168.1.10:25565").is_err());
        assert!(parse_listen_cli_tcp_target("/run/app.sock").is_err());
        assert!(parse_listen_cli_tcp_target("127.0.0.1:0").is_err());
    }

    #[test]
    fn clap_parses_listen_and_dial_subcommands() {
        // `hogman listen` requires `<SERVICE>`, `<TARGET>`, and `--allow`.
        assert!(Cli::try_parse_from(["hogman", "listen"]).is_err());
        assert!(Cli::try_parse_from(["hogman", "listen", "box-ssh", "127.0.0.1:18022"]).is_err());

        let parsed = Cli::try_parse_from([
            "hogman",
            "listen",
            "--pen",
            "dev-lab",
            "valheim",
            "127.0.0.1:2456",
            "--proto",
            "udp",
            "--allow",
            "all",
        ])
        .expect("parse hogman listen");
        match parsed.command {
            Commands::Listen(ListenArgs {
                action,
                pen,
                service,
                target,
                allow,
                proto,
                temp,
                offline,
            }) => {
                assert!(action.is_none());
                assert_eq!(pen.as_deref(), Some("dev-lab"));
                assert_eq!(service.as_deref(), Some("valheim"));
                assert_eq!(target.as_deref(), Some("127.0.0.1:2456"));
                assert_eq!(allow, vec!["all"]);
                assert_eq!(proto, CliGameProto::Udp);
                assert!(!temp);
                assert!(!offline);
            }
            other => panic!("expected Listen, got {other:?}"),
        }

        // `hogman listen list [--pen <slug>] [--json]` and `hogman listen remove <name>`
        let list_parsed =
            Cli::try_parse_from(["hogman", "listen", "list", "--pen", "dev-lab", "--json"])
                .expect("parse hogman listen list");
        assert!(list_parsed.json);
        match list_parsed.command {
            Commands::Listen(ListenArgs {
                action: Some(ListenCommand::List { pen }),
                service,
                target,
                allow,
                ..
            }) => {
                assert_eq!(pen.as_deref(), Some("dev-lab"));
                assert!(service.is_none());
                assert!(target.is_none());
                assert!(allow.is_empty());
            }
            other => panic!("expected Listen list, got {other:?}"),
        }
        let rm_parsed =
            Cli::try_parse_from(["hogman", "listen", "remove", "valheim", "--pen", "dev-lab"])
                .expect("parse hogman listen remove");
        match rm_parsed.command {
            Commands::Listen(ListenArgs {
                action: Some(ListenCommand::Remove { name, pen, offline }),
                ..
            }) => {
                assert_eq!(name, "valheim");
                assert_eq!(pen.as_deref(), Some("dev-lab"));
                assert!(!offline);
            }
            other => panic!("expected Listen remove, got {other:?}"),
        }
        assert!(Cli::try_parse_from(["hogman", "listen", "list"]).is_ok());
        assert!(Cli::try_parse_from(["hogman", "listen", "list", "api"]).is_err());
        assert!(
            Cli::try_parse_from(["hogman", "listen", "list", "--allow", "@alice/laptop"]).is_err()
        );

        // Retired legacy commands & flags MUST fail clap parsing cleanly!
        for bad in [
            vec!["hogman", "game", "connect", "minecraft"],
            vec!["hogman", "dial", "ollama"],
            vec!["hogman", "share", "mc", "127.0.0.1:25565", "--game"],
            vec!["hogman", "listen", "--list"],
            vec![
                "hogman",
                "listen",
                "api",
                "127.0.0.1:18080",
                "--allow-peer",
                "@alice/laptop",
            ],
            vec![
                "hogman",
                "listen",
                "--persist",
                "tickets",
                "127.0.0.1:18080",
                "--allow",
                "@alice/laptop",
            ],
            vec![
                "hogman",
                "listen",
                "ssh-box",
                "127.0.0.1:22",
                "--allow",
                "@alice/laptop",
                "--allow-sensitive-port",
            ],
            vec![
                "hogman",
                "listen",
                "api",
                "127.0.0.1:18080",
                "--allow",
                "@alice/laptop",
                "--allow-relay",
            ],
            vec![
                "hogman",
                "listen",
                "api",
                "127.0.0.1:18080",
                "--allow",
                "@alice/laptop",
                "--http-identity",
            ],
        ] {
            assert!(
                Cli::try_parse_from(bad.clone()).is_err(),
                "retired command/flag must fail clap parsing: {bad:?}"
            );
        }

        // `hogman connect` parses default bind, `--port`, `--stdio`, hidden `--peer`, `list`,
        // `remove`, and `trust`!
        let conn_parsed = Cli::try_parse_from([
            "hogman",
            "connect",
            "--pen",
            "dev-lab",
            "ollama",
            "--port",
            "11434",
            "--peer",
            "@alice/gpu-box",
            "--json",
        ])
        .expect("parse hogman connect");
        assert!(conn_parsed.json);
        match conn_parsed.command {
            Commands::Connect(ConnectArgs {
                action,
                pen,
                service,
                port,
                stdio,
                peer,
                direct_addrs,
            }) => {
                assert!(action.is_none());
                assert_eq!(pen.as_deref(), Some("dev-lab"));
                assert_eq!(service.as_deref(), Some("ollama"));
                assert_eq!(port, Some(11434));
                assert!(!stdio);
                assert_eq!(peer.as_deref(), Some("@alice/gpu-box"));
                assert!(direct_addrs.is_empty());
            }
            other => panic!("expected Connect, got {other:?}"),
        }

        // `--stdio` conflicts with `--port`
        assert!(
            Cli::try_parse_from(["hogman", "connect", "ssh-box", "--stdio", "--port", "2222"])
                .is_err()
        );
        assert!(Cli::try_parse_from(["hogman", "connect", "ssh-box", "--stdio"]).is_ok());

        let conn_list =
            Cli::try_parse_from(["hogman", "connect", "list", "--pen", "dev-lab", "--json"])
                .expect("parse hogman connect list");
        assert!(conn_list.json);
        match conn_list.command {
            Commands::Connect(ConnectArgs {
                action: Some(ConnectCommand::List { pen }),
                service,
                port,
                stdio,
                peer,
                ..
            }) => {
                assert_eq!(pen.as_deref(), Some("dev-lab"));
                assert!(service.is_none());
                assert!(port.is_none());
                assert!(!stdio);
                assert!(peer.is_none());
            }
            other => panic!("expected Connect list, got {other:?}"),
        }

        let conn_rm =
            Cli::try_parse_from(["hogman", "connect", "remove", "ollama", "--pen", "dev-lab"])
                .expect("parse hogman connect remove");
        match conn_rm.command {
            Commands::Connect(ConnectArgs {
                action: Some(ConnectCommand::Remove { name, pen }),
                ..
            }) => {
                assert_eq!(name, "ollama");
                assert_eq!(pen.as_deref(), Some("dev-lab"));
            }
            other => panic!("expected Connect remove, got {other:?}"),
        }

        let peer_hex = "11".repeat(32);
        let conn_trust = Cli::try_parse_from([
            "hogman",
            "connect",
            "trust",
            "ollama",
            "--peer",
            &peer_hex,
            "--pen",
            "dev-lab",
            "--yes",
        ])
        .expect("parse hogman connect trust");
        match conn_trust.command {
            Commands::Connect(ConnectArgs {
                action:
                    Some(ConnectCommand::Trust {
                        name,
                        peer,
                        pen,
                        yes,
                    }),
                ..
            }) => {
                assert_eq!(name, "ollama");
                assert_eq!(peer, peer_hex);
                assert_eq!(pen.as_deref(), Some("dev-lab"));
                assert!(yes);
            }
            other => panic!("expected Connect trust, got {other:?}"),
        }

        assert!(Cli::try_parse_from(["hogman", "connect"]).is_err());
        assert!(Cli::try_parse_from(["hogman", "connect", "list"]).is_ok());
        assert!(Cli::try_parse_from(["hogman", "connect", "list", "tickets"]).is_err());
        assert!(Cli::try_parse_from(["hogman", "connect", "list", "--peer", "@a/b"]).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn fric010_stream_dial_error_separates_daemon_remote_error_from_local_ipc() {
        use crate::daemon::DaemonIpcError;

        let sock = PathBuf::from("/tmp/fake/ipc.sock");
        let remote_err = format_connect_ipc_error(
            &sock,
            "@alice/srv",
            "a1b2c3d4e5f6",
            "my-api",
            DaemonIpcError::DaemonRejected(
                "direct-only path barrier timed out (zero stream bytes relayed; ensure remote peer is online and listening)".to_owned(),
            ),
        )
        .to_string();
        assert!(
            remote_err.contains("connect to peer a1b2c3d4e5f6 service 'my-api' failed:"),
            "err={remote_err}"
        );
        assert!(remote_err.contains("zero stream bytes relayed"), "err={remote_err}");
        assert!(
            !remote_err.contains("state lock"),
            "remote connect error must never blame state lock: {remote_err}"
        );

        let local_err = format_connect_ipc_error(
            &sock,
            "@alice/srv",
            "a1b2c3d4e5f6",
            "my-api",
            DaemonIpcError::LocalIpc("Connection refused".to_owned()),
        )
        .to_string();
        assert!(local_err.contains("holds the state lock"), "err={local_err}");
        assert!(local_err.contains("local daemon IPC"), "err={local_err}");
    }

    #[test]
    fn connect_unadvertised_listener_error_maps_quic_120_and_denied_to_plain_english() {
        use crate::daemon::DaemonIpcError;

        let expected = "peer @alice/srv has no active listener for 'ghost-svc' (or did not allow this device); check 'hogman connect list' or verify the host is running 'hogman listen'";
        let raw_variants = [
            "hogman-stream/1 handshake failed: connection lost: peer doesn't support any known protocol",
            "ALPN_STREAM handshake failed: the cryptographic handshake failed: error 120: no_application_protocol",
            "hogman-stream/1 handshake failed: CRYPTO_ERROR(120)",
            "hogman-stream/1 handshake failed: transport code 0x178",
            "hogman-stream/1 handshake failed: connection lost: connection aborted by peer: the server refused to accept a new connection",
            "hogman-stream/1 handshake failed: CONNECTION_REFUSED",
            "remote peer denied stream connection for service 'ghost-svc' (unknown service, peer not allowlisted, concurrency limit, or upstream unavailable)",
            "StreamBindAck denied by remote host",
        ];
        for raw in raw_variants {
            let direct = format_connect_transport_error("@alice/srv", "a1b2c3d4e5f6", "ghost-svc", raw)
                .to_string();
            assert_eq!(direct, expected, "raw={raw}");
            assert!(
                !direct.contains("120"),
                "must not leak raw QUIC error 120: {direct}"
            );

            let ipc = format_connect_ipc_error(
                Path::new("/tmp/fake/ipc.sock"),
                "@alice/srv",
                "a1b2c3d4e5f6",
                "ghost-svc",
                DaemonIpcError::DaemonRejected(raw.to_owned()),
            )
            .to_string();
            assert_eq!(ipc, expected, "ipc raw={raw}");
        }

        // Unrelated transport timeout retains its original plain-English guidance.
        let timeout_err = format_connect_transport_error(
            "@alice/srv",
            "a1b2c3d4e5f6",
            "my-api",
            "direct-only path barrier timed out",
        )
        .to_string();
        assert!(
            timeout_err.contains("direct-only path barrier timed out"),
            "timeout_err={timeout_err}"
        );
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
        use hogman_dag::{HostShareEntry, HostShareKind, StreamProto};

        use crate::ops::resolve_connect_target_with_tofu;

        // Clap allows omitting `--peer` on foreground `hogman connect` while `connect list`
        // rejects `--peer`.
        assert!(Cli::try_parse_from(["hogman", "connect", "tickets"]).is_ok());
        assert!(
            Cli::try_parse_from(["hogman", "connect", "tickets", "--port", "18080"]).is_ok()
        );
        assert!(Cli::try_parse_from(["hogman", "connect", "list", "--peer", "@a/b"]).is_err());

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
        let err0 = resolve_connect_target_with_tofu(None, &state, &rec, "tickets", None)
            .expect_err("0 matches must fail closed");
        let msg0 = err0.to_string();
        assert!(
            msg0.contains("no remote host is currently advertising listener 'tickets'")
                && msg0.contains("--peer"),
            "msg0={msg0}"
        );

        // Advertise `tickets` on Host A only (with http_identity + allow_relay).
        rec.host_shares_pins.insert(host_a, (state.gmk_epoch(), 1));
        rec.cached_host_shares.insert(
            host_a,
            vec![HostShareEntry {
                slug: "tickets".to_owned(),
                kind: HostShareKind::Stream,
                display_name: None,
                stream_proto: None,
                default_port: None,
                stream_http_identity: true,
                stream_allow_relay: true,
            }],
        );
        let resolved = resolve_connect_target_with_tofu(None, &state, &rec, "tickets", None)
            .expect("unique non-self host must resolve");
        assert_eq!(resolved.service.host_peer_id, host_a);
        assert_eq!(resolved.service.proto, StreamProto::Tcp);
        assert!(resolved.service.http_identity);
        assert!(!resolved.service.direct_only);
        let notice = resolved.newly_pinned_notice.expect("first-connect pin notice");
        assert!(
            notice.contains("Pinned 'tickets'") && notice.contains("@alice/srv-a"),
            "notice={notice}"
        );

        // Self-exclusion: if local device is Host A, Host A's own listener is excluded.
        let mut self_rec = rec.clone();
        self_rec.device_pubkey = host_a;
        assert!(
            resolve_connect_target_with_tofu(None, &state, &self_rec, "tickets", None).is_err(),
            "self-hosted listener must be excluded from unpinned resolution"
        );

        // 2 competing hosts advertise `tickets` -> fail closed listing BOTH hosts!
        rec.host_shares_pins.insert(host_b, (state.gmk_epoch(), 1));
        rec.cached_host_shares.insert(
            host_b,
            vec![HostShareEntry {
                slug: "tickets".to_owned(),
                kind: HostShareKind::Stream,
                display_name: None,
                stream_proto: None,
                default_port: None,
                stream_http_identity: false,
                stream_allow_relay: false,
            }],
        );
        let err2 = resolve_connect_target_with_tofu(None, &state, &rec, "tickets", None)
            .expect_err("ambiguous >= 2 matches must fail closed");
        let msg2 = err2.to_string();
        assert!(
            msg2.contains("@alice/srv-a")
                && msg2.contains(&host_a.to_hex())
                && msg2.contains("@bob/srv-b")
                && msg2.contains(&host_b.to_hex())
                && msg2.contains("hogman connect trust"),
            "ambiguity error must list both hosts and trust command: {msg2}"
        );
    }

    #[test]
    fn pr1_listen_cli_parses_response_header_timeout_and_enforces_share_slug_bounds() {
        use clap::Parser;
        use hogman_dag::names::validate_share_slug;
        use hogman_hostd::config::{LocalAllowedPeers, LocalStreamSpec, LocalStreamsFile};
        use hogman_hostd::ssrf::DialGuard;
        use hogman_net::stream::validate_stream_service_slug;

        use crate::cli::Cli;
        use crate::manifest::parse_manifest_bytes;

        // Removed tuning flags & `--allow-peer` fail clap parsing cleanly.
        assert!(
            Cli::try_parse_from([
                "hogman",
                "listen",
                "ollama",
                "127.0.0.1:11434",
                "--allow",
                "@alice/laptop",
                "--response-header-timeout",
                "300",
            ])
            .is_err(),
            "removed --response-header-timeout flag must fail clap parsing"
        );

        // Slim 11-field `hogman.toml` parses clean `http_identity = true` and rejects removed
        // tuning key `response_header_timeout_secs` with an explicit migration hint!
        let toml_ok = r#"
version = 1

[pens.lab.listeners.ollama]
target = "127.0.0.1:11434"
allow = ["@alice/laptop"]
direct_only = true
http_identity = true
"#;
        let parsed = parse_manifest_bytes(toml_ok.as_bytes()).expect("valid 11-field manifest");
        assert!(parsed.pens["lab"].listeners["ollama"].http_identity);

        let toml_legacy = r#"
version = 1

[pens.lab.listeners.ollama]
target = "127.0.0.1:11434"
allow = ["@alice/laptop"]
response_header_timeout_secs = 300
"#;
        let legacy_err = parse_manifest_bytes(toml_legacy.as_bytes())
            .expect_err("removed response_header_timeout_secs must fail closed")
            .to_string();
        assert!(
            legacy_err.contains("response_header_timeout_secs"),
            "legacy_err={legacy_err}"
        );

        // `LocalStreamsFile` v2 validates TCP & UDP listeners cleanly and rejects `allow = "all"`
        // with `http_identity = true` or sensitive ports!
        let dg = DialGuard::new();
        let peer_hex = "11".repeat(32);
        let mut valid_spec = LocalStreamSpec::tcp(
            "ollama",
            "127.0.0.1:11434".parse().unwrap(),
            LocalAllowedPeers::Explicit(vec![peer_hex]),
        );
        valid_spec.http_identity = true;
        assert!(
            LocalStreamsFile::new(vec![valid_spec])
                .to_stream_service_specs(&dg)
                .is_ok()
        );

        let mut bad_all_http = LocalStreamSpec::tcp(
            "ollama",
            "127.0.0.1:11434".parse().unwrap(),
            LocalAllowedPeers::All,
        );
        bad_all_http.http_identity = true;
        assert!(
            LocalStreamsFile::new(vec![bad_all_http])
                .to_stream_service_specs(&dg)
                .is_err(),
            "allow = all with http_identity = true must fail closed"
        );

        // New `hogman listen` CLI invocations enforce `validate_share_slug` (`3..=20`, no `--`,
        // not reserved), while wire `StreamBindPreamble` / `LocalConnectSpec` retain `3..=32`.
        let long_32 = "a-very-long-service-slug-28c";
        assert!(validate_share_slug(long_32).is_err());
        assert!(validate_stream_service_slug(long_32).is_ok());
        assert!(validate_share_slug("foo--bar").is_err());
        assert!(validate_share_slug("admin").is_err());
        assert!(validate_share_slug("ollama").is_ok());
    }

    #[test]
    fn parse_listen_allow_args_rejects_star_pen_and_mixed_all() {
        let (state, dir, keys) = build_test_pen_with_devices(&[
            ("alice", "laptop", false),
            ("bob", "desktop", true),
        ]);

        assert!(matches!(
            parse_listen_allow_args(&state, Some(&dir), &["all".to_owned()]).unwrap(),
            ParsedListenAllow::All
        ));
        assert!(parse_listen_allow_args(&state, Some(&dir), &["*".to_owned()]).is_err());
        assert!(parse_listen_allow_args(&state, Some(&dir), &["pen".to_owned()]).is_err());
        assert!(
            parse_listen_allow_args(
                &state,
                Some(&dir),
                &["all".to_owned(), "@alice/laptop".to_owned()],
            )
            .is_err()
        );
        match parse_listen_allow_args(&state, Some(&dir), &["@alice/laptop".to_owned()]).unwrap() {
            ParsedListenAllow::Explicit(peers) => {
                assert_eq!(peers.len(), 1);
                assert_eq!(peers[0].peer_id, keys[0]);
            }
            other => panic!("expected Explicit, got {other:?}"),
        }
    }

    #[cfg(unix)]
    #[test]
    fn fric020_persist_dial_unix_bind_rejects_symlink_non_socket_and_live_socket() {
        use std::os::unix::fs::PermissionsExt;

        use crate::manifest::validate_persist_connect_unix_bind_target;

        let mut rnd = [0u8; 6];
        aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd)
            .unwrap();
        let base = std::env::temp_dir().join(format!("hm-fric020-{}", hex::encode(rnd)));
        let good_dir = base.join("egress");
        std::fs::create_dir_all(&good_dir).unwrap();
        std::fs::set_permissions(&good_dir, std::fs::Permissions::from_mode(0o700)).unwrap();

        // 1. Non-existent socket inside a valid 0700 non-symlink directory -> OK.
        let clean_sock = good_dir.join("ok.sock");
        validate_persist_connect_unix_bind_target(&clean_sock, false)
            .expect("non-existent path in 0700 parent must be accepted");

        // 2. Existing regular file at target -> rejected before writing connects.json.
        let reg_file = good_dir.join("regular.sock");
        std::fs::write(&reg_file, b"not a socket").unwrap();
        let err_reg = validate_persist_connect_unix_bind_target(&reg_file, false)
            .expect_err("regular file target must be rejected");
        assert!(
            err_reg.to_string().contains("non-socket"),
            "err_reg={err_reg}"
        );

        // 3. Existing directory at target -> rejected.
        let sub_dir = good_dir.join("dir.sock");
        std::fs::create_dir(&sub_dir).unwrap();
        let err_dir = validate_persist_connect_unix_bind_target(&sub_dir, false)
            .expect_err("directory target must be rejected");
        assert!(
            err_dir.to_string().contains("non-socket"),
            "err_dir={err_dir}"
        );

        // 4. Existing symlink at target (even dangling or pointing to a socket) -> rejected.
        let sym_target = good_dir.join("sym.sock");
        std::os::unix::fs::symlink(&clean_sock, &sym_target).unwrap();
        let err_sym = validate_persist_connect_unix_bind_target(&sym_target, true)
            .expect_err("symlink target must always be rejected");
        assert!(
            err_sym.to_string().contains("symlink"),
            "err_sym={err_sym}"
        );

        // 5. Symlink parent directory -> rejected by O_NOFOLLOW parent check.
        let sym_parent = base.join("egress-link");
        std::os::unix::fs::symlink(&good_dir, &sym_parent).unwrap();
        let err_sym_parent =
            validate_persist_connect_unix_bind_target(&sym_parent.join("a.sock"), false)
                .expect_err("symlink parent dir must be rejected");
        assert!(
            err_sym_parent.to_string().contains("O_NOFOLLOW")
                || err_sym_parent.to_string().contains("symlink")
                || err_sym_parent.to_string().contains("refusing"),
            "err_sym_parent={err_sym_parent}"
        );

        // 6. Live Unix socket at target -> rejected for a new connect, allowed for in-place upsert,
        //    and stale socket (ECONNREFUSED after listener drop) -> allowed.
        let live_sock = good_dir.join("live.sock");
        let listener = std::os::unix::net::UnixListener::bind(&live_sock).unwrap();
        let err_live = validate_persist_connect_unix_bind_target(&live_sock, false)
            .expect_err("live unrelated socket must be rejected");
        assert!(
            err_live.to_string().contains("live Unix socket"),
            "err_live={err_live}"
        );
        validate_persist_connect_unix_bind_target(&live_sock, true).expect(
            "in-place upsert of same connect over its own live same-UID socket must be allowed",
        );
        drop(listener);
        validate_persist_connect_unix_bind_target(&live_sock, false)
            .expect("stale same-UID socket returning ECONNREFUSED must be allowed");

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn stream_listen_and_dial_cli_parse_and_visible_flag_budget() {
        use crate::cli::args::{Cli, Commands, StreamCommand};
        use clap::CommandFactory;

        let root = Cli::command();
        let stream_cmd = root
            .find_subcommand("stream")
            .expect("stream subcommand present");

        let count_visible = |sub_name: &str| -> Vec<String> {
            stream_cmd
                .find_subcommand(sub_name)
                .unwrap_or_else(|| panic!("missing stream {sub_name}"))
                .get_arguments()
                .filter(|a| {
                    !a.is_hide_set()
                        && !a.is_positional()
                        && !a.is_global_set()
                        && !matches!(a.get_id().as_str(), "help" | "version")
                })
                .map(|a| a.get_id().as_str().to_owned())
                .collect()
        };

        let listen_flags = count_visible("listen");
        assert_eq!(
            listen_flags.len(),
            3,
            "hogman stream listen must expose 3/3 visible flags (--allow, --pen, --ttl), got {listen_flags:?}"
        );
        let dial_flags = count_visible("dial");
        assert_eq!(
            dial_flags.len(),
            2,
            "hogman stream dial must expose 2/3 visible flags (--pen, --timeout), got {dial_flags:?}"
        );

        let parsed_listen = Cli::try_parse_from([
            "hogman",
            "stream",
            "listen",
            "--allow",
            "@bob/laptop",
            "--pen",
            "lab",
            "--ttl",
            "120",
        ])
        .expect("parse hogman stream listen");
        match parsed_listen.command {
            Commands::Stream(args) => match args.action {
                StreamCommand::Listen {
                    allow,
                    pen,
                    ttl,
                    allow_relay,
                } => {
                    assert_eq!(allow, vec!["@bob/laptop"]);
                    assert_eq!(pen.as_deref(), Some("lab"));
                    assert_eq!(ttl, Some(120));
                    assert!(!allow_relay);
                }
                other => panic!("expected Listen, got {other:?}"),
            },
            other => panic!("expected Stream, got {other:?}"),
        }

        let tok = "ab".repeat(32);
        let parsed_dial = Cli::try_parse_from([
            "hogman",
            "stream",
            "dial",
            "@alice/desktop",
            &tok,
            "--pen",
            "lab",
            "--timeout",
            "15",
        ])
        .expect("parse hogman stream dial");
        match parsed_dial.command {
            Commands::Stream(args) => match args.action {
                StreamCommand::Dial {
                    peer,
                    token,
                    pen,
                    timeout,
                    allow_relay,
                } => {
                    assert_eq!(peer, "@alice/desktop");
                    assert_eq!(token, tok);
                    assert_eq!(pen.as_deref(), Some("lab"));
                    assert_eq!(timeout, Some(15));
                    assert!(!allow_relay);
                }
                other => panic!("expected Dial, got {other:?}"),
            },
            other => panic!("expected Stream, got {other:?}"),
        }

        // TTL bounds 5..=600 enforced by clap parser.
        assert!(
            Cli::try_parse_from(["hogman", "stream", "listen", "--allow", "@bob/a", "--ttl", "4"])
                .is_err()
        );
        assert!(
            Cli::try_parse_from([
                "hogman",
                "stream",
                "listen",
                "--allow",
                "@bob/a",
                "--ttl",
                "601"
            ])
            .is_err()
        );
    }

    #[tokio::test]
    async fn splice_ephemeral_io_and_stdio_preserves_half_close_on_raw_and_framed_duplex() {
        use hogman_client_core::ephemeral_stream::EphemeralStreamIo;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        for framed in [false, true] {
            let (a_raw, b_raw) = tokio::io::duplex(4096);
            let a_io = if framed {
                EphemeralStreamIo::from_framed_duplex(a_raw)
            } else {
                EphemeralStreamIo::from_duplex(a_raw)
            };
            let mut b_io = if framed {
                EphemeralStreamIo::from_framed_duplex(b_raw)
            } else {
                EphemeralStreamIo::from_duplex(b_raw)
            };

            let peer_task = tokio::spawn(async move {
                let mut req = Vec::new();
                b_io.read_to_end(&mut req).await.unwrap();
                assert_eq!(req, b"stdio-in-payload");
                b_io.write_all(b"stdio-out-reply").await.unwrap();
                b_io.shutdown().await.unwrap();
            });

            let stdin = std::io::Cursor::new(b"stdio-in-payload".to_vec());
            let mut stdout = Vec::new();
            splice_ephemeral_io_and_stdio(
                a_io,
                stdin,
                &mut stdout,
                tokio_util::sync::CancellationToken::new(),
            )
            .await
            .expect("splice succeeds");
            peer_task.await.unwrap();
            assert_eq!(stdout, b"stdio-out-reply");
        }
    }
}
