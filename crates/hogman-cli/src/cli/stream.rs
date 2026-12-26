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
                "pen '{}' is Quarantined; run `hogman recover` first",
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
                "pen '{}' is frozen due to active-epoch equivocation",
                rec.pen_slug
            );
        }
    }
    let state = store
        .load_pen_authority_log(&rec.group_id)?
        .ok_or_else(|| {
            anyhow::anyhow!(
                "no verified local Layer-0 authority log found for pen '{}'; run `hogman sync --pen {}` first",
                rec.pen_slug,
                rec.pen_slug
            )
        })?;
    if state.is_frozen() {
        bail!(
            "pen '{}' is frozen due to active-epoch equivocation",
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

pub(super) struct StreamListenArgs {
    pub(super) pen: Option<String>,
    pub(super) service: String,
    pub(super) target: String,
    pub(super) allow_peers: Vec<String>,
    pub(super) allow_sensitive_port: bool,
    pub(super) allow_relay: bool,
    pub(super) http_identity: bool,
    pub(super) allow_loopback_identity_headers: bool,
    pub(super) max_body_bytes: u64,
    pub(super) max_streams_per_peer: usize,
    pub(super) max_concurrent_streams: usize,
}

#[cfg(unix)]
pub(super) async fn run_listen(ctx: &CliContext, args: StreamListenArgs) -> anyhow::Result<()> {
    use std::collections::HashSet;

    use hogman_dag::derive_pen_transport_key;
    use hogman_hostd::acl::spawn_registry_watch_loop;
    use hogman_hostd::config::{
        DEFAULT_MAX_REQUESTS_PER_SHARE, DEFAULT_MAX_STREAMS_PER_PEER, HostdConfig,
        RegistryWatchConfig,
    };
    use hogman_hostd::http_proxy::ShareCertResolver;
    use hogman_hostd::sidecar::CaBundleConfig;
    use hogman_hostd::ssrf::UpstreamPolicy;
    use hogman_hostd::stream_host::{
        MAX_STREAM_MAX_BODY_BYTES, MAX_STREAM_MAX_CONCURRENT, MAX_STREAM_MAX_PER_PEER,
        StreamHostRegistry, StreamServiceSpec, StreamTarget,
    };
    use hogman_hostd::{EmbeddedHostdOptions, HostdServer};
    use hogman_net::endpoint::{ManagedPenEndpoint, PenEndpointConfig};
    use hogman_net::stream::validate_stream_service_slug;
    use tokio_util::sync::CancellationToken;

    use crate::config::resolve_effective_pen_arg;
    use crate::daemon::{
        DaemonIpcRequest, DaemonLockGuard, connect_stream_listen_via_daemon_ipc,
        default_ipc_socket_path,
    };
    use crate::ops::parse_pen_target;
    use crate::state::{ClientStore, LocalFileKeychain, validate_control_plane_url};

    let StreamListenArgs {
        pen,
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
    } = args;

    let service = validate_stream_service_slug(&service)?;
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
    let resolved_pen = resolve_effective_pen_arg(&store, &ctx.config, pen.as_deref(), true)?;
    let pen_target = parse_pen_target(&resolved_pen.pen)?;
    let (rec, state) = verify_pen_active_and_load_state(&mut store, &pen_target.pen_slug)?;

    if !state.is_host_active(&rec.device_pubkey) {
        bail!(
            "this device is not an active server (is_host=true) in pen '{}'; enable hosting with `hogman server enable` first",
            rec.pen_slug
        );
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

    eprintln!(
        "Allowlisted peer_id(s) for ALPN_STREAM service '{}' (pen '{}'):",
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

    let allowed_peer_ids_hex: Vec<String> =
        resolved_peers.iter().map(|p| p.peer_id.to_hex()).collect();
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
        };
        let mut session = connect_stream_listen_via_daemon_ipc(&ipc_sock, &req)
            .await
            .map_err(|err| {
                anyhow::anyhow!(
                    "hogman daemon (or another standalone tunnel session) holds the state lock, and stream listener registration via '{}' failed (refusing to bind a conflicting second pen endpoint): {err}",
                    sanitize_cli_display(&ipc_sock.display().to_string())
                )
            })?;
        eprintln!(
            "Listening for ALPN_STREAM service '{}' -> {} (via hogman daemon). Press Ctrl-C to stop.",
            sanitize_cli_display(&service),
            sanitize_cli_display(&target)
        );
        tokio::select! {
            _ = super::runtime::wait_for_shutdown_signal() => {}
            closed_reason = session.wait_closed() => {
                match closed_reason {
                    Some(reason) => eprintln!(
                        "ALPN_STREAM listener '{}' closed ({}).",
                        sanitize_cli_display(&service),
                        sanitize_cli_display(&reason)
                    ),
                    None => eprintln!(
                        "ALPN_STREAM listener '{}' closed (daemon disconnected).",
                        sanitize_cli_display(&service)
                    ),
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

    let keychain = LocalFileKeychain::open(ctx.state_dir.join("keys"))?;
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
    let mut spec = StreamServiceSpec::new(service.clone(), stream_target, seen_pks);
    spec.allow_relay = allow_relay;
    spec.allow_sensitive_port = allow_sensitive_port;
    spec.http_identity = http_identity;
    spec.allow_loopback_identity_headers = allow_loopback_identity_headers;
    spec.max_body_bytes = max_body_bytes;
    spec.max_concurrent_streams = max_concurrent_streams;
    spec.max_streams_per_peer = max_streams_per_peer;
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
        "Listening for ALPN_STREAM service '{}' -> {} (standalone mode). Press Ctrl-C to stop.",
        sanitize_cli_display(&service),
        sanitize_cli_display(&target)
    );

    tokio::select! {
        _ = super::runtime::wait_for_shutdown_signal() => {}
        _ = reg_cancel.cancelled() => {
            eprintln!(
                "ALPN_STREAM listener '{}' stopped (host demoted or revoked).",
                sanitize_cli_display(&service)
            );
        }
        res = &mut server_task => {
            if let Ok(Err(err)) = res {
                eprintln!(
                    "ALPN_STREAM standalone host exited with error: {}",
                    sanitize_cli_display(&err.to_string())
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

#[cfg(unix)]
pub(super) async fn run_dial(
    ctx: &CliContext,
    pen: Option<String>,
    service: String,
    peer: String,
    bind: Option<String>,
    http: bool,
    allow_relay: bool,
) -> anyhow::Result<()> {
    use hogman_dag::derive_pen_transport_key;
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
    use crate::game_client::DEFAULT_HOST_ACTIVITY_CHECK_INTERVAL;
    use crate::ops::parse_pen_target;
    use crate::state::{ClientStore, LocalFileKeychain, validate_control_plane_url};
    use crate::stream_forward::{
        StreamClientConnection, StreamLocalForwarder, build_stream_bind_preamble,
        splice_quic_and_stream,
    };

    let service = validate_stream_service_slug(&service)?;
    let parsed_bind = match bind.as_deref() {
        Some(raw) => Some(parse_stream_endpoint_arg(raw, true)?),
        None => None,
    };

    if http && !matches!(parsed_bind, Some(StreamEndpointArg::Tcp(_))) {
        bail!("--http requires a loopback TCP --bind address (e.g. --bind 127.0.0.1:0)");
    }
    if ctx.json && parsed_bind.is_none() {
        bail!(
            "--json cannot be used in stdio mode (stdout is reserved for raw stream bytes); pass --bind <127.0.0.1:0 | /path.sock>"
        );
    }

    let mut store = ClientStore::open(ctx.state_dir.clone())?;
    let resolved_pen = resolve_effective_pen_arg(&store, &ctx.config, pen.as_deref(), true)?;
    let pen_target = parse_pen_target(&resolved_pen.pen)?;
    let (rec, state) = verify_pen_active_and_load_state(&mut store, &pen_target.pen_slug)?;

    let resolved_peer = resolve_stream_peer_arg(&state, rec.directory.as_ref(), &peer, true)?;
    if resolved_peer.peer_id == rec.device_pubkey {
        bail!("refusing self-dial to local device; connect directly to the local service instead");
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

    // Acquire `daemon.lock` when entering standalone mode; if already held, coordinate over `ipc.sock`!
    let Some(standalone_lock) = DaemonLockGuard::try_acquire_for_standalone_stream(&ctx.state_dir)?
    else {
        let ipc_sock = default_ipc_socket_path(&ctx.state_dir);
        let req = DaemonIpcRequest::StreamDial {
            group_id_hex: rec.group_id.to_hex(),
            service: service.clone(),
            target_peer_hex: resolved_peer.peer_id.to_hex(),
            bind_tcp,
            bind_unix,
            http_mode: http,
            allow_relay,
        };

        if parsed_bind.is_none() {
            let session = connect_stream_dial_stdio_via_daemon_ipc(&ipc_sock, &req)
                .await
                .map_err(|err| {
                    anyhow::anyhow!(
                        "hogman daemon (or another standalone tunnel session) holds the state lock, and stream dial via '{}' failed (refusing to bind a conflicting second pen endpoint): {err}",
                        sanitize_cli_display(&ipc_sock.display().to_string())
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

        let mut session = connect_stream_dial_bind_via_daemon_ipc(&ipc_sock, &req)
            .await
            .map_err(|err| {
                anyhow::anyhow!(
                    "hogman daemon (or another standalone tunnel session) holds the state lock, and stream dial via '{}' failed (refusing to bind a conflicting second pen endpoint): {err}",
                    sanitize_cli_display(&ipc_sock.display().to_string())
                )
            })?;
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
                        "ALPN_STREAM forwarder closed ({}).",
                        sanitize_cli_display(&reason)
                    ),
                    None => eprintln!("ALPN_STREAM forwarder closed."),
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

    let keychain = LocalFileKeychain::open(ctx.state_dir.join("keys"))?;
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
                return Err(err);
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
            Err(err) => Err(err),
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
    _pen: Option<String>,
    _service: String,
    _peer: String,
    _bind: Option<String>,
    _http: bool,
    _allow_relay: bool,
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
            } => {
                assert_eq!(pen.as_deref(), Some("dev-lab"));
                assert_eq!(service, "box-ssh");
                assert_eq!(target, "127.0.0.1:22");
                assert_eq!(allow_peers, vec!["@alice/laptop", "@bob/box"]);
                assert!(allow_sensitive_port);
                assert!(allow_relay);
                assert!(!http_identity);
                assert!(!allow_loopback_identity_headers);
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
        ])
        .expect("parse hogman listen --http-identity");
        match id_parsed.command {
            Commands::Listen {
                http_identity,
                allow_loopback_identity_headers,
                max_body_bytes,
                max_streams_per_peer,
                max_concurrent_streams,
                ..
            } => {
                assert!(http_identity);
                assert!(allow_loopback_identity_headers);
                assert_eq!(max_body_bytes, 4096);
                assert_eq!(max_streams_per_peer, 16);
                assert_eq!(max_concurrent_streams, 64);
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
                service,
                peer,
                bind,
                http,
                allow_relay,
            } => {
                assert_eq!(pen.as_deref(), Some("dev-lab"));
                assert_eq!(service, "ollama");
                assert_eq!(peer, "@alice/gpu-box");
                assert_eq!(bind.as_deref(), Some("127.0.0.1:0"));
                assert!(http);
                assert!(allow_relay);
            }
            other => panic!("expected Dial, got {other:?}"),
        }
    }
}
