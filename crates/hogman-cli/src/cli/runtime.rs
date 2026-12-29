//! Long-running client runtime and diagnostics command handlers:
//! `daemon`, `native-host`, `game`, and `doctor`.

use std::collections::HashMap;
use std::ffi::OsString;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::bail;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::MissedTickBehavior;
use tokio_util::sync::CancellationToken;
use url::Url;

use hogman_dag::{AuthorityState, Ed25519PublicKey, GroupId, derive_pen_transport_key};
use hogman_net::endpoint::{ManagedPenEndpoint, PenEndpointConfig};
use hogman_net::transport::PeerEndpointAddr;

use crate::browser_setup::BrowserSetupEnv;
use crate::daemon::{
    DaemonConfig, DaemonIpcError, DaemonIpcRequest, DaemonLockGuard, DaemonRuntime,
    RotatingDaemonLog, connect_game_via_daemon_ipc, default_ipc_socket_path, is_daemon_lock_held,
};
use crate::doctor::{
    DoctorConfig, OwnedPenKeyInfo, backup_and_reset_state_dir, discover_local_owned_pens,
    plan_state_dir_backup, run_doctor,
};
use crate::game_client::{
    DEFAULT_HOST_ACTIVITY_CHECK_INTERVAL, DEFAULT_UDP_CLIENT_IDLE_TIMEOUT, GameClientTunnel,
    GameProtocol, GameTunnelConfig, LiveHostActivityMonitor, verify_game_host_active,
};
use crate::native_host::{
    AllowedOrigins, DaemonSnapshotSource, NativeHostError, NativeHostSnapshot,
    chrome_native_manifest_json, firefox_native_manifest_json, run_native_host_loop,
    verify_browser_caller_origin,
};
use crate::ops::{parse_pen_target, resolve_game_share, resolve_pen, unix_now_secs};
use crate::service::{ServiceEnv, ServiceKind, SystemCommandRunner, service_status};
use crate::state::{
    ClientStore, PenClientRecord, PenLifecycleStatus, open_device_keychains,
    validate_control_plane_url,
};

use super::knock::{ApprovePromptIo, PromptOutcome, StdApproveIo, prompt_exact_token};
use super::terminal::sanitize_cli_display;
use super::{BrowserTarget, CliContext, GameCommand, load_or_init_master_seed};

/// Polling interval used by `hogman native-host` to push live snapshot updates to Chrome/Firefox.
const NATIVE_HOST_WATCH_POLL_INTERVAL: Duration = Duration::from_secs(2);

/// Loads and cryptographically verifies the pen's Genesis-pinned Layer-0 [`AuthorityState`]
/// from `store` and enforces `state.is_host_active(peer_pk)` fail-closed before dialing `ALPN_GAME` (`C4`).
pub(crate) fn verify_pen_game_host(
    store: &mut ClientStore,
    pen: &str,
    peer_pk: &Ed25519PublicKey,
) -> anyhow::Result<(PenClientRecord, AuthorityState)> {
    let Some(rec) = store.find_by_slug(pen).cloned() else {
        bail!("pen '{pen}' not found");
    };
    if rec.is_quarantined() {
        bail!(
            "pen '{pen}' is quarantined; run `hogman recover --pen {pen}` to recover ownership before connecting"
        );
    }
    if rec.is_pending_delete() {
        bail!(
            "pen '{pen}' is pending deletion; run `hogman pen cancel-delete {pen}` before connecting"
        );
    }
    if matches!(rec.status, PenLifecycleStatus::Frozen { .. }) {
        bail!(
            "pen '{pen}' is frozen due to a security conflict; run `hogman recover --pen {pen}` with your 24-word recovery phrase"
        );
    }
    let state = store
        .load_pen_authority_log(&rec.group_id)?
        .ok_or_else(|| {
            anyhow::anyhow!(
                "no local pen state found for '{pen}'; run `hogman sync --pen {pen}` first"
            )
        })?;
    verify_game_host_active(&state, peer_pk)?;
    Ok((rec, state))
}

pub(super) async fn run_game(ctx: &CliContext, action: GameCommand) -> anyhow::Result<()> {
    match action {
        GameCommand::Connect {
            pen,
            share_name,
            share_fqdn,
            peer,
            direct_addrs,
            local_tcp_port,
            local_udp_port,
            client_addr,
            proto,
        } => {
            if let Some(ca) = client_addr
                && !ca.ip().is_loopback()
            {
                bail!(
                    "refusing non-loopback --client-addr {ca}; game tunnel binds loopback (127.0.0.1 / ::1) ONLY"
                );
            }
            let mut store = ClientStore::open(ctx.state_dir.clone())?;
            let resolved_pen = ctx.resolve_effective_pen_or_pick(&store, pen.as_deref(), true)?;
            let pen_target = parse_pen_target(&resolved_pen.pen)?;

            let (resolved_fqdn, peer_pk, effective_proto, advisory_default_port) = if let Some(
                ref name,
            ) = share_name
            {
                let rec = resolve_pen(&store, &pen_target.pen_slug)?.clone();
                if rec.is_quarantined() {
                    bail!(
                        "pen '{}' is quarantined; run `hogman recover --pen {}` to recover ownership before connecting",
                        rec.pen_slug,
                        rec.pen_slug
                    );
                }
                if rec.is_pending_delete() {
                    bail!(
                        "pen '{}' is pending deletion; run `hogman pen cancel-delete {}` before connecting",
                        rec.pen_slug,
                        rec.pen_slug
                    );
                }
                if matches!(rec.status, PenLifecycleStatus::Frozen { .. }) {
                    bail!(
                        "pen '{}' is frozen due to a security conflict; run `hogman recover --pen {}` with your 24-word recovery phrase",
                        rec.pen_slug,
                        rec.pen_slug
                    );
                }
                let state = store.load_pen_authority_log(&rec.group_id)?.ok_or_else(|| {
                    anyhow::anyhow!(
                        "no local pen state found for '{}'; run `hogman sync --pen {}` first",
                        rec.pen_slug,
                        rec.pen_slug
                    )
                })?;
                let resolved =
                    resolve_game_share(&store, &state, &pen_target, name, unix_now_secs())?;
                let fqdn = share_fqdn.unwrap_or(resolved.fqdn);
                let pk = match peer {
                    Some(ref hex_pk) => {
                        let parsed = Ed25519PublicKey::from_hex(hex_pk)?;
                        parsed.validate()?;
                        parsed
                    }
                    None => resolved.host_pubkey,
                };
                let game_proto: GameProtocol = proto
                    .map(Into::into)
                    .unwrap_or_else(|| resolved.game_proto.into());
                (fqdn, pk, game_proto, resolved.default_port)
            } else {
                let fqdn = share_fqdn.ok_or_else(|| {
                    anyhow::anyhow!(
                        "pass positional <SHARE_NAME> or explicit --share-fqdn and --peer"
                    )
                })?;
                let peer_hex = peer.ok_or_else(|| {
                    anyhow::anyhow!("pass positional <SHARE_NAME> or explicit --peer <64-hex>")
                })?;
                let pk = Ed25519PublicKey::from_hex(&peer_hex)?;
                pk.validate()?;
                let game_proto: GameProtocol =
                    proto.map(Into::into).unwrap_or(GameProtocol::TcpAndUdp);
                (fqdn, pk, game_proto, None)
            };

            let (rec, state) = verify_pen_game_host(&mut store, &pen_target.pen_slug, &peer_pk)?;
            crate::dev_guard::reject_prod_domain_in_dev_client("pen_apex", &rec.pen_apex)?;
            crate::dev_guard::reject_prod_domain_in_dev_client("share_fqdn", &resolved_fqdn)?;
            if peer_pk == rec.device_pubkey {
                bail!(
                    "game share is hosted locally on this device — connect directly to its local port instead"
                );
            }
            for relay in &rec.allowed_relay_urls {
                validate_control_plane_url("relay", relay, ctx.allow_insecure_http)?;
            }

            // Atomically acquire `daemon.lock` when entering standalone mode so `hogman daemon`
            // (RunAtLoad, installer restart, `service start`, or manual start) or a second
            // standalone `hogman game connect` cannot start mid-session with the same
            // `sk_transport` (`I-151`). If another process already holds `daemon.lock`, coordinate
            // over the daemon's dedicated owner-only `ipc.sock` tether and fail closed on any
            // error — never falling back to a colliding second endpoint.
            let Some(_standalone_lock) =
                DaemonLockGuard::try_acquire_for_standalone_game(&ctx.state_dir)?
            else {
                let ipc_sock = default_ipc_socket_path(&ctx.state_dir);
                let req_share_fqdn = resolved_fqdn.clone();
                let req = DaemonIpcRequest::GameConnect {
                    group_id_hex: rec.group_id.to_hex(),
                    share_fqdn: resolved_fqdn,
                    host_pubkey_hex: peer_pk.to_hex(),
                    direct_addrs,
                    protocol: effective_proto.into(),
                    local_tcp_port,
                    local_udp_port,
                    advisory_default_port,
                    client_addr,
                };
                let mut session =
                    connect_game_via_daemon_ipc(&ipc_sock, &req).await.map_err(|err| match err {
                        DaemonIpcError::DaemonRejected(reason) => anyhow::anyhow!(
                            "game tunnel to share '{}' failed: {reason}",
                            sanitize_cli_display(&req_share_fqdn)
                        ),
                        DaemonIpcError::LocalIpc(err) => anyhow::anyhow!(
                            "hogman daemon (or another standalone tunnel session) holds the state lock, and local daemon IPC via '{}' failed (refusing to bind a conflicting second pen endpoint): {err}",
                            sanitize_cli_display(&ipc_sock.display().to_string())
                        ),
                    })?;
                if let Some(tcp) = session.local_tcp_addr() {
                    println!("Direct-Only Game TCP listening on {tcp}");
                }
                if let Some(udp) = session.local_udp_addr() {
                    println!("Direct-Only Game UDP listening on {udp}");
                }
                println!("Press Ctrl-C to stop.");
                tokio::select! {
                    _ = wait_for_shutdown_signal() => {}
                    closed_reason = session.wait_closed() => {
                        match closed_reason {
                            Some(reason) => eprintln!(
                                "Direct-Only Game tunnel closed ({}).",
                                sanitize_cli_display(&reason)
                            ),
                            None => eprintln!(
                                "Direct-Only Game tunnel closed (remote host is no longer an active server or connection ended)."
                            ),
                        }
                    }
                }
                drop(session);
                return Ok(());
            };

            // Enforce legacy hostd exclusion BEFORE binding a standalone `sk_transport` endpoint.
            crate::service::ensure_no_live_legacy_hostd(&ctx.state_dir)?;

            let keychain = open_device_keychains(&ctx.state_dir)?;
            let master_seed = load_or_init_master_seed(&keychain)?;
            let sk_transport = derive_pen_transport_key(&master_seed, &rec.group_id);

            let mut ep_cfg = PenEndpointConfig::new(
                *rec.group_id.as_bytes(),
                *sk_transport.as_bytes(),
                rec.allowed_relay_urls.clone(),
            );
            // Outbound-only standalone client endpoint does not run an inbound accept loop.
            ep_cfg.alpns = Vec::new();
            ep_cfg.allow_insecure_http = ctx.allow_insecure_http;
            if ep_cfg.allowed_relay_urls.is_empty() {
                ep_cfg.allow_relay_disabled = true;
            }
            let endpoint = ManagedPenEndpoint::bind(ep_cfg).await?;

            let mut host_addr = PeerEndpointAddr::new(*peer_pk.as_bytes());
            for addr in direct_addrs {
                host_addr = host_addr.with_direct_addr(addr);
            }
            for relay in &rec.allowed_relay_urls {
                host_addr = host_addr.with_relay_url(relay.clone());
            }

            let monitor_state_dir = ctx.state_dir.clone();
            let monitor_pen = pen_target.pen_slug.clone();
            let monitor_peer_pk = peer_pk;
            let host_monitor = LiveHostActivityMonitor {
                check_host_active: Arc::new(move || {
                    let mut live_store = ClientStore::open(monitor_state_dir.clone())
                        .map_err(|err| err.to_string())?;
                    Ok(
                        verify_pen_game_host(&mut live_store, &monitor_pen, &monitor_peer_pk)
                            .is_ok(),
                    )
                }),
                check_interval: DEFAULT_HOST_ACTIVITY_CHECK_INTERVAL,
            };

            let tunnel = match GameClientTunnel::start_verified(
                endpoint.clone(),
                GameTunnelConfig {
                    share_fqdn: resolved_fqdn,
                    host_addr,
                    protocol: effective_proto,
                    local_tcp_port,
                    local_udp_port,
                    advisory_default_port,
                    auto_reconnect: true,
                    client_addr,
                    udp_client_idle_timeout: DEFAULT_UDP_CLIENT_IDLE_TIMEOUT,
                },
                &state,
                Some(host_monitor),
            )
            .await
            {
                Ok(tunnel) => tunnel,
                Err(err) => {
                    endpoint.shutdown().await;
                    drop(_standalone_lock);
                    return Err(err.into());
                }
            };

            if let Some(tcp) = tunnel.local_tcp_addr() {
                println!("Direct-Only Game TCP listening on {tcp}");
            }
            if let Some(udp) = tunnel.local_udp_addr() {
                println!("Direct-Only Game UDP listening on {udp}");
            }
            println!("Press Ctrl-C to stop.");
            tokio::select! {
                _ = wait_for_shutdown_signal() => {}
                _ = tunnel.closed() => {
                    eprintln!("Direct-Only Game tunnel closed (remote host is no longer an active server or connection ended).");
                }
            }
            tunnel.shutdown().await;
            endpoint.shutdown().await;
            // Release `daemon.lock` only after the standalone ManagedPenEndpoint has fully shut
            // down so `hogman daemon` cannot race with a still-closing `sk_transport` endpoint.
            drop(_standalone_lock);
            Ok(())
        }
    }
}

/// Maps active (`up && port >= 1024`) entries from a live [`NativeHostSnapshot`] onto
/// `ClientStore` pen [`GroupId`]s so callers reflect live running daemon proxies.
pub(crate) fn proxy_ports_from_native_snapshot(
    store: &ClientStore,
    snap: &NativeHostSnapshot,
) -> HashMap<GroupId, u16> {
    let mut ports = HashMap::new();
    for rec in store.list_pens() {
        if let Some(entry) = snap
            .pens
            .iter()
            .find(|e| e.up && e.port >= 1024 && e.pen == rec.pen_slug && e.apex == rec.pen_apex)
        {
            ports.insert(rec.group_id, entry.port);
        }
    }
    ports
}

/// Queries the running daemon over `source` with a bounded timeout, returning an explicit error
/// string when the IPC call times out or fails instead of silently discarding errors.
pub(crate) async fn fetch_live_daemon_proxy_ports(
    store: &ClientStore,
    source: &dyn DaemonSnapshotSource,
) -> Result<HashMap<GroupId, u16>, String> {
    match tokio::time::timeout(Duration::from_secs(5), source.fetch_snapshot()).await {
        Ok(Ok(snap)) => Ok(proxy_ports_from_native_snapshot(store, &snap)),
        Ok(Err(err)) => Err(format_native_host_ipc_error(err)),
        Err(_) => Err("timed out".to_owned()),
    }
}

fn format_native_host_ipc_error(err: NativeHostError) -> String {
    match err {
        NativeHostError::Io(io_err) => match io_err.kind() {
            std::io::ErrorKind::TimedOut => "timed out".to_owned(),
            std::io::ErrorKind::ConnectionRefused => "connection refused (stale socket)".to_owned(),
            std::io::ErrorKind::NotFound => "daemon socket not found".to_owned(),
            _ => io_err.to_string(),
        },
        NativeHostError::InvalidSnapshot(msg) | NativeHostError::InsecureDaemonSocket(msg) => msg,
        other => other.to_string(),
    }
}

/// Returns `true` when `socket_path` has a live accepting daemon listener (or fails closed when
/// the socket exists and its liveness cannot be proven dead). A nonexistent socket or a stale
/// Unix socket returning `ConnectionRefused` returns `false`.
fn is_daemon_socket_live(socket_path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        match std::fs::symlink_metadata(socket_path) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
            Err(_) => true,
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
                    return true;
                }
                let Ok(my_uid) = crate::peer_uid::current_uid() else {
                    return true;
                };
                if meta.uid() != my_uid {
                    return true;
                }
                match std::os::unix::net::UnixStream::connect(socket_path) {
                    Ok(_) => true,
                    Err(err) if err.kind() == std::io::ErrorKind::ConnectionRefused => false,
                    Err(_) => true,
                }
            }
        }
    }
    #[cfg(windows)]
    {
        let Some(pipe_name) = socket_path.to_str() else {
            return true;
        };
        match hogman_win_proc::probe_windows_pipe_security(pipe_name) {
            Ok(true) => true,
            Ok(false) => false,
            // Fail closed: an existing pipe that failed verification or stayed busy is still
            // treated as live/occupied so callers never assume the daemon is dead.
            Err(_) => true,
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        socket_path.exists()
    }
}

fn format_owned_pens_list(owned_pens: &[OwnedPenKeyInfo]) -> String {
    let mut out = String::new();
    for pen in owned_pens {
        match pen.pen_slug.as_deref() {
            Some(slug) => out.push_str(&format!(
                "  - {} (group_id={})\n",
                sanitize_cli_display(slug),
                pen.group_id_hex
            )),
            None => out.push_str(&format!(
                "  - group_id={} (pen slug unreadable from client_state.json)\n",
                pen.group_id_hex
            )),
        }
    }
    out
}

/// Interactive confirmed backup-and-reset workflow for `hogman doctor --reset-state`.
/// Refuses while `hogman daemon` is running, never deletes existing files, atomically moves
/// `state_dir` to a timestamped `0700` sibling backup directory, and initializes a clean `0700`
/// state directory only after exact `RESET` input.
pub(crate) fn run_doctor_reset_state_with_io<IO: ApprovePromptIo>(
    state_dir: &Path,
    socket_path: &Path,
    daemon_service_running: bool,
    interactive: bool,
    io: &mut IO,
) -> anyhow::Result<()> {
    if !interactive {
        bail!(
            "refusing `hogman doctor --reset-state` without an interactive terminal; run interactively to confirm typing RESET"
        );
    }
    if daemon_service_running
        || is_daemon_socket_live(socket_path)
        || is_daemon_lock_held(state_dir)
    {
        bail!(
            "refusing `hogman doctor --reset-state` while `hogman daemon` is running (active daemon lock or socket at '{}'); stop it first with `hogman service stop` (or stop the running daemon process) and retry",
            sanitize_cli_display(&socket_path.display().to_string())
        );
    }
    let plan = plan_state_dir_backup(state_dir)?;
    let owned_pens = discover_local_owned_pens(&plan.state_dir);
    let safe_state = sanitize_cli_display(&plan.state_dir.display().to_string());
    let safe_backup = sanitize_cli_display(&plan.backup_dir.display().to_string());
    let owned_list = format_owned_pens_list(&owned_pens);

    let mut summary = String::new();
    summary
        .push_str("\nBackup-and-reset plan (existing files are preserved; nothing is deleted):\n");
    summary.push_str(&format!("  Current state dir: {safe_state}\n"));
    summary.push_str(&format!("  Backup directory:  {safe_backup}\n"));
    summary.push_str(&format!("  Fresh state dir:   {safe_state} (0700)\n\n"));

    if owned_pens.is_empty() {
        summary.push_str("Owned pens on this machine: (none detected in keys/)\n\n");
    } else {
        summary.push_str("Owned pens on this machine (local owner keys in keys/):\n");
        summary.push_str(&owned_list);
        summary.push('\n');
    }

    let warning = super::style::wrap_indented(
        "The backup holds your owner keys (keys/); do NOT delete it. For a sole-device owner, deleting the backup permanently loses ownership of those pens.",
        super::style::WRAP_WIDTH,
        "IMPORTANT: ",
        "  ",
    );
    summary.push_str(&format!("{warning}\n\n"));

    summary.push_str("To restore from backup later:\n");
    summary.push_str(&format!(
        "  Stop hogman services, remove '{safe_state}', and run:\n  mv '{safe_backup}' '{safe_state}'\n\n"
    ));
    io.write_prompt(&summary)?;

    match prompt_exact_token(
        io,
        "Type RESET to back up and reset local state (anything else cancels): ",
        "RESET",
    )? {
        PromptOutcome::Matched(_) => {}
        PromptOutcome::Mismatch => bail!("confirmation mismatch; local state unchanged"),
        PromptOutcome::Eof => bail!("canceled (EOF); local state unchanged"),
    }

    backup_and_reset_state_dir(&plan)?;
    let mut done = format!(
        "\nBacked up previous state to: {safe_backup}\nInitialized clean state dir: {safe_state}\n"
    );
    if !owned_pens.is_empty() {
        done.push_str("\nOwned pens saved in backup (keys/):\n");
        done.push_str(&owned_list);
    }
    done.push_str(&format!(
        "\nKeep this backup: the backup holds your owner keys (keys/) — do NOT delete it.\nRestore: mv '{safe_backup}' '{safe_state}'\n\nNext: run `hogman init` to create a new pen, or `hogman knock` to join an existing pen.\n"
    ));
    io.write_output(&done)?;
    Ok(())
}

pub(super) async fn run_doctor_cmd(
    ctx: &CliContext,
    default_sock: PathBuf,
    relays: Vec<Url>,
    proxy: Option<Url>,
    socket: Option<PathBuf>,
    reset_state: bool,
) -> anyhow::Result<()> {
    if reset_state && ctx.json {
        bail!("`hogman doctor --reset-state` is interactive and cannot be combined with --json");
    }
    let sock_path = socket.unwrap_or(default_sock);
    let (service_env, browser_setup_env) = if ctx.using_default_state_dir {
        (
            Some(ServiceEnv::from_system(ctx.state_dir.clone())),
            Some(BrowserSetupEnv::from_system(ctx.state_dir.clone())),
        )
    } else {
        (None, None)
    };
    let report = run_doctor(&DoctorConfig {
        relay_urls: relays,
        proxy_url: proxy,
        daemon_socket_path: Some(sock_path.clone()),
        state_dir: Some(ctx.state_dir.clone()),
        service_env: service_env.clone(),
        browser_setup_env,
        allow_insecure_http: ctx.allow_insecure_http,
        ..DoctorConfig::default()
    })
    .await;

    if ctx.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        print!(
            "{}",
            report.render_with_color(super::style::stdout_color(ctx.json))
        );
    }

    if reset_state {
        let daemon_service_running = service_env.as_ref().is_some_and(|env| {
            service_status(env, &SystemCommandRunner::new(), ServiceKind::Daemon)
                .map(|st| st.running)
                .unwrap_or(false)
        });
        let interactive = std::io::stdin().is_terminal() && std::io::stdout().is_terminal();
        let mut io = StdApproveIo;
        run_doctor_reset_state_with_io(
            &ctx.state_dir,
            &sock_path,
            daemon_service_running,
            interactive,
            &mut io,
        )?;
        return Ok(());
    }

    if !report.is_healthy() {
        bail!("hogman doctor detected one or more failures");
    }
    Ok(())
}

/// Spawns a polling watcher that periodically fetches [`NativeHostSnapshot`] from `source`
/// and forwards changed snapshots over a [`watch::Receiver`] until `cancel` fires.
pub(crate) async fn spawn_native_snapshot_watcher(
    source: Arc<dyn DaemonSnapshotSource>,
    poll_interval: Duration,
    cancel: CancellationToken,
) -> (watch::Receiver<NativeHostSnapshot>, JoinHandle<()>) {
    let mut last_err_msg: Option<String> = None;
    let initial = match source.fetch_snapshot().await {
        Ok(snap) => snap,
        Err(err) => {
            let msg = err.to_string();
            tracing::warn!(
                error = %msg,
                "initial native-host daemon snapshot fetch failed; starting with empty snapshot"
            );
            last_err_msg = Some(msg);
            NativeHostSnapshot::v2(Vec::new())
        }
    };
    let (tx, rx) = watch::channel(initial);
    let interval_dur = poll_interval.max(Duration::from_millis(50));

    let handle = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(interval_dur);
        ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
        ticker.tick().await;

        loop {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                _ = ticker.tick() => {
                    match source.fetch_snapshot().await {
                        Ok(next_snap) => {
                            last_err_msg = None;
                            if next_snap != *tx.borrow() {
                                let _ = tx.send(next_snap);
                            }
                        }
                        Err(err) => {
                            let msg = err.to_string();
                            if last_err_msg.as_deref() != Some(msg.as_str()) {
                                tracing::warn!(
                                    error = %msg,
                                    "native-host daemon snapshot poll failed"
                                );
                                last_err_msg = Some(msg);
                            }
                        }
                    }
                }
            }
        }
    });

    (rx, handle)
}

pub(super) struct NativeHostCommandArgs {
    pub default_sock: PathBuf,
    pub socket: Option<PathBuf>,
    pub print_manifest: Option<BrowserTarget>,
    pub parent_window: Option<String>,
    #[cfg(any(test, debug_assertions))]
    pub extension_ids: Vec<String>,
    #[cfg(any(test, debug_assertions))]
    pub insecure_allow_no_origin: bool,
    pub origin_args: Vec<String>,
}

async fn run_native_host_stdio_loop(sock_path: PathBuf) -> anyhow::Result<()> {
    let cancel = CancellationToken::new();
    let source = crate::native_host::daemon_snapshot_source(sock_path);

    let (watch_rx, watcher_task) = spawn_native_snapshot_watcher(
        Arc::clone(&source),
        NATIVE_HOST_WATCH_POLL_INTERVAL,
        cancel.clone(),
    )
    .await;

    let res = run_native_host_loop(
        tokio::io::stdin(),
        tokio::io::stdout(),
        source,
        Some(watch_rx),
        cancel.clone(),
    )
    .await;

    cancel.cancel();
    let _ = watcher_task.await;
    res?;
    Ok(())
}

/// Resolves the daemon socket path for the multi-call Native Messaging entrypoint by loading
/// `<state_dir>/config.json` read-only (defaulting cleanly when absent) and honoring
/// `config.socket`.
pub(crate) fn resolve_native_host_multicall_socket_path(
    state_dir: &std::path::Path,
) -> anyhow::Result<PathBuf> {
    let config = crate::config::load_config(state_dir, false)?;
    Ok(config.resolved_daemon_socket_path(state_dir))
}

/// Multi-call entry point invoked when `argv[0]` names `hogman-native-host` (or `.exe`).
///
/// Enforces compiled-in official browser caller origin verification BEFORE touching the
/// state directory, daemon socket, stdin, or stdout (`#4401`).
pub async fn run_native_host_multicall(raw_args: &[OsString]) -> anyhow::Result<()> {
    let mut parsed_args = Vec::with_capacity(raw_args.len());
    for arg in raw_args {
        let s = arg.to_str().ok_or_else(|| {
            anyhow::anyhow!("unauthorized native messaging caller origin: non-UTF-8 argument")
        })?;
        parsed_args.push(s.to_owned());
    }

    let allowed = AllowedOrigins::for_runtime()?;
    let _verified_origin = verify_browser_caller_origin(&parsed_args, &allowed)?;

    let state_dir = match std::env::var_os("HOGMAN_STATE_DIR").filter(|v| !v.is_empty()) {
        Some(dir) => PathBuf::from(dir),
        None => super::default_state_dir()?,
    };
    crate::dev_guard::ensure_not_prod_state_dir(&state_dir)?;
    let sock_path = resolve_native_host_multicall_socket_path(&state_dir)?;
    run_native_host_stdio_loop(sock_path).await
}

pub(super) async fn run_native_host(
    ctx: &CliContext,
    args: NativeHostCommandArgs,
) -> anyhow::Result<()> {
    if let Some(browser) = args.print_manifest {
        let launcher_path = BrowserSetupEnv::from_system(ctx.state_dir.clone()).launcher_path()?;
        let allowed = AllowedOrigins::official();
        let manifest = match browser {
            BrowserTarget::Chrome => {
                #[cfg(any(test, debug_assertions))]
                let ids_owned: Vec<String> = if args.extension_ids.is_empty() {
                    allowed.chrome_ids().to_vec()
                } else {
                    args.extension_ids
                };
                #[cfg(not(any(test, debug_assertions)))]
                let ids_owned: Vec<String> = allowed.chrome_ids().to_vec();
                let ids: Vec<&str> = ids_owned.iter().map(String::as_str).collect();
                chrome_native_manifest_json(&launcher_path, &ids)?
            }
            BrowserTarget::Firefox => {
                #[cfg(any(test, debug_assertions))]
                let ids_owned: Vec<String> = if args.extension_ids.is_empty() {
                    allowed.firefox_ids().to_vec()
                } else {
                    args.extension_ids
                };
                #[cfg(not(any(test, debug_assertions)))]
                let ids_owned: Vec<String> = allowed.firefox_ids().to_vec();
                let ids: Vec<&str> = ids_owned.iter().map(String::as_str).collect();
                firefox_native_manifest_json(&launcher_path, &ids)?
            }
        };
        print!("{manifest}");
        return Ok(());
    }

    let mut raw_origin_args = args.origin_args;
    if let Some(pw) = args.parent_window {
        raw_origin_args.push(format!("--parent-window={pw}"));
    }

    #[cfg(any(test, debug_assertions))]
    let skip_origin_check = args.insecure_allow_no_origin;
    #[cfg(not(any(test, debug_assertions)))]
    let skip_origin_check = false;

    if !skip_origin_check {
        let allowed = AllowedOrigins::for_runtime()?;
        let _verified_origin = verify_browser_caller_origin(&raw_origin_args, &allowed)?;
    }

    let sock_path = args.socket.unwrap_or(args.default_sock);
    run_native_host_stdio_loop(sock_path).await
}

struct DaemonLogSinkGuard;

impl Drop for DaemonLogSinkGuard {
    fn drop(&mut self) {
        crate::tui::tracing_sink::deactivate_daemon_log_sink();
    }
}

fn format_daemon_running_message(state_dir: &Path, sock_path: &Path) -> String {
    #[cfg(unix)]
    {
        let _ = state_dir;
        format!(
            "Hogman daemon running (socket: {}). Press Ctrl-C to stop.",
            sock_path.display()
        )
    }
    #[cfg(windows)]
    {
        let _ = state_dir;
        format!(
            "Hogman daemon running (pipe: {}). Press Ctrl-C to stop.",
            sock_path.display()
        )
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = sock_path;
        format!(
            "Hogman daemon running (state: {}). Press Ctrl-C to stop.",
            state_dir.display()
        )
    }
}

pub(super) async fn run_daemon(
    ctx: &CliContext,
    default_sock: PathBuf,
    socket: Option<PathBuf>,
) -> anyhow::Result<()> {
    // Acquire the exclusive daemon lock BEFORE opening or activating `RotatingDaemonLog`
    // so a contending second daemon can never write to or rotate `daemon.log` under a live daemon.
    let state_dir_for_lock = ctx.state_dir.clone();
    let daemon_lock = tokio::task::spawn_blocking(move || DaemonLockGuard::acquire(&state_dir_for_lock))
        .await
        .map_err(|err| anyhow::anyhow!("daemon lock acquisition task panicked: {err}"))??;
    let daemon_log = Arc::new(RotatingDaemonLog::open(&ctx.state_dir)?);
    crate::tui::tracing_sink::activate_daemon_log_sink(daemon_log);
    let _log_guard = DaemonLogSinkGuard;

    let sock_path = socket.unwrap_or(default_sock);
    let running_msg = format_daemon_running_message(&ctx.state_dir, &sock_path);
    let mut cfg = DaemonConfig::new(ctx.state_dir.clone());
    cfg.socket_path = Some(sock_path);
    cfg.ipc_socket_path = Some(default_ipc_socket_path(&ctx.state_dir));
    cfg.allow_insecure_http = ctx.allow_insecure_http;

    let daemon = Arc::new(DaemonRuntime::start_with_lock(cfg, daemon_lock).await?);

    let initial_snap = daemon.current_admin_snapshot().await;
    for pen in &initial_snap.pens {
        match pen.proxy_port {
            Some(port) => println!(
                "Pen '{}' ({}.{}) proxy listening on 127.0.0.1:{port}",
                pen.pen_slug, pen.pen_slug, pen.pen_apex
            ),
            None => println!(
                "Pen '{}' ({}.{}) status: {} (proxy not running)",
                pen.pen_slug, pen.pen_slug, pen.pen_apex, pen.status
            ),
        }
    }

    println!("{running_msg}");
    wait_for_shutdown_signal().await;

    daemon.shutdown_shared().await;
    Ok(())
}

pub(super) async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sigterm) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = sigterm.recv() => {}
                }
            }
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

#[cfg(test)]
mod daemon_startup_msg_tests {
    use super::*;

    #[test]
    fn fric033_daemon_running_message_matches_platform() {
        let state_dir = Path::new("hogman-state");
        #[cfg(unix)]
        let sock_path = state_dir.join("daemon.sock");
        #[cfg(windows)]
        let sock_path = crate::config::default_daemon_socket_path(state_dir);
        #[cfg(not(any(unix, windows)))]
        let sock_path = state_dir.join("daemon.sock");
        let msg = format_daemon_running_message(state_dir, &sock_path);
        #[cfg(unix)]
        {
            assert!(
                msg.contains("(socket: ") && msg.contains("daemon.sock"),
                "Unix daemon startup message must report socket path: {msg}"
            );
        }
        #[cfg(windows)]
        {
            assert!(
                msg.contains("(pipe: ") && msg.contains(r"\\.\pipe\hogman-daemon-"),
                "Windows daemon startup message must report named-pipe path: {msg}"
            );
        }
        #[cfg(not(any(unix, windows)))]
        {
            assert!(
                msg.contains("(state: ") && !msg.contains("daemon.sock"),
                "non-Unix/Windows daemon startup message must report state_dir: {msg}"
            );
        }
    }
}
