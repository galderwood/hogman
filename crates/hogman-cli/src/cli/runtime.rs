//! Long-running client runtime and diagnostics command handlers:
//! `daemon`, `admin`, `native-host`, `game`, and `doctor`.

use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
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

use crate::admin_ui::{
    ActionFuture, AddShareActionRequest, AdminActionExecutor, AdminActionPromptInput,
    AdminDashboardSnapshot, AdminUiConfig, AdminUiServer, ApproveInviteActionRequest,
    CreateInviteActionRequest, CreateInviteActionResponse, CreateSubpenActionRequest,
    DEFAULT_AUTO_LAUNCH_TTL, DEFAULT_PAIRING_TTL, IssueCertGrantActionRequest,
    OwnerMutationRequest, PreparedAdminPrompt, RemoveShareActionRequest, SyncPenActionRequest,
    TerminalOwnerConfirmGate,
};
use crate::browser_setup::BrowserSetupEnv;
use crate::config::resolve_effective_pen_arg;
use crate::daemon::{
    DaemonConfig, DaemonRuntime, LiveAdminActionExecutor, build_admin_dashboard_snapshot,
};
use crate::doctor::{DoctorConfig, run_doctor};
use crate::game_client::{
    DEFAULT_HOST_ACTIVITY_CHECK_INTERVAL, DEFAULT_UDP_CLIENT_IDLE_TIMEOUT, GameClientTunnel,
    GameProtocol, GameTunnelConfig, LiveHostActivityMonitor, verify_game_host_active,
};
use crate::native_host::{
    AllowedOrigins, DaemonSnapshotSource, NativeHostSnapshot, chrome_native_manifest_json,
    firefox_native_manifest_json, run_native_host_loop, verify_browser_caller_origin,
};
use crate::ops::{parse_pen_target, resolve_game_share, resolve_pen, unix_now_secs};
use crate::service::ServiceEnv;
use crate::state::{
    ClientStore, LocalFileKeychain, PenClientRecord, bump_admin_logout_epoch,
    validate_control_plane_url,
};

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
        bail!("pen '{pen}' is Quarantined; run `hogman recover` before connecting");
    }
    let state = store
        .load_pen_authority_log(&rec.group_id)?
        .ok_or_else(|| {
            anyhow::anyhow!(
                "no verified local Layer-0 authority log found for pen '{pen}'; run `hogman sync --pen {pen}` first"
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
            let resolved_pen =
                resolve_effective_pen_arg(&store, &ctx.config, pen.as_deref(), true)?;
            let pen_target = parse_pen_target(&resolved_pen.pen)?;

            let (resolved_fqdn, peer_pk, effective_proto, advisory_default_port) = if let Some(
                ref name,
            ) = share_name
            {
                let rec = resolve_pen(&store, &pen_target.pen_slug)?.clone();
                if rec.is_quarantined() {
                    bail!(
                        "pen '{}' is Quarantined; run `hogman recover` before connecting",
                        rec.pen_slug
                    );
                }
                let state = store.load_pen_authority_log(&rec.group_id)?.ok_or_else(|| {
                        anyhow::anyhow!(
                            "no verified local Layer-0 authority log found for pen '{}'; run `hogman sync --pen {}` first",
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
            for relay in &rec.allowed_relay_urls {
                validate_control_plane_url("relay", relay, ctx.allow_insecure_http)?;
            }
            let keychain = LocalFileKeychain::open(ctx.state_dir.join("keys"))?;
            let master_seed = load_or_init_master_seed(&keychain)?;
            let sk_transport = derive_pen_transport_key(&master_seed, &rec.group_id);

            let mut ep_cfg = PenEndpointConfig::new(
                *rec.group_id.as_bytes(),
                *sk_transport.as_bytes(),
                rec.allowed_relay_urls.clone(),
            );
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

            let tunnel = GameClientTunnel::start_verified(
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
            .await?;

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
            Ok(())
        }
    }
}

/// Formats the Admin UI pairing code notice, suppressing the pairing code whenever stdout is
/// not an interactive terminal so pairing secrets never land in launchd/systemd service logs.
pub(crate) fn render_pairing_code_notice(
    code: &str,
    ttl_secs: Option<u64>,
    stdout_is_tty: bool,
) -> String {
    if !stdout_is_tty {
        return "Pairing code suppressed on non-TTY stdout".to_owned();
    }
    match ttl_secs {
        Some(ttl) => format!("Single-use pairing code (TTL {ttl}s): {code}"),
        None => format!("Pairing code:   {code}"),
    }
}

/// Polling interval used by standalone `hogman admin` to refresh live daemon proxy ports.
const ADMIN_DAEMON_POLL_INTERVAL: Duration = Duration::from_secs(2);

/// Constructs the platform-appropriate read-only daemon IPC snapshot client for `sock_path`.
fn daemon_snapshot_source(sock_path: PathBuf) -> Arc<dyn DaemonSnapshotSource> {
    #[cfg(unix)]
    {
        Arc::new(crate::native_host::UnixSocketSnapshotSource::new(sock_path))
    }
    #[cfg(windows)]
    {
        Arc::new(crate::native_host::NamedPipeSnapshotSource::new(
            sock_path.to_string_lossy().into_owned(),
        ))
    }
}

/// Maps active (`up && port >= 1024`) entries from a live [`NativeHostSnapshot`] onto
/// `ClientStore` pen [`GroupId`]s so standalone `hogman admin` reflects live running daemon proxies.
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

/// Queries the running daemon over `source` with a bounded timeout, falling back gracefully
/// to an empty map if the daemon is not running or unreachable.
pub(crate) async fn fetch_live_daemon_proxy_ports(
    store: &ClientStore,
    source: &dyn DaemonSnapshotSource,
) -> HashMap<GroupId, u16> {
    match tokio::time::timeout(Duration::from_secs(2), source.fetch_snapshot()).await {
        Ok(Ok(snap)) => proxy_ports_from_native_snapshot(store, &snap),
        _ => HashMap::new(),
    }
}

/// Builds a standalone [`AdminDashboardSnapshot`] combining `ClientStore` state with live
/// daemon proxy ports queried over `source` (falling back to empty ports if daemon is stopped).
pub(crate) async fn build_standalone_admin_snapshot(
    state_dir: &Path,
    source: &dyn DaemonSnapshotSource,
) -> anyhow::Result<AdminDashboardSnapshot> {
    let mut store = ClientStore::open(state_dir.to_path_buf())?;
    let proxy_ports = fetch_live_daemon_proxy_ports(&store, source).await;
    Ok(build_admin_dashboard_snapshot(&mut store, &proxy_ports))
}

/// Returns `true` when `hogman admin` should write the one-shot `0600` launcher HTML and
/// open the desktop browser automatically.
pub(crate) fn should_auto_open_admin_browser(
    no_open: bool,
    stdout_is_tty: bool,
    ssh_connection: Option<&OsStr>,
    ssh_tty: Option<&OsStr>,
) -> bool {
    if no_open || !stdout_is_tty {
        return false;
    }
    let in_ssh =
        ssh_connection.is_some_and(|v| !v.is_empty()) || ssh_tty.is_some_and(|v| !v.is_empty());
    !in_ssh
}

fn open_launch_file_in_browser(path: &Path) -> std::io::Result<()> {
    #[cfg(target_os = "macos")]
    let status = std::process::Command::new("open")
        .arg(path)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()?;

    #[cfg(all(unix, not(target_os = "macos")))]
    let status = std::process::Command::new("xdg-open")
        .arg(path)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()?;

    #[cfg(windows)]
    let status = std::process::Command::new("cmd")
        .args(["/C", "start", ""])
        .arg(path)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()?;

    if status.success() {
        Ok(())
    } else {
        Err(std::io::Error::other(format!(
            "OS browser launcher exited with status {status}"
        )))
    }
}

/// Wraps [`LiveAdminActionExecutor`] in standalone `hogman admin` mode so every completed
/// action refreshes `AdminUiServer` with live proxy ports queried from `daemon.sock`.
struct StandaloneProxyAwareExecutor {
    inner: LiveAdminActionExecutor,
    state_dir: PathBuf,
    source: Arc<dyn DaemonSnapshotSource>,
    admin_ui: RwLock<Option<Arc<AdminUiServer>>>,
}

impl std::fmt::Debug for StandaloneProxyAwareExecutor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StandaloneProxyAwareExecutor")
            .field("state_dir", &self.state_dir)
            .finish()
    }
}

impl StandaloneProxyAwareExecutor {
    fn new(
        state_dir: PathBuf,
        allow_insecure_http: bool,
        source: Arc<dyn DaemonSnapshotSource>,
    ) -> Self {
        Self {
            inner: LiveAdminActionExecutor::standalone(state_dir.clone(), allow_insecure_http),
            state_dir,
            source,
            admin_ui: RwLock::new(None),
        }
    }

    fn attach_admin_ui(&self, server: Arc<AdminUiServer>) {
        *self.admin_ui.write().expect("admin_ui lock poisoned") = Some(server);
    }

    async fn refresh_live(&self) {
        let srv_opt = self
            .admin_ui
            .read()
            .expect("admin_ui lock poisoned")
            .clone();
        if let Some(srv) = srv_opt
            && let Ok(snap) =
                build_standalone_admin_snapshot(&self.state_dir, self.source.as_ref()).await
        {
            srv.update_snapshot(snap).await;
        }
    }
}

impl AdminActionExecutor for StandaloneProxyAwareExecutor {
    fn prepare_action_prompt<'a>(
        &'a self,
        input: AdminActionPromptInput<'a>,
    ) -> ActionFuture<'a, PreparedAdminPrompt> {
        self.inner.prepare_action_prompt(input)
    }

    fn create_invite(
        &self,
        req: CreateInviteActionRequest,
    ) -> ActionFuture<'_, CreateInviteActionResponse> {
        Box::pin(async move {
            let res = self.inner.create_invite(req).await?;
            self.refresh_live().await;
            Ok(res)
        })
    }

    fn approve_invite(
        &self,
        req: ApproveInviteActionRequest,
    ) -> ActionFuture<'_, serde_json::Value> {
        Box::pin(async move {
            let res = self.inner.approve_invite(req).await?;
            self.refresh_live().await;
            Ok(res)
        })
    }

    fn create_subpen(&self, req: CreateSubpenActionRequest) -> ActionFuture<'_, serde_json::Value> {
        Box::pin(async move {
            let res = self.inner.create_subpen(req).await?;
            self.refresh_live().await;
            Ok(res)
        })
    }

    fn add_share(&self, req: AddShareActionRequest) -> ActionFuture<'_, serde_json::Value> {
        Box::pin(async move {
            let res = self.inner.add_share(req).await?;
            self.refresh_live().await;
            Ok(res)
        })
    }

    fn remove_share(&self, req: RemoveShareActionRequest) -> ActionFuture<'_, serde_json::Value> {
        Box::pin(async move {
            let res = self.inner.remove_share(req).await?;
            self.refresh_live().await;
            Ok(res)
        })
    }

    fn issue_cert_grant(
        &self,
        req: IssueCertGrantActionRequest,
    ) -> ActionFuture<'_, serde_json::Value> {
        Box::pin(async move {
            let res = self.inner.issue_cert_grant(req).await?;
            self.refresh_live().await;
            Ok(res)
        })
    }

    fn sync_pen(&self, req: SyncPenActionRequest) -> ActionFuture<'_, serde_json::Value> {
        Box::pin(async move {
            let res = self.inner.sync_pen(req).await?;
            self.refresh_live().await;
            Ok(res)
        })
    }

    fn execute_owner_mutation<'a>(
        &'a self,
        mutation: &'a OwnerMutationRequest,
    ) -> ActionFuture<'a, serde_json::Value> {
        Box::pin(async move {
            let res = self.inner.execute_owner_mutation(mutation).await?;
            self.refresh_live().await;
            Ok(res)
        })
    }
}

pub(super) async fn run_admin(
    ctx: &CliContext,
    default_sock: PathBuf,
    pairing_ttl_secs: u64,
    logout_all: bool,
    no_open: bool,
) -> anyhow::Result<()> {
    if logout_all {
        let logout_epoch = bump_admin_logout_epoch(&ctx.state_dir)?;
        if ctx.json {
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "ok": true,
                    "logout_epoch": logout_epoch,
                }))?
            );
        } else {
            println!(
                "Invalidated all active Local Admin UI sessions (logout_epoch={logout_epoch})."
            );
        }
        return Ok(());
    }

    let source = daemon_snapshot_source(default_sock);
    let snapshot = build_standalone_admin_snapshot(&ctx.state_dir, source.as_ref()).await?;
    let executor = Arc::new(StandaloneProxyAwareExecutor::new(
        ctx.state_dir.clone(),
        ctx.allow_insecure_http,
        Arc::clone(&source),
    ));
    let server = Arc::new(
        AdminUiServer::start(AdminUiConfig {
            pairing_ttl: Duration::from_secs(pairing_ttl_secs.max(10)),
            state_dir: Some(ctx.state_dir.clone()),
            owner_confirm_gate: Arc::new(TerminalOwnerConfirmGate::new()),
            initial_snapshot: snapshot,
            action_executor: Some(Arc::clone(&executor) as _),
            ..AdminUiConfig::default()
        })
        .await?,
    );
    executor.attach_admin_ui(Arc::clone(&server));

    // Periodically refresh live daemon proxy ports so the dashboard badge stays accurate.
    let watcher_cancel = CancellationToken::new();
    let watcher_task = {
        let watch_state_dir = ctx.state_dir.clone();
        let watch_source = Arc::clone(&source);
        let watch_server = Arc::clone(&server);
        let cancel = watcher_cancel.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(ADMIN_DAEMON_POLL_INTERVAL);
            ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
            ticker.tick().await;
            loop {
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => break,
                    _ = ticker.tick() => {
                        if let Ok(next_snap) =
                            build_standalone_admin_snapshot(&watch_state_dir, watch_source.as_ref())
                                .await
                            && next_snap.pens != watch_server.current_snapshot().pens
                        {
                            watch_server.update_snapshot(next_snap).await;
                        }
                    }
                }
            }
        })
    };

    let stdout_is_tty = std::io::stdout().is_terminal();
    let try_open = should_auto_open_admin_browser(
        no_open,
        stdout_is_tty,
        std::env::var_os("SSH_CONNECTION").as_deref(),
        std::env::var_os("SSH_TTY").as_deref(),
    );
    let mut opened_in_browser = false;
    if try_open {
        match server.create_auto_launch_file(&ctx.state_dir, DEFAULT_AUTO_LAUNCH_TTL) {
            Ok(launch_path) => match open_launch_file_in_browser(&launch_path) {
                Ok(()) => {
                    opened_in_browser = true;
                }
                Err(err) => {
                    server.cleanup_launch_file();
                    tracing::debug!(%err, "failed to launch desktop browser for Local Admin UI");
                }
            },
            Err(err) => {
                tracing::debug!(%err, "failed creating auto-launch HTML for Local Admin UI");
            }
        }
    }

    if opened_in_browser {
        println!(
            "Hogman V2 Local Admin UI: {} (opened in browser)",
            server.url()
        );
    } else {
        println!("Hogman V2 Local Admin UI: {}", server.url());
        println!(
            "{}",
            render_pairing_code_notice(
                server.initial_pairing_code(),
                Some(pairing_ttl_secs),
                stdout_is_tty,
            )
        );
    }
    println!("Press Ctrl-C to stop.");
    wait_for_shutdown_signal().await;
    watcher_cancel.cancel();
    let _ = watcher_task.await;
    server.shutdown_ref().await;
    Ok(())
}

pub(super) async fn run_doctor_cmd(
    ctx: &CliContext,
    default_sock: PathBuf,
    relays: Vec<Url>,
    proxy: Option<Url>,
    socket: Option<PathBuf>,
) -> anyhow::Result<()> {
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
        daemon_socket_path: Some(socket.unwrap_or(default_sock)),
        state_dir: Some(ctx.state_dir.clone()),
        service_env,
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
    let initial = source
        .fetch_snapshot()
        .await
        .unwrap_or_else(|_| NativeHostSnapshot::v2(Vec::new()));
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
                    if let Ok(next_snap) = source.fetch_snapshot().await
                        && next_snap != *tx.borrow()
                    {
                        let _ = tx.send(next_snap);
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
    let source = daemon_snapshot_source(sock_path);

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
    let sock_path = state_dir.join("daemon.sock");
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

pub(super) async fn run_daemon(
    ctx: &CliContext,
    default_sock: PathBuf,
    socket: Option<PathBuf>,
    admin: bool,
) -> anyhow::Result<()> {
    let sock_path = socket.unwrap_or(default_sock);
    let mut cfg = DaemonConfig::new(ctx.state_dir.clone());
    cfg.socket_path = Some(sock_path.clone());
    cfg.allow_insecure_http = ctx.allow_insecure_http;

    let daemon = Arc::new(DaemonRuntime::start(cfg).await?);

    let initial_admin_snap = daemon.current_admin_snapshot().await;
    for pen in &initial_admin_snap.pens {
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

    if admin {
        let executor = Arc::new(LiveAdminActionExecutor::for_daemon(
            ctx.state_dir.clone(),
            ctx.allow_insecure_http,
            Arc::clone(&daemon),
        ));
        let admin_srv = Arc::new(
            AdminUiServer::start(AdminUiConfig {
                pairing_ttl: DEFAULT_PAIRING_TTL,
                state_dir: Some(ctx.state_dir.clone()),
                owner_confirm_gate: Arc::new(TerminalOwnerConfirmGate::new()),
                initial_snapshot: initial_admin_snap,
                action_executor: Some(executor),
                ..AdminUiConfig::default()
            })
            .await?,
        );
        println!("Local Admin UI: {}", admin_srv.url());
        println!(
            "{}",
            render_pairing_code_notice(
                admin_srv.initial_pairing_code(),
                None,
                std::io::stdout().is_terminal(),
            )
        );
        daemon.attach_admin_ui(admin_srv).await;
    }

    println!(
        "Hogman V2 daemon running (socket: {}). Press Ctrl-C to stop.",
        sock_path.display()
    );
    wait_for_shutdown_signal().await;

    daemon.shutdown_shared().await;
    Ok(())
}

async fn wait_for_shutdown_signal() {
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
