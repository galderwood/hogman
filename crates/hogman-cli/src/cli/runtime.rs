//! Long-running client runtime and diagnostics command handlers:
//! `daemon`, `admin`, `native-host`, `game`, and `doctor`.

use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::bail;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use url::Url;

use hogman_dag::{Ed25519PublicKey, derive_pen_transport_key};
use hogman_net::endpoint::{ManagedPenEndpoint, PenEndpointConfig};
use hogman_net::transport::PeerEndpointAddr;

use crate::admin_ui::{
    AdminDashboardSnapshot, AdminPenView, AdminUiConfig, AdminUiServer, DEFAULT_PAIRING_TTL,
    DenyAllOwnerConfirmGate,
};
use crate::doctor::{DoctorConfig, run_doctor};
use crate::game_client::{DEFAULT_UDP_CLIENT_IDLE_TIMEOUT, GameClientTunnel, GameTunnelConfig};
use crate::native_host::{
    NativeHostSnapshot, NativePenEntry, chrome_native_manifest_json, firefox_native_manifest_json,
    run_native_host_loop,
};
use crate::state::{
    ClientStore, LocalFileKeychain, PenLifecycleStatus, validate_control_plane_url,
};

use super::{BrowserTarget, CliContext, GameCommand, load_or_init_master_seed};

pub(super) async fn run_game(ctx: &CliContext, action: GameCommand) -> anyhow::Result<()> {
    match action {
        GameCommand::Connect {
            pen,
            share_fqdn,
            peer,
            direct_addrs,
            local_tcp_port,
            local_udp_port,
            client_addr,
            proto,
        } => {
            let store = ClientStore::open(ctx.state_dir.clone())?;
            let Some(rec) = store.find_by_slug(&pen) else {
                bail!("pen '{pen}' not found");
            };
            if rec.is_quarantined() {
                bail!("pen '{pen}' is Quarantined; run `hogman recover` before connecting");
            }
            for relay in &rec.allowed_relay_urls {
                validate_control_plane_url("relay", relay, ctx.allow_insecure_http)?;
            }
            let peer_pk = Ed25519PublicKey::from_hex(&peer)?;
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

            let tunnel = GameClientTunnel::start(
                endpoint.clone(),
                GameTunnelConfig {
                    share_fqdn,
                    host_addr,
                    protocol: proto.into(),
                    local_tcp_port,
                    local_udp_port,
                    auto_reconnect: true,
                    client_addr,
                    udp_client_idle_timeout: DEFAULT_UDP_CLIENT_IDLE_TIMEOUT,
                },
            )
            .await?;

            if let Some(tcp) = tunnel.local_tcp_addr() {
                println!("Direct-Only Game TCP listening on {tcp}");
            }
            if let Some(udp) = tunnel.local_udp_addr() {
                println!("Direct-Only Game UDP listening on {udp}");
            }
            println!("Press Ctrl-C to stop.");
            let _ = tokio::signal::ctrl_c().await;
            tunnel.shutdown().await;
            endpoint.shutdown().await;
            Ok(())
        }
    }
}

pub(super) async fn run_admin(ctx: &CliContext, pairing_ttl_secs: u64) -> anyhow::Result<()> {
    let store = ClientStore::open(ctx.state_dir.clone())?;
    let snapshot = build_dashboard_snapshot(&store);
    let server = AdminUiServer::start(AdminUiConfig {
        pairing_ttl: Duration::from_secs(pairing_ttl_secs.max(10)),
        owner_confirm_gate: Arc::new(DenyAllOwnerConfirmGate),
        initial_snapshot: snapshot,
        ..AdminUiConfig::default()
    })
    .await?;

    println!("Hogman V2 Local Admin UI: {}", server.url());
    println!(
        "Single-use pairing code (TTL {}s): {}",
        pairing_ttl_secs,
        server.initial_pairing_code()
    );
    println!("Press Ctrl-C to stop.");
    let _ = tokio::signal::ctrl_c().await;
    server.shutdown().await;
    Ok(())
}

pub(super) async fn run_doctor_cmd(
    ctx: &CliContext,
    default_sock: PathBuf,
    relays: Vec<Url>,
    proxy: Option<Url>,
    socket: Option<PathBuf>,
) -> anyhow::Result<()> {
    let report = run_doctor(&DoctorConfig {
        relay_urls: relays,
        proxy_url: proxy,
        daemon_socket_path: Some(socket.unwrap_or(default_sock)),
        state_dir: Some(ctx.state_dir.clone()),
        allow_insecure_http: ctx.allow_insecure_http,
        ..DoctorConfig::default()
    })
    .await;

    if ctx.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        print!("{}", report.render_plain());
    }
    if !report.is_healthy() {
        bail!("hogman doctor detected one or more failures");
    }
    Ok(())
}

pub(super) async fn run_native_host(
    _ctx: &CliContext,
    default_sock: PathBuf,
    socket: Option<PathBuf>,
    print_manifest: Option<BrowserTarget>,
    extension_ids: Vec<String>,
) -> anyhow::Result<()> {
    if let Some(browser) = print_manifest {
        let exe = std::env::current_exe()?;
        let ids: Vec<&str> = extension_ids.iter().map(String::as_str).collect();
        let manifest = match browser {
            BrowserTarget::Chrome => chrome_native_manifest_json(&exe, &ids),
            BrowserTarget::Firefox => firefox_native_manifest_json(&exe, &ids),
        };
        println!("{manifest}");
        return Ok(());
    }

    let sock_path = socket.unwrap_or(default_sock);
    let cancel = CancellationToken::new();

    #[cfg(unix)]
    let source: Arc<dyn crate::native_host::DaemonSnapshotSource> = Arc::new(
        crate::native_host::UnixSocketSnapshotSource::new(sock_path),
    );
    #[cfg(windows)]
    let source: Arc<dyn crate::native_host::DaemonSnapshotSource> = Arc::new(
        crate::native_host::NamedPipeSnapshotSource::new(
            sock_path.to_string_lossy().into_owned(),
        ),
    );

    run_native_host_loop(
        tokio::io::stdin(),
        tokio::io::stdout(),
        source,
        None,
        cancel,
    )
    .await?;
    Ok(())
}

pub(super) async fn run_daemon(
    ctx: &CliContext,
    default_sock: PathBuf,
    socket: Option<PathBuf>,
    admin: bool,
) -> anyhow::Result<()> {
    let store = ClientStore::open(ctx.state_dir.clone())?;
    let sock_path = socket.unwrap_or(default_sock);
    let entries: Vec<NativePenEntry> = store
        .list_pens()
        .into_iter()
        .filter_map(|p| NativePenEntry::new(p.pen_slug.clone(), p.pen_apex.clone(), 0, false).ok())
        .collect();
    let initial_snap = NativeHostSnapshot::v2(entries);

    #[cfg(unix)]
    let daemon_ipc =
        crate::native_host::UnixDaemonSnapshotServer::bind(sock_path.clone(), initial_snap)?;
    #[cfg(not(unix))]
    let _ = (&sock_path, &initial_snap);

    let admin_server = if admin {
        let srv = AdminUiServer::start(AdminUiConfig {
            pairing_ttl: DEFAULT_PAIRING_TTL,
            owner_confirm_gate: Arc::new(DenyAllOwnerConfirmGate),
            initial_snapshot: build_dashboard_snapshot(&store),
            ..AdminUiConfig::default()
        })
        .await?;
        println!("Local Admin UI: {}", srv.url());
        println!("Pairing code:   {}", srv.initial_pairing_code());
        Some(srv)
    } else {
        None
    };

    println!(
        "Hogman V2 daemon running (socket: {}). Press Ctrl-C to stop.",
        sock_path.display()
    );
    let _ = tokio::signal::ctrl_c().await;

    if let Some(srv) = admin_server {
        srv.shutdown().await;
    }
    #[cfg(unix)]
    daemon_ipc.shutdown().await;

    let _ = (IpAddr::V4(Ipv4Addr::LOCALHOST), watch::channel::<()>(()));
    Ok(())
}

fn build_dashboard_snapshot(store: &ClientStore) -> AdminDashboardSnapshot {
    let pens = store
        .list_pens()
        .into_iter()
        .map(|p| AdminPenView {
            pen_slug: p.pen_slug.clone(),
            pen_apex: p.pen_apex.clone(),
            pen_name: p
                .directory
                .as_ref()
                .map(|d| d.pen_name.clone())
                .unwrap_or_else(|| p.pen_slug.clone()),
            status: match &p.status {
                PenLifecycleStatus::Active => "active".to_string(),
                PenLifecycleStatus::Frozen { equiv_seq } => format!("frozen(seq={equiv_seq})"),
                PenLifecycleStatus::Quarantined { reason, .. } => format!("quarantined({reason})"),
            },
            owner_epoch: p.owner_epoch,
            gmk_epoch: p.gmk_epoch,
            head_seq: p.head_seq,
            proxy_port: None,
            members: Vec::new(),
            subpens: Vec::new(),
            shares: Vec::new(),
        })
        .collect();
    AdminDashboardSnapshot {
        pens,
        applied_mutations: Vec::new(),
    }
}
