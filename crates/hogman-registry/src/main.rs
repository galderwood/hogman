#![forbid(unsafe_code)]

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, bail};
use clap::Parser;
use hogman_registry::api::{
    PublicApiConfig, PublicApiState, PublicHttpServer, PublicServerConfig, build_public_router,
};
use hogman_registry::ensure_crypto_provider;
use hogman_registry::relay_sync::{DEFAULT_SYNC_PUSH_TIMEOUT, RelaySyncService};
use hogman_registry::store::{RegistryStore, StoreConfig};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;

mod config;
mod server;

#[cfg(test)]
#[path = "main_tests.rs"]
mod tests;

use config::{
    Cli, build_ns1_target, load_genesis_admission_token, parse_relay_targets,
    validate_public_authority, validate_public_limits,
};
use server::{
    maybe_spawn_internal_server, notify_systemd_ready, shutdown_signal, spawn_gc_task,
    spawn_reconcile_task,
};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    ensure_crypto_provider();

    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    if cli.fleet_relay_urls.is_empty() {
        bail!("at least one --fleet-relay-url is required");
    }
    let public_authority = validate_public_authority(&cli.public_authority)?;
    validate_public_limits(
        cli.max_public_connections,
        cli.max_sse_global,
        cli.max_sse_per_pen,
        cli.max_sse_per_caller,
    )?;
    if cli.allow_insecure_http {
        warn!(
            "--allow-insecure-http enabled; plaintext http:// targets are restricted strictly to loopback hosts (127.0.0.1, ::1, localhost)"
        );
    }

    let mut store_cfg = StoreConfig::new(cli.fleet_relay_urls.clone())
        .context("invalid store configuration")?;
    store_cfg.free_max_devices = cli.free_max_devices;

    let store = Arc::new(
        RegistryStore::open(&cli.db_path, store_cfg)
            .with_context(|| format!("open SQLite registry store at {}", cli.db_path.display()))?,
    );

    let relay_targets = parse_relay_targets(&cli)?;
    let ns1_target = build_ns1_target(&cli)?;
    let relay_sync = Arc::new(RelaySyncService::with_timeout(
        store.clone(),
        relay_targets,
        ns1_target,
        DEFAULT_SYNC_PUSH_TIMEOUT,
    ));

    // Push initial relay ACL snapshot on startup (non-fatal if relays are temporarily offline).
    if relay_sync.relay_count() > 0
        && let Err(err) = relay_sync.push_full_snapshot_all().await
    {
        warn!(%err, "initial relay ACL snapshot push failed; periodic reconciliation will retry");
    }

    // Optionally spawn role-scoped pinned TLS 1.3 mTLS internal API listener.
    let internal_server = maybe_spawn_internal_server(&cli, &store, &relay_sync).await?;

    // Start background 60 s relay ACL reconciliation and 30-day retention GC loops.
    let bg_cancel = CancellationToken::new();
    let reconcile_handle = spawn_reconcile_task(relay_sync.clone(), bg_cancel.clone());
    let gc_handle = spawn_gc_task(
        store.clone(),
        Duration::from_secs(cli.gc_interval_secs.max(60)),
        bg_cancel.clone(),
    );

    let genesis_admission_token = load_genesis_admission_token(
        cli.genesis_admission_token.as_deref(),
        cli.genesis_admission_token_file.as_deref(),
    )?;

    // Start hardened public HTTP/1.1 listener with bounded concurrent connections,
    // 10s header-read timeout, 60s idle timeout, and peer ConnectInfo injection (#4324).
    let public_cfg = PublicApiConfig {
        genesis_rate_window_secs: cli.genesis_rate_window_secs,
        genesis_max_per_ip_per_window: cli.genesis_max_per_ip,
        genesis_max_global_per_window: cli.genesis_max_global,
        genesis_admission_token,
        max_sse_per_pen: cli.max_sse_per_pen,
        max_sse_per_caller: cli.max_sse_per_caller,
        max_sse_global: cli.max_sse_global,
        request_timeout: Duration::from_secs(cli.public_request_timeout_secs.max(1)),
        public_authority: Some(public_authority),
        ..PublicApiConfig::default()
    };
    let public_router = build_public_router(PublicApiState::with_config(
        store.clone(),
        relay_sync.clone(),
        public_cfg,
    ));
    let public_listener = TcpListener::bind(cli.listen)
        .await
        .with_context(|| format!("bind public registry listener {}", cli.listen))?;
    let bound_addr = public_listener.local_addr()?;
    let public_server = PublicHttpServer::spawn_with_listener(
        public_listener,
        public_router,
        PublicServerConfig {
            max_connections: cli.max_public_connections,
            ..PublicServerConfig::default()
        },
    )
    .context("start hardened public HTTP server")?;
    info!(listen = %bound_addr, "hogman-registry public API listening");

    if notify_systemd_ready().unwrap_or(false) {
        info!("sent systemd READY=1 notification");
    }

    shutdown_signal().await;

    info!("graceful shutdown initiated");
    public_server.shutdown().await;
    bg_cancel.cancel();
    let _ = reconcile_handle.await;
    let _ = gc_handle.await;
    if let Some(srv) = internal_server {
        srv.shutdown().await;
    }
    info!("hogman-registry stopped cleanly");
    Ok(())
}
