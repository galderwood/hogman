//! `hogman-hostd` CLI binary: host daemon (`serve`), sealed sidecar (`sidecar`),
//! and zero-internet Unix-socket <-> loopback-TCP bridge (`bridge`).

#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, bail};
use clap::{Parser, Subcommand};
use hogman_acme::AcmeStorage;
use hogman_hostd::HostdServer;
use hogman_hostd::acl::{
    bootstrap_authority_log_from_registry, load_authority_log_from_file_with_pin,
};
use hogman_hostd::config::{HostdConfig, UpstreamTarget};
use hogman_hostd::http_proxy::ShareCertResolver;
use hogman_hostd::sidecar::{
    DEFAULT_BRIDGE_MAX_CONNS, SIDECAR_UID, UnixPeerCredPolicy, UnixSocketAccessMode,
};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

#[derive(Debug, Parser)]
#[command(
    name = "hogman-hostd",
    version = hogman_hostd::CRATE_VERSION,
    about = "Hogman V2 host daemon and 3-container sealed sidecar"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run the Hogman V2 host daemon serving configured web, folder, and game shares.
    Serve {
        /// Path to local-only JSON hostd configuration file (must be 0600/0400 owned by current user).
        #[arg(long, env = "HOGMAN_HOSTD_CONFIG")]
        config: PathBuf,
        /// Optional path to a 0400/0600 owner-only host secret key file (e.g. /run/secrets/hostd_key).
        #[arg(long, env = "HOGMAN_HOSTD_KEY_FILE")]
        key_file: Option<PathBuf>,
        /// Explicitly allow plaintext http:// registry/relay URLs (local dev/tests only).
        #[arg(long)]
        allow_insecure_http: bool,
    },
    /// Run in sealed sidecar mode (egress + verified O_NOFOLLOW / SO_PEERCRED Unix socket client).
    Sidecar {
        /// Path to local-only JSON hostd configuration file (must be 0600/0400 owned by current user).
        #[arg(long, env = "HOGMAN_HOSTD_CONFIG")]
        config: PathBuf,
        /// Optional path to a 0400/0600 owner-only host secret key file (e.g. /run/secrets/hostd_key).
        #[arg(long, env = "HOGMAN_HOSTD_KEY_FILE")]
        key_file: Option<PathBuf>,
        /// Explicitly allow plaintext http:// registry/relay URLs (local dev/tests only).
        #[arg(long)]
        allow_insecure_http: bool,
    },
    /// Run zero-internet Unix-socket <-> loopback-TCP bridge (or `--check-unix` healthcheck).
    Bridge {
        /// Filesystem Unix socket path to bind (e.g. /run/hogman-in/app.sock).
        #[arg(long, env = "HOGMAN_BRIDGE_LISTEN_UNIX")]
        listen_unix: Option<String>,
        /// Loopback TCP target (`127.0.0.1:<port>` or `[::1]:<port>`).
        #[arg(long, env = "HOGMAN_BRIDGE_FORWARD_TCP")]
        forward_tcp: Option<String>,
        /// Healthcheck mode: verify socket non-symlink + connect + SO_PEERCRED and exit 0.
        #[arg(long)]
        check_unix: Option<String>,
        /// Expected peer UID verified via SO_PEERCRED (default: 65532).
        #[arg(long, default_value_t = SIDECAR_UID)]
        peer_uid: u32,
        /// Optional shared GID enabling 0750/0660 mode for direct Unix-socket apps.
        #[arg(long)]
        shared_gid: Option<u32>,
        /// Maximum simultaneous bridged TCP connections.
        #[arg(long, default_value_t = DEFAULT_BRIDGE_MAX_CONNS)]
        max_conns: usize,
    },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    init_tracing();
    hogman_net::ensure_crypto_provider();

    let cli = Cli::parse();
    match cli.command {
        Command::Serve {
            config,
            key_file,
            allow_insecure_http,
        } => run_hostd(&config, false, key_file, allow_insecure_http).await,
        Command::Sidecar {
            config,
            key_file,
            allow_insecure_http,
        } => run_hostd(&config, true, key_file, allow_insecure_http).await,
        Command::Bridge {
            listen_unix,
            forward_tcp,
            check_unix,
            peer_uid,
            shared_gid,
            max_conns,
        } => run_bridge_cmd(
            listen_unix,
            forward_tcp,
            check_unix,
            peer_uid,
            shared_gid,
            max_conns,
        )
        .await,
    }
}

fn init_tracing() {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt().with_env_filter(filter).try_init();
}

async fn run_hostd(
    config_path: &Path,
    force_sealed_sidecar: bool,
    key_file: Option<PathBuf>,
    allow_insecure_http: bool,
) -> anyhow::Result<()> {
    let mut cfg = HostdConfig::load_from_file_unvalidated(config_path)
        .with_context(|| format!("failed to load config {}", config_path.display()))?;
    if force_sealed_sidecar {
        cfg.sealed_sidecar = true;
    }
    if let Some(kf) = key_file {
        cfg.host_secret_key_hex.clear();
        cfg.host_secret_key_file = Some(kf);
    }
    if allow_insecure_http {
        warn!(
            "--allow-insecure-http enabled; plaintext http:// control-plane URLs are restricted strictly to loopback hosts and must not be used in production"
        );
        cfg.allow_insecure_http = true;
    }
    cfg.validate()
        .with_context(|| format!("invalid hostd config {}", config_path.display()))?;

    let (expected_genesis_hash, expected_pk_owner) = cfg
        .pinned_genesis()
        .context("hostd config missing mandatory Genesis pin")?;
    let Some(log_path) = cfg.authority_log_path.clone() else {
        bail!("config must set authority_log_path pointing to persisted Layer-0 authority log");
    };
    let (authority_state, disk_min_owner_epoch) = if log_path.exists() {
        let (state, _, min_epoch) = load_authority_log_from_file_with_pin(
            &log_path,
            &expected_genesis_hash,
            &expected_pk_owner,
            cfg.min_owner_epoch,
        )
        .with_context(|| format!("failed to load authority log {}", log_path.display()))?;
        (state, min_epoch)
    } else if cfg.registry_watch.is_some() {
        info!(
            path = %log_path.display(),
            "authority log not found on disk; bootstrapping pinned Layer-0 authority log from registry"
        );
        bootstrap_authority_log_from_registry(&cfg, &log_path)
            .await
            .with_context(|| {
                format!(
                    "failed to bootstrap authority log {} from registry",
                    log_path.display()
                )
            })?
    } else {
        bail!(
            "authority log {} does not exist and registry_watch is not configured for cold-start bootstrap",
            log_path.display()
        );
    };
    cfg.min_owner_epoch = cfg.min_owner_epoch.max(disk_min_owner_epoch);

    let cert_resolver = ShareCertResolver::new();
    if let Some(acme_dir) = &cfg.acme_storage_dir {
        let storage = AcmeStorage::open(acme_dir)
            .with_context(|| format!("failed to open ACME storage {}", acme_dir.display()))?;
        for share in &cfg.shares {
            if matches!(share.target, UpstreamTarget::Game { .. }) {
                continue;
            }
            if let Some(stored) = storage.load_cert(&share.fqdn)? {
                let certified_key =
                    hogman_acme::build_certified_key(&stored.cert_pem, &stored.key_pem)?;
                cert_resolver.insert_cert(&share.fqdn, certified_key);
            } else if cfg.acme.is_some() {
                info!(
                    fqdn = %share.fqdn,
                    "no cached single-SAN certificate yet; background ACME worker will issue once Layer-0 CertGrant is active"
                );
            } else {
                warn!("no cached single-SAN certificate found in ACME storage for configured share");
                debug!(
                    fqdn = %share.fqdn,
                    "missing cached single-SAN certificate in ACME storage for share"
                );
            }
        }
    }

    let server = HostdServer::start(cfg, authority_state, cert_resolver).await?;
    let cancel = CancellationToken::new();
    let shutdown_cancel = cancel.clone();

    tokio::spawn(async move {
        wait_for_shutdown_signal().await;
        info!("shutdown signal received; draining hogman-hostd");
        shutdown_cancel.cancel();
    });

    server.run(cancel).await?;
    Ok(())
}

async fn run_bridge_cmd(
    listen_unix: Option<String>,
    forward_tcp: Option<String>,
    check_unix: Option<String>,
    peer_uid: u32,
    shared_gid: Option<u32>,
    max_conns: usize,
) -> anyhow::Result<()> {
    let access_mode = match shared_gid {
        Some(gid) => UnixSocketAccessMode::SharedGid { gid },
        None => UnixSocketAccessMode::PrivateOwnerOnly,
    };
    let cred_policy = match shared_gid {
        Some(gid) => UnixPeerCredPolicy::shared_gid(Some(peer_uid), gid),
        None => UnixPeerCredPolicy::exact_uid(peer_uid),
    };

    #[cfg(unix)]
    {
        if let Some(check_path) = check_unix {
            let validated = hogman_hostd::sidecar::validate_unix_socket_path(&check_path)?;
            hogman_hostd::sidecar::check_unix_socket_health(
                &validated,
                access_mode,
                &cred_policy,
                Duration::from_secs(2),
            )
            .await?;
            return Ok(());
        }

        let listen = listen_unix.context("--listen-unix is required unless --check-unix is set")?;
        let forward =
            forward_tcp.context("--forward-tcp is required unless --check-unix is set")?;
        let bridge_cfg = hogman_hostd::sidecar::BridgeConfig::new(
            &listen,
            &forward,
            access_mode,
            cred_policy,
            max_conns,
        )?;

        let cancel = CancellationToken::new();
        let shutdown_cancel = cancel.clone();
        tokio::spawn(async move {
            wait_for_shutdown_signal().await;
            info!("shutdown signal received; stopping hogman-bridge");
            shutdown_cancel.cancel();
        });

        hogman_hostd::sidecar::run_bridge(bridge_cfg, cancel, None).await?;
        Ok(())
    }

    #[cfg(not(unix))]
    {
        let _ = (
            listen_unix,
            forward_tcp,
            check_unix,
            access_mode,
            cred_policy,
            max_conns,
        );
        bail!("hogman-hostd bridge mode requires a Unix platform");
    }
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).expect("SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = sigterm.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
