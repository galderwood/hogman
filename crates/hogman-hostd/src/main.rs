//! `hogman-hostd` CLI binary: host daemon (`serve`), sealed sidecar (`sidecar`),
//! and zero-internet Unix-socket <-> loopback-TCP bridge (`bridge`).

#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, bail};
use clap::{Parser, Subcommand};
use hogman_acme::AcmeStorage;
use hogman_dag::{AuthorityState, CanonicalCbor, CheckpointBlob, SignedLogEntry};
use hogman_hostd::HostdServer;
use hogman_hostd::config::HostdConfig;
use hogman_hostd::http_proxy::ShareCertResolver;
use hogman_hostd::sidecar::{
    DEFAULT_BRIDGE_MAX_CONNS, SIDECAR_UID, UnixPeerCredPolicy, UnixSocketAccessMode,
};
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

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
        /// Path to local-only JSON hostd configuration file.
        #[arg(long, env = "HOGMAN_HOSTD_CONFIG")]
        config: PathBuf,
    },
    /// Run in sealed sidecar mode (egress + verified O_NOFOLLOW / SO_PEERCRED Unix socket client).
    Sidecar {
        /// Path to local-only JSON hostd configuration file.
        #[arg(long, env = "HOGMAN_HOSTD_CONFIG")]
        config: PathBuf,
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

/// Persisted Layer-0 log snapshot format loaded from `config.authority_log_path`.
#[derive(Debug, Serialize, Deserialize)]
struct PersistedAuthorityLog {
    entries_cbor_hex: Vec<String>,
    #[serde(default)]
    checkpoints_cbor_hex: std::collections::BTreeMap<u64, String>,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    init_tracing();
    hogman_net::ensure_crypto_provider();

    let cli = Cli::parse();
    match cli.command {
        Command::Serve { config } => run_hostd(&config, false).await,
        Command::Sidecar { config } => run_hostd(&config, true).await,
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

async fn run_hostd(config_path: &Path, force_sealed_sidecar: bool) -> anyhow::Result<()> {
    let mut cfg = HostdConfig::load_from_file(config_path)
        .with_context(|| format!("failed to load config {}", config_path.display()))?;
    if force_sealed_sidecar {
        cfg.sealed_sidecar = true;
    }

    let Some(log_path) = cfg.authority_log_path.clone() else {
        bail!("config must set authority_log_path pointing to persisted Layer-0 authority log");
    };
    let authority_state = load_authority_state(&log_path)?;

    let cert_resolver = ShareCertResolver::new();
    if let Some(acme_dir) = &cfg.acme_storage_dir {
        let storage = AcmeStorage::open(acme_dir)
            .with_context(|| format!("failed to open ACME storage {}", acme_dir.display()))?;
        for share in &cfg.shares {
            if let Some(stored) = storage.load_cert(&share.fqdn)? {
                let certified_key =
                    hogman_acme::build_certified_key(&stored.cert_pem, &stored.key_pem)?;
                cert_resolver.insert_cert(&share.fqdn, certified_key);
            } else {
                warn!(
                    fqdn = %share.fqdn,
                    "no cached single-SAN certificate found in ACME storage for share"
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

fn load_authority_state(path: &Path) -> anyhow::Result<AuthorityState> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read authority log {}", path.display()))?;
    let persisted: PersistedAuthorityLog = serde_json::from_str(&raw)
        .with_context(|| format!("failed to parse authority log {}", path.display()))?;

    let mut iter = persisted.entries_cbor_hex.iter();
    let Some(genesis_hex) = iter.next() else {
        bail!("authority log {} is empty (missing Genesis entry)", path.display());
    };
    let genesis_bytes = hex::decode(genesis_hex).context("invalid genesis hex")?;
    let genesis = SignedLogEntry::from_canonical_cbor(&genesis_bytes)?;
    let mut state = AuthorityState::from_genesis(genesis)?;

    for entry_hex in iter {
        let entry_bytes = hex::decode(entry_hex).context("invalid log entry hex")?;
        let entry = SignedLogEntry::from_canonical_cbor(&entry_bytes)?;
        let blob = match persisted.checkpoints_cbor_hex.get(&entry.body.seq) {
            Some(bhex) => {
                let bbytes = hex::decode(bhex).context("invalid checkpoint blob hex")?;
                Some(CheckpointBlob::from_canonical_cbor(&bbytes)?)
            }
            None => None,
        };
        state.apply_entry(entry, blob)?;
    }
    Ok(state)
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
