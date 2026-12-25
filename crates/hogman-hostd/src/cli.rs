//! `hogman-hostd` CLI entrypoint shared between the main `hogman-hostd` binary and external
//! test harnesses: host daemon (`serve`), sealed sidecar (`sidecar`), and zero-internet
//! Unix-socket <-> loopback-TCP bridge (`bridge`).

use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::time::Duration;

use anyhow::{Context, bail};
use clap::{Parser, Subcommand};
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

use crate::HostdServer;
use crate::acl::load_or_bootstrap_authority_state;
use crate::config::HostdConfig;
use crate::http_proxy::ShareCertResolver;
use crate::sidecar::{
    DEFAULT_BRIDGE_MAX_CONNS, SIDECAR_UID, UnixPeerCredPolicy, UnixSocketAccessMode,
};

#[derive(Debug, Parser)]
#[command(
    name = "hogman-hostd",
    version = crate::CRATE_VERSION,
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
        /// Optional path to a 0600/0400 local shares JSON file reloaded dynamically on SIGHUP.
        #[arg(long, env = "HOGMAN_HOSTD_SHARES_FILE")]
        shares_file: Option<PathBuf>,
        /// Optional path to a 0600 PID file written while hostd is running and removed on shutdown.
        #[arg(long, env = "HOGMAN_HOSTD_PID_FILE")]
        pid_file: Option<PathBuf>,
        /// Explicitly allow plaintext http:// registry/relay URLs (local dev/tests only).
        #[arg(long)]
        allow_insecure_http: bool,
        /// Explicitly allow re-bootstrapping a missing authority log from registry when a companion pin file exists.
        #[arg(long)]
        rebootstrap: bool,
    },
    /// Run in sealed sidecar mode (egress + verified O_NOFOLLOW / SO_PEERCRED Unix socket client).
    Sidecar {
        /// Path to local-only JSON hostd configuration file (must be 0600/0400 owned by current user).
        #[arg(long, env = "HOGMAN_HOSTD_CONFIG")]
        config: PathBuf,
        /// Optional path to a 0400/0600 owner-only host secret key file (e.g. /run/secrets/hostd_key).
        #[arg(long, env = "HOGMAN_HOSTD_KEY_FILE")]
        key_file: Option<PathBuf>,
        /// Optional path to a 0600/0400 local shares JSON file reloaded dynamically on SIGHUP.
        #[arg(long, env = "HOGMAN_HOSTD_SHARES_FILE")]
        shares_file: Option<PathBuf>,
        /// Optional path to a 0600 PID file written while hostd is running and removed on shutdown.
        #[arg(long, env = "HOGMAN_HOSTD_PID_FILE")]
        pid_file: Option<PathBuf>,
        /// Explicitly allow plaintext http:// registry/relay URLs (local dev/tests only).
        #[arg(long)]
        allow_insecure_http: bool,
        /// Explicitly allow re-bootstrapping a missing authority log from registry when a companion pin file exists.
        #[arg(long)]
        rebootstrap: bool,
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

/// Runs the `hogman-hostd` CLI (`serve`, `sidecar`, `bridge`), parsing process arguments.
pub async fn run_cli() -> anyhow::Result<()> {
    run_cli_from(std::env::args_os()).await
}

/// Runs the `hogman-hostd` CLI (`serve`, `sidecar`, `bridge`) from an explicit argument
/// iterator (used by the unified `hogman` binary's top-of-`main()` sealed `hogman hostd`
/// dispatch before any client store, keychain, or TUI initialization).
pub async fn run_cli_from<I, T>(itr: I) -> anyhow::Result<()>
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString> + Clone,
{
    init_tracing();
    hogman_net::ensure_crypto_provider();

    let cli = match Cli::try_parse_from(itr) {
        Ok(c) => c,
        Err(err) => {
            if err.exit_code() == 0 {
                print!("{err}");
                return Ok(());
            }
            return Err(err.into());
        }
    };
    match cli.command {
        Command::Serve {
            config,
            key_file,
            shares_file,
            pid_file,
            allow_insecure_http,
            rebootstrap,
        } => {
            run_hostd(
                &config,
                false,
                key_file,
                shares_file,
                pid_file,
                allow_insecure_http,
                rebootstrap,
            )
            .await
        }
        Command::Sidecar {
            config,
            key_file,
            shares_file,
            pid_file,
            allow_insecure_http,
            rebootstrap,
        } => {
            run_hostd(
                &config,
                true,
                key_file,
                shares_file,
                pid_file,
                allow_insecure_http,
                rebootstrap,
            )
            .await
        }
        Command::Bridge {
            listen_unix,
            forward_tcp,
            check_unix,
            peer_uid,
            shared_gid,
            max_conns,
        } => {
            run_bridge_cmd(
                listen_unix,
                forward_tcp,
                check_unix,
                peer_uid,
                shared_gid,
                max_conns,
            )
            .await
        }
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
    shares_file: Option<PathBuf>,
    pid_file: Option<PathBuf>,
    allow_insecure_http: bool,
    rebootstrap: bool,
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
    if let Some(sf) = shares_file {
        cfg.shares_file = Some(sf);
    }
    if let Some(pf) = pid_file {
        cfg.pid_file = Some(pf);
    }
    if allow_insecure_http {
        warn!(
            "--allow-insecure-http enabled; plaintext http:// control-plane URLs are restricted strictly to loopback hosts and must not be used in production"
        );
        cfg.allow_insecure_http = true;
    }
    cfg.validate()
        .with_context(|| format!("invalid hostd config {}", config_path.display()))?;

    let _ = cfg
        .pinned_genesis()
        .context("hostd config missing mandatory Genesis pin")?;
    let Some(log_path) = cfg.authority_log_path.clone() else {
        bail!("config must set authority_log_path pointing to persisted Layer-0 authority log");
    };
    probe_no_live_daemon_lock(config_path, &log_path)?;
    let (authority_state, _disk_min_owner_epoch) =
        load_or_bootstrap_authority_state(&mut cfg, &log_path, rebootstrap)
            .await
            .with_context(|| {
                format!(
                    "failed to initialize authority state from {}",
                    log_path.display()
                )
            })?;

    let host_pubkey = cfg
        .load_host_secret_key()
        .context("failed to load host secret key")?
        .public_key();
    if !authority_state.is_host_active(&host_pubkey) {
        bail!(
            "device is not an active server (`is_host=false` or revoked); enroll with `hogman knock --server` to run hogman-hostd"
        );
    }

    let cert_resolver = ShareCertResolver::new();
    crate::preload_cached_certs_for_config(
        &cfg,
        &authority_state,
        &host_pubkey,
        &cert_resolver,
        None,
    )
    .context("failed to preload cached single-SAN certificates from ACME storage")?;

    probe_no_live_daemon_lock(config_path, &log_path)?;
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
            let validated = crate::sidecar::validate_unix_socket_path(&check_path)?;
            crate::sidecar::check_unix_socket_health(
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
        let bridge_cfg = crate::sidecar::BridgeConfig::new(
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

        crate::sidecar::run_bridge(bridge_cfg, cancel, None).await?;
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

/// Non-blockingly probes any existing sibling `daemon.lock` next to `config_path` and in
/// `authority_log_path`'s grandparent `state_dir` (e.g. `<state_dir>/logs/<gid>.json` ->
/// `<state_dir>/daemon.lock`) to enforce symmetric `sk_transport` / `NodeId` exclusion
/// against `hogman daemon` and standalone `hogman game connect`.
///
/// Missing `daemon.lock` (`NotFound`) proceeds cleanly so sealed containers without a
/// client state directory are unaffected; any held lock, symlink, non-regular file, or
/// foreign-owned lock fails closed.
fn probe_no_live_daemon_lock(config_path: &Path, authority_log_path: &Path) -> anyhow::Result<()> {
    let mut candidates: Vec<PathBuf> = Vec::with_capacity(2);
    let config_parent = config_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    candidates.push(config_parent.join("daemon.lock"));

    if let Some(state_dir) = authority_log_path
        .parent()
        .and_then(Path::parent)
        .filter(|p| !p.as_os_str().is_empty())
    {
        let log_grandparent_lock = state_dir.join("daemon.lock");
        if !candidates.contains(&log_grandparent_lock) {
            candidates.push(log_grandparent_lock);
        }
    }

    for lock_path in candidates {
        probe_single_daemon_lock(&lock_path)?;
    }
    Ok(())
}

fn probe_single_daemon_lock(lock_path: &Path) -> anyhow::Result<()> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        match std::fs::symlink_metadata(lock_path) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(err) => {
                bail!(
                    "failed inspecting sibling daemon lock {}: {err}",
                    lock_path.display()
                );
            }
            Ok(meta) => {
                if meta.file_type().is_symlink()
                    || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
                {
                    bail!(
                        "refusing to probe symlink/reparse sibling daemon lock {}",
                        lock_path.display()
                    );
                }
            }
        }
    }

    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(not(unix))]
    opts.write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(crate::sidecar::unix_o_nofollow() | crate::sidecar::unix_o_nonblock());
    }

    let file = match opts.open(lock_path) {
        Ok(f) => f,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => {
            bail!(
                "failed opening sibling daemon lock {} with O_NOFOLLOW: {err}",
                lock_path.display()
            );
        }
    };

    let meta = file.metadata().with_context(|| {
        format!(
            "failed to fstat sibling daemon lock {}",
            lock_path.display()
        )
    })?;
    if !meta.file_type().is_file() {
        bail!(
            "sibling daemon lock {} must be a regular file",
            lock_path.display()
        );
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let expected_uid = crate::config::current_effective_uid()
            .map_err(|err| anyhow::anyhow!("failed determining effective UID: {err}"))?;
        if meta.uid() != expected_uid {
            bail!(
                "sibling daemon lock {} is owned by UID {}, expected current UID {expected_uid}",
                lock_path.display(),
                meta.uid()
            );
        }
    }

    match file.try_lock() {
        Ok(()) => {
            let _ = file.unlock();
            Ok(())
        }
        Err(std::fs::TryLockError::WouldBlock) => {
            bail!(
                "refusing to start hogman-hostd: sibling daemon lock {} is held by a running hogman daemon or standalone game connect session; stop it first to avoid duplicate NodeId / sk_transport collisions",
                lock_path.display()
            );
        }
        Err(std::fs::TryLockError::Error(err)) => {
            bail!(
                "failed probing sibling daemon lock {}: {err}",
                lock_path.display()
            );
        }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_parses_rebootstrap_flag_on_serve_and_sidecar() {
        let serve_default =
            Cli::try_parse_from(["hogman-hostd", "serve", "--config", "/tmp/hostd.json"]).unwrap();
        match serve_default.command {
            Command::Serve { rebootstrap, .. } => assert!(!rebootstrap),
            other => panic!("expected Serve, got {other:?}"),
        }

        let serve_rebootstrap = Cli::try_parse_from([
            "hogman-hostd",
            "serve",
            "--config",
            "/tmp/hostd.json",
            "--rebootstrap",
        ])
        .unwrap();
        match serve_rebootstrap.command {
            Command::Serve { rebootstrap, .. } => assert!(rebootstrap),
            other => panic!("expected Serve, got {other:?}"),
        }

        let sidecar_default =
            Cli::try_parse_from(["hogman-hostd", "sidecar", "--config", "/tmp/hostd.json"])
                .unwrap();
        match sidecar_default.command {
            Command::Sidecar { rebootstrap, .. } => assert!(!rebootstrap),
            other => panic!("expected Sidecar, got {other:?}"),
        }

        let sidecar_rebootstrap = Cli::try_parse_from([
            "hogman-hostd",
            "sidecar",
            "--config",
            "/tmp/hostd.json",
            "--rebootstrap",
        ])
        .unwrap();
        match sidecar_rebootstrap.command {
            Command::Sidecar { rebootstrap, .. } => assert!(rebootstrap),
            other => panic!("expected Sidecar, got {other:?}"),
        }

        let serve_shares = Cli::try_parse_from([
            "hogman-hostd",
            "serve",
            "--config",
            "/tmp/hostd.json",
            "--shares-file",
            "/tmp/shares.json",
            "--pid-file",
            "/tmp/hostd.pid",
        ])
        .unwrap();
        match serve_shares.command {
            Command::Serve {
                shares_file,
                pid_file,
                ..
            } => {
                assert_eq!(shares_file, Some(PathBuf::from("/tmp/shares.json")));
                assert_eq!(pid_file, Some(PathBuf::from("/tmp/hostd.pid")));
            }
            other => panic!("expected Serve, got {other:?}"),
        }
    }

    #[test]
    fn probe_no_live_daemon_lock_handles_missing_unlocked_held_and_symlink() {
        let mut rnd = [0u8; 8];
        aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd)
            .expect("rng");
        let root = std::env::temp_dir().join(format!("hm-hostd-dlock-{}", hex::encode(rnd)));
        let cfg_dir = root.join("etc");
        let state_dir = root.join("state");
        let logs_dir = state_dir.join("logs");
        std::fs::create_dir_all(&cfg_dir).unwrap();
        std::fs::create_dir_all(&logs_dir).unwrap();

        let cfg_path = cfg_dir.join("hostd.json");
        let log_path = logs_dir.join("pen.json");

        // 1. Sealed container / missing daemon.lock -> proceeds cleanly.
        probe_no_live_daemon_lock(&cfg_path, &log_path).expect("missing daemon.lock allowed");

        // 2. Held daemon.lock next to config_path -> fails closed.
        let cfg_lock_path = cfg_dir.join("daemon.lock");
        let cfg_lock = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&cfg_lock_path)
            .unwrap();
        cfg_lock.try_lock().expect("lock cfg daemon.lock");
        let err = probe_no_live_daemon_lock(&cfg_path, &log_path)
            .expect_err("held config-sibling daemon.lock must fail closed");
        assert!(err.to_string().contains("daemon.lock"), "got: {err}");
        cfg_lock.unlock().unwrap();
        drop(cfg_lock);

        // Unlocked daemon.lock -> proceeds cleanly.
        probe_no_live_daemon_lock(&cfg_path, &log_path).expect("unlocked daemon.lock allowed");

        // 3. Held daemon.lock in authority_log_path grandparent state_dir -> fails closed.
        let state_lock_path = state_dir.join("daemon.lock");
        let state_lock = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&state_lock_path)
            .unwrap();
        state_lock.try_lock().expect("lock state daemon.lock");
        let err = probe_no_live_daemon_lock(&cfg_path, &log_path)
            .expect_err("held state_dir daemon.lock must fail closed");
        assert!(err.to_string().contains("daemon.lock"), "got: {err}");
        state_lock.unlock().unwrap();
        drop(state_lock);

        // 4. Symlink daemon.lock -> fails closed via O_NOFOLLOW.
        #[cfg(unix)]
        {
            std::fs::remove_file(&state_lock_path).unwrap();
            let victim = root.join("victim.txt");
            std::fs::write(&victim, b"keep").unwrap();
            std::os::unix::fs::symlink(&victim, &state_lock_path).unwrap();
            assert!(
                probe_no_live_daemon_lock(&cfg_path, &log_path).is_err(),
                "symlinked daemon.lock must fail closed"
            );
        }

        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn run_cli_from_returns_cleanly_on_help_and_invalid_args_without_process_exit() {
        run_cli_from(["hogman-hostd", "--help"])
            .await
            .expect("--help must return Ok(()) cleanly");
        assert!(
            run_cli_from(["hogman-hostd", "--definitely-unknown-flag"])
                .await
                .is_err(),
            "invalid CLI flag must return Err instead of calling process::exit"
        );
    }
}
