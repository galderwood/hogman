#![forbid(unsafe_code)]

use std::fs::File;
use std::io::{BufReader, Read};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, bail};
use clap::Parser;
use ed25519_dalek::VerifyingKey;
use hogman_relay::acl::{
    AclPushAuth, AclStore, PinnedClientCertAuthorizer, notify_systemd_ready,
};
use hogman_relay::metrics::RelayMetrics;
use hogman_relay::qad::{QadServer, QadServerConfig};
use hogman_relay::router::{
    AdminHttpServer, RelayHttpConfig, RelayHttpServer, RelayRouter, RouterConfig,
    build_admin_tls_config,
};
use hogman_relay::{DEFAULT_QAD_PORT, ensure_crypto_provider};
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use tokio::net::TcpListener;
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(
    name = "hogman-relay",
    version = hogman_relay::CRATE_VERSION,
    about = "Hogman V2 per-GroupID encrypted relay and QUIC Address Discovery (QAD) server"
)]
struct Cli {
    /// Public HTTP/HTTPS bind address for `/relay` and `/ping`.
    #[arg(long, env = "HOGMAN_RELAY_LISTEN", default_value = "0.0.0.0:443")]
    listen: SocketAddr,

    /// Canonical public relay URL(s) verified in V3 URL-bound handshakes (repeatable).
    #[arg(long = "relay-url", env = "HOGMAN_RELAY_URLS", value_delimiter = ',')]
    relay_urls: Vec<String>,

    /// Path to PEM certificate chain for HTTPS/WSS + QAD (if omitted, runs plain HTTP/WS without QAD).
    #[arg(long, env = "HOGMAN_RELAY_TLS_CERT")]
    tls_cert: Option<PathBuf>,

    /// Path to PEM private key matching `--tls-cert`.
    #[arg(long, env = "HOGMAN_RELAY_TLS_KEY")]
    tls_key: Option<PathBuf>,

    /// UDP bind address for standalone hardened `noq` QAD listener (requires TLS cert/key).
    #[arg(long, env = "HOGMAN_RELAY_QAD_LISTEN")]
    qad_listen: Option<SocketAddr>,

    /// Internal HTTP(S) bind address for `/internal/acl`, `/internal/acl/status`, and `/metrics`.
    #[arg(
        long,
        env = "HOGMAN_RELAY_ADMIN_LISTEN",
        default_value = "127.0.0.1:9090"
    )]
    admin_listen: SocketAddr,

    /// Optional PEM certificate chain enabling HTTPS/mTLS on the internal admin server.
    /// Required unless `--allow-insecure-admin-http` is explicitly set (`#4322 #12`).
    #[arg(long, env = "HOGMAN_RELAY_ADMIN_TLS_CERT")]
    admin_tls_cert: Option<PathBuf>,

    /// Optional PEM private key matching `--admin-tls-cert`.
    #[arg(long, env = "HOGMAN_RELAY_ADMIN_TLS_KEY")]
    admin_tls_key: Option<PathBuf>,

    /// Explicitly permit plaintext HTTP on the internal admin server without TLS cert/key.
    #[arg(
        long,
        env = "HOGMAN_RELAY_ALLOW_INSECURE_ADMIN_HTTP",
        default_value_t = false
    )]
    allow_insecure_admin_http: bool,

    /// Optional PEM CA certificate bundle requiring client certificates (mTLS) on the admin server.
    #[arg(long, env = "HOGMAN_RELAY_ADMIN_CLIENT_CA")]
    admin_client_ca: Option<PathBuf>,

    /// Optional hex-encoded SHA-256 leaf fingerprint(s) pinned for mTLS admin pushes (repeatable/comma-separated).
    #[arg(long = "admin-client-pin", env = "HOGMAN_RELAY_ADMIN_CLIENT_PIN", value_delimiter = ',')]
    admin_client_pins: Vec<String>,

    /// Bearer token authenticating `hogman-registry` ACL pushes on `POST /internal/acl`.
    /// Prefer `--acl-bearer-token-file` in production so secrets do not appear in argv.
    #[arg(long, env = "HOGMAN_RELAY_ACL_BEARER_TOKEN")]
    acl_bearer_token: Option<String>,

    /// Path to a `0600` regular file containing the ACL bearer token (`#4322 #12`).
    #[arg(long, env = "HOGMAN_RELAY_ACL_BEARER_TOKEN_FILE")]
    acl_bearer_token_file: Option<PathBuf>,

    /// Optional on-disk signed ACL snapshot path for startup fallback.
    #[arg(long, env = "HOGMAN_RELAY_ACL_SNAPSHOT_PATH")]
    acl_snapshot_path: Option<PathBuf>,

    /// Hex-encoded 32-byte Ed25519 verifying key for `--acl-snapshot-path`.
    #[arg(long, env = "HOGMAN_RELAY_ACL_VERIFY_PUBKEY_HEX")]
    acl_verify_pubkey_hex: Option<String>,

    /// Global maximum concurrent authenticated relay WebSockets.
    #[arg(long, env = "HOGMAN_RELAY_MAX_CONNECTIONS", default_value_t = 10_000)]
    max_connections: usize,

    /// Outer per-IP concurrent TCP connection cap.
    #[arg(long, env = "HOGMAN_RELAY_MAX_CONNS_PER_IP", default_value_t = 64)]
    max_conns_per_ip: usize,

    /// Percentage of global connections strictly reserved for Paid pens (`>= 30`).
    #[arg(long, env = "HOGMAN_RELAY_PAID_RESERVE_PERCENT", default_value_t = 30)]
    paid_reserve_percent: u8,

    /// Gate public relay startup and `sd_notify("READY=1")` until initial ACL snapshot is loaded.
    #[arg(long, env = "HOGMAN_RELAY_WAIT_FOR_ACL_READY", default_value_t = true)]
    wait_for_acl_ready: bool,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // Explicitly install aws-lc-rs crypto provider before any TLS/QUIC initialization.
    ensure_crypto_provider();

    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    if cli.relay_urls.is_empty() {
        bail!("at least one --relay-url is required for mandatory V3 URL-bound handshakes");
    }

    let metrics = Arc::new(RelayMetrics::new());
    let acl_store = Arc::new(AclStore::new(metrics.clone()));

    // Attempt verified on-disk ACL snapshot fallback if configured and present.
    if let (Some(snap_path), Some(vk_hex)) = (&cli.acl_snapshot_path, &cli.acl_verify_pubkey_hex)
        && snap_path.exists()
    {
        let vk_bytes: [u8; 32] = hex::decode(vk_hex)
            .context("decode --acl-verify-pubkey-hex")?
            .try_into()
            .map_err(|_| anyhow::anyhow!("--acl-verify-pubkey-hex must be 32 bytes"))?;
        let vk = VerifyingKey::from_bytes(&vk_bytes)
            .context("parse Ed25519 verifying key")?;
        match acl_store.load_verified_snapshot_from_disk(snap_path, &vk) {
            Ok(seq) => info!(seq, "loaded verified fallback ACL snapshot from disk"),
            Err(err) => warn!(%err, "failed to load on-disk ACL snapshot; waiting for registry push"),
        }
    }

    // Start internal admin + Prometheus metrics server FIRST so registry can push initial snapshot.
    validate_admin_tls_args(&cli)?;
    let acl_bearer_token = load_acl_bearer_token(
        cli.acl_bearer_token.as_deref(),
        cli.acl_bearer_token_file.as_deref(),
    )?;
    let mut push_auth = AclPushAuth::bearer(acl_bearer_token);
    let admin_tls_config = match (&cli.admin_tls_cert, &cli.admin_tls_key) {
        (Some(cert_path), Some(key_path)) => {
            let (certs, key) = load_tls_pem(cert_path, key_path)?;
            let client_ca_certs = match &cli.admin_client_ca {
                Some(ca_path) => Some(load_certs_pem(ca_path)?),
                None => None,
            };
            if !cli.admin_client_pins.is_empty() {
                let pin_auth = PinnedClientCertAuthorizer::from_hex_pins(&cli.admin_client_pins)
                    .context("parse --admin-client-pin")?;
                push_auth = push_auth.with_mtls(Arc::new(pin_auth));
            }
            Some(
                build_admin_tls_config(certs, key, client_ca_certs)
                    .context("configure admin TLS/mTLS")?,
            )
        }
        (None, None) => {
            warn!("--allow-insecure-admin-http enabled; internal admin server running over plaintext HTTP");
            None
        }
        _ => unreachable!("validated by validate_admin_tls_args"),
    };

    let push_auth = Arc::new(push_auth);
    let admin_server = AdminHttpServer::spawn(
        cli.admin_listen,
        admin_tls_config,
        acl_store.clone(),
        push_auth,
        metrics.clone(),
    )
    .await
    .context("start admin/metrics server")?;

    if cli.wait_for_acl_ready && !acl_store.is_ready() {
        info!("waiting for initial sequenced ACL snapshot before opening public relay listener");
        tokio::select! {
            _ = acl_store.wait_ready() => {}
            _ = shutdown_signal() => {
                info!("shutdown received before ACL became ready");
                admin_server.shutdown().await;
                return Ok(());
            }
        }
    }

    let mut router_cfg = RouterConfig::new(cli.relay_urls)?;
    router_cfg.max_total_connections = cli.max_connections;
    router_cfg.paid_reserve_percent = cli.paid_reserve_percent;
    let router = RelayRouter::new(router_cfg, acl_store.clone(), metrics.clone());

    let tls_material = match (&cli.tls_cert, &cli.tls_key) {
        (Some(cert_path), Some(key_path)) => Some(load_tls_pem(cert_path, key_path)?),
        (None, None) => None,
        _ => bail!("both --tls-cert and --tls-key must be specified together"),
    };

    let qad_server = if let Some((certs, key)) = tls_material.as_ref() {
        let qad_addr = cli
            .qad_listen
            .unwrap_or_else(|| SocketAddr::new(cli.listen.ip(), DEFAULT_QAD_PORT));
        let qad_cfg = QadServerConfig::new(qad_addr, certs.clone(), key.clone_key());
        Some(QadServer::spawn(qad_cfg, metrics.clone()).context("start standalone QAD server")?)
    } else {
        None
    };

    let mut http_cfg = RelayHttpConfig::new(cli.listen);
    http_cfg.max_conns_per_ip = cli.max_conns_per_ip;
    if let Some((certs, key)) = tls_material {
        let tls_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .context("configure relay TLS versions")?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .context("configure relay TLS cert/key")?;
        http_cfg.tls_config = Some(Arc::new(tls_cfg));
    }

    let listener = TcpListener::bind(cli.listen)
        .await
        .with_context(|| format!("bind relay listener {}", cli.listen))?;
    let relay_server =
        RelayHttpServer::spawn_with_listener(listener, http_cfg, router, metrics.clone())
            .context("start public relay HTTP(S) server")?;

    if notify_systemd_ready().unwrap_or(false) {
        info!("sent systemd READY=1 notification");
    }

    shutdown_signal().await;
    info!("graceful shutdown initiated");

    relay_server.shutdown().await;
    if let Some(qad) = qad_server {
        qad.shutdown().await;
    }
    admin_server.shutdown().await;
    info!("hogman-relay stopped cleanly");
    Ok(())
}

fn validate_admin_tls_args(cli: &Cli) -> anyhow::Result<()> {
    match (&cli.admin_tls_cert, &cli.admin_tls_key) {
        (Some(_), Some(_)) => {
            if cli.admin_client_ca.is_none() && !cli.admin_client_pins.is_empty() {
                bail!("--admin-client-pin requires --admin-client-ca for mTLS verification");
            }
            Ok(())
        }
        (None, None) => {
            if cli.admin_client_ca.is_some() || !cli.admin_client_pins.is_empty() {
                bail!(
                    "--admin-client-ca and --admin-client-pin require --admin-tls-cert and --admin-tls-key"
                );
            }
            if !cli.allow_insecure_admin_http {
                bail!(
                    "refusing plaintext HTTP on admin server: specify --admin-tls-cert and --admin-tls-key (or pass --allow-insecure-admin-http explicitly)"
                );
            }
            Ok(())
        }
        _ => bail!("both --admin-tls-cert and --admin-tls-key must be specified together"),
    }
}

fn load_acl_bearer_token(
    cli_token: Option<&str>,
    token_file: Option<&Path>,
) -> anyhow::Result<String> {
    match (cli_token, token_file) {
        (Some(_), Some(_)) => {
            bail!("specify either --acl-bearer-token-file or --acl-bearer-token, not both");
        }
        (None, None) => {
            bail!("one of --acl-bearer-token-file or --acl-bearer-token is required");
        }
        (Some(raw), None) => {
            let trimmed = raw.trim_end_matches(&['\r', '\n'][..]);
            if trimmed.trim().is_empty() {
                bail!("--acl-bearer-token must not be empty");
            }
            Ok(trimmed.to_owned())
        }
        (None, Some(path)) => read_bearer_token_file(path),
    }
}

fn read_bearer_token_file(path: &Path) -> anyhow::Result<String> {
    let lstat = std::fs::symlink_metadata(path)
        .with_context(|| format!("stat ACL bearer token file '{}'", path.display()))?;
    if !lstat.file_type().is_file() {
        bail!(
            "ACL bearer token file '{}' must be a regular file (symlinks and directories refused)",
            path.display()
        );
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = lstat.permissions().mode() & 0o777;
        if mode != 0o600 && mode != 0o400 {
            bail!(
                "ACL bearer token file '{}' has insecure permissions {:04o}; expected 0600",
                path.display(),
                mode
            );
        }
    }

    let mut file = File::open(path)
        .with_context(|| format!("open ACL bearer token file '{}'", path.display()))?;
    let fstat = file
        .metadata()
        .with_context(|| format!("fstat ACL bearer token file '{}'", path.display()))?;
    if !fstat.file_type().is_file() {
        bail!(
            "ACL bearer token file '{}' is not a regular file",
            path.display()
        );
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if lstat.dev() != fstat.dev() || lstat.ino() != fstat.ino() {
            bail!(
                "ACL bearer token file '{}' changed while opening",
                path.display()
            );
        }
        let mode = fstat.permissions().mode() & 0o777;
        if mode != 0o600 && mode != 0o400 {
            bail!(
                "ACL bearer token file '{}' has insecure permissions {:04o}; expected 0600",
                path.display(),
                mode
            );
        }
    }

    let mut buf = String::new();
    file.by_ref()
        .take(4096)
        .read_to_string(&mut buf)
        .with_context(|| format!("read ACL bearer token file '{}'", path.display()))?;
    let token = buf.trim_end_matches(&['\r', '\n'][..]);
    if token.trim().is_empty() {
        bail!(
            "ACL bearer token file '{}' must not be empty",
            path.display()
        );
    }
    Ok(token.to_owned())
}

fn load_certs_pem(cert_path: &Path) -> anyhow::Result<Vec<CertificateDer<'static>>> {
    let mut cert_reader = BufReader::new(
        File::open(cert_path).with_context(|| format!("open cert '{}'", cert_path.display()))?,
    );
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<std::result::Result<_, _>>()
        .context("parse PEM certificates")?;
    if certs.is_empty() {
        bail!("no certificates found in '{}'", cert_path.display());
    }
    Ok(certs)
}

fn load_tls_pem(
    cert_path: &Path,
    key_path: &Path,
) -> anyhow::Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
    let certs = load_certs_pem(cert_path)?;

    let mut key_reader = BufReader::new(
        File::open(key_path).with_context(|| format!("open key '{}'", key_path.display()))?,
    );
    let key = rustls_pemfile::private_key(&mut key_reader)
        .context("parse PEM private key")?
        .ok_or_else(|| anyhow::anyhow!("no private key found in '{}'", key_path.display()))?;
    Ok((certs, key))
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redteam_a_m4_cli_parses_admin_tls_and_mtls_pin_flags() {
        let pin = "ab".repeat(32);
        let cli = Cli::try_parse_from([
            "hogman-relay",
            "--relay-url",
            "https://relay.example.com",
            "--acl-bearer-token",
            "secret-token",
            "--admin-tls-cert",
            "/etc/hogman/admin.crt",
            "--admin-tls-key",
            "/etc/hogman/admin.key",
            "--admin-client-ca",
            "/etc/hogman/ca.crt",
            "--admin-client-pin",
            &pin,
        ])
        .expect("CLI should parse admin TLS/mTLS flags");
        assert_eq!(
            cli.admin_tls_cert.as_deref(),
            Some(Path::new("/etc/hogman/admin.crt"))
        );
        assert_eq!(
            cli.admin_tls_key.as_deref(),
            Some(Path::new("/etc/hogman/admin.key"))
        );
        assert_eq!(
            cli.admin_client_ca.as_deref(),
            Some(Path::new("/etc/hogman/ca.crt"))
        );
        assert_eq!(cli.admin_client_pins, vec![pin]);
        assert!(validate_admin_tls_args(&cli).is_ok());
    }

    #[test]
    fn swinherd_4322_12_admin_plaintext_http_refused_unless_explicitly_opted_in() {
        let cli_no_tls = Cli::try_parse_from([
            "hogman-relay",
            "--relay-url",
            "https://relay.example.com",
            "--acl-bearer-token-file",
            "/etc/hogman/acl.token",
        ])
        .expect("CLI parses without admin TLS flags");
        assert!(!cli_no_tls.allow_insecure_admin_http);
        let err = validate_admin_tls_args(&cli_no_tls)
            .expect_err("plaintext admin HTTP must be refused by default");
        assert!(
            err.to_string().contains("--allow-insecure-admin-http"),
            "unexpected error: {err}"
        );

        let cli_opt_in = Cli::try_parse_from([
            "hogman-relay",
            "--relay-url",
            "https://relay.example.com",
            "--acl-bearer-token-file",
            "/etc/hogman/acl.token",
            "--allow-insecure-admin-http",
        ])
        .expect("CLI parses with explicit --allow-insecure-admin-http");
        assert!(cli_opt_in.allow_insecure_admin_http);
        assert!(validate_admin_tls_args(&cli_opt_in).is_ok());
    }

    #[test]
    fn swinherd_4322_12_acl_bearer_token_file_validates_0600_and_rejects_bad_perms() {
        use std::io::Write;
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "hogman-relay-token-test-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("acl.token");
        {
            let mut f = File::create(&path).unwrap();
            writeln!(f, "super-secret-bearer-token").unwrap();
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // Group/world-readable 0644 must be rejected!
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
            let err = load_acl_bearer_token(None, Some(&path))
                .expect_err("0644 token file must be rejected");
            assert!(err.to_string().contains("0600"), "unexpected error: {err}");

            // Executable 0700 must be rejected!
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
            assert!(load_acl_bearer_token(None, Some(&path)).is_err());

            // Symlink pointing to a 0600 file must also be rejected!
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
            let link = dir.join("acl-link.token");
            std::os::unix::fs::symlink(&path, &link).unwrap();
            assert!(
                load_acl_bearer_token(None, Some(&link)).is_err(),
                "symlink token file must be rejected"
            );

            // Exact 0600 regular file succeeds and trims trailing newline.
            let loaded = load_acl_bearer_token(None, Some(&path))
                .expect("0600 regular token file should load");
            assert_eq!(loaded, "super-secret-bearer-token");
        }

        // Specifying both CLI token and token file is rejected.
        assert!(load_acl_bearer_token(Some("abc"), Some(&path)).is_err());
        // Specifying neither is rejected.
        assert!(load_acl_bearer_token(None, None).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
