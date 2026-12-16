#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, bail};
use clap::Parser;
use hogman_registry::api::{
    DEFAULT_GENESIS_MAX_GLOBAL_PER_WINDOW, DEFAULT_GENESIS_MAX_PER_IP_PER_WINDOW,
    DEFAULT_GENESIS_RATE_WINDOW_SECS, PublicApiConfig, PublicApiState, build_public_router,
};
use hogman_registry::billing::BillingProofVerifier;
use hogman_registry::internal_api::{
    InternalApiState, InternalMtlsServer, RolePinRegistry, build_internal_mtls_server_config,
    load_certs_pem, load_private_key_pem, parse_sha256_pin_list,
};
use hogman_registry::relay_sync::{
    DEFAULT_RECONCILE_INTERVAL, DEFAULT_SYNC_PUSH_TIMEOUT, Ns1TargetConfig, RelaySyncService,
    RelayTargetConfig, build_pinned_mtls_client_config,
};
use hogman_registry::store::{RegistryStore, StoreConfig};
use hogman_registry::{DEFAULT_FREE_MAX_DEVICES, ensure_crypto_provider, unix_now_secs};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(
    name = "hogman-registry",
    version = hogman_registry::CRATE_VERSION,
    about = "Hogman V2 payload-blind GroupID-partitioned authority log, wrap store, and pinned mTLS internal registry"
)]
struct Cli {
    /// SQLite database path (WAL mode, GroupID-partitioned schema).
    #[arg(long, env = "HOGMAN_REGISTRY_DB", default_value = "/var/lib/hogman-registry/registry.sqlite")]
    db_path: PathBuf,

    /// Public HTTP bind address for client / `hostd` endpoints (`/v2/pens/...`).
    #[arg(long, env = "HOGMAN_REGISTRY_LISTEN", default_value = "0.0.0.0:8080")]
    listen: SocketAddr,

    /// Canonical public relay URL(s) in the fleet (comma-separated or repeatable).
    #[arg(long = "fleet-relay-url", env = "HOGMAN_REGISTRY_FLEET_RELAY_URLS", value_delimiter = ',')]
    fleet_relay_urls: Vec<String>,

    /// Maximum active devices allowed on Free pens before blocking new `AddDevice`.
    #[arg(long, env = "HOGMAN_REGISTRY_FREE_MAX_DEVICES", default_value_t = DEFAULT_FREE_MAX_DEVICES)]
    free_max_devices: usize,

    /// Optional internal relay ACL push target spec: `<public_relay_url>|<admin_base_url>|<bearer_token>` (repeatable).
    #[arg(long = "relay-target", env = "HOGMAN_REGISTRY_RELAY_TARGETS", value_delimiter = ',')]
    relay_targets: Vec<String>,

    /// Optional client certificate PEM used by registry when calling `https://` relay admin endpoints.
    #[arg(long = "relay-mtls-cert", env = "HOGMAN_REGISTRY_RELAY_MTLS_CERT")]
    relay_mtls_cert: Option<PathBuf>,

    /// Optional client private key PEM used by registry when calling `https://` relay admin endpoints.
    #[arg(long = "relay-mtls-key", env = "HOGMAN_REGISTRY_RELAY_MTLS_KEY")]
    relay_mtls_key: Option<PathBuf>,

    /// Optional CA PEM verifying `hogman-relay` internal admin server certificates.
    #[arg(long = "relay-ca", env = "HOGMAN_REGISTRY_RELAY_CA")]
    relay_ca: Option<PathBuf>,

    /// Optional 64-hex SHA-256 leaf pin(s) for `hogman-relay` internal admin server certs (comma-separated or repeatable).
    #[arg(long = "relay-pin", env = "HOGMAN_REGISTRY_RELAY_PINS_SHA256", value_delimiter = ',')]
    relay_pins: Vec<String>,

    /// Optional shared Bearer admission token required on `POST /v2/pens`.
    #[arg(long, env = "HOGMAN_REGISTRY_GENESIS_ADMISSION_TOKEN")]
    genesis_admission_token: Option<String>,

    /// Maximum `POST /v2/pens` Genesis creations allowed per source IP per window (`0` disables).
    #[arg(long, env = "HOGMAN_REGISTRY_GENESIS_MAX_PER_IP", default_value_t = DEFAULT_GENESIS_MAX_PER_IP_PER_WINDOW)]
    genesis_max_per_ip: usize,

    /// Maximum `POST /v2/pens` Genesis creations allowed globally per window (`0` disables).
    #[arg(long, env = "HOGMAN_REGISTRY_GENESIS_MAX_GLOBAL", default_value_t = DEFAULT_GENESIS_MAX_GLOBAL_PER_WINDOW)]
    genesis_max_global: usize,

    /// Sliding window duration (seconds) for `POST /v2/pens` Genesis rate limiting.
    #[arg(long, env = "HOGMAN_REGISTRY_GENESIS_RATE_WINDOW_SECS", default_value_t = DEFAULT_GENESIS_RATE_WINDOW_SECS)]
    genesis_rate_window_secs: i64,

    /// Optional internal TLS 1.3 pinned mTLS listener bind address (`/internal/v2/...`).
    #[arg(long, env = "HOGMAN_REGISTRY_INTERNAL_LISTEN")]
    internal_listen: Option<SocketAddr>,

    /// Server certificate PEM for internal TLS 1.3 mTLS listener.
    #[arg(long, env = "HOGMAN_REGISTRY_INTERNAL_CERT")]
    internal_cert: Option<PathBuf>,

    /// Server private key PEM for internal TLS 1.3 mTLS listener.
    #[arg(long, env = "HOGMAN_REGISTRY_INTERNAL_KEY")]
    internal_key: Option<PathBuf>,

    /// Internal client CA PEM verifying `ns1` and `billing` client certificates.
    #[arg(long, env = "HOGMAN_REGISTRY_INTERNAL_CA")]
    internal_ca: Option<PathBuf>,

    /// Comma-separated 64-hex SHA-256 client certificate pin(s) authorized for the `ns1` role.
    #[arg(long, env = "HOGMAN_REGISTRY_NS1_PINS_SHA256", default_value = "")]
    ns1_pins_sha256: String,

    /// Comma-separated 64-hex SHA-256 client certificate pin(s) authorized for the `billing` role.
    #[arg(long, env = "HOGMAN_REGISTRY_BILLING_PINS_SHA256", default_value = "")]
    billing_pins_sha256: String,

    /// Path to `payment-proof.pub` PKIX PEM (or raw 64-hex) Ed25519 billing proof verifying key.
    #[arg(long, env = "HOGMAN_REGISTRY_BILLING_PUBKEY_PATH")]
    billing_pubkey_path: Option<PathBuf>,

    /// Optional `ns1` internal base URL for `POST /v1/revoke-host`.
    #[arg(long, env = "HOGMAN_REGISTRY_NS1_REVOKE_URL")]
    ns1_revoke_url: Option<String>,

    /// Optional client cert PEM used by registry when calling `ns1` `POST /v1/revoke-host`.
    #[arg(long, env = "HOGMAN_REGISTRY_NS1_CLIENT_CERT")]
    ns1_client_cert: Option<PathBuf>,

    /// Optional client key PEM used by registry when calling `ns1` `POST /v1/revoke-host`.
    #[arg(long, env = "HOGMAN_REGISTRY_NS1_CLIENT_KEY")]
    ns1_client_key: Option<PathBuf>,

    /// Optional CA PEM verifying `ns1`'s server cert.
    #[arg(long, env = "HOGMAN_REGISTRY_NS1_CA")]
    ns1_ca: Option<PathBuf>,

    /// Optional comma-separated 64-hex SHA-256 leaf pin(s) for `ns1`'s server cert.
    #[arg(long, env = "HOGMAN_REGISTRY_NS1_SERVER_PINS_SHA256")]
    ns1_server_pins_sha256: Option<String>,

    /// Periodic 30-day retention GC interval in seconds.
    #[arg(long, env = "HOGMAN_REGISTRY_GC_INTERVAL_SECS", default_value_t = 3600)]
    gc_interval_secs: u64,
}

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
    let internal_server = if let Some(internal_addr) = cli.internal_listen {
        let cert_path = cli
            .internal_cert
            .as_deref()
            .context("--internal-cert is required when --internal-listen is set")?;
        let key_path = cli
            .internal_key
            .as_deref()
            .context("--internal-key is required when --internal-listen is set")?;
        let ca_path = cli
            .internal_ca
            .as_deref()
            .context("--internal-ca is required when --internal-listen is set")?;
        let billing_pk_path = cli
            .billing_pubkey_path
            .as_deref()
            .context("--billing-pubkey-path is required when --internal-listen is set")?;

        let server_certs = load_certs_pem(cert_path).context("load internal server cert")?;
        let server_key = load_private_key_pem(key_path).context("load internal server key")?;
        let ca_certs = load_certs_pem(ca_path).context("load internal client CA")?;
        let ns1_pins = parse_sha256_pin_list(&cli.ns1_pins_sha256, "ns1_pins_sha256")
            .context("parse --ns1-pins-sha256")?;
        let billing_pins =
            parse_sha256_pin_list(&cli.billing_pins_sha256, "billing_pins_sha256")
                .context("parse --billing-pins-sha256")?;
        let pin_registry =
            Arc::new(RolePinRegistry::new(ns1_pins, billing_pins).context("role pin registry")?);

        let billing_pk_raw = std::fs::read_to_string(billing_pk_path)
            .with_context(|| format!("read billing pubkey {}", billing_pk_path.display()))?;
        let billing_verifier = Arc::new(
            BillingProofVerifier::from_pem_or_hex(&billing_pk_raw)
                .context("parse billing verifying key")?,
        );

        let tls_cfg =
            build_internal_mtls_server_config(server_certs, server_key, ca_certs, pin_registry.clone())
                .context("build internal TLS 1.3 mTLS server config")?;
        let internal_state = InternalApiState::new(
            store.clone(),
            billing_verifier,
            relay_sync.clone(),
            pin_registry,
        );
        Some(
            InternalMtlsServer::spawn(internal_addr, tls_cfg, internal_state)
                .await
                .context("start internal mTLS server")?,
        )
    } else {
        None
    };

    // Start background 60 s relay ACL reconciliation and 30-day retention GC loops.
    let bg_cancel = CancellationToken::new();
    let reconcile_handle = spawn_reconcile_task(relay_sync.clone(), bg_cancel.clone());
    let gc_handle = spawn_gc_task(
        store.clone(),
        Duration::from_secs(cli.gc_interval_secs.max(60)),
        bg_cancel.clone(),
    );

    // Start public HTTP listener with peer ConnectInfo for per-IP Genesis rate limiting.
    let public_cfg = PublicApiConfig {
        genesis_rate_window_secs: cli.genesis_rate_window_secs,
        genesis_max_per_ip_per_window: cli.genesis_max_per_ip,
        genesis_max_global_per_window: cli.genesis_max_global,
        genesis_admission_token: cli.genesis_admission_token.clone(),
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
    info!(listen = %public_listener.local_addr()?, "hogman-registry public API listening");

    if notify_systemd_ready().unwrap_or(false) {
        info!("sent systemd READY=1 notification");
    }

    axum::serve(
        public_listener,
        public_router.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await
    .context("public HTTP server failed")?;

    info!("graceful shutdown initiated");
    bg_cancel.cancel();
    let _ = reconcile_handle.await;
    let _ = gc_handle.await;
    if let Some(srv) = internal_server {
        srv.shutdown().await;
    }
    info!("hogman-registry stopped cleanly");
    Ok(())
}

fn parse_relay_targets(cli: &Cli) -> anyhow::Result<Vec<RelayTargetConfig>> {
    let mut parsed_targets = Vec::with_capacity(cli.relay_targets.len());
    for raw in &cli.relay_targets {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let parts: Vec<&str> = trimmed.split('|').collect();
        if parts.len() < 2 || parts.len() > 3 {
            bail!(
                "invalid --relay-target {trimmed:?} (expected <relay_url>|<admin_base_url>[|<bearer_token>])"
            );
        }
        let bearer = parts
            .get(2)
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        parsed_targets.push((
            parts[0].trim().to_owned(),
            parts[1].trim().to_owned(),
            bearer,
        ));
    }

    let mut pins = Vec::new();
    for raw_pin in &cli.relay_pins {
        pins.extend(parse_sha256_pin_list(raw_pin, "relay_pin").context("parse --relay-pin")?);
    }

    let any_https = parsed_targets
        .iter()
        .any(|(_, admin_url, _)| admin_url.starts_with("https://"));
    let any_mtls_flag = cli.relay_mtls_cert.is_some()
        || cli.relay_mtls_key.is_some()
        || cli.relay_ca.is_some()
        || !pins.is_empty();

    let relay_tls_cfg = if any_https || any_mtls_flag {
        let cert = cli
            .relay_mtls_cert
            .as_deref()
            .context("--relay-mtls-cert is required for https --relay-target or relay mTLS")?;
        let key = cli
            .relay_mtls_key
            .as_deref()
            .context("--relay-mtls-key is required for https --relay-target or relay mTLS")?;
        let ca = cli
            .relay_ca
            .as_deref()
            .context("--relay-ca is required for https --relay-target or relay mTLS")?;
        if pins.is_empty() {
            bail!("--relay-pin is required for https --relay-target or relay mTLS");
        }
        Some(
            build_pinned_mtls_client_config(
                load_certs_pem(cert).context("load --relay-mtls-cert")?,
                load_private_key_pem(key).context("load --relay-mtls-key")?,
                load_certs_pem(ca).context("load --relay-ca")?,
                pins,
            )
            .context("build pinned TLS 1.3 relay mTLS client config")?,
        )
    } else {
        None
    };

    let out = parsed_targets
        .into_iter()
        .map(|(relay_url, admin_base_url, bearer_token)| {
            let tls_config = if admin_base_url.starts_with("https://") {
                relay_tls_cfg.clone()
            } else {
                None
            };
            RelayTargetConfig {
                relay_url,
                admin_base_url,
                bearer_token,
                tls_config,
            }
        })
        .collect();
    Ok(out)
}

fn build_ns1_target(cli: &Cli) -> anyhow::Result<Option<Ns1TargetConfig>> {
    let Some(ref base_url) = cli.ns1_revoke_url else {
        return Ok(None);
    };
    let tls_config = if base_url.starts_with("https://") {
        let cert = cli
            .ns1_client_cert
            .as_deref()
            .context("--ns1-client-cert required for https --ns1-revoke-url")?;
        let key = cli
            .ns1_client_key
            .as_deref()
            .context("--ns1-client-key required for https --ns1-revoke-url")?;
        let ca = cli
            .ns1_ca
            .as_deref()
            .context("--ns1-ca required for https --ns1-revoke-url")?;
        let pins_raw = cli
            .ns1_server_pins_sha256
            .as_deref()
            .context("--ns1-server-pins-sha256 required for https --ns1-revoke-url")?;
        let pins = parse_sha256_pin_list(pins_raw, "ns1_server_pins_sha256")?;
        Some(build_pinned_mtls_client_config(
            load_certs_pem(cert)?,
            load_private_key_pem(key)?,
            load_certs_pem(ca)?,
            pins,
        )?)
    } else {
        None
    };

    Ok(Some(Ns1TargetConfig {
        base_url: base_url.clone(),
        tls_config,
        timeout: Duration::from_secs(3),
    }))
}

fn spawn_reconcile_task(
    relay_sync: Arc<RelaySyncService>,
    cancel: CancellationToken,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        if relay_sync.relay_count() == 0 {
            return;
        }
        let mut interval = tokio::time::interval(DEFAULT_RECONCILE_INTERVAL);
        interval.tick().await;
        loop {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                _ = interval.tick() => {
                    if let Err(err) = relay_sync.push_full_snapshot_all().await {
                        warn!(%err, "periodic relay ACL snapshot reconciliation failed");
                    }
                }
            }
        }
    })
}

fn spawn_gc_task(
    store: Arc<RegistryStore>,
    interval_dur: Duration,
    cancel: CancellationToken,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(interval_dur);
        interval.tick().await;
        loop {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                _ = interval.tick() => {
                    match store.gc_expired(unix_now_secs()) {
                        Ok(rep) => {
                            if rep.log_entries_deleted > 0
                                || rep.wrap_blobs_deleted > 0
                                || rep.checkpoint_blobs_deleted > 0
                                || rep.pending_invites_deleted > 0
                            {
                                info!(?rep, "30-day retention GC removed expired rows");
                            }
                        }
                        Err(err) => warn!(%err, "30-day retention GC failed"),
                    }
                }
            }
        }
    })
}

fn notify_systemd_ready() -> std::io::Result<bool> {
    #[cfg(unix)]
    {
        use std::os::unix::net::UnixDatagram;
        let Some(socket_path) = std::env::var_os("NOTIFY_SOCKET") else {
            return Ok(false);
        };
        if socket_path.is_empty() {
            return Ok(false);
        }
        let sock = UnixDatagram::unbound()?;
        sock.send_to(b"READY=1\n", socket_path)?;
        Ok(true)
    }
    #[cfg(not(unix))]
    {
        Ok(false)
    }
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
    use std::net::{IpAddr, Ipv4Addr};
    use rcgen::{
        BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose,
        IsCa, Issuer, KeyIdMethod, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, SanType,
    };

    #[test]
    fn relay_mtls_cli_flags_build_pinned_tls13_client_config_and_fail_closed() {
        ensure_crypto_provider();
        let tmp_dir = std::env::temp_dir().join(format!(
            "hogman-reg-main-mtls-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&tmp_dir).unwrap();

        let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        ca_params.key_identifier_method = KeyIdMethod::PreSpecified(vec![1, 2, 3, 4]);
        let mut ca_dn = DistinguishedName::new();
        ca_dn.push(DnType::CommonName, "relay-test-ca");
        ca_params.distinguished_name = ca_dn;
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();

        let mut issuer_params = CertificateParams::default();
        issuer_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        issuer_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        issuer_params.key_identifier_method = KeyIdMethod::PreSpecified(vec![1, 2, 3, 4]);
        let mut issuer_dn = DistinguishedName::new();
        issuer_dn.push(DnType::CommonName, "relay-test-ca");
        issuer_params.distinguished_name = issuer_dn;
        let issuer = Issuer::new(issuer_params, ca_key);

        let srv_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut srv_params = CertificateParams::default();
        srv_params.subject_alt_names = vec![SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST))];
        srv_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let srv_cert = srv_params.signed_by(&srv_key, &issuer).unwrap();
        let srv_pin_hex = hogman_registry::sha256_hex(srv_cert.der().as_ref());

        let cli_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut cli_params = CertificateParams::default();
        cli_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let cli_cert = cli_params.signed_by(&cli_key, &issuer).unwrap();

        let ca_path = tmp_dir.join("ca.pem");
        let cert_path = tmp_dir.join("client.pem");
        let key_path = tmp_dir.join("client.key");
        std::fs::write(&ca_path, ca_cert.pem()).unwrap();
        std::fs::write(&cert_path, cli_cert.pem()).unwrap();
        std::fs::write(&key_path, cli_key.serialize_pem()).unwrap();

        // 1. Valid https relay target + all 4 --relay-mtls-* flags builds real TLS 1.3 ClientConfig.
        let cli = Cli::try_parse_from([
            "hogman-registry",
            "--fleet-relay-url",
            "https://relay-1.example",
            "--relay-target",
            "https://relay-1.example|https://127.0.0.1:9443|secret-tok",
            "--relay-mtls-cert",
            cert_path.to_str().unwrap(),
            "--relay-mtls-key",
            key_path.to_str().unwrap(),
            "--relay-ca",
            ca_path.to_str().unwrap(),
            "--relay-pin",
            &srv_pin_hex,
        ])
        .unwrap();
        let targets = parse_relay_targets(&cli).unwrap();
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].relay_url, "https://relay-1.example");
        assert_eq!(targets[0].admin_base_url, "https://127.0.0.1:9443");
        assert_eq!(targets[0].bearer_token.as_deref(), Some("secret-tok"));
        assert!(
            targets[0].tls_config.is_some(),
            "https relay target must carry real pinned TLS 1.3 ClientConfig"
        );

        // 2. https relay target WITHOUT --relay-mtls-* flags MUST fail closed.
        let cli_missing = Cli::try_parse_from([
            "hogman-registry",
            "--fleet-relay-url",
            "https://relay-1.example",
            "--relay-target",
            "https://relay-1.example|https://127.0.0.1:9443|secret-tok",
        ])
        .unwrap();
        assert!(parse_relay_targets(&cli_missing).is_err());

        // 3. Partial --relay-mtls-* flags (missing --relay-pin) MUST fail closed.
        let cli_partial = Cli::try_parse_from([
            "hogman-registry",
            "--fleet-relay-url",
            "https://relay-1.example",
            "--relay-target",
            "https://relay-1.example|https://127.0.0.1:9443",
            "--relay-mtls-cert",
            cert_path.to_str().unwrap(),
            "--relay-mtls-key",
            key_path.to_str().unwrap(),
            "--relay-ca",
            ca_path.to_str().unwrap(),
        ])
        .unwrap();
        assert!(parse_relay_targets(&cli_partial).is_err());

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
}
