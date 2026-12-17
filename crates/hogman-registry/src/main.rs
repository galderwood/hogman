#![forbid(unsafe_code)]

use std::fs::OpenOptions;
use std::io::Read;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
#[cfg(unix)]
use std::sync::OnceLock;
use std::time::Duration;

use anyhow::{Context, bail};
use clap::Parser;
use hogman_registry::api::{
    DEFAULT_GENESIS_MAX_GLOBAL_PER_WINDOW, DEFAULT_GENESIS_MAX_PER_IP_PER_WINDOW,
    DEFAULT_GENESIS_RATE_WINDOW_SECS, DEFAULT_MAX_PUBLIC_CONNECTIONS, DEFAULT_MAX_SSE_GLOBAL,
    DEFAULT_MAX_SSE_PER_CALLER, DEFAULT_MAX_SSE_PER_PEN, PublicApiConfig, PublicApiState,
    PublicHttpServer, PublicServerConfig, build_public_router, normalize_authority,
};
use hogman_registry::billing::BillingProofVerifier;
use hogman_registry::internal_api::{
    InternalApiState, InternalMtlsServer, RolePinRegistry, build_internal_mtls_server_config,
    load_certs_pem, load_private_key_pem, parse_sha256_pin_list,
};
use hogman_registry::relay_sync::{
    DEFAULT_RECONCILE_INTERVAL, DEFAULT_SYNC_PUSH_TIMEOUT, Ns1TargetConfig, RelaySyncService,
    RelayTargetConfig, build_pinned_mtls_client_config, validate_target_url,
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

    /// Optional internal relay ACL push target spec: `<public_relay_url>|<admin_base_url>[|<bearer_token>]` (repeatable).
    /// Prefer `--acl-bearer-token-file` over inline `|<bearer_token>` so secrets do not appear in argv.
    #[arg(long = "relay-target", env = "HOGMAN_REGISTRY_RELAY_TARGETS", value_delimiter = ',')]
    relay_targets: Vec<String>,

    /// Path to a `0600`/`0400` regular file containing the Bearer token sent to `--relay-target`
    /// admin endpoints (mutually exclusive with inline `|<bearer_token>` in `--relay-target`; `#4322 #12`).
    #[arg(long = "acl-bearer-token-file", env = "HOGMAN_REGISTRY_ACL_BEARER_TOKEN_FILE")]
    acl_bearer_token_file: Option<PathBuf>,

    /// Explicitly permit plaintext `http://` URLs for `--relay-target` admin endpoints and
    /// `--ns1-revoke-url`, restricted strictly to loopback hosts (`127.0.0.1`, `::1`, `localhost`)
    /// (refused by default; `#4322 #12`, `#4324`).
    #[arg(long = "allow-insecure-http", env = "HOGMAN_REGISTRY_ALLOW_INSECURE_HTTP", default_value_t = false)]
    allow_insecure_http: bool,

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
    /// Prefer `--genesis-admission-token-file` in production so secrets do not appear in argv.
    #[arg(long, env = "HOGMAN_REGISTRY_GENESIS_ADMISSION_TOKEN")]
    genesis_admission_token: Option<String>,

    /// Path to a `0600`/`0400` regular file containing the shared Bearer admission token for
    /// `POST /v2/pens` (mutually exclusive with `--genesis-admission-token`; `#4322 #12`).
    #[arg(
        long = "genesis-admission-token-file",
        env = "HOGMAN_REGISTRY_GENESIS_ADMISSION_TOKEN_FILE"
    )]
    genesis_admission_token_file: Option<PathBuf>,

    /// Required canonical public registry authority (`host` or `host:port`) enforced in Ed25519
    /// request-proof signatures to prevent staging↔prod replay (`#4322`, `#4324`).
    #[arg(long = "public-authority", env = "HOGMAN_REGISTRY_PUBLIC_AUTHORITY")]
    public_authority: String,

    /// Maximum concurrent public TCP connections accepted on `--listen` (`#4322 #10`).
    #[arg(
        long = "max-public-connections",
        env = "HOGMAN_REGISTRY_MAX_PUBLIC_CONNECTIONS",
        default_value_t = DEFAULT_MAX_PUBLIC_CONNECTIONS
    )]
    max_public_connections: usize,

    /// Maximum concurrent SSE `/watch` streams allowed per pen (`#4322 #10`).
    #[arg(
        long = "max-sse-per-pen",
        env = "HOGMAN_REGISTRY_MAX_SSE_PER_PEN",
        default_value_t = DEFAULT_MAX_SSE_PER_PEN
    )]
    max_sse_per_pen: usize,

    /// Maximum concurrent SSE `/watch` streams allowed per verified caller public key (`#4324`).
    #[arg(
        long = "max-sse-per-caller",
        env = "HOGMAN_REGISTRY_MAX_SSE_PER_CALLER",
        default_value_t = DEFAULT_MAX_SSE_PER_CALLER
    )]
    max_sse_per_caller: usize,

    /// Maximum concurrent SSE `/watch` streams allowed globally (`#4322 #10`, `#4324`).
    /// Must be strictly less than `--max-public-connections`.
    #[arg(
        long = "max-sse-global",
        env = "HOGMAN_REGISTRY_MAX_SSE_GLOBAL",
        default_value_t = DEFAULT_MAX_SSE_GLOBAL
    )]
    max_sse_global: usize,

    /// Per-request handler timeout in seconds for non-SSE public routes (`#4322 #10`).
    #[arg(
        long = "public-request-timeout-secs",
        env = "HOGMAN_REGISTRY_PUBLIC_REQUEST_TIMEOUT_SECS",
        default_value_t = 30
    )]
    public_request_timeout_secs: u64,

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

/// Maximum permitted size (in bytes) for secret token files (`#4324`).
/// Files exceeding this cap fail closed instead of being silently truncated.
const MAX_TOKEN_FILE_BYTES: usize = 4096;

#[cfg(any(
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
const OPEN_NOFOLLOW_FLAG: i32 = 0x0100;
#[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
const OPEN_NOFOLLOW_FLAG: i32 = 0o100_000; // 0x8000 (Linux ARM/AArch64 O_NOFOLLOW)
#[cfg(all(
    target_os = "linux",
    not(any(target_arch = "aarch64", target_arch = "arm"))
))]
const OPEN_NOFOLLOW_FLAG: i32 = 0o400_000; // 0x20000 (Linux x86_64 O_NOFOLLOW)

fn validate_public_authority(raw: &str) -> anyhow::Result<String> {
    if raw.trim().is_empty() {
        bail!("--public-authority (HOGMAN_REGISTRY_PUBLIC_AUTHORITY) is required and must not be empty");
    }
    normalize_authority(raw).with_context(|| format!("invalid --public-authority {raw:?}"))
}

fn validate_public_limits(
    max_public_connections: usize,
    max_sse_global: usize,
    max_sse_per_pen: usize,
    max_sse_per_caller: usize,
) -> anyhow::Result<()> {
    if max_public_connections == 0 {
        bail!("--max-public-connections must be >= 1");
    }
    if max_sse_global == 0 {
        bail!("--max-sse-global must be >= 1");
    }
    if max_sse_per_pen == 0 {
        bail!("--max-sse-per-pen must be >= 1");
    }
    if max_sse_per_caller == 0 {
        bail!("--max-sse-per-caller must be >= 1");
    }
    if max_sse_global >= max_public_connections {
        bail!(
            "--max-sse-global ({max_sse_global}) must be strictly less than --max-public-connections ({max_public_connections}) so SSE watch streams cannot starve normal API traffic"
        );
    }
    Ok(())
}

#[cfg(unix)]
fn current_uid() -> anyhow::Result<u32> {
    static CACHED_UID: OnceLock<u32> = OnceLock::new();
    if let Some(&uid) = CACHED_UID.get() {
        return Ok(uid);
    }

    #[cfg(target_os = "linux")]
    let uid: u32 = {
        let status = std::fs::read_to_string("/proc/self/status")
            .context("read /proc/self/status to determine effective uid")?;
        let line = status
            .lines()
            .find(|l| l.starts_with("Uid:"))
            .ok_or_else(|| anyhow::anyhow!("missing Uid: line in /proc/self/status"))?;
        let mut fields = line.trim_start_matches("Uid:").split_whitespace();
        let _real = fields
            .next()
            .ok_or_else(|| anyhow::anyhow!("malformed Uid: line in /proc/self/status"))?;
        let eff = fields
            .next()
            .ok_or_else(|| anyhow::anyhow!("missing effective uid in /proc/self/status"))?;
        eff.parse::<u32>()
            .context("parse effective uid from /proc/self/status")?
    };

    #[cfg(not(target_os = "linux"))]
    let uid: u32 = {
        let out = std::process::Command::new("/usr/bin/id")
            .arg("-u")
            .output()
            .context("run /usr/bin/id -u to determine current uid")?;
        if !out.status.success() {
            bail!("/usr/bin/id -u failed with status {}", out.status);
        }
        let s = String::from_utf8(out.stdout).context("parse /usr/bin/id -u output as UTF-8")?;
        s.trim()
            .parse::<u32>()
            .context("parse numeric uid from /usr/bin/id -u")?
    };

    let _ = CACHED_UID.set(uid);
    Ok(uid)
}

#[cfg(unix)]
fn validate_secret_file_metadata(
    path: &Path,
    label: &str,
    is_file: bool,
    raw_mode: u32,
    file_uid: u32,
    expected_uid: u32,
) -> anyhow::Result<()> {
    if !is_file {
        bail!(
            "{label} file '{}' must be a regular file (symlinks and directories refused)",
            path.display()
        );
    }
    let mode = raw_mode & 0o777;
    if (mode & 0o077) != 0 || (mode != 0o600 && mode != 0o400) {
        bail!(
            "{label} file '{}' has insecure permissions {:04o}; expected 0600 or 0400",
            path.display(),
            mode
        );
    }
    if file_uid != expected_uid {
        bail!(
            "{label} file '{}' is owned by uid {}, expected current process uid {}",
            path.display(),
            file_uid,
            expected_uid
        );
    }
    Ok(())
}

fn read_secret_file(path: &Path, label: &str) -> anyhow::Result<String> {
    // TOCTOU-free open: refuse symlinks atomically in the kernel via O_NOFOLLOW, then
    // validate fstat metadata on the exact open file descriptor before reading (#4324).
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(OPEN_NOFOLLOW_FLAG);
    }
    let mut file = opts.open(path).with_context(|| {
        format!(
            "open {label} file '{}' (symlinks refused via O_NOFOLLOW)",
            path.display()
        )
    })?;

    let fstat = file
        .metadata()
        .with_context(|| format!("fstat {label} file '{}'", path.display()))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let expected_uid = current_uid()?;
        validate_secret_file_metadata(
            path,
            label,
            fstat.file_type().is_file(),
            fstat.permissions().mode(),
            fstat.uid(),
            expected_uid,
        )?;
    }
    #[cfg(not(unix))]
    {
        if !fstat.file_type().is_file() {
            bail!("{label} file '{}' must be a regular file", path.display());
        }
    }

    if fstat.len() > MAX_TOKEN_FILE_BYTES as u64 {
        bail!(
            "{label} file '{}' exceeds maximum size of {} bytes",
            path.display(),
            MAX_TOKEN_FILE_BYTES
        );
    }

    let mut raw = Vec::new();
    file.by_ref()
        .take((MAX_TOKEN_FILE_BYTES as u64) + 1)
        .read_to_end(&mut raw)
        .with_context(|| format!("read {label} file '{}'", path.display()))?;
    if raw.len() > MAX_TOKEN_FILE_BYTES {
        bail!(
            "{label} file '{}' exceeds maximum size of {} bytes",
            path.display(),
            MAX_TOKEN_FILE_BYTES
        );
    }
    let buf = String::from_utf8(raw)
        .with_context(|| format!("{label} file '{}' is not valid UTF-8", path.display()))?;
    let token = buf.trim_end_matches(&['\r', '\n'][..]);
    if token.trim().is_empty() {
        bail!("{label} file '{}' must not be empty", path.display());
    }
    Ok(token.to_owned())
}

fn load_genesis_admission_token(
    cli_token: Option<&str>,
    token_file: Option<&Path>,
) -> anyhow::Result<Option<String>> {
    match (cli_token, token_file) {
        (Some(_), Some(_)) => {
            bail!(
                "specify either --genesis-admission-token-file or --genesis-admission-token, not both"
            );
        }
        (None, None) => Ok(None),
        (Some(raw), None) => {
            let trimmed = raw.trim_end_matches(&['\r', '\n'][..]);
            if trimmed.trim().is_empty() {
                bail!("--genesis-admission-token must not be empty");
            }
            warn!(
                "Genesis admission token passed via CLI/env; prefer --genesis-admission-token-file"
            );
            Ok(Some(trimmed.to_owned()))
        }
        (None, Some(path)) => Ok(Some(read_secret_file(path, "Genesis admission token")?)),
    }
}

fn parse_relay_targets(cli: &Cli) -> anyhow::Result<Vec<RelayTargetConfig>> {
    let file_bearer_token = match cli.acl_bearer_token_file.as_deref() {
        Some(path) => Some(read_secret_file(path, "ACL bearer token")?),
        None => None,
    };

    let mut parsed_targets = Vec::with_capacity(cli.relay_targets.len());
    let mut saw_inline_bearer = false;
    let mut saw_http_target = false;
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
        let relay_url = parts[0].trim().to_owned();
        let admin_base_url = parts[1].trim().to_owned();
        let parsed_admin = validate_target_url(
            &admin_base_url,
            cli.allow_insecure_http,
            "relay admin_base_url",
        )
        .context("validate --relay-target admin URL")?;
        if parsed_admin.scheme() == "http" {
            saw_http_target = true;
        }

        let inline_bearer = parts
            .get(2)
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        if inline_bearer.is_some() && file_bearer_token.is_some() {
            bail!(
                "specify either --acl-bearer-token-file or an inline bearer token in --relay-target, not both"
            );
        }
        if inline_bearer.is_some() {
            saw_inline_bearer = true;
        }
        let bearer = file_bearer_token.clone().or(inline_bearer);
        parsed_targets.push((relay_url, admin_base_url, bearer));
    }

    if saw_inline_bearer {
        warn!(
            "relay ACL bearer token passed inline via --relay-target; prefer --acl-bearer-token-file"
        );
    }
    if saw_http_target {
        warn!("--allow-insecure-http enabled; relay ACL pushes configured over plaintext http://");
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

    let mut out = Vec::with_capacity(parsed_targets.len());
    for (relay_url, admin_base_url, bearer_token) in parsed_targets {
        let tls_config = if admin_base_url.starts_with("https://") {
            relay_tls_cfg.clone()
        } else {
            None
        };
        let cfg = RelayTargetConfig {
            relay_url,
            admin_base_url,
            bearer_token,
            tls_config,
            allow_insecure_http: cli.allow_insecure_http,
        };
        cfg.validate().context("validate relay target config")?;
        out.push(cfg);
    }
    Ok(out)
}

fn build_ns1_target(cli: &Cli) -> anyhow::Result<Option<Ns1TargetConfig>> {
    let Some(ref base_url) = cli.ns1_revoke_url else {
        return Ok(None);
    };
    let parsed = validate_target_url(base_url, cli.allow_insecure_http, "ns1 revoke URL")
        .context("validate --ns1-revoke-url")?;
    let tls_config = if parsed.scheme() == "https" {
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
        warn!("--allow-insecure-http enabled; ns1 revoke-host configured over plaintext http://");
        None
    };

    let cfg = Ns1TargetConfig {
        base_url: base_url.clone(),
        tls_config,
        timeout: Duration::from_secs(3),
        allow_insecure_http: cli.allow_insecure_http,
    };
    cfg.validate().context("validate ns1 target config")?;
    Ok(Some(cfg))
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
            "--public-authority",
            "registry.example",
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
            "--public-authority",
            "registry.example",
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
            "--public-authority",
            "registry.example",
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

    #[test]
    fn swinherd_4322_12_and_4324_cli_hardening_loopback_http_and_token_files() {
        use std::fs::File;
        use std::io::Write;

        // 0. --public-authority is REQUIRED on CLI startup (#4324).
        assert!(
            Cli::try_parse_from([
                "hogman-registry",
                "--fleet-relay-url",
                "https://relay-1.example",
            ])
            .is_err(),
            "missing --public-authority must fail closed"
        );
        assert!(validate_public_authority("").is_err());
        assert!(validate_public_authority("   ").is_err());
        assert_eq!(
            validate_public_authority("Registry.Example:443").unwrap(),
            "registry.example"
        );

        // 0b. max_sse_global MUST be strictly less than max_public_connections (#4324).
        assert!(
            validate_public_limits(
                DEFAULT_MAX_PUBLIC_CONNECTIONS,
                DEFAULT_MAX_SSE_GLOBAL,
                DEFAULT_MAX_SSE_PER_PEN,
                DEFAULT_MAX_SSE_PER_CALLER,
            )
            .is_ok()
        );
        assert_eq!(DEFAULT_MAX_SSE_GLOBAL, 512);
        assert_eq!(DEFAULT_MAX_SSE_PER_CALLER, 8);
        assert!(validate_public_limits(512, 512, 64, 8).is_err());
        assert!(validate_public_limits(512, 600, 64, 8).is_err());
        assert!(validate_public_limits(2048, 512, 0, 8).is_err());
        assert!(validate_public_limits(2048, 512, 64, 0).is_err());

        // 1. Plaintext http:// relay target & ns1 revoke URL refused by default.
        let cli_http_relay = Cli::try_parse_from([
            "hogman-registry",
            "--public-authority",
            "registry.example",
            "--fleet-relay-url",
            "https://relay-1.example",
            "--relay-target",
            "https://relay-1.example|http://127.0.0.1:9090",
        ])
        .unwrap();
        assert!(!cli_http_relay.allow_insecure_http);
        assert!(parse_relay_targets(&cli_http_relay).is_err());

        let cli_http_ns1 = Cli::try_parse_from([
            "hogman-registry",
            "--public-authority",
            "registry.example",
            "--fleet-relay-url",
            "https://relay-1.example",
            "--ns1-revoke-url",
            "http://127.0.0.1:9091",
        ])
        .unwrap();
        assert!(build_ns1_target(&cli_http_ns1).is_err());

        // 2. Explicit --allow-insecure-http permits loopback plaintext http:// targets (127.0.0.1, ::1, localhost)...
        for (relay_http, ns1_http) in [
            ("http://127.0.0.1:9090", "http://127.0.0.1:9091"),
            ("http://[::1]:9090", "http://[::1]:9091"),
            ("http://localhost:9090", "http://localhost:9091"),
        ] {
            let cli_http_opt_in = Cli::try_parse_from([
                "hogman-registry",
                "--public-authority",
                "registry.example",
                "--fleet-relay-url",
                "https://relay-1.example",
                "--relay-target",
                &format!("https://relay-1.example|{relay_http}"),
                "--ns1-revoke-url",
                ns1_http,
                "--allow-insecure-http",
            ])
            .unwrap();
            let targets = parse_relay_targets(&cli_http_opt_in).unwrap();
            assert_eq!(targets.len(), 1);
            assert!(targets[0].allow_insecure_http);
            let ns1 = build_ns1_target(&cli_http_opt_in).unwrap().unwrap();
            assert!(ns1.allow_insecure_http);
        }

        // 2b. ...and REJECTS non-loopback plaintext http:// targets even with --allow-insecure-http (#4324)!
        for bad_http in [
            "http://10.0.0.5:9090",
            "http://relay.example:9090",
            "http://0.0.0.0:9090",
            "http://127.0.0.2:9090",
        ] {
            let cli_non_loopback_relay = Cli::try_parse_from([
                "hogman-registry",
                "--public-authority",
                "registry.example",
                "--fleet-relay-url",
                "https://relay-1.example",
                "--relay-target",
                &format!("https://relay-1.example|{bad_http}"),
                "--allow-insecure-http",
            ])
            .unwrap();
            assert!(
                parse_relay_targets(&cli_non_loopback_relay).is_err(),
                "non-loopback relay target {bad_http} must fail closed"
            );

            let cli_non_loopback_ns1 = Cli::try_parse_from([
                "hogman-registry",
                "--public-authority",
                "registry.example",
                "--fleet-relay-url",
                "https://relay-1.example",
                "--ns1-revoke-url",
                bad_http,
                "--allow-insecure-http",
            ])
            .unwrap();
            assert!(
                build_ns1_target(&cli_non_loopback_ns1).is_err(),
                "non-loopback ns1 URL {bad_http} must fail closed"
            );
        }

        // 3. Token file validation (0600/0400 + exact <=4096 accepted; >4096/0644/0700/symlink/wrong-uid/empty/both rejected).
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let tmp_dir = std::env::temp_dir().join(format!(
            "hogman-reg-token-files-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let acl_path = tmp_dir.join("acl.token");
        let gen_path = tmp_dir.join("genesis.token");
        let empty_path = tmp_dir.join("empty.token");
        let exact_path = tmp_dir.join("exact-4096.token");
        let oversize_path = tmp_dir.join("oversize-4097.token");
        {
            let mut f = File::create(&acl_path).unwrap();
            writeln!(f, "acl-secret-from-file").unwrap();
            let mut g = File::create(&gen_path).unwrap();
            writeln!(g, "genesis-secret-from-file").unwrap();
            let mut e = File::create(&empty_path).unwrap();
            writeln!(e, "   ").unwrap();
            let mut ex = File::create(&exact_path).unwrap();
            ex.write_all("a".repeat(MAX_TOKEN_FILE_BYTES).as_bytes())
                .unwrap();
            let mut ov = File::create(&oversize_path).unwrap();
            ov.write_all("b".repeat(MAX_TOKEN_FILE_BYTES + 1).as_bytes())
                .unwrap();
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            // Insecure 0644 / 0700 must be rejected.
            std::fs::set_permissions(&acl_path, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(read_secret_file(&acl_path, "ACL bearer token").is_err());
            std::fs::set_permissions(&acl_path, std::fs::Permissions::from_mode(0o700)).unwrap();
            assert!(read_secret_file(&acl_path, "ACL bearer token").is_err());

            // Exact 4096 bytes succeeds; 4097 bytes MUST fail closed (never silently truncate; #4324)!
            std::fs::set_permissions(&exact_path, std::fs::Permissions::from_mode(0o600)).unwrap();
            std::fs::set_permissions(&oversize_path, std::fs::Permissions::from_mode(0o600))
                .unwrap();
            let exact_loaded = read_secret_file(&exact_path, "ACL bearer token").unwrap();
            assert_eq!(exact_loaded.len(), MAX_TOKEN_FILE_BYTES);
            let over_err = read_secret_file(&oversize_path, "ACL bearer token")
                .expect_err("4097-byte token file must fail closed instead of truncating");
            assert!(
                over_err.to_string().contains("exceeds maximum size"),
                "unexpected oversize error: {over_err}"
            );

            // Symlink pointing to 0600 file must be rejected atomically via O_NOFOLLOW.
            std::fs::set_permissions(&acl_path, std::fs::Permissions::from_mode(0o600)).unwrap();
            std::fs::set_permissions(&gen_path, std::fs::Permissions::from_mode(0o400)).unwrap();
            std::fs::set_permissions(&empty_path, std::fs::Permissions::from_mode(0o600)).unwrap();
            let link_path = tmp_dir.join("acl-link.token");
            std::os::unix::fs::symlink(&acl_path, &link_path).unwrap();
            let link_err = read_secret_file(&link_path, "ACL bearer token")
                .expect_err("symlink must be rejected via O_NOFOLLOW");
            assert!(
                link_err.to_string().contains("O_NOFOLLOW"),
                "unexpected symlink error: {link_err}"
            );
            assert!(read_secret_file(&empty_path, "ACL bearer token").is_err());

            // UID ownership mismatch must fail closed.
            let my_uid = current_uid().expect("current_uid should succeed");
            assert!(
                validate_secret_file_metadata(&acl_path, "ACL bearer token", true, 0o600, my_uid, my_uid)
                    .is_ok()
            );
            assert!(
                validate_secret_file_metadata(
                    &acl_path,
                    "ACL bearer token",
                    true,
                    0o600,
                    my_uid.wrapping_add(1),
                    my_uid,
                )
                .is_err()
            );

            // 0600 ACL token file applied to --relay-target cleanly.
            let cli_file = Cli::try_parse_from([
                "hogman-registry",
                "--public-authority",
                "registry.example",
                "--fleet-relay-url",
                "https://relay-1.example",
                "--relay-target",
                "https://relay-1.example|http://127.0.0.1:9090",
                "--acl-bearer-token-file",
                acl_path.to_str().unwrap(),
                "--genesis-admission-token-file",
                gen_path.to_str().unwrap(),
                "--allow-insecure-http",
            ])
            .unwrap();
            let t = parse_relay_targets(&cli_file).unwrap();
            assert_eq!(t[0].bearer_token.as_deref(), Some("acl-secret-from-file"));
            assert_eq!(
                load_genesis_admission_token(
                    cli_file.genesis_admission_token.as_deref(),
                    cli_file.genesis_admission_token_file.as_deref(),
                )
                .unwrap()
                .as_deref(),
                Some("genesis-secret-from-file")
            );

            // Mutually exclusive: inline bearer + --acl-bearer-token-file rejected!
            let cli_both_acl = Cli::try_parse_from([
                "hogman-registry",
                "--public-authority",
                "registry.example",
                "--fleet-relay-url",
                "https://relay-1.example",
                "--relay-target",
                "https://relay-1.example|http://127.0.0.1:9090|inline-tok",
                "--acl-bearer-token-file",
                acl_path.to_str().unwrap(),
                "--allow-insecure-http",
            ])
            .unwrap();
            assert!(parse_relay_targets(&cli_both_acl).is_err());

            // Mutually exclusive: --genesis-admission-token + --genesis-admission-token-file rejected!
            assert!(
                load_genesis_admission_token(Some("inline-gen"), Some(&gen_path)).is_err()
            );
        }

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
}
