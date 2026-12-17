//! CLI argument parsing, secret-file validation (`O_NOFOLLOW` + `0600`/`0400` + UID),
//! and relay/`ns1` mTLS target configuration for the `hogman-registry` binary.

use std::fs::OpenOptions;
use std::io::Read;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::sync::OnceLock;
use std::time::Duration;

use anyhow::{Context, bail};
use clap::Parser;
use hogman_registry::DEFAULT_FREE_MAX_DEVICES;
use hogman_registry::api::{
    DEFAULT_GENESIS_MAX_GLOBAL_PER_WINDOW, DEFAULT_GENESIS_MAX_PER_IP_PER_WINDOW,
    DEFAULT_GENESIS_RATE_WINDOW_SECS, DEFAULT_MAX_PUBLIC_CONNECTIONS, DEFAULT_MAX_SSE_GLOBAL,
    DEFAULT_MAX_SSE_PER_CALLER, DEFAULT_MAX_SSE_PER_PEN, normalize_authority,
};
use hogman_registry::internal_api::{
    load_certs_pem, load_private_key_pem, parse_sha256_pin_list,
};
use hogman_registry::relay_sync::{
    Ns1TargetConfig, RelayTargetConfig, build_pinned_mtls_client_config, validate_target_url,
};
use tracing::warn;

#[derive(Debug, Parser)]
#[command(
    name = "hogman-registry",
    version = hogman_registry::CRATE_VERSION,
    about = "Hogman V2 payload-blind GroupID-partitioned authority log, wrap store, and pinned mTLS internal registry"
)]
pub(crate) struct Cli {
    /// SQLite database path (WAL mode, GroupID-partitioned schema).
    #[arg(long, env = "HOGMAN_REGISTRY_DB", default_value = "/var/lib/hogman-registry/registry.sqlite")]
    pub(crate) db_path: PathBuf,

    /// Public HTTP bind address for client / `hostd` endpoints (`/v2/pens/...`).
    #[arg(long, env = "HOGMAN_REGISTRY_LISTEN", default_value = "0.0.0.0:8080")]
    pub(crate) listen: SocketAddr,

    /// Canonical public relay URL(s) in the fleet (comma-separated or repeatable).
    #[arg(long = "fleet-relay-url", env = "HOGMAN_REGISTRY_FLEET_RELAY_URLS", value_delimiter = ',')]
    pub(crate) fleet_relay_urls: Vec<String>,

    /// Maximum active devices allowed on Free pens before blocking new `AddDevice`.
    #[arg(long, env = "HOGMAN_REGISTRY_FREE_MAX_DEVICES", default_value_t = DEFAULT_FREE_MAX_DEVICES)]
    pub(crate) free_max_devices: usize,

    /// Optional internal relay ACL push target spec: `<public_relay_url>|<admin_base_url>[|<bearer_token>]` (repeatable).
    /// Prefer `--acl-bearer-token-file` over inline `|<bearer_token>` so secrets do not appear in argv.
    #[arg(long = "relay-target", env = "HOGMAN_REGISTRY_RELAY_TARGETS", value_delimiter = ',')]
    pub(crate) relay_targets: Vec<String>,

    /// Path to a `0600`/`0400` regular file containing the Bearer token sent to `--relay-target`
    /// admin endpoints (mutually exclusive with inline `|<bearer_token>` in `--relay-target`; `#4322 #12`).
    #[arg(long = "acl-bearer-token-file", env = "HOGMAN_REGISTRY_ACL_BEARER_TOKEN_FILE")]
    pub(crate) acl_bearer_token_file: Option<PathBuf>,

    /// Explicitly permit plaintext `http://` URLs for `--relay-target` admin endpoints and
    /// `--ns1-revoke-url`, restricted strictly to loopback hosts (`127.0.0.1`, `::1`, `localhost`)
    /// (refused by default; `#4322 #12`, `#4324`).
    #[arg(long = "allow-insecure-http", env = "HOGMAN_REGISTRY_ALLOW_INSECURE_HTTP", default_value_t = false)]
    pub(crate) allow_insecure_http: bool,

    /// Optional client certificate PEM used by registry when calling `https://` relay admin endpoints.
    #[arg(long = "relay-mtls-cert", env = "HOGMAN_REGISTRY_RELAY_MTLS_CERT")]
    pub(crate) relay_mtls_cert: Option<PathBuf>,

    /// Optional client private key PEM used by registry when calling `https://` relay admin endpoints.
    #[arg(long = "relay-mtls-key", env = "HOGMAN_REGISTRY_RELAY_MTLS_KEY")]
    pub(crate) relay_mtls_key: Option<PathBuf>,

    /// Optional CA PEM verifying `hogman-relay` internal admin server certificates.
    #[arg(long = "relay-ca", env = "HOGMAN_REGISTRY_RELAY_CA")]
    pub(crate) relay_ca: Option<PathBuf>,

    /// Optional 64-hex SHA-256 leaf pin(s) for `hogman-relay` internal admin server certs (comma-separated or repeatable).
    #[arg(long = "relay-pin", env = "HOGMAN_REGISTRY_RELAY_PINS_SHA256", value_delimiter = ',')]
    pub(crate) relay_pins: Vec<String>,

    /// Optional shared Bearer admission token required on `POST /v2/pens`.
    /// Prefer `--genesis-admission-token-file` in production so secrets do not appear in argv.
    #[arg(long, env = "HOGMAN_REGISTRY_GENESIS_ADMISSION_TOKEN")]
    pub(crate) genesis_admission_token: Option<String>,

    /// Path to a `0600`/`0400` regular file containing the shared Bearer admission token for
    /// `POST /v2/pens` (mutually exclusive with `--genesis-admission-token`; `#4322 #12`).
    #[arg(
        long = "genesis-admission-token-file",
        env = "HOGMAN_REGISTRY_GENESIS_ADMISSION_TOKEN_FILE"
    )]
    pub(crate) genesis_admission_token_file: Option<PathBuf>,

    /// Required canonical public registry authority (`host` or `host:port`) enforced in Ed25519
    /// request-proof signatures to prevent staging↔prod replay (`#4322`, `#4324`).
    #[arg(long = "public-authority", env = "HOGMAN_REGISTRY_PUBLIC_AUTHORITY")]
    pub(crate) public_authority: String,

    /// Maximum concurrent public TCP connections accepted on `--listen` (`#4322 #10`).
    #[arg(
        long = "max-public-connections",
        env = "HOGMAN_REGISTRY_MAX_PUBLIC_CONNECTIONS",
        default_value_t = DEFAULT_MAX_PUBLIC_CONNECTIONS
    )]
    pub(crate) max_public_connections: usize,

    /// Maximum concurrent SSE `/watch` streams allowed per pen (`#4322 #10`).
    #[arg(
        long = "max-sse-per-pen",
        env = "HOGMAN_REGISTRY_MAX_SSE_PER_PEN",
        default_value_t = DEFAULT_MAX_SSE_PER_PEN
    )]
    pub(crate) max_sse_per_pen: usize,

    /// Maximum concurrent SSE `/watch` streams allowed per verified caller public key (`#4324`).
    #[arg(
        long = "max-sse-per-caller",
        env = "HOGMAN_REGISTRY_MAX_SSE_PER_CALLER",
        default_value_t = DEFAULT_MAX_SSE_PER_CALLER
    )]
    pub(crate) max_sse_per_caller: usize,

    /// Maximum concurrent SSE `/watch` streams allowed globally (`#4322 #10`, `#4324`).
    /// Must be strictly less than `--max-public-connections`.
    #[arg(
        long = "max-sse-global",
        env = "HOGMAN_REGISTRY_MAX_SSE_GLOBAL",
        default_value_t = DEFAULT_MAX_SSE_GLOBAL
    )]
    pub(crate) max_sse_global: usize,

    /// Per-request handler timeout in seconds for non-SSE public routes (`#4322 #10`).
    #[arg(
        long = "public-request-timeout-secs",
        env = "HOGMAN_REGISTRY_PUBLIC_REQUEST_TIMEOUT_SECS",
        default_value_t = 30
    )]
    pub(crate) public_request_timeout_secs: u64,

    /// Maximum `POST /v2/pens` Genesis creations allowed per source IP per window (`0` disables).
    #[arg(long, env = "HOGMAN_REGISTRY_GENESIS_MAX_PER_IP", default_value_t = DEFAULT_GENESIS_MAX_PER_IP_PER_WINDOW)]
    pub(crate) genesis_max_per_ip: usize,

    /// Maximum `POST /v2/pens` Genesis creations allowed globally per window (`0` disables).
    #[arg(long, env = "HOGMAN_REGISTRY_GENESIS_MAX_GLOBAL", default_value_t = DEFAULT_GENESIS_MAX_GLOBAL_PER_WINDOW)]
    pub(crate) genesis_max_global: usize,

    /// Sliding window duration (seconds) for `POST /v2/pens` Genesis rate limiting.
    #[arg(long, env = "HOGMAN_REGISTRY_GENESIS_RATE_WINDOW_SECS", default_value_t = DEFAULT_GENESIS_RATE_WINDOW_SECS)]
    pub(crate) genesis_rate_window_secs: i64,

    /// Optional internal TLS 1.3 pinned mTLS listener bind address (`/internal/v2/...`).
    #[arg(long, env = "HOGMAN_REGISTRY_INTERNAL_LISTEN")]
    pub(crate) internal_listen: Option<SocketAddr>,

    /// Server certificate PEM for internal TLS 1.3 mTLS listener.
    #[arg(long, env = "HOGMAN_REGISTRY_INTERNAL_CERT")]
    pub(crate) internal_cert: Option<PathBuf>,

    /// Server private key PEM for internal TLS 1.3 mTLS listener.
    #[arg(long, env = "HOGMAN_REGISTRY_INTERNAL_KEY")]
    pub(crate) internal_key: Option<PathBuf>,

    /// Internal client CA PEM verifying `ns1` and `billing` client certificates.
    #[arg(long, env = "HOGMAN_REGISTRY_INTERNAL_CA")]
    pub(crate) internal_ca: Option<PathBuf>,

    /// Comma-separated 64-hex SHA-256 client certificate pin(s) authorized for the `ns1` role.
    #[arg(long, env = "HOGMAN_REGISTRY_NS1_PINS_SHA256", default_value = "")]
    pub(crate) ns1_pins_sha256: String,

    /// Comma-separated 64-hex SHA-256 client certificate pin(s) authorized for the `billing` role.
    #[arg(long, env = "HOGMAN_REGISTRY_BILLING_PINS_SHA256", default_value = "")]
    pub(crate) billing_pins_sha256: String,

    /// Path to `payment-proof.pub` PKIX PEM (or raw 64-hex) Ed25519 billing proof verifying key.
    #[arg(long, env = "HOGMAN_REGISTRY_BILLING_PUBKEY_PATH")]
    pub(crate) billing_pubkey_path: Option<PathBuf>,

    /// Optional `ns1` internal base URL for `POST /v1/revoke-host`.
    #[arg(long, env = "HOGMAN_REGISTRY_NS1_REVOKE_URL")]
    pub(crate) ns1_revoke_url: Option<String>,

    /// Optional client cert PEM used by registry when calling `ns1` `POST /v1/revoke-host`.
    #[arg(long, env = "HOGMAN_REGISTRY_NS1_CLIENT_CERT")]
    pub(crate) ns1_client_cert: Option<PathBuf>,

    /// Optional client key PEM used by registry when calling `ns1` `POST /v1/revoke-host`.
    #[arg(long, env = "HOGMAN_REGISTRY_NS1_CLIENT_KEY")]
    pub(crate) ns1_client_key: Option<PathBuf>,

    /// Optional CA PEM verifying `ns1`'s server cert.
    #[arg(long, env = "HOGMAN_REGISTRY_NS1_CA")]
    pub(crate) ns1_ca: Option<PathBuf>,

    /// Optional comma-separated 64-hex SHA-256 leaf pin(s) for `ns1`'s server cert.
    #[arg(long, env = "HOGMAN_REGISTRY_NS1_SERVER_PINS_SHA256")]
    pub(crate) ns1_server_pins_sha256: Option<String>,

    /// Periodic 30-day retention GC interval in seconds.
    #[arg(long, env = "HOGMAN_REGISTRY_GC_INTERVAL_SECS", default_value_t = 3600)]
    pub(crate) gc_interval_secs: u64,
}

/// Maximum permitted size (in bytes) for secret token files (`#4324`).
/// Files exceeding this cap fail closed instead of being silently truncated.
pub(crate) const MAX_TOKEN_FILE_BYTES: usize = 4096;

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

pub(crate) fn validate_public_authority(raw: &str) -> anyhow::Result<String> {
    if raw.trim().is_empty() {
        bail!("--public-authority (HOGMAN_REGISTRY_PUBLIC_AUTHORITY) is required and must not be empty");
    }
    normalize_authority(raw).with_context(|| format!("invalid --public-authority {raw:?}"))
}

pub(crate) fn validate_public_limits(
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
pub(crate) fn current_uid() -> anyhow::Result<u32> {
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
pub(crate) fn validate_secret_file_metadata(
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

pub(crate) fn read_secret_file(path: &Path, label: &str) -> anyhow::Result<String> {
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

pub(crate) fn load_genesis_admission_token(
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

pub(crate) fn parse_relay_targets(cli: &Cli) -> anyhow::Result<Vec<RelayTargetConfig>> {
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

pub(crate) fn build_ns1_target(cli: &Cli) -> anyhow::Result<Option<Ns1TargetConfig>> {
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
