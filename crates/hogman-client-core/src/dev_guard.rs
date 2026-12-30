//! Compile-time `dev-client` (`hogman-dev`) defaults and fail-closed isolation guards
//! (`D-117`, `#5778`, `#5779`, `#5781`).
//!
//! When `hogman-cli` is compiled with default features (`not(feature = "dev-client")`),
//! production behavior is 100% unchanged and every guard in this module is a zero-cost no-op.
//!
//! When compiled with `--features dev-client`, `hogman-dev` enforces four defense-in-depth
//! boundaries fail-closed across the CLI, config, store, registry/signup clients, PO Box door
//! handling, daemon runtime, and per-user service manager:
//!
//! 1. **Dev-only defaults (`#5778`, `#5779`):**
//!    - Default registry URL: `https://registry.dev.hogman-test.jp.net`
//!    - Default signup URL: `https://get.dev.hogman-test.jp.net`
//!    - Default pen apex: `p.dev.hogman-test.jp.net`
//!    - Default ACME `ns1` URL: `https://acme.dev.hogman-test.jp.net`
//!    - Default state dir: `~/.hogman-dev` (or `$XDG_STATE_HOME/hogman-dev` / `%LOCALAPPDATA%\hogman-dev`)
//!    - Distinct background service labels (`network.hogman.dev.daemon`, `hogman-dev-daemon.service`,
//!      `\HogmanDevDaemon`) so `hogman-dev` never collides with or overwrites prod services.
//!
//! 2. **Fail-closed state-dir guard (`#5779` #3):**
//!    - Refuses any explicit `--state-dir` / `HOGMAN_STATE_DIR` that resolves (after absolutizing,
//!      lexical `.`/`..` normalization, and symlink/existing-ancestor canonicalization) to the
//!      production default state directory (`~/.hogman`, `$XDG_STATE_HOME/hogman`, or Windows
//!      equivalents) or any subpath inside it.
//!
//! 3. **Fail-closed production endpoint & server-identity / signing-pin guard (`#5781`):**
//!    - **Host/domain/apex check:** refuses any registry URL, signup URL, proxy URL, ACME URL,
//!      relay URL, share FQDN, door `pen_apex`, or `--apex` whose normalized host (case-insensitive,
//!      trailing DNS root dot stripped) matches `hogman.network`, `*.hogman.network`,
//!      `hogpen.network`, or `*.hogpen.network`. Local loopback (`127.0.0.1`, `[::1]`, `localhost`)
//!      and `*.dev.hogman-test.jp.net` remain allowed.
//!    - **Anti-DNS-alias response & identity checks:** even if a custom DNS alias or reverse proxy
//!      forwards traffic to production servers, `hogman-dev` inspects:
//!      - HTTP response headers (`X-Hogman-Env`, `X-Hogman-Environment`, `X-Hogman-Network`,
//!        `X-Hogman-Cluster`, `X-Hogman-Pen-Apex`, `X-Hogman-Apex`, `X-Hogman-Server-Id`,
//!        `X-Hogman-Issuer`, `X-Hogman-Registry`, `X-Hogman-Relay`, `Location`,
//!        `Content-Location`, and server signing-key headers `X-Hogman-Signing-Key`,
//!        `X-Hogman-Release-Key`, `X-Hogman-Server-Pubkey`, `X-Hogman-Pubkey`,
//!        `X-Hogman-Voucher-Pubkey`) for production environment markers, prod domains/apexes, or
//!        compiled-in production pinned signing keys (`PINNED_ED25519_SPKI_B64`,
//!        `PINNED_PROMOTION_ED25519_SPKI_B64`, `PINNED_MLDSA87_PUB_B64`,
//!        `PINNED_PROMOTION_MLDSA87_PUB_B64`, in SPKI base64, PEM, raw 32-byte base64, or raw
//!        64-hex form).
//!      - Registry JSON metadata (`pinned_relay_url`, `allowed_relay_urls` in `CommitResponse` /
//!        `WireEntriesPage`) and PO Box `DoorOpenPayload` (`pen_apex`, `relay_urls`) for any
//!        production `hogman.network` / `hogpen.network` identity.
//!
//! 4. **Self-update disabled (`#5778`):**
//!    - Refuses `hogman-dev update` before touching the network or loading production
//!      Ed25519/ML-DSA-87 release/promotion pins, instructing the user to re-run `install-dev.sh`.

use std::ffi::OsStr;
use std::path::{Component, Path, PathBuf};
use std::sync::OnceLock;

use anyhow::bail;
use data_encoding::BASE64;
use http::HeaderMap;
use url::Url;

use crate::{CliError, Result};

/// `true` when compiled with `--features dev-client`.
pub const IS_DEV_CLIENT: bool = cfg!(feature = "dev-client");

/// Canonical build-channel environment tag (`"prod"` in prod builds, `"dev"` under
/// `--features dev-client`), used for cryptographic domain separation (`HGO1` vault AAD and
/// Windows DPAPI entropy) so downstream crates never need their own `dev-client` feature flag.
#[cfg(not(feature = "dev-client"))]
pub const BUILD_CHANNEL_TAG: &str = "prod";
/// Canonical build-channel environment tag (`"dev"` under `--features dev-client`).
#[cfg(feature = "dev-client")]
pub const BUILD_CHANNEL_TAG: &str = "dev";

/// Default `hogman-v2-dev` registry base URL for `dev-client` builds.
pub const DEV_DEFAULT_REGISTRY_URL: &str = "https://registry.dev.hogman-test.jp.net";

/// Default `hogman-v2-dev` signup base URL for `dev-client` builds.
pub const DEV_DEFAULT_SIGNUP_URL: &str = "https://get.dev.hogman-test.jp.net";

/// Default `hogman-v2-dev` dedicated pen apex for `dev-client` builds.
pub const DEV_DEFAULT_PEN_APEX: &str = "p.dev.hogman-test.jp.net";

/// Default `hogman-v2-dev` ACME DNS-01 `ns1` base URL for `dev-client` builds.
pub const DEV_DEFAULT_ACME_NS1_URL: &str = "https://acme.dev.hogman-test.jp.net";

/// Dedicated pen apex domain (`p.hogpen.network` in prod; `p.dev.hogman-test.jp.net` under `--features dev-client`).
#[cfg(not(feature = "dev-client"))]
pub const DEFAULT_PEN_APEX: &str = hogman_dag::DEFAULT_PEN_APEX;
/// Dedicated pen apex domain (`p.dev.hogman-test.jp.net` under `--features dev-client`).
#[cfg(feature = "dev-client")]
pub const DEFAULT_PEN_APEX: &str = DEV_DEFAULT_PEN_APEX;

/// Default registry URL used when `--registry` is omitted.
#[cfg(not(feature = "dev-client"))]
pub const DEFAULT_REGISTRY_URL: &str = "https://registry.hogman.network";
/// Default registry URL used when `--registry` is omitted (`hogman-v2-dev` under `--features dev-client`).
#[cfg(feature = "dev-client")]
pub const DEFAULT_REGISTRY_URL: &str = DEV_DEFAULT_REGISTRY_URL;

/// Default Hogman V2 signup admission base URL (`https://get.hogman.network` in prod;
/// `https://get.dev.hogman-test.jp.net` under `--features dev-client`).
#[cfg(not(feature = "dev-client"))]
pub const DEFAULT_SIGNUP_URL: &str = "https://get.hogman.network";
/// Default Hogman V2 signup admission base URL (`hogman-v2-dev` under `--features dev-client`).
#[cfg(feature = "dev-client")]
pub const DEFAULT_SIGNUP_URL: &str = DEV_DEFAULT_SIGNUP_URL;

/// Default ACME DNS-01 `ns1` (`challenge-dns`) HTTPS endpoint (`https://acme.hogman.network`
/// in prod; `https://acme.dev.hogman-test.jp.net` under `--features dev-client`).
#[cfg(not(feature = "dev-client"))]
pub const DEFAULT_ACME_NS1_URL: &str = "https://acme.hogman.network";
/// Default ACME DNS-01 `ns1` (`challenge-dns`) HTTPS endpoint (`hogman-v2-dev` under
/// `--features dev-client`).
#[cfg(feature = "dev-client")]
pub const DEFAULT_ACME_NS1_URL: &str = DEV_DEFAULT_ACME_NS1_URL;

/// References to compiled-in production release and promotion signing public key pins
/// passed in by `hogman-cli` (keeping the single source of truth in
/// `crates/hogman-cli/src/update/verifier.rs` with zero duplication).
#[derive(Debug, Clone, Copy)]
pub struct ReleasePinRefs<'a> {
    pub ed25519_spki_b64: &'a [&'a str],
    pub promotion_ed25519_spki_b64: &'a [&'a str],
    pub mldsa87_pub_b64: &'a [&'a str],
    pub promotion_mldsa87_pub_b64: &'a [&'a str],
}

static REGISTERED_RELEASE_PINS: OnceLock<ReleasePinRefs<'static>> = OnceLock::new();

/// Registers the compiled-in production release and promotion signing key pins once at
/// `hogman-cli` startup so `RegistryClient` and response-header guards inside
/// `hogman-client-core` enforce anti-DNS-alias signing-key checks without duplicating pins.
pub fn register_prod_release_pins(pins: ReleasePinRefs<'static>) {
    let _ = REGISTERED_RELEASE_PINS.set(pins);
}

/// Fixed 12-byte RFC 8410 SubjectPublicKeyInfo prefix for Ed25519 (`OID 1.3.101.112`).
const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

fn decode_ed25519_spki_raw(spki_b64: &str) -> Option<[u8; 32]> {
    let compact: String = spki_b64.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    let der = BASE64.decode(compact.as_bytes()).ok()?;
    if der.len() != 44 || der[..12] != ED25519_SPKI_PREFIX {
        return None;
    }
    let mut raw = [0u8; 32];
    raw.copy_from_slice(&der[12..]);
    Some(raw)
}

/// Binary name shown by `clap` (`hogman` in prod builds, `hogman-dev` in `dev-client` builds).
#[cfg(not(feature = "dev-client"))]
pub const CLI_BINARY_NAME: &str = "hogman";
/// Binary name shown by `clap` (`hogman` in prod builds, `hogman-dev` in `dev-client` builds).
#[cfg(feature = "dev-client")]
pub const CLI_BINARY_NAME: &str = "hogman-dev";

/// Version string displayed by `--version` (`CARGO_PKG_VERSION` in prod builds;
/// explicitly annotated with `-dev (dev-client, non-prod)` under `--features dev-client`).
#[cfg(not(feature = "dev-client"))]
pub const CLI_VERSION_DISPLAY: &str = env!("CARGO_PKG_VERSION");
/// Version string displayed by `--version` (`CARGO_PKG_VERSION` in prod builds;
/// explicitly annotated with `-dev (dev-client, non-prod)` under `--features dev-client`).
#[cfg(feature = "dev-client")]
pub const CLI_VERSION_DISPLAY: &str =
    concat!(env!("CARGO_PKG_VERSION"), "-dev (dev-client, non-prod)");

/// Error returned whenever `hogman-dev update` is invoked under `--features dev-client`.
pub const DEV_CLIENT_UPDATE_REFUSED_MSG: &str = "self-update is disabled in hogman-dev \
    (dev-client builds never fetch /releases/latest or verify against production \
    Ed25519/ML-DSA-87 release pins); re-run install-dev.sh to update hogman-dev";

/// Production root domains strictly forbidden in `dev-client` builds (`#5781`).
const FORBIDDEN_PROD_DOMAINS: &[&str] = &["hogman.network", "hogpen.network"];

/// Environment/network HTTP response headers inspected for production identity markers.
const ENV_IDENTITY_HEADERS: &[&str] = &[
    "x-hogman-env",
    "x-hogman-environment",
    "x-hogman-network",
    "x-hogman-cluster",
];

/// Domain/apex/URL HTTP response headers inspected for production hostnames (`#5781`).
const DOMAIN_IDENTITY_HEADERS: &[&str] = &[
    "x-hogman-pen-apex",
    "x-hogman-apex",
    "x-hogman-server-id",
    "x-hogman-issuer",
    "x-hogman-registry",
    "x-hogman-relay",
    "location",
    "content-location",
];

/// Signing-key / server-pubkey HTTP response headers inspected against compiled-in prod pins.
const SIGNING_KEY_IDENTITY_HEADERS: &[&str] = &[
    "x-hogman-signing-key",
    "x-hogman-release-key",
    "x-hogman-server-pubkey",
    "x-hogman-pubkey",
    "x-hogman-voucher-pubkey",
];

/// Normalizes a hostname / authority / apex string by trimming whitespace, stripping an optional
/// `:port` suffix (when not an IPv6 literal), stripping any trailing DNS root dots (`.`), and
/// lowercasing ASCII characters.
fn normalize_host_candidate(raw: &str) -> String {
    let trimmed = raw.trim();
    let without_brackets = trimmed
        .strip_prefix('[')
        .and_then(|s| s.split_once(']').map(|(inner, _)| inner))
        .unwrap_or(trimmed);
    let host_only = match without_brackets.split_once(':') {
        Some((h, rest)) if !rest.contains(':') => h,
        _ => without_brackets,
    };
    host_only.trim_end_matches('.').to_ascii_lowercase()
}

/// Returns `true` iff `raw` matches a forbidden production domain (`hogman.network`,
/// `*.hogman.network`, `hogpen.network`, or `*.hogpen.network`) case-insensitively after
/// stripping trailing DNS root dots.
pub fn is_forbidden_prod_host(raw: &str) -> bool {
    let norm = normalize_host_candidate(raw);
    if norm.is_empty() {
        return false;
    }
    FORBIDDEN_PROD_DOMAINS
        .iter()
        .any(|root| norm == *root || norm.ends_with(&format!(".{root}")))
}

/// Evaluates whether `url` targets a forbidden production host (pure helper, always available
/// for tests).
pub fn check_not_prod_url(label: &str, url: &Url) -> Result<()> {
    let Some(host) = url.host_str() else {
        return Err(CliError::Config(format!("{label} URL missing host")));
    };
    if is_forbidden_prod_host(host) {
        return Err(CliError::Config(format!(
            "refusing production {label} endpoint '{host}' in hogman-dev \
             (dev-client builds cannot target hogman.network or hogpen.network; \
             use *.dev.hogman-test.jp.net or loopback)"
        )));
    }
    Ok(())
}

/// Evaluates whether a raw URL or host/domain string targets a forbidden production host.
pub fn check_not_prod_url_str(label: &str, raw: &str) -> Result<()> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    if let Ok(url) = Url::parse(trimmed) {
        return check_not_prod_url(label, &url);
    }
    check_not_prod_domain(label, trimmed)
}

/// Evaluates whether a bare domain / pen apex / share FQDN matches a forbidden production host.
pub fn check_not_prod_domain(label: &str, domain: &str) -> Result<()> {
    if is_forbidden_prod_host(domain) {
        return Err(CliError::Config(format!(
            "refusing production {label} '{domain}' in hogman-dev \
             (dev-client builds cannot target hogman.network or hogpen.network; \
             use p.dev.hogman-test.jp.net)"
        )));
    }
    Ok(())
}

/// Strips optional PEM `-----BEGIN ...-----` / `-----END ...-----` armor lines and ASCII
/// whitespace so PEM, base64, and hex key representations can be compared canonically.
fn strip_pem_and_whitespace(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("-----BEGIN ") || trimmed.starts_with("-----END ") {
            continue;
        }
        for ch in trimmed.chars() {
            if !ch.is_ascii_whitespace() {
                out.push(ch);
            }
        }
    }
    out
}

/// Returns `true` iff `raw` matches any supplied production signing public key pin in `pins`
/// in SPKI base64, PEM, raw 32-byte base64, or raw 64-char hex form.
pub fn is_pinned_prod_signing_key_with_pins(raw: &str, pins: ReleasePinRefs<'_>) -> bool {
    let compact = strip_pem_and_whitespace(raw);
    if compact.is_empty() {
        return false;
    }
    let compact_lower = compact.to_ascii_lowercase();

    for spki_b64 in pins
        .ed25519_spki_b64
        .iter()
        .chain(pins.promotion_ed25519_spki_b64.iter())
    {
        if compact == *spki_b64 {
            return true;
        }
        if let Some(raw_pk) = decode_ed25519_spki_raw(spki_b64) {
            if compact_lower == hex::encode(raw_pk) {
                return true;
            }
            if compact == BASE64.encode(&raw_pk) {
                return true;
            }
        }
    }

    for pq_b64 in pins
        .mldsa87_pub_b64
        .iter()
        .chain(pins.promotion_mldsa87_pub_b64.iter())
    {
        if compact == *pq_b64 {
            return true;
        }
    }

    false
}

/// Returns `true` iff `raw` matches any registered production signing public key pin.
pub fn is_pinned_prod_signing_key(raw: &str) -> bool {
    match REGISTERED_RELEASE_PINS.get() {
        Some(&pins) => is_pinned_prod_signing_key_with_pins(raw, pins),
        None => false,
    }
}

/// Rejects any server-provided signing key or public key that matches a production release or
/// promotion signing key pin in `pins` (`#5781`).
pub fn check_not_prod_signing_key_with_pins(
    label: &str,
    raw: &str,
    pins: ReleasePinRefs<'_>,
) -> Result<()> {
    if is_pinned_prod_signing_key_with_pins(raw, pins) {
        return Err(CliError::Config(format!(
            "refusing production pinned signing key in {label} under hogman-dev \
             (possible DNS alias or proxy pointing at production)"
        )));
    }
    Ok(())
}

/// Rejects any server-provided signing key or public key that matches a registered production
/// release or promotion signing key pin (`#5781`), failing closed if a non-empty key arrives
/// before production pins were registered.
pub fn check_not_prod_signing_key(label: &str, raw: &str) -> Result<()> {
    let Some(&pins) = REGISTERED_RELEASE_PINS.get() else {
        if !strip_pem_and_whitespace(raw).is_empty() {
            return Err(CliError::Config(format!(
                "refusing server signing key in {label} under hogman-dev: production release pins not registered"
            )));
        }
        return Ok(());
    };
    check_not_prod_signing_key_with_pins(label, raw, pins)
}

/// Inspects HTTP response headers from a control-plane server (`registry`, `signup`, or
/// `registry-sse`) against explicit `pins` and fails closed if any server-identity header
/// advertises production environment markers, a forbidden `hogman.network` / `hogpen.network`
/// host/apex, or a production pinned signing key (`#5781`).
pub fn check_not_prod_http_response_headers_with_pins(
    label: &str,
    headers: &HeaderMap,
    pins: ReleasePinRefs<'_>,
) -> Result<()> {
    check_env_and_domain_response_headers(label, headers)?;
    for &hdr_name in SIGNING_KEY_IDENTITY_HEADERS {
        for value in headers.get_all(hdr_name) {
            let Ok(text) = value.to_str() else {
                continue;
            };
            check_not_prod_signing_key_with_pins(
                &format!("{label} response header {hdr_name}"),
                text,
                pins,
            )?;
        }
    }
    Ok(())
}

fn check_env_and_domain_response_headers(label: &str, headers: &HeaderMap) -> Result<()> {
    for &hdr_name in ENV_IDENTITY_HEADERS {
        for value in headers.get_all(hdr_name) {
            let Ok(text) = value.to_str() else {
                continue;
            };
            let norm = text.trim().trim_end_matches('.').to_ascii_lowercase();
            if matches!(norm.as_str(), "prod" | "production" | "mainnet" | "live")
                || is_forbidden_prod_host(&norm)
            {
                return Err(CliError::Config(format!(
                    "refusing production server identity header {hdr_name}='{norm}' from {label} in hogman-dev \
                     (possible DNS alias or proxy pointing at production)"
                )));
            }
        }
    }

    for &hdr_name in DOMAIN_IDENTITY_HEADERS {
        for value in headers.get_all(hdr_name) {
            let Ok(text) = value.to_str() else {
                continue;
            };
            for token in text.split(|c: char| c.is_ascii_whitespace() || c == ',' || c == ';') {
                let clean = token.trim().trim_matches(|c| matches!(c, '<' | '>' | '"'));
                if clean.is_empty() {
                    continue;
                }
                check_not_prod_url_str(&format!("{label} response header {hdr_name}"), clean)?;
            }
        }
    }

    Ok(())
}

/// Inspects HTTP response headers from a control-plane server (`registry`, `signup`, or
/// `registry-sse`) and fails closed if any server-identity header advertises production
/// environment markers, a forbidden `hogman.network` / `hogpen.network` host/apex, or a
/// registered production pinned signing key (`#5781`).
pub fn check_not_prod_http_response_headers(label: &str, headers: &HeaderMap) -> Result<()> {
    check_env_and_domain_response_headers(label, headers)?;
    for &hdr_name in SIGNING_KEY_IDENTITY_HEADERS {
        for value in headers.get_all(hdr_name) {
            let Ok(text) = value.to_str() else {
                continue;
            };
            check_not_prod_signing_key(&format!("{label} response header {hdr_name}"), text)?;
        }
    }

    Ok(())
}

/// Inspects registry response relay metadata (`pinned_relay_url`, `allowed_relay_urls`) and fails
/// closed if any returned relay URL targets production (`#5781` anti-DNS-alias check).
pub fn check_not_prod_registry_metadata(
    pinned_relay_url: &str,
    allowed_relay_urls: &[String],
) -> Result<()> {
    if !pinned_relay_url.trim().is_empty() {
        check_not_prod_url_str("registry pinned_relay_url", pinned_relay_url)?;
    }
    for relay in allowed_relay_urls {
        check_not_prod_url_str("registry allowed_relay_url", relay)?;
    }
    Ok(())
}

/// Feature-gated wrapper around [`check_not_prod_url`] (active ONLY under `--features dev-client`).
#[inline]
pub fn reject_prod_url_in_dev_client(label: &str, url: &Url) -> Result<()> {
    #[cfg(feature = "dev-client")]
    {
        check_not_prod_url(label, url)
    }
    #[cfg(not(feature = "dev-client"))]
    {
        let _ = (label, url);
        Ok(())
    }
}

/// Feature-gated wrapper around [`check_not_prod_url_str`] (active ONLY under `--features dev-client`).
#[inline]
pub fn reject_prod_url_str_in_dev_client(label: &str, raw: &str) -> Result<()> {
    #[cfg(feature = "dev-client")]
    {
        check_not_prod_url_str(label, raw)
    }
    #[cfg(not(feature = "dev-client"))]
    {
        let _ = (label, raw);
        Ok(())
    }
}

/// Feature-gated wrapper around [`check_not_prod_domain`] (active ONLY under `--features dev-client`).
#[inline]
pub fn reject_prod_domain_in_dev_client(label: &str, domain: &str) -> Result<()> {
    #[cfg(feature = "dev-client")]
    {
        check_not_prod_domain(label, domain)
    }
    #[cfg(not(feature = "dev-client"))]
    {
        let _ = (label, domain);
        Ok(())
    }
}

/// Feature-gated wrapper around [`check_not_prod_signing_key`] (active ONLY under `--features dev-client`).
#[inline]
pub fn reject_prod_signing_key_in_dev_client(label: &str, raw: &str) -> Result<()> {
    #[cfg(feature = "dev-client")]
    {
        check_not_prod_signing_key(label, raw)
    }
    #[cfg(not(feature = "dev-client"))]
    {
        let _ = (label, raw);
        Ok(())
    }
}

/// Feature-gated wrapper around [`check_not_prod_http_response_headers`] (active ONLY under
/// `--features dev-client`).
#[inline]
pub fn reject_prod_http_response_headers_in_dev_client(
    label: &str,
    headers: &HeaderMap,
) -> Result<()> {
    #[cfg(feature = "dev-client")]
    {
        check_not_prod_http_response_headers(label, headers)
    }
    #[cfg(not(feature = "dev-client"))]
    {
        let _ = (label, headers);
        Ok(())
    }
}

/// Feature-gated wrapper around [`check_not_prod_registry_metadata`] (active ONLY under
/// `--features dev-client`).
#[inline]
pub fn reject_prod_registry_metadata_in_dev_client(
    pinned_relay_url: &str,
    allowed_relay_urls: &[String],
) -> Result<()> {
    #[cfg(feature = "dev-client")]
    {
        check_not_prod_registry_metadata(pinned_relay_url, allowed_relay_urls)
    }
    #[cfg(not(feature = "dev-client"))]
    {
        let _ = (pinned_relay_url, allowed_relay_urls);
        Ok(())
    }
}

/// Feature-gated wrapper around [`check_not_prod_signing_key_with_pins`] (active ONLY under
/// `--features dev-client`).
#[inline]
pub fn reject_prod_signing_key_in_dev_client_with_pins(
    label: &str,
    raw: &str,
    pins: ReleasePinRefs<'_>,
) -> Result<()> {
    #[cfg(feature = "dev-client")]
    {
        check_not_prod_signing_key_with_pins(label, raw, pins)
    }
    #[cfg(not(feature = "dev-client"))]
    {
        let _ = (label, raw, pins);
        Ok(())
    }
}

/// Feature-gated wrapper around [`check_not_prod_http_response_headers_with_pins`] (active ONLY
/// under `--features dev-client`).
#[inline]
pub fn reject_prod_http_response_headers_in_dev_client_with_pins(
    label: &str,
    headers: &HeaderMap,
    pins: ReleasePinRefs<'_>,
) -> Result<()> {
    #[cfg(feature = "dev-client")]
    {
        check_not_prod_http_response_headers_with_pins(label, headers, pins)
    }
    #[cfg(not(feature = "dev-client"))]
    {
        let _ = (label, headers, pins);
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Default state directory resolution & state-dir isolation guard (`#5779` #3)
// ---------------------------------------------------------------------------

/// Resolves the default local state directory from explicit `XDG_STATE_HOME` / `HOME` values
/// cleanly without embedding personal paths or falling back to world-shared `/tmp`.
pub fn resolve_default_state_dir(
    xdg_state_home: Option<&OsStr>,
    home: Option<&OsStr>,
) -> anyhow::Result<PathBuf> {
    #[cfg(not(feature = "dev-client"))]
    const XDG_DIR_NAME: &str = "hogman";
    #[cfg(feature = "dev-client")]
    const XDG_DIR_NAME: &str = "hogman-dev";

    #[cfg(not(feature = "dev-client"))]
    const HOME_DIR_NAME: &str = ".hogman";
    #[cfg(feature = "dev-client")]
    const HOME_DIR_NAME: &str = ".hogman-dev";

    if let Some(xdg) = xdg_state_home
        && !xdg.is_empty()
    {
        return Ok(PathBuf::from(xdg).join(XDG_DIR_NAME));
    }
    if let Some(home) = home
        && !home.is_empty()
    {
        return Ok(PathBuf::from(home).join(HOME_DIR_NAME));
    }
    bail!(
        "cannot determine local Hogman state directory: neither XDG_STATE_HOME nor HOME is set \
         (pass --state-dir or set HOGMAN_STATE_DIR explicitly)"
    )
}

/// Resolves the default local state directory cleanly without embedding personal paths
/// or falling back to world-shared `/tmp`.
pub fn default_state_dir() -> anyhow::Result<PathBuf> {
    let xdg = std::env::var_os("XDG_STATE_HOME");
    let home = std::env::var_os("HOME");
    #[cfg(windows)]
    {
        #[cfg(not(feature = "dev-client"))]
        const WIN_LOCAL_DIR_NAME: &str = "hogman";
        #[cfg(feature = "dev-client")]
        const WIN_LOCAL_DIR_NAME: &str = "hogman-dev";

        #[cfg(not(feature = "dev-client"))]
        const WIN_PROFILE_DIR_NAME: &str = ".hogman";
        #[cfg(feature = "dev-client")]
        const WIN_PROFILE_DIR_NAME: &str = ".hogman-dev";

        if xdg.as_deref().is_none_or(|v| v.is_empty())
            && home.as_deref().is_none_or(|v| v.is_empty())
        {
            if let Some(local_app_data) = std::env::var_os("LOCALAPPDATA")
                && !local_app_data.is_empty()
            {
                return Ok(PathBuf::from(local_app_data).join(WIN_LOCAL_DIR_NAME));
            }
            if let Some(user_profile) = std::env::var_os("USERPROFILE")
                && !user_profile.is_empty()
            {
                return Ok(PathBuf::from(user_profile).join(WIN_PROFILE_DIR_NAME));
            }
        }
    }
    resolve_default_state_dir(xdg.as_deref(), home.as_deref())
}

/// Collects all production default state directory roots for the supplied environment variables
/// (`$HOME/.hogman`, `$XDG_STATE_HOME/hogman`, and Windows `%LOCALAPPDATA%\hogman` /
/// `%USERPROFILE%\.hogman`).
pub fn prod_default_state_dir_roots(
    xdg_state_home: Option<&OsStr>,
    home: Option<&OsStr>,
    local_app_data: Option<&OsStr>,
    user_profile: Option<&OsStr>,
) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    if let Some(xdg) = xdg_state_home
        && !xdg.is_empty()
    {
        roots.push(PathBuf::from(xdg).join("hogman"));
    }
    if let Some(h) = home
        && !h.is_empty()
    {
        roots.push(PathBuf::from(h).join(".hogman"));
    }
    if let Some(lad) = local_app_data
        && !lad.is_empty()
    {
        roots.push(PathBuf::from(lad).join("hogman"));
    }
    if let Some(up) = user_profile
        && !up.is_empty()
    {
        roots.push(PathBuf::from(up).join(".hogman"));
    }
    roots
}

fn absolutize_path(path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else if let Ok(cwd) = std::env::current_dir() {
        cwd.join(path)
    } else {
        path.to_path_buf()
    }
}

fn lexically_normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => match out.components().next_back() {
                Some(Component::Normal(_)) => {
                    out.pop();
                }
                Some(Component::RootDir | Component::Prefix(_)) => {}
                _ => out.push(comp.as_os_str()),
            },
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Canonicalizes the deepest existing ancestor of `abs_path` and appends the remaining
/// non-existent tail components so macOS `/var` -> `/private/var` and intermediate symlinks
/// resolve identically even for paths that do not exist yet.
fn canonicalize_deepest_existing_ancestor(abs_path: &Path) -> PathBuf {
    if let Ok(canon) = std::fs::canonicalize(abs_path) {
        return canon;
    }
    let mut cur = abs_path.to_path_buf();
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    while !cur.exists() {
        let Some(name) = cur.file_name() else {
            break;
        };
        tail.push(name.to_os_string());
        if !cur.pop() {
            break;
        }
    }
    let mut base = std::fs::canonicalize(&cur).unwrap_or(cur);
    for part in tail.into_iter().rev() {
        base.push(part);
    }
    lexically_normalize(&base)
}

/// Produces the normalized path variants for `path` (both symlink-resolved-first and
/// lexically-normalized-first) so neither symlink hops (`link/..`) nor non-existent traversal
/// (`nonexistent/../.hogman`) can bypass the guard.
fn normalized_path_variants(path: &Path) -> [PathBuf; 2] {
    let abs = absolutize_path(path);
    let direct = canonicalize_deepest_existing_ancestor(&abs);
    let lexical = canonicalize_deepest_existing_ancestor(&lexically_normalize(&abs));
    [direct, lexical]
}

fn components_equal(a: Component<'_>, b: Component<'_>) -> bool {
    #[cfg(any(target_os = "macos", target_os = "windows"))]
    {
        match (a.as_os_str().to_str(), b.as_os_str().to_str()) {
            (Some(sa), Some(sb)) => sa.eq_ignore_ascii_case(sb),
            _ => a == b,
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        a == b
    }
}

fn path_is_same_or_descendant(candidate: &Path, root: &Path) -> bool {
    let cand_comps: Vec<Component<'_>> = candidate.components().collect();
    let root_comps: Vec<Component<'_>> = root.components().collect();
    if root_comps.is_empty() || cand_comps.len() < root_comps.len() {
        return false;
    }
    root_comps
        .iter()
        .zip(cand_comps.iter())
        .all(|(r, c)| components_equal(*r, *c))
}

fn looks_like_unexpanded_prod_tilde(candidate: &Path) -> bool {
    let Some(s) = candidate.to_str() else {
        return false;
    };
    let trimmed = s.trim();
    let norm = trimmed.replace('\\', "/");
    let lower = norm.to_ascii_lowercase();
    lower == "~/.hogman" || lower.starts_with("~/.hogman/")
}

/// Validates that `candidate` does NOT resolve to any production default state directory
/// (`~/.hogman`, `$XDG_STATE_HOME/hogman`, or Windows equivalents) or any subpath inside one.
pub fn check_not_prod_state_dir_with_env(
    candidate: &Path,
    xdg_state_home: Option<&OsStr>,
    home: Option<&OsStr>,
    local_app_data: Option<&OsStr>,
    user_profile: Option<&OsStr>,
) -> Result<()> {
    if looks_like_unexpanded_prod_tilde(candidate) {
        return Err(CliError::Config(format!(
            "refusing production state directory '{}' in hogman-dev \
             (dev-client builds must never read or write ~/.hogman; use ~/.hogman-dev or another isolated directory)",
            candidate.display()
        )));
    }

    let prod_roots = prod_default_state_dir_roots(xdg_state_home, home, local_app_data, user_profile);
    if prod_roots.is_empty() {
        return Ok(());
    }

    let cand_variants = normalized_path_variants(candidate);
    for prod_root in &prod_roots {
        let root_variants = normalized_path_variants(prod_root);
        for cv in &cand_variants {
            for rv in &root_variants {
                if path_is_same_or_descendant(cv, rv) {
                    return Err(CliError::Config(format!(
                        "refusing production state directory '{}' in hogman-dev \
                         (matches production state root '{}'; dev-client builds must use ~/.hogman-dev or another isolated directory)",
                        candidate.display(),
                        prod_root.display()
                    )));
                }
            }
        }
    }

    Ok(())
}

/// Feature-gated state-dir guard active ONLY under `--features dev-client`.
///
/// Refuses fail-closed whenever `candidate` resolves to the user's production `~/.hogman`
/// (or `$XDG_STATE_HOME/hogman` / Windows equivalents) or any subpath inside it (`#5779` #3).
#[inline]
pub fn ensure_not_prod_state_dir(candidate: &Path) -> Result<()> {
    #[cfg(feature = "dev-client")]
    {
        let xdg = std::env::var_os("XDG_STATE_HOME");
        let home = std::env::var_os("HOME");
        let local_app_data = std::env::var_os("LOCALAPPDATA");
        let user_profile = std::env::var_os("USERPROFILE");
        check_not_prod_state_dir_with_env(
            candidate,
            xdg.as_deref(),
            home.as_deref(),
            local_app_data.as_deref(),
            user_profile.as_deref(),
        )
    }
    #[cfg(not(feature = "dev-client"))]
    {
        let _ = candidate;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prod_host_matcher_catches_case_trailing_dot_and_subdomains_and_allows_dev_and_loopback() {
        for forbidden in [
            "hogman.network",
            "HOGMAN.NETWORK",
            "hogman.network.",
            "registry.hogman.network",
            "registry.hogman.network.",
            "RELAY.HOGMAN.NETWORK",
            "get.hogman.network",
            "acme.hogman.network",
            "hogpen.network",
            "p.hogpen.network",
            "p.hogpen.network.",
            "share--pen.p.hogpen.network",
            "SHARE--PEN.P.HOGPEN.NETWORK.",
            "registry.hogman.network:443",
        ] {
            assert!(
                is_forbidden_prod_host(forbidden),
                "expected forbidden prod host: {forbidden}"
            );
            assert!(
                check_not_prod_domain("test", forbidden).is_err(),
                "expected domain guard to reject: {forbidden}"
            );
        }

        for allowed in [
            "registry.dev.hogman-test.jp.net",
            "get.dev.hogman-test.jp.net",
            "p.dev.hogman-test.jp.net",
            "relay1.dev.hogman-test.jp.net",
            "127.0.0.1",
            "::1",
            "[::1]:8080",
            "localhost",
            "nothogman.network",
            "nothogpen.network",
            "hogman.network.example.com",
            "hogpen.network.example.com",
        ] {
            assert!(
                !is_forbidden_prod_host(allowed),
                "expected allowed non-prod host: {allowed}"
            );
            assert!(
                check_not_prod_domain("test", allowed).is_ok(),
                "expected domain guard to allow: {allowed}"
            );
        }
    }

    #[test]
    fn prod_url_and_metadata_and_signing_key_guards_fail_closed() {
        for bad_url in [
            "https://registry.hogman.network",
            "https://registry.hogman.network.",
            "https://p.hogpen.network",
            "https://RELAY.HOGMAN.NETWORK",
            "https://get.hogman.network/api/v2/admit-pen",
            "https://acme.hogman.network",
        ] {
            let u = Url::parse(bad_url).expect("parse url");
            assert!(
                check_not_prod_url("registry", &u).is_err(),
                "expected URL rejection for {bad_url}"
            );
        }

        for ok_url in [
            "https://registry.dev.hogman-test.jp.net",
            "https://get.dev.hogman-test.jp.net",
            "http://127.0.0.1:8080",
            "http://[::1]:8080",
            "http://localhost:8080",
        ] {
            let u = Url::parse(ok_url).expect("parse url");
            assert!(
                check_not_prod_url("registry", &u).is_ok(),
                "expected URL acceptance for {ok_url}"
            );
        }

        // Anti-DNS-alias registry metadata checks
        assert!(
            check_not_prod_registry_metadata("https://relay1.hogman.network", &[]).is_err(),
            "prod pinned_relay_url must be rejected"
        );
        assert!(
            check_not_prod_registry_metadata(
                "",
                &["https://relay1.dev.hogman-test.jp.net".to_owned(), "https://relay2.hogman.network.".to_owned()],
            )
            .is_err(),
            "prod allowed_relay_url must be rejected"
        );
        assert!(
            check_not_prod_registry_metadata(
                "https://relay1.dev.hogman-test.jp.net",
                &["https://relay1.dev.hogman-test.jp.net".to_owned()],
            )
            .is_ok()
        );

        // Production signing key pin checks (SPKI b64, raw hex, raw b64, PEM, ML-DSA-87)
        let rel_ed_raw = [0x11u8; 32];
        let promo_ed_raw = [0x22u8; 32];
        let mut rel_der = Vec::with_capacity(44);
        rel_der.extend_from_slice(&ED25519_SPKI_PREFIX);
        rel_der.extend_from_slice(&rel_ed_raw);
        let rel_ed = BASE64.encode(&rel_der);
        let mut promo_der = Vec::with_capacity(44);
        promo_der.extend_from_slice(&ED25519_SPKI_PREFIX);
        promo_der.extend_from_slice(&promo_ed_raw);
        let promo_ed = BASE64.encode(&promo_der);
        let rel_pq = BASE64.encode(&[0x33u8; 64]);
        let promo_pq = BASE64.encode(&[0x44u8; 64]);
        let rel_ed_slice = [rel_ed.as_str()];
        let promo_ed_slice = [promo_ed.as_str()];
        let rel_pq_slice = [rel_pq.as_str()];
        let promo_pq_slice = [promo_pq.as_str()];
        let test_pins = ReleasePinRefs {
            ed25519_spki_b64: &rel_ed_slice,
            promotion_ed25519_spki_b64: &promo_ed_slice,
            mldsa87_pub_b64: &rel_pq_slice,
            promotion_mldsa87_pub_b64: &promo_pq_slice,
        };
        let rel_pem = format!("-----BEGIN PUBLIC KEY-----\n{rel_ed}\n-----END PUBLIC KEY-----\n");

        for key_str in [
            rel_ed.clone(),
            hex::encode(rel_ed_raw),
            hex::encode_upper(rel_ed_raw),
            BASE64.encode(&rel_ed_raw),
            rel_pem,
            promo_ed.clone(),
            rel_pq.clone(),
            promo_pq.clone(),
        ] {
            assert!(
                is_pinned_prod_signing_key_with_pins(&key_str, test_pins),
                "expected prod pinned signing key match"
            );
            assert!(check_not_prod_signing_key_with_pins("header", &key_str, test_pins).is_err());
        }
        assert!(!is_pinned_prod_signing_key_with_pins(
            "0000000000000000000000000000000000000000000000000000000000000000",
            test_pins
        ));

        // Response header identity checks
        let mut h_env = HeaderMap::new();
        h_env.insert("x-hogman-env", "production".parse().unwrap());
        assert!(check_not_prod_http_response_headers_with_pins("registry", &h_env, test_pins).is_err());

        let mut h_apex = HeaderMap::new();
        h_apex.insert("x-hogman-pen-apex", "p.hogpen.network".parse().unwrap());
        assert!(check_not_prod_http_response_headers_with_pins("registry", &h_apex, test_pins).is_err());

        let mut h_key = HeaderMap::new();
        h_key.insert("x-hogman-signing-key", rel_ed.parse().unwrap());
        assert!(check_not_prod_http_response_headers_with_pins("registry", &h_key, test_pins).is_err());

        let mut h_dev = HeaderMap::new();
        h_dev.insert("x-hogman-env", "dev".parse().unwrap());
        h_dev.insert("x-hogman-pen-apex", "p.dev.hogman-test.jp.net".parse().unwrap());
        assert!(check_not_prod_http_response_headers_with_pins("registry", &h_dev, test_pins).is_ok());
    }

    #[test]
    fn state_dir_guard_rejects_prod_root_subpaths_traversals_and_symlinks_and_allows_dev() {
        let mut rnd = [0u8; 8];
        aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd)
            .expect("rng");
        let tmp = std::env::temp_dir().join(format!("hm-dev-guard-{}", hex::encode(rnd)));
        let home = tmp.join("home");
        let xdg = tmp.join("xdg");
        std::fs::create_dir_all(home.join(".hogman")).expect("mkdir .hogman");
        std::fs::create_dir_all(home.join(".hogman-dev")).expect("mkdir .hogman-dev");
        std::fs::create_dir_all(&xdg).expect("mkdir xdg");

        // Reject prod root, subpath, trailing dot, parent traversal, XDG prod root, and tilde literal.
        for bad in [
            home.join(".hogman"),
            home.join(".hogman").join("sub"),
            home.join(".hogman").join("nested").join("deep"),
            home.join(".hogman-dev").join("..").join(".hogman"),
            xdg.join("hogman"),
            xdg.join("hogman").join("keys"),
            PathBuf::from("~/.hogman"),
            PathBuf::from("~/.hogman/sub"),
        ] {
            assert!(
                check_not_prod_state_dir_with_env(
                    &bad,
                    Some(xdg.as_os_str()),
                    Some(home.as_os_str()),
                    None,
                    None,
                )
                .is_err(),
                "expected state-dir guard to reject {}",
                bad.display()
            );
        }

        // Symlink pointing to prod ~/.hogman must also be rejected.
        #[cfg(unix)]
        {
            let link = tmp.join("sneaky-link");
            std::os::unix::fs::symlink(home.join(".hogman"), &link).expect("symlink");
            assert!(
                check_not_prod_state_dir_with_env(
                    &link,
                    Some(xdg.as_os_str()),
                    Some(home.as_os_str()),
                    None,
                    None,
                )
                .is_err(),
                "expected symlink to ~/.hogman to be rejected"
            );
            assert!(
                check_not_prod_state_dir_with_env(
                    &link.join("sub"),
                    Some(xdg.as_os_str()),
                    Some(home.as_os_str()),
                    None,
                    None,
                )
                .is_err(),
                "expected subpath through symlink to ~/.hogman to be rejected"
            );
        }

        // Dev state dirs and unrelated temp dirs MUST be allowed.
        for ok in [
            home.join(".hogman-dev"),
            home.join(".hogman-dev").join("sub"),
            xdg.join("hogman-dev"),
            tmp.join("custom-isolated-state"),
        ] {
            assert!(
                check_not_prod_state_dir_with_env(
                    &ok,
                    Some(xdg.as_os_str()),
                    Some(home.as_os_str()),
                    None,
                    None,
                )
                .is_ok(),
                "expected state-dir guard to allow {}",
                ok.display()
            );
        }

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
