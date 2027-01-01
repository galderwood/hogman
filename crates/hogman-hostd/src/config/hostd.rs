use std::collections::HashSet;
use std::fmt;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use hogman_acme::ns1::validate_contact_mailto;
use hogman_acme::{DEFAULT_GTS_DIRECTORY_URL, validate_pen_apex};
use hogman_dag::{
    ED25519_SIG_LEN, Ed25519PublicKey, EntryHash, GroupId, PenSlugBinding, SigAlg,
    SignupAdmissionVoucher, validate_pen_slug,
};
use serde::{Deserialize, Serialize};
use tracing::warn;
use url::Url;

use super::secret_io::{
    MAX_ACME_CUSTOM_ROOT_PEM_BYTES, read_validated_pem_file, validate_control_plane_url,
};
use super::share::{ShareConfig, UpstreamTarget};
use super::shares_file::LocalSharesFile;
use super::target_validation::{
    TargetValidationPolicy, check_forbidden_self_target, validate_folder_path_policy,
    validate_folder_target,
};
use crate::ssrf::{UpstreamPolicy, unmap_ip};
use crate::{HostdError, Result};

/// Default per-peer concurrent HTTP/WebSocket stream ceiling.
pub const DEFAULT_MAX_STREAMS_PER_PEER: usize = 64;

/// Default per-share concurrent request ceiling.
pub const DEFAULT_MAX_REQUESTS_PER_SHARE: usize = 32;

/// Default TLS handshake timeout on `ALPN_WEB` streams (`5 s`).
pub const DEFAULT_TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

/// Default HTTP header read timeout on `ALPN_WEB` streams (`10 s`).
pub const DEFAULT_HTTP_HEADER_TIMEOUT: Duration = Duration::from_secs(10);

/// Default background ACME ARI / renewal check interval in seconds (1 hour).
pub const DEFAULT_ACME_RENEWAL_CHECK_INTERVAL_SECS: u64 = 3_600;

/// Minimum allowed background ACME renewal check interval in seconds.
pub const MIN_ACME_RENEWAL_CHECK_INTERVAL_SECS: u64 = 10;

/// Maximum allowed background ACME renewal check interval in seconds (24 hours).
pub const MAX_ACME_RENEWAL_CHECK_INTERVAL_SECS: u64 = 86_400;

/// Default DNS-01 propagation delay before notifying the ACME CA (2000 ms).
pub const DEFAULT_ACME_PROPAGATION_DELAY_MS: u64 = 2_000;

/// Maximum allowed DNS-01 propagation delay in milliseconds (60 s).
pub const MAX_ACME_PROPAGATION_DELAY_MS: u64 = 60_000;

/// Configuration for automatic single-SAN ACME DNS-01 issuance and ARI renewal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcmeHostdConfig {
    /// Base HTTPS URL of `ns1` (`challenge-dns`) for DNS-01 TXT, EAB, and issued-cert accounting.
    pub ns1_url: Url,
    /// Optional primary ACME CA directory URL (defaults to Let's Encrypt production;
    /// supports Let's Encrypt staging or local Pebble).
    #[serde(default)]
    pub directory_url: Option<Url>,
    /// Optional fallback ACME CA directory URL (defaults to `DEFAULT_GTS_DIRECTORY_URL`
    /// unless `disable_gts_fallback` is `true`).
    #[serde(default)]
    pub fallback_directory_url: Option<Url>,
    /// Explicitly disable fallback to Google Trust Services.
    #[serde(default)]
    pub disable_gts_fallback: bool,
    /// Optional ACME account contact URI (`mailto:...`), validated via `validate_contact_mailto`.
    #[serde(default)]
    pub contact_email: Option<String>,
    /// Optional path to a custom root CA PEM bundle (e.g. Pebble or staging PKI).
    #[serde(default)]
    pub custom_root_pem_path: Option<PathBuf>,
    /// Background ARI / renewal check interval in seconds (default `3600`, validated `10..=86_400`).
    #[serde(default = "default_renewal_check_interval_secs")]
    pub renewal_check_interval_secs: u64,
    /// DNS-01 propagation delay in milliseconds before notifying the CA (default `2000`, `<= 60_000`).
    #[serde(default = "default_propagation_delay_ms")]
    pub propagation_delay_ms: u64,
}

const fn default_renewal_check_interval_secs() -> u64 {
    DEFAULT_ACME_RENEWAL_CHECK_INTERVAL_SECS
}

const fn default_propagation_delay_ms() -> u64 {
    DEFAULT_ACME_PROPAGATION_DELAY_MS
}

impl AcmeHostdConfig {
    /// Returns the effective fallback ACME directory URL (defaulting to
    /// `DEFAULT_GTS_DIRECTORY_URL` unless `disable_gts_fallback` is `true`).
    pub fn effective_fallback_directory_url(&self) -> Option<String> {
        if self.disable_gts_fallback {
            return None;
        }
        Some(
            self.fallback_directory_url
                .as_ref()
                .map_or_else(|| DEFAULT_GTS_DIRECTORY_URL.to_owned(), Url::to_string),
        )
    }

    /// Loads and validates `custom_root_pem_path` if configured (regular file, `O_NOFOLLOW`,
    /// bounded size <= 1 MiB, non-empty valid PEM).
    pub fn load_custom_root_pem(&self) -> Result<Option<Vec<u8>>> {
        match &self.custom_root_pem_path {
            Some(path) => Ok(Some(read_validated_pem_file(
                path,
                MAX_ACME_CUSTOM_ROOT_PEM_BYTES,
            )?)),
            None => Ok(None),
        }
    }

    /// Validates all ACME URLs, contact email, timing bounds, and optional custom root CA PEM.
    pub fn validate(&self, allow_insecure_http: bool) -> Result<()> {
        validate_control_plane_url("acme.ns1_url", &self.ns1_url, allow_insecure_http)?;
        if let Some(ref dir_url) = self.directory_url {
            validate_control_plane_url("acme.directory_url", dir_url, allow_insecure_http)?;
        }
        if let Some(ref fb_url) = self.fallback_directory_url {
            validate_control_plane_url("acme.fallback_directory_url", fb_url, allow_insecure_http)?;
        }
        if let Some(ref contact) = self.contact_email {
            validate_contact_mailto(contact)
                .map_err(|err| HostdError::Config(format!("invalid acme.contact_email: {err}")))?;
        }
        if !(MIN_ACME_RENEWAL_CHECK_INTERVAL_SECS..=MAX_ACME_RENEWAL_CHECK_INTERVAL_SECS)
            .contains(&self.renewal_check_interval_secs)
        {
            return Err(HostdError::Config(format!(
                "acme.renewal_check_interval_secs must be in {MIN_ACME_RENEWAL_CHECK_INTERVAL_SECS}..={MAX_ACME_RENEWAL_CHECK_INTERVAL_SECS}, got {}",
                self.renewal_check_interval_secs
            )));
        }
        if self.propagation_delay_ms > MAX_ACME_PROPAGATION_DELAY_MS {
            return Err(HostdError::Config(format!(
                "acme.propagation_delay_ms must be <= {MAX_ACME_PROPAGATION_DELAY_MS}, got {}",
                self.propagation_delay_ms
            )));
        }
        let _ = self.load_custom_root_pem()?;
        Ok(())
    }
}

/// Top-level secret-free in-memory configuration for one embedded `hogman-hostd` pen instance.
#[derive(Clone)]
pub struct HostdConfig {
    /// Opaque 32-byte pen `GroupID`.
    pub group_id: GroupId,
    /// Validated pen slug (e.g. `my-pen`) carried into signed Unix-socket peer-identity preambles.
    pub pen_slug: String,
    /// Dedicated V2 pen apex domain (e.g. `pens.example`).
    pub pen_apex: String,
    /// Mandatory pinned Genesis entry hash verified fail-closed on startup and sync (`#4324 #2b`).
    pub pinned_genesis_hash: Option<EntryHash>,
    /// Mandatory pinned Genesis `pk_owner` verified alongside `pinned_genesis_hash` (`#4324 #2b`).
    pub pinned_pk_owner: Option<Ed25519PublicKey>,
    /// Monotonic minimum `owner_epoch` floor enforced on startup and sync (`>= 1`, default `1`, `#4324 #3`).
    pub min_owner_epoch: u64,
    /// Authoritative list of allowed relay URLs for `hogman-net`.
    pub allowed_relay_urls: Vec<Url>,
    /// Permit zero relays (direct-only local LAN or loopback test mode).
    pub allow_relay_disabled: bool,
    /// Explicitly permit plaintext `http://` control-plane URLs (relay/ACME) for local tests.
    /// Defaults to `false` (`https://` required).
    pub allow_insecure_http: bool,
    /// Optional explicit IP socket bind addresses for the pen `iroh::Endpoint`.
    pub bind_addrs: Vec<SocketAddr>,
    /// Optional directory for ACME single-SAN certificate storage.
    pub acme_storage_dir: Option<PathBuf>,
    /// Optional automatic ACME DNS-01 issuance and ARI renewal configuration.
    pub acme: Option<AcmeHostdConfig>,
    /// Optional owner-signed zero-CBOR `pen_slug` binding forwarded to `ns1` (`R3-ops-2`).
    pub pen_slug_binding: Option<PenSlugBinding>,
    /// Optional Ed25519-signed V2 signup admission voucher forwarded to `ns1` (`challenge-dns`)
    /// during initial pen-slug binding.
    pub admission_voucher: Option<SignupAdmissionVoucher>,
    /// Local-only SSRF / upstream egress policy.
    pub upstream_policy: UpstreamPolicy,
    /// Strictly local share configurations (HTTP/HTTPS/Unix/StaticFolder).
    pub shares: Vec<ShareConfig>,
    /// Optional path to a `0600`/`0400` `O_NOFOLLOW` JSON local shares file (`LocalSharesFile`)
    /// dynamically reloaded via [`crate::HostdServer::reload_shares`].
    /// If the file does not exist yet on startup, `hogman-hostd` starts cleanly with 0 file shares.
    pub shares_file: Option<PathBuf>,
    /// Optional path to a `0600` `O_NOFOLLOW` JSON certificate status file (`CertStatusFile`)
    /// updated atomically by the ACME worker. Defaults to `<shares_file_dir>/cert_status.json`
    /// when `shares_file` is configured, or `<acme_storage_dir>/cert_status.json` otherwise.
    pub cert_status_file: Option<PathBuf>,
    /// Maximum concurrent `ALPN_WEB` streams per remote peer.
    pub max_streams_per_peer: usize,
    /// Maximum concurrent requests per share.
    pub max_requests_per_share: usize,
    /// TLS handshake timeout in milliseconds (default 5000 ms).
    pub tls_handshake_timeout_ms: u64,
    /// HTTP request header timeout in milliseconds (default 10000 ms).
    pub http_header_timeout_ms: u64,
}

impl fmt::Debug for HostdConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostdConfig")
            .field("group_id", &self.group_id)
            .field("pen_slug", &self.pen_slug)
            .field("pen_apex", &self.pen_apex)
            .field("pinned_genesis_hash", &self.pinned_genesis_hash)
            .field("pinned_pk_owner", &self.pinned_pk_owner)
            .field("min_owner_epoch", &self.min_owner_epoch)
            .field("allowed_relay_urls", &self.allowed_relay_urls)
            .field("allow_relay_disabled", &self.allow_relay_disabled)
            .field("allow_insecure_http", &self.allow_insecure_http)
            .field("acme", &self.acme)
            .field("has_pen_slug_binding", &self.pen_slug_binding.is_some())
            .field("has_admission_voucher", &self.admission_voucher.is_some())
            .field("upstream_policy", &self.upstream_policy)
            .field("shares_count", &self.shares.len())
            .field("shares_file", &self.shares_file)
            .field("cert_status_file", &self.cert_status_file)
            .field("max_streams_per_peer", &self.max_streams_per_peer)
            .field("max_requests_per_share", &self.max_requests_per_share)
            .finish()
    }
}

impl HostdConfig {
    /// Returns the mandatory validated `(pinned_genesis_hash, pinned_pk_owner)` pin pair,
    /// failing closed if either field is missing, zero, or invalid (`#4324 #2b`).
    pub fn pinned_genesis(&self) -> Result<(EntryHash, Ed25519PublicKey)> {
        let Some(hash) = self.pinned_genesis_hash else {
            return Err(HostdError::Config(
                "pinned_genesis_hash is mandatory and must be configured".to_owned(),
            ));
        };
        if hash == EntryHash::ZERO {
            return Err(HostdError::Config(
                "pinned_genesis_hash must be non-zero".to_owned(),
            ));
        }
        let Some(pk) = self.pinned_pk_owner else {
            return Err(HostdError::Config(
                "pinned_pk_owner is mandatory and must be configured".to_owned(),
            ));
        };
        pk.validate()
            .map_err(|err| HostdError::Config(format!("invalid pinned_pk_owner: {err}")))?;
        Ok((hash, pk))
    }

    /// Returns the configured TLS handshake timeout.
    pub fn tls_handshake_timeout(&self) -> Duration {
        Duration::from_millis(self.tls_handshake_timeout_ms.max(100))
    }

    /// Returns the configured HTTP header read timeout.
    pub fn http_header_timeout(&self) -> Duration {
        Duration::from_millis(self.http_header_timeout_ms.max(100))
    }

    /// Returns the effective `cert_status.json` path: explicit `cert_status_file` if set,
    /// otherwise `<shares_file_dir>/cert_status.json` when `shares_file` is configured,
    /// otherwise `<acme_storage_dir>/cert_status.json` when `acme_storage_dir` is configured.
    pub fn effective_cert_status_file(&self) -> Option<PathBuf> {
        if let Some(ref path) = self.cert_status_file {
            return Some(path.clone());
        }
        if let Some(ref sf) = self.shares_file
            && let Some(dir) = sf.parent().filter(|p| !p.as_os_str().is_empty())
        {
            return Some(dir.join("cert_status.json"));
        }
        self.acme_storage_dir
            .as_ref()
            .map(|dir| dir.join("cert_status.json"))
    }

    /// Collects sensitive daemon/state directories from this `HostdConfig` that MUST NEVER
    /// be exposed as a folder share root (nor contained inside one):
    /// `acme_storage_dir`, `shares_file` parent, and `cert_status_file` (and effective) parent.
    pub fn forbidden_folder_roots(&self) -> Vec<PathBuf> {
        let mut roots = Vec::new();
        let push_dir = |roots: &mut Vec<PathBuf>, p: PathBuf| {
            if !p.as_os_str().is_empty() && !roots.contains(&p) {
                roots.push(p);
            }
        };
        let push_parent = |roots: &mut Vec<PathBuf>, opt: Option<&PathBuf>| {
            if let Some(p) = opt
                && let Some(parent) = p.parent().filter(|par| !par.as_os_str().is_empty())
            {
                push_dir(roots, parent.to_path_buf());
            }
        };
        if let Some(ref acme_dir) = self.acme_storage_dir {
            push_dir(&mut roots, acme_dir.clone());
        }
        push_parent(&mut roots, self.shares_file.as_ref());
        let eff_cert_status = self.effective_cert_status_file();
        push_parent(&mut roots, self.cert_status_file.as_ref());
        push_parent(&mut roots, eff_cert_status.as_ref());
        roots
    }

    /// Builds a [`TargetValidationPolicy`] combining `bind_addrs` + `extra_addrs` and all
    /// sensitive [`Self::forbidden_folder_roots`].
    pub fn target_validation_policy(
        &self,
        extra_addrs: impl IntoIterator<Item = SocketAddr>,
    ) -> TargetValidationPolicy {
        TargetValidationPolicy::with_self_listeners(
            std::iter::empty(),
            self.bind_addrs.iter().copied().chain(extra_addrs),
        )
        .with_forbidden_folder_roots(self.forbidden_folder_roots())
    }

    /// Loads and strictly validates all active shares (inline `self.shares` merged with
    /// optional `self.shares_file`) against `target_policy` (including forbidden `hostd`
    /// self-ports/addresses, `0600`/`0400` `O_NOFOLLOW` file security, SSRF allowlist,
    /// and folder symlink rejection).
    ///
    /// If `self.shares_file` does not exist yet (`ENOENT`), starts cleanly with 0 file shares.
    pub fn resolve_effective_shares(
        &self,
        target_policy: &TargetValidationPolicy,
    ) -> Result<Vec<(ShareConfig, UpstreamPolicy)>> {
        let mut out = Vec::new();
        let mut seen_fqdns = HashSet::new();

        for share in &self.shares {
            let parsed = share.validate(&self.pen_apex, &self.upstream_policy)?;
            enforce_inline_share_policy(share, target_policy, true)?;
            if !seen_fqdns.insert(parsed.as_str().to_owned()) {
                return Err(HostdError::Config(format!(
                    "duplicate share FQDN {:?} in local hostd config",
                    parsed.as_str()
                )));
            }
            out.push((share.clone(), self.upstream_policy));
        }

        if let Some(ref shares_path) = self.shares_file
            && let Some(local_file) = LocalSharesFile::load_from_file_optional(shares_path)?
        {
            let file_shares = local_file.to_share_configs(&self.pen_apex, target_policy)?;
            let file_policy = target_policy.to_upstream_policy();
            for share in file_shares {
                if !seen_fqdns.insert(share.fqdn.clone()) {
                    return Err(HostdError::Config(format!(
                        "duplicate share FQDN {:?} across inline shares and shares_file",
                        share.fqdn
                    )));
                }
                out.push((share, file_policy));
            }
        }

        Ok(out)
    }

    /// Validates all local config invariants, FQDNs, uniqueness, HTTPS control-plane
    /// enforcement, and SSRF bounds.
    pub fn validate(&self) -> Result<()> {
        validate_pen_slug(&self.pen_slug)
            .map_err(|err| HostdError::Config(format!("invalid pen_slug: {err}")))?;
        validate_pen_apex(&self.pen_apex)
            .map_err(|err| HostdError::Config(format!("invalid pen_apex: {err}")))?;

        let _ = self.pinned_genesis()?;
        if self.min_owner_epoch < 1 {
            return Err(HostdError::Config(
                "min_owner_epoch must be >= 1".to_owned(),
            ));
        }

        if self.allow_insecure_http {
            warn!(
                "allow_insecure_http is enabled; plaintext http:// control-plane URLs are restricted strictly to loopback hosts and must not be used in production"
            );
        }

        if self.allowed_relay_urls.is_empty() && !self.allow_relay_disabled {
            return Err(HostdError::Config(
                "allowed_relay_urls must be non-empty unless allow_relay_disabled=true".to_owned(),
            ));
        }
        for relay_url in &self.allowed_relay_urls {
            validate_control_plane_url("allowed_relay_url", relay_url, self.allow_insecure_http)?;
        }
        if let Some(ref acme) = self.acme {
            if self.acme_storage_dir.is_none() {
                return Err(HostdError::Config(
                    "acme_storage_dir must be configured whenever acme is enabled".to_owned(),
                ));
            }
            acme.validate(self.allow_insecure_http)?;
        }
        if let Some(ref binding) = self.pen_slug_binding {
            if binding.group_id != self.group_id {
                return Err(HostdError::Config(format!(
                    "pen_slug_binding group_id {} does not match hostd config group_id {}",
                    binding.group_id.to_hex(),
                    self.group_id.to_hex()
                )));
            }
            validate_pen_slug(&binding.pen_slug).map_err(|err| {
                HostdError::Config(format!("invalid pen_slug_binding pen_slug: {err}"))
            })?;
            if binding.owner_epoch < 1 {
                return Err(HostdError::Config(
                    "pen_slug_binding owner_epoch must be >= 1".to_owned(),
                ));
            }
            if binding.sig_alg != SigAlg::Ed25519 {
                return Err(HostdError::Config(format!(
                    "unsupported pen_slug_binding sig_alg {:?}",
                    binding.sig_alg
                )));
            }
            if binding.signature.len() != ED25519_SIG_LEN {
                return Err(HostdError::Config(format!(
                    "pen_slug_binding signature must be {ED25519_SIG_LEN} bytes, got {}",
                    binding.signature.len()
                )));
            }
        }
        if let Some(ref voucher) = self.admission_voucher {
            voucher
                .validate()
                .map_err(|err| HostdError::Config(format!("invalid admission_voucher: {err}")))?;
            if voucher.group_id != self.group_id.to_hex() {
                return Err(HostdError::Config(format!(
                    "admission_voucher group_id {} does not match hostd config group_id {}",
                    voucher.group_id,
                    self.group_id.to_hex()
                )));
            }
            if let Some(ref binding) = self.pen_slug_binding
                && voucher.pen_slug != binding.pen_slug
            {
                return Err(HostdError::Config(format!(
                    "admission_voucher pen_slug {:?} does not match pen_slug_binding.pen_slug {:?}",
                    voucher.pen_slug, binding.pen_slug
                )));
            }
        }

        if self.max_streams_per_peer == 0 || self.max_requests_per_share == 0 {
            return Err(HostdError::Config(
                "max_streams_per_peer and max_requests_per_share must be >= 1".to_owned(),
            ));
        }
        if let Some(ref shares_path) = self.shares_file
            && shares_path.as_os_str().is_empty()
        {
            return Err(HostdError::Config(
                "shares_file must not be empty when configured".to_owned(),
            ));
        }
        if let Some(ref cert_status_path) = self.cert_status_file
            && cert_status_path.as_os_str().is_empty()
        {
            return Err(HostdError::Config(
                "cert_status_file must not be empty when configured".to_owned(),
            ));
        }

        let self_policy = self.target_validation_policy(std::iter::empty());
        let mut seen_fqdns = HashSet::new();
        for share in &self.shares {
            let parsed = share.validate(&self.pen_apex, &self.upstream_policy)?;
            if let Some(ref voucher) = self.admission_voucher
                && parsed.pen() != voucher.pen_slug
            {
                return Err(HostdError::Config(format!(
                    "share FQDN {:?} pen {:?} does not match admission_voucher.pen_slug {:?}",
                    parsed.as_str(),
                    parsed.pen(),
                    voucher.pen_slug
                )));
            }
            enforce_inline_share_policy(share, &self_policy, false)?;
            if !seen_fqdns.insert(parsed.as_str().to_owned()) {
                return Err(HostdError::Config(format!(
                    "duplicate share FQDN {:?} in local hostd config",
                    parsed.as_str()
                )));
            }
        }
        Ok(())
    }
}

pub(crate) fn enforce_inline_share_policy(
    share: &ShareConfig,
    policy: &TargetValidationPolicy,
    require_folder_on_disk: bool,
) -> Result<()> {
    match &share.target {
        UpstreamTarget::Http { url, .. } | UpstreamTarget::Https { url, .. } => {
            if let Some(port) = url.port_or_known_default() {
                match url.host() {
                    Some(url::Host::Ipv4(v4)) => {
                        let ip = std::net::IpAddr::V4(v4);
                        check_forbidden_self_target(Some(ip), ip.is_loopback(), port, policy)?;
                    }
                    Some(url::Host::Ipv6(v6)) => {
                        let ip = unmap_ip(std::net::IpAddr::V6(v6));
                        check_forbidden_self_target(Some(ip), ip.is_loopback(), port, policy)?;
                    }
                    Some(url::Host::Domain(d)) if d.eq_ignore_ascii_case("localhost") => {
                        check_forbidden_self_target(None, true, port, policy)?;
                    }
                    _ => {}
                }
            }
        }
        UpstreamTarget::StaticFolder { root_dir } => {
            if require_folder_on_disk {
                let _ = validate_folder_target(root_dir, policy)?;
            } else {
                validate_folder_path_policy(root_dir, policy)?;
            }
        }
        UpstreamTarget::UnixSocket { .. } => {}
    }
    Ok(())
}
