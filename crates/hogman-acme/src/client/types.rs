use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use instant_acme::{LetsEncrypt, RetryPolicy};
use rustls::sign::CertifiedKey;
use zeroize::{Zeroize, ZeroizeOnDrop};

use super::build_certified_key;
use crate::Result;
use crate::ns1::ClockFn;
use crate::storage::{CertMetadata, LockMode, STALE_LOCK_TIMEOUT};

/// Default Google Trust Services ACME production directory URL.
pub const DEFAULT_GTS_DIRECTORY_URL: &str = "https://dv.acme-v02.api.pki.goog/directory";

/// Configuration for [`super::CertManager`].
#[derive(Clone)]
pub struct AcmeConfig {
    /// Dedicated Hogman V2 pen apex domain (e.g. `hogmanpens.example`).
    pub pen_apex: String,
    /// Persistent storage directory (e.g. `/var/lib/hogman/acme`).
    pub storage_dir: PathBuf,
    /// Primary ACME CA directory URL (defaults to Let's Encrypt Production).
    pub primary_ca_url: String,
    /// Optional fallback ACME CA directory URL (defaults to Google Trust Services Production).
    pub fallback_ca_url: Option<String>,
    /// Optional contact `mailto:` URI for Let's Encrypt account registration.
    pub primary_contact_mailto: Option<String>,
    /// Optional in-memory custom root CA PEM bundle (preferred over `custom_root_pem_path`
    /// to avoid disk TOCTOU re-reads; used by both `instant-acme` and `reqwest`).
    pub custom_root_pem: Option<Vec<u8>>,
    /// Optional path to a custom root CA PEM file (read once via `O_NOFOLLOW | O_NONBLOCK`
    /// when `custom_root_pem` is `None`).
    pub custom_root_pem_path: Option<PathBuf>,
    /// ACME order polling policy (`instant_acme::RetryPolicy`).
    pub order_retry_policy: RetryPolicy,
    /// Delay after `present_txt` before notifying the CA (`challenge.set_ready()`).
    pub propagation_delay: Duration,
    /// Storage lock mode (default `LockMode::Auto`, or `ForceExclusiveFallback` for testing).
    pub lock_mode: LockMode,
    /// Stale lock takeover threshold for the NFS/SMB `O_CREAT | O_EXCL` fallback (default 5 min).
    pub stale_lock_timeout: Duration,
    /// Optional clock override for deterministic tests.
    pub clock: Option<ClockFn>,
    /// Permits plaintext `http://` CA / ARI URLs strictly for local test/dev harnesses (default `false`).
    pub allow_insecure_http: bool,
}

impl fmt::Debug for AcmeConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AcmeConfig")
            .field("pen_apex", &self.pen_apex)
            .field("storage_dir", &self.storage_dir)
            .field("primary_ca_url", &self.primary_ca_url)
            .field("fallback_ca_url", &self.fallback_ca_url)
            .field("primary_contact_mailto", &self.primary_contact_mailto)
            .field("has_custom_root_pem", &self.custom_root_pem.is_some())
            .field("custom_root_pem_path", &self.custom_root_pem_path)
            .field("propagation_delay", &self.propagation_delay)
            .field("lock_mode", &self.lock_mode)
            .field("stale_lock_timeout", &self.stale_lock_timeout)
            .field("allow_insecure_http", &self.allow_insecure_http)
            .finish()
    }
}

impl AcmeConfig {
    /// Creates a production-default configuration targeting Let's Encrypt primary
    /// with lazy Google Trust Services failover.
    pub fn new(pen_apex: impl Into<String>, storage_dir: impl Into<PathBuf>) -> Self {
        Self {
            pen_apex: pen_apex.into(),
            storage_dir: storage_dir.into(),
            primary_ca_url: LetsEncrypt::Production.url().to_owned(),
            fallback_ca_url: Some(DEFAULT_GTS_DIRECTORY_URL.to_owned()),
            primary_contact_mailto: None,
            custom_root_pem: None,
            custom_root_pem_path: None,
            order_retry_policy: RetryPolicy::new()
                .initial_delay(Duration::from_secs(1))
                .backoff(1.5)
                .timeout(Duration::from_secs(120)),
            propagation_delay: Duration::from_secs(2),
            lock_mode: LockMode::Auto,
            stale_lock_timeout: STALE_LOCK_TIMEOUT,
            clock: None,
            allow_insecure_http: false,
        }
    }
}

/// Ready-to-serve single-SAN certificate returned by [`super::CertManager`].
#[derive(Clone)]
pub struct IssuedCertificate {
    pub fqdn: String,
    pub cert_pem: String,
    pub key_pem: String,
    pub metadata: CertMetadata,
}

impl Drop for IssuedCertificate {
    fn drop(&mut self) {
        self.key_pem.zeroize();
    }
}

impl ZeroizeOnDrop for IssuedCertificate {}

impl fmt::Debug for IssuedCertificate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssuedCertificate")
            .field("fqdn", &self.fqdn)
            .field("key_pem", &"[REDACTED]")
            .field("metadata", &self.metadata)
            .finish()
    }
}

impl IssuedCertificate {
    /// Builds a verified `rustls::sign::CertifiedKey` (`aws-lc-rs`) for `hogman-hostd`.
    pub fn to_certified_key(&self) -> Result<Arc<CertifiedKey>> {
        build_certified_key(&self.cert_pem, &self.key_pem)
    }
}

/// Outcome of an ARI / lifetime renewal evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RenewalDecision {
    /// Existing certificate is valid and not yet due for renewal.
    UpToDate {
        renew_at_unix: i64,
        next_check_unix: Option<i64>,
    },
    /// Certificate should be renewed now.
    RenewNow { reason: String },
}
