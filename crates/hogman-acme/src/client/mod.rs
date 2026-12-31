//! Pure-Rust ACME DNS-01 engine (`CertManager`) on `instant-acme 0.8.6` +
//! `rcgen 0.14.12` (`aws-lc-rs`) + `rustls 0.23`.
//!
//! Architectural guarantees:
//! - **1 LE + 1 lazy GTS account per `hostd`/pen** (never per share; GTS account
//!   is registered lazily via `ns1` `POST /v1/eab` ONLY when LE triggers failover,
//!   passing the returned `mailto:` contact, and then reused for all subsequent shares).
//! - **Strict failover policy:** Fail over LE -> GTS **strictly** on HTTP `429`
//!   (excluding duplicate-certificate and failed-authorization limits), `5xx`, or
//!   CA transport/outage errors — **NEVER** on DNS errors, RFC 5890/5891 R-LDH,
//!   malformed/rejected identifier, or client auth failures.
//! - **Directory-checked ARI (`renewalInfo` / RFC 9773):** Always verifies the CA
//!   directory advertises `renewalInfo` before querying ARI or passing `replaces`;
//!   passes `replaces` ONLY when `(CA, account)` matches prior cert metadata, with
//!   an automatic **1-shot retry without `replaces`** on HTTP `400` / `403` / `409`.
//! - **Single-SAN enforcement:** Verifies both the outgoing CSR and the CA-issued
//!   leaf certificate carry strictly the single validated V2 FQDN (zero wildcards,
//!   zero multi-SAN certs).
//! - **Immediate TXT cleanup:** Deletes `_acme-challenge.<fqdn>` immediately in a
//!   finally + drop-safe cleanup path on both success and failure.

mod errors;
mod issuance;
mod types;

#[cfg(test)]
mod tests;

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use instant_acme::Account;
use reqwest::Certificate;
use rustls::sign::CertifiedKey;
use tokio::sync::Mutex;
use tracing::{debug, warn};
use url::Url;

use crate::ari::{
    AcmeDirectoryInfo, AriRenewalInfo, DEFAULT_ARI_RETRY_AFTER_SECS, clamp_ari_retry_after,
    fallback_renewal_time_unix, fetch_renewal_info, select_renewal_time_unix,
};
use crate::fqdn::{ShareFqdn, validate_pen_apex};
use crate::ns1::{ClockFn, Dns01Client, system_unix_secs, validate_contact_mailto};
use crate::storage::{
    AcmeStorage, MAX_CUSTOM_ROOT_PEM_BYTES, StorageLockGuard, StoragePersistenceStatus,
    StoredCertificate, read_bounded_regular_file,
};
use crate::x509::{parse_pem_cert_chain, parse_pem_private_key};
use crate::{AcmeError, Result};

pub use errors::{classify_acme_problem, should_failover_to_fallback};
pub use types::{AcmeConfig, DEFAULT_GTS_DIRECTORY_URL, IssuedCertificate, RenewalDecision};

#[derive(Default)]
struct CachedAccounts {
    le: Option<Account>,
    gts: Option<Account>,
}

/// Pure-Rust ACME DNS-01 certificate lifecycle manager for a Hogman V2 `hostd`/pen.
pub struct CertManager {
    config: AcmeConfig,
    storage: AcmeStorage,
    dns_client: Arc<dyn Dns01Client>,
    http: reqwest::Client,
    clock: ClockFn,
    accounts: Mutex<CachedAccounts>,
    directories: Mutex<HashMap<String, AcmeDirectoryInfo>>,
}

impl fmt::Debug for CertManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CertManager")
            .field("config", &self.config)
            .field("storage", &self.storage)
            .finish()
    }
}

impl CertManager {
    /// Constructs a `CertManager`, validating CA URLs & `pen_apex` and initializing
    /// atomic storage (logging a warning if storage is on `tmpfs`/ephemeral media).
    pub fn new(config: AcmeConfig, dns_client: Arc<dyn Dns01Client>) -> Result<Self> {
        validate_pen_apex(&config.pen_apex).map_err(|e| AcmeError::InvalidFqdn(e.to_string()))?;
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        validate_ca_url(
            "primary_ca_url",
            &config.primary_ca_url,
            config.allow_insecure_http,
        )?;
        if let Some(fallback) = &config.fallback_ca_url {
            validate_ca_url("fallback_ca_url", fallback, config.allow_insecure_http)?;
        }
        if let Some(contact) = &config.primary_contact_mailto {
            validate_contact_mailto(contact)?;
        }

        let clock = config
            .clock
            .clone()
            .unwrap_or_else(|| Arc::new(system_unix_secs));

        let storage = AcmeStorage::open_with_options(&config.storage_dir, Arc::clone(&clock), None)?;

        let resolved_custom_root_pem = match (&config.custom_root_pem, &config.custom_root_pem_path)
        {
            (Some(pem_bytes), _) => {
                validate_custom_root_pem_bytes(pem_bytes)?;
                Some(pem_bytes.clone())
            }
            (None, Some(pem_path)) => {
                let pem_bytes = read_bounded_regular_file(pem_path, MAX_CUSTOM_ROOT_PEM_BYTES)?;
                validate_custom_root_pem_bytes(&pem_bytes)?;
                Some(pem_bytes)
            }
            (None, None) => None,
        };

        let http = build_ca_http_client(
            resolved_custom_root_pem.as_deref(),
            config.allow_insecure_http,
        )?;

        Ok(Self {
            config,
            storage,
            dns_client,
            http,
            clock,
            accounts: Mutex::new(CachedAccounts::default()),
            directories: Mutex::new(HashMap::new()),
        })
    }

    /// Returns a reference to the underlying atomic storage.
    pub fn storage(&self) -> &AcmeStorage {
        &self.storage
    }

    /// Returns the ephemeral filesystem persistence check status.
    pub fn storage_persistence_status(&self) -> &StoragePersistenceStatus {
        self.storage.persistence_status()
    }

    /// Ensures a valid single-SAN certificate exists for `fqdn`, returning a cached
    /// certificate if still fresh or issuing/renewing via DNS-01 (with LE -> lazy GTS
    /// failover strictly on 429/5xx/outage and directory-checked ARI `replaces`).
    pub async fn ensure_certificate(&self, fqdn: &str) -> Result<IssuedCertificate> {
        let parsed_fqdn = ShareFqdn::parse(fqdn, &self.config.pen_apex)
            .map_err(|e| AcmeError::InvalidFqdn(e.to_string()))?;
        let canonical = parsed_fqdn.as_str();

        let fqdn_lock = self.storage.try_lock(canonical)?;
        let now = (self.clock)();

        let prior = self.load_valid_cert_locked(canonical)?;
        if let Some(existing) = prior.as_ref() {
            match self
                .evaluate_renewal_locked(existing, now, &fqdn_lock)
                .await
            {
                RenewalDecision::UpToDate { .. } => {
                    return Ok(IssuedCertificate {
                        fqdn: canonical.to_owned(),
                        cert_pem: existing.cert_pem.clone(),
                        key_pem: existing.key_pem.clone(),
                        metadata: existing.meta.clone(),
                    });
                }
                RenewalDecision::RenewNow { reason } => {
                    debug!(fqdn = %canonical, reason = %reason, "certificate due for renewal");
                }
            }
        }

        // Enforce persisted exponential retry backoff across restarts, failing closed on
        // symlink/permission/I/O errors and logging loudly if `retry.json` JSON is corrupt (`SE-09`).
        // Offloaded via `spawn_blocking` so bounded `SHORT_LOCK_TIMEOUT` waits never block a Tokio worker.
        let retry_state = match self.load_retry_state_async().await? {
            crate::storage::RetryStateLoad::Loaded(state) => state,
            crate::storage::RetryStateLoad::CorruptJson(msg) => {
                warn!(
                    fqdn = %canonical,
                    error = %msg,
                    "ACME retry.json is corrupt; proceeding without persisted backoff state"
                );
                crate::RetryStateFile::default()
            }
        };
        if let Some(entry) = retry_state.entries.get(canonical)
            && now < entry.next_attempt_unix
        {
            return Err(AcmeError::BackoffActive {
                fqdn: canonical.to_owned(),
                retry_after_unix: entry.next_attempt_unix,
            });
        }

        let prior_meta = prior.as_ref().map(|c| &c.meta);
        match self.issue_with_failover(&parsed_fqdn, prior_meta).await {
            Ok(issued) => {
                self.storage.save_cert_with_lock(
                    &StoredCertificate {
                        cert_pem: issued.cert_pem.clone(),
                        key_pem: issued.key_pem.clone(),
                        meta: issued.metadata.clone(),
                    },
                    &fqdn_lock,
                )?;
                self.clear_retry_async(canonical).await?;
                Ok(issued)
            }
            Err(err) => {
                let (retry_after_secs, scope) = match err.rate_limit_retry_after() {
                    Some((ts, sc)) => (Some(ts.saturating_sub(now).max(1) as u64), Some(sc)),
                    None => (None, None),
                };
                if let Err(persist_err) = self
                    .record_failure_async(
                        canonical,
                        err.to_string(),
                        retry_after_secs,
                        scope.map(str::to_owned),
                    )
                    .await
                {
                    warn!(
                        fqdn = %canonical,
                        error = %persist_err,
                        "failed to persist ACME retry backoff state"
                    );
                }
                Err(err)
            }
        }
    }

    /// Forces immediate issuance or renewal for `fqdn` (ignoring cached freshness and
    /// retry backoff — useful for explicit renewal triggers and tests).
    pub async fn renew_now(&self, fqdn: &str) -> Result<IssuedCertificate> {
        let parsed_fqdn = ShareFqdn::parse(fqdn, &self.config.pen_apex)
            .map_err(|e| AcmeError::InvalidFqdn(e.to_string()))?;
        let canonical = parsed_fqdn.as_str();

        let fqdn_lock = self.storage.try_lock(canonical)?;
        let prior = self.load_valid_cert_locked(canonical)?;
        let prior_meta = prior.as_ref().map(|c| &c.meta);

        match self.issue_with_failover(&parsed_fqdn, prior_meta).await {
            Ok(issued) => {
                self.storage.save_cert_with_lock(
                    &StoredCertificate {
                        cert_pem: issued.cert_pem.clone(),
                        key_pem: issued.key_pem.clone(),
                        meta: issued.metadata.clone(),
                    },
                    &fqdn_lock,
                )?;
                self.clear_retry_async(canonical).await?;
                Ok(issued)
            }
            Err(err) => {
                let now = (self.clock)();
                let (retry_after_secs, scope) = match err.rate_limit_retry_after() {
                    Some((ts, sc)) => (Some(ts.saturating_sub(now).max(1) as u64), Some(sc)),
                    None => (None, None),
                };
                if let Err(persist_err) = self
                    .record_failure_async(
                        canonical,
                        err.to_string(),
                        retry_after_secs,
                        scope.map(str::to_owned),
                    )
                    .await
                {
                    warn!(
                        fqdn = %canonical,
                        error = %persist_err,
                        "failed to persist ACME retry backoff state"
                    );
                }
                Err(err)
            }
        }
    }

    /// Checks RFC 9773 ARI (when advertised by the issuing CA's directory) for a stored
    /// certificate, atomically updating `bundle.json` with the suggested window and
    /// jittered renewal time.
    pub async fn check_ari_renewal(&self, fqdn: &str) -> Result<RenewalDecision> {
        let parsed = ShareFqdn::parse(fqdn, &self.config.pen_apex)
            .map_err(|e| AcmeError::InvalidFqdn(e.to_string()))?;
        let fqdn_lock = self.storage.try_lock(parsed.as_str())?;
        let Some(existing) = self.load_valid_cert_locked(parsed.as_str())? else {
            return Ok(RenewalDecision::RenewNow {
                reason: "no valid certificate stored".into(),
            });
        };
        let now = (self.clock)();
        Ok(self
            .evaluate_renewal_locked(&existing, now, &fqdn_lock)
            .await)
    }

    fn load_valid_cert_locked(&self, canonical: &str) -> Result<Option<StoredCertificate>> {
        let Some(existing) = self.storage.load_cert_for_manager(canonical)? else {
            return Ok(None);
        };
        if let Err(err) = build_certified_key(&existing.cert_pem, &existing.key_pem) {
            warn!(
                fqdn = %canonical,
                error = %err,
                "cached certificate failed key/cert verification; treating as cache miss for re-issuance"
            );
            return Ok(None);
        }
        Ok(Some(existing))
    }

    async fn load_retry_state_async(&self) -> Result<crate::storage::RetryStateLoad> {
        let storage = self.storage.clone();
        tokio::task::spawn_blocking(move || storage.load_retry_state_checked())
            .await
            .map_err(|err| AcmeError::Storage(format!("ACME retry-state load task failed: {err}")))?
    }

    async fn clear_retry_async(&self, canonical: &str) -> Result<()> {
        let storage = self.storage.clone();
        let fqdn = canonical.to_owned();
        tokio::task::spawn_blocking(move || storage.clear_retry(&fqdn))
            .await
            .map_err(|err| AcmeError::Storage(format!("ACME retry-state clear task failed: {err}")))?
    }

    async fn record_failure_async(
        &self,
        canonical: &str,
        reason: String,
        retry_after_secs: Option<u64>,
        rate_limit_scope: Option<String>,
    ) -> Result<()> {
        let storage = self.storage.clone();
        let fqdn = canonical.to_owned();
        tokio::task::spawn_blocking(move || {
            storage.record_failure_with_scope(
                &fqdn,
                &reason,
                retry_after_secs,
                rate_limit_scope.as_deref(),
            )
        })
        .await
        .map_err(|err| AcmeError::Storage(format!("ACME retry-state record task failed: {err}")))?
        .map(|_| ())
    }

    /// Loads a cached certificate for `fqdn` and builds a `rustls::sign::CertifiedKey`
    /// ready for `hogman-hostd` SNI serving.
    pub fn load_certified_key(&self, fqdn: &str) -> Result<Option<Arc<CertifiedKey>>> {
        let parsed = ShareFqdn::parse(fqdn, &self.config.pen_apex)
            .map_err(|e| AcmeError::InvalidFqdn(e.to_string()))?;
        let Some(stored) = self.storage.load_cert(parsed.as_str())? else {
            return Ok(None);
        };
        let ck = build_certified_key(&stored.cert_pem, &stored.key_pem)?;
        Ok(Some(ck))
    }

    /// Removes certificates, keys, metadata, and retry entries for deleted shares not
    /// in `active_fqdns`.
    pub fn gc_deleted_shares(&self, active_fqdns: &HashSet<String>) -> Result<Vec<String>> {
        self.storage.gc_deleted_shares(active_fqdns)
    }

    async fn evaluate_renewal_locked(
        &self,
        existing: &StoredCertificate,
        now_unix: i64,
        fqdn_lock: &StorageLockGuard,
    ) -> RenewalDecision {
        // Hard expiry check first.
        if now_unix >= existing.meta.not_after_unix {
            return RenewalDecision::RenewNow {
                reason: "certificate expired".into(),
            };
        }

        // Check stored ARI selected renewal timestamp if already fetched.
        if let Some(selected) = existing.meta.ari_selected_renew_unix
            && now_unix >= selected
        {
            return RenewalDecision::RenewNow {
                reason: "ARI suggested renewal time reached".into(),
            };
        }

        // Query ARI if the issuing CA advertises `renewalInfo` and the next check time arrived.
        let ari_check_due = existing
            .meta
            .ari_next_check_unix
            .is_none_or(|next_check| now_unix >= next_check);

        if ari_check_due
            && let Some(cert_id) = existing.meta.ari_cert_id.as_deref()
            && let Ok(dir) = self
                .get_directory_info(&existing.meta.ca_directory_url)
                .await
            && let Some(renewal_info_url) = dir.renewal_info_url()
        {
            if let Err(err) = validate_ca_url(
                "renewal_info_url",
                renewal_info_url,
                self.config.allow_insecure_http,
            ) {
                debug!(
                    fqdn = %existing.meta.fqdn,
                    error = %err,
                    "ARI renewalInfo URL rejected; falling back to certificate lifetime schedule"
                );
            } else {
                match fetch_renewal_info(&self.http, renewal_info_url, cert_id, now_unix).await {
                    Ok(ari) => {
                        return self.apply_ari_info(existing, &ari, now_unix, fqdn_lock);
                    }
                    Err(err) => {
                        debug!(
                            fqdn = %existing.meta.fqdn,
                            error = %err,
                            "ARI fetch failed; falling back to certificate lifetime schedule"
                        );
                    }
                }
            }
        }

        // If we already have a future ARI-selected renewal time, honor it.
        if let Some(selected) = existing.meta.ari_selected_renew_unix {
            return RenewalDecision::UpToDate {
                renew_at_unix: selected,
                next_check_unix: existing.meta.ari_next_check_unix,
            };
        }

        // Fallback: standard 2/3-lifetime renewal window.
        let fallback_renew =
            fallback_renewal_time_unix(existing.meta.not_before_unix, existing.meta.not_after_unix);
        if now_unix >= fallback_renew {
            RenewalDecision::RenewNow {
                reason: "certificate entered 2/3 lifetime renewal window".into(),
            }
        } else {
            RenewalDecision::UpToDate {
                renew_at_unix: fallback_renew,
                next_check_unix: existing.meta.ari_next_check_unix,
            }
        }
    }

    fn apply_ari_info(
        &self,
        existing: &StoredCertificate,
        ari: &AriRenewalInfo,
        now_unix: i64,
        fqdn_lock: &StorageLockGuard,
    ) -> RenewalDecision {
        let selected = select_renewal_time_unix(&ari.suggested_window, now_unix)
            .unwrap_or(ari.suggested_window.start_unix);
        let clamped_retry = clamp_ari_retry_after(ari.retry_after);
        let next_check = now_unix.saturating_add(
            i64::try_from(clamped_retry.as_secs()).unwrap_or(DEFAULT_ARI_RETRY_AFTER_SECS as i64),
        );

        let mut updated_meta = existing.meta.clone();
        updated_meta.ari_window_start_unix = Some(ari.suggested_window.start_unix);
        updated_meta.ari_window_end_unix = Some(ari.suggested_window.end_unix);
        updated_meta.ari_selected_renew_unix = Some(selected);
        updated_meta.ari_next_check_unix = Some(next_check);
        updated_meta.ari_explanation_url = ari.explanation_url.clone();
        if let Err(err) = self
            .storage
            .save_cert_metadata_with_lock(&updated_meta, fqdn_lock)
        {
            warn!(
                fqdn = %updated_meta.fqdn,
                error = %err,
                "failed to persist updated ARI certificate metadata"
            );
        }

        if now_unix >= selected {
            RenewalDecision::RenewNow {
                reason: "ARI suggested immediate renewal".into(),
            }
        } else {
            RenewalDecision::UpToDate {
                renew_at_unix: selected,
                next_check_unix: Some(next_check),
            }
        }
    }
}

fn validate_ca_url(label: &str, raw: &str, allow_insecure_http: bool) -> Result<()> {
    let parsed = Url::parse(raw.trim())
        .map_err(|e| AcmeError::Protocol(format!("invalid {label} {raw:?}: {e}")))?;
    let scheme_ok =
        parsed.scheme() == "https" || (allow_insecure_http && parsed.scheme() == "http");
    if !scheme_ok
        || parsed.host_str().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
    {
        let expected = if allow_insecure_http {
            "an https:// (or http:// with allow_insecure_http) URL"
        } else {
            "an https:// URL"
        };
        return Err(AcmeError::Protocol(format!(
            "{label} {raw:?} must be {expected} without embedded credentials"
        )));
    }
    Ok(())
}

fn validate_custom_root_pem_bytes(pem_bytes: &[u8]) -> Result<()> {
    if pem_bytes.is_empty() {
        return Err(AcmeError::Protocol(
            "custom ACME root CA PEM must not be empty".to_owned(),
        ));
    }
    if (pem_bytes.len() as u64) > MAX_CUSTOM_ROOT_PEM_BYTES {
        return Err(AcmeError::Protocol(format!(
            "custom ACME root CA PEM exceeds maximum allowed size of {MAX_CUSTOM_ROOT_PEM_BYTES} bytes"
        )));
    }
    let mut cursor = std::io::Cursor::new(pem_bytes);
    let mut cert_count = 0usize;
    for item in rustls_pemfile::certs(&mut cursor) {
        item.map_err(|e| AcmeError::Protocol(format!("invalid custom ACME root CA PEM: {e}")))?;
        cert_count = cert_count.saturating_add(1);
    }
    if cert_count == 0 {
        return Err(AcmeError::Protocol(
            "custom ACME root CA PEM contains zero valid certificates".to_owned(),
        ));
    }
    let bundle = Certificate::from_pem_bundle(pem_bytes)
        .map_err(|e| AcmeError::Protocol(format!("failed to parse custom ACME root CA: {e}")))?;
    if bundle.is_empty() {
        return Err(AcmeError::Protocol(
            "custom ACME root CA PEM bundle contains zero certificates".to_owned(),
        ));
    }
    Ok(())
}

fn build_ca_http_client(
    custom_root_pem: Option<&[u8]>,
    allow_insecure_http: bool,
) -> Result<reqwest::Client> {
    let mut builder = reqwest::Client::builder()
        .no_proxy()
        .use_rustls_tls()
        .https_only(!allow_insecure_http)
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(30));

    if let Some(pem_bytes) = custom_root_pem {
        let certs = Certificate::from_pem_bundle(pem_bytes).map_err(|e| {
            AcmeError::Protocol(format!("failed to parse custom ACME root CA: {e}"))
        })?;
        builder = builder.tls_certs_only(certs);
    }

    builder
        .build()
        .map_err(|e| AcmeError::Protocol(format!("failed to build ACME HTTP client: {e}")))
}

/// Builds and verifies a `rustls::sign::CertifiedKey` (`aws-lc-rs`) from PEM cert chain & key.
pub fn build_certified_key(cert_pem: &str, key_pem: &str) -> Result<Arc<CertifiedKey>> {
    let chain = parse_pem_cert_chain(cert_pem)?;
    let key_der = parse_pem_private_key(key_pem)?;
    let signing_key = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key_der)
        .map_err(|e| AcmeError::Protocol(format!("unsupported certificate private key: {e}")))?;
    let ck = CertifiedKey::new(chain, signing_key);
    ck.keys_match()
        .map_err(|e| AcmeError::Protocol(format!("leaf cert and private key do not match: {e}")))?;
    Ok(Arc::new(ck))
}
