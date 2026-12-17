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

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use instant_acme::{
    Account, AccountBuilder, AuthorizationStatus, ChallengeType, Identifier, LetsEncrypt,
    NewAccount, NewOrder, OrderStatus, Problem, RetryPolicy,
};
use rcgen::{CertificateParams, DistinguishedName, KeyPair, PKCS_ECDSA_P256_SHA256};
use reqwest::Certificate;
use rustls::sign::CertifiedKey;
use tokio::sync::Mutex;
use tracing::{debug, warn};
use url::Url;

use crate::ari::{
    AcmeDirectoryInfo, AriRenewalInfo, DEFAULT_ARI_RETRY_AFTER_SECS, clamp_ari_retry_after,
    eligible_replaces_cert_id, fallback_renewal_time_unix, fetch_directory_info,
    fetch_renewal_info, select_renewal_time_unix, should_retry_without_replaces,
};
use crate::fqdn::{ShareFqdn, validate_pen_apex};
use crate::ns1::{ClockFn, Dns01Client, TxtRecordGuard, system_unix_secs, validate_contact_mailto};
use crate::storage::{
    AcmeStorage, CertMetadata, LockMode, STALE_LOCK_TIMEOUT, StoragePersistenceStatus,
    StoredAccount, StoredCertificate,
};
use crate::x509::{
    parse_pem_cert_chain, parse_pem_private_key, verify_csr_single_san, verify_leaf_cert_single_san,
};
use crate::{AcmeError, AcmeProvider, MAX_CERT_CHAIN_BYTES, Result};

/// Default Google Trust Services ACME production directory URL.
pub const DEFAULT_GTS_DIRECTORY_URL: &str = "https://dv.acme-v02.api.pki.goog/directory";

/// Configuration for [`CertManager`].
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
    /// Optional path to a custom root CA PEM file (used by both `instant-acme` and `reqwest`).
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

/// Ready-to-serve single-SAN certificate returned by [`CertManager`].
#[derive(Clone)]
pub struct IssuedCertificate {
    pub fqdn: String,
    pub cert_pem: String,
    pub key_pem: String,
    pub metadata: CertMetadata,
}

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
        validate_pen_apex(&config.pen_apex)
            .map_err(|e| AcmeError::InvalidFqdn(e.to_string()))?;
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

        let storage = AcmeStorage::open_with_options(
            &config.storage_dir,
            config.lock_mode,
            config.stale_lock_timeout,
            Arc::clone(&clock),
            None,
        )?;

        let http = build_ca_http_client(
            config.custom_root_pem_path.as_deref(),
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

        let _fqdn_lock = self.storage.try_lock(canonical)?;
        let now = (self.clock)();

        let prior = self.storage.load_cert(canonical)?;
        if let Some(existing) = prior.as_ref() {
            match self.evaluate_renewal_locked(existing, now).await {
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

        // Enforce persisted exponential retry backoff across restarts.
        let retry_state = self.storage.load_retry_state().unwrap_or_default();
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
                self.storage.save_cert(&StoredCertificate {
                    cert_pem: issued.cert_pem.clone(),
                    key_pem: issued.key_pem.clone(),
                    meta: issued.metadata.clone(),
                })?;
                self.storage.clear_retry(canonical)?;
                Ok(issued)
            }
            Err(err) => {
                let _ = self.storage.record_failure(canonical, &err.to_string(), None);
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

        let _fqdn_lock = self.storage.try_lock(canonical)?;
        let prior = self.storage.load_cert(canonical)?;
        let prior_meta = prior.as_ref().map(|c| &c.meta);

        match self.issue_with_failover(&parsed_fqdn, prior_meta).await {
            Ok(issued) => {
                self.storage.save_cert(&StoredCertificate {
                    cert_pem: issued.cert_pem.clone(),
                    key_pem: issued.key_pem.clone(),
                    meta: issued.metadata.clone(),
                })?;
                self.storage.clear_retry(canonical)?;
                Ok(issued)
            }
            Err(err) => {
                let _ = self.storage.record_failure(canonical, &err.to_string(), None);
                Err(err)
            }
        }
    }

    /// Checks RFC 9773 ARI (when advertised by the issuing CA's directory) for a stored
    /// certificate, updating `meta.json` with the suggested window and jittered renewal time.
    pub async fn check_ari_renewal(&self, fqdn: &str) -> Result<RenewalDecision> {
        let parsed = ShareFqdn::parse(fqdn, &self.config.pen_apex)
            .map_err(|e| AcmeError::InvalidFqdn(e.to_string()))?;
        let _fqdn_lock = self.storage.try_lock(parsed.as_str())?;
        let Some(existing) = self.storage.load_cert(parsed.as_str())? else {
            return Ok(RenewalDecision::RenewNow {
                reason: "no certificate stored".into(),
            });
        };
        let now = (self.clock)();
        Ok(self.evaluate_renewal_locked(&existing, now).await)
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
            && let Ok(dir) = self.get_directory_info(&existing.meta.ca_directory_url).await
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
                        return self.apply_ari_info(existing, &ari, now_unix);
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
        let _ = self.storage.save_cert_metadata(&updated_meta);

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

    async fn issue_with_failover(
        &self,
        fqdn: &ShareFqdn,
        prior_meta: Option<&CertMetadata>,
    ) -> Result<IssuedCertificate> {
        let primary_err = match self
            .issue_from_provider(
                AcmeProvider::LetsEncrypt,
                &self.config.primary_ca_url,
                fqdn,
                prior_meta,
            )
            .await
        {
            Ok(cert) => return Ok(cert),
            Err(err) => err,
        };

        let Some(fallback_url) = self.config.fallback_ca_url.as_deref() else {
            return Err(primary_err);
        };

        if !should_failover_to_fallback(&primary_err) {
            debug!(
                fqdn = %fqdn,
                error = %primary_err,
                "primary ACME error is not eligible for GTS failover"
            );
            return Err(primary_err);
        }

        warn!(
            fqdn = %fqdn,
            primary_error = %primary_err,
            "Let's Encrypt unavailable or rate-limited; failing over to lazy Google Trust Services account"
        );

        self.issue_from_provider(
            AcmeProvider::GoogleTrustServices,
            fallback_url,
            fqdn,
            prior_meta,
        )
        .await
    }

    async fn issue_from_provider(
        &self,
        provider: AcmeProvider,
        directory_url: &str,
        fqdn: &ShareFqdn,
        prior_meta: Option<&CertMetadata>,
    ) -> Result<IssuedCertificate> {
        // Always inspect the CA directory first (captures 429/5xx/outage cleanly
        // AND tells us whether ARI `renewalInfo` is supported before querying or sending `replaces`).
        let dir_info = self.get_directory_info(directory_url).await?;
        let account = self
            .load_or_create_account(provider, directory_url, Some(&fqdn.challenge_fqdn()))
            .await?;

        let replaces_id = prior_meta.and_then(|meta| {
            eligible_replaces_cert_id(
                meta,
                provider,
                directory_url,
                account.id(),
                dir_info.supports_ari(),
            )
        });

        let identifiers = [Identifier::Dns(fqdn.as_str().to_owned())];
        let mut order = if let Some(cert_id) = replaces_id {
            let new_order = NewOrder::new(&identifiers).replaces(cert_id.clone());
            match account.new_order(&new_order).await {
                Ok(order) => order,
                Err(instant_acme::Error::Api(problem))
                    if should_retry_without_replaces(&problem) =>
                {
                    warn!(
                        fqdn = %fqdn,
                        replaces = %cert_id,
                        status = ?problem.status,
                        problem_type = ?problem.r#type,
                        "CA rejected ARI replaces field; performing 1-shot retry without replaces"
                    );
                    account
                        .new_order(&NewOrder::new(&identifiers))
                        .await
                        .map_err(classify_instant_acme_error)?
                }
                Err(err) => return Err(classify_instant_acme_error(err)),
            }
        } else {
            account
                .new_order(&NewOrder::new(&identifiers))
                .await
                .map_err(classify_instant_acme_error)?
        };

        // Complete DNS-01 authorization with strict single-identifier verification
        // and deterministic + drop-safe immediate TXT DELETE cleanup.
        let mut authz_count = 0usize;
        let mut challenge_to_clean: Option<TxtRecordGuard> = None;

        {
            let mut authorizations = order.authorizations();
            while let Some(authz_res) = authorizations.next().await {
                let mut authz = authz_res.map_err(classify_instant_acme_error)?;
                authz_count += 1;
                if authz_count > 1 {
                    return Err(AcmeError::SingleSanViolation(
                        "ACME order returned more than one authorization".into(),
                    ));
                }

                let ident = authz.identifier();
                if ident.wildcard {
                    return Err(AcmeError::SingleSanViolation(
                        "ACME authorization unexpectedly marked wildcard".into(),
                    ));
                }
                let ident_str = ident.to_string();
                if ident_str != fqdn.as_str() {
                    return Err(AcmeError::SingleSanViolation(format!(
                        "ACME authorization identifier {ident_str:?} does not match expected {:?}",
                        fqdn.as_str()
                    )));
                }

                match authz.status {
                    AuthorizationStatus::Valid => continue,
                    AuthorizationStatus::Pending => {}
                    other => {
                        return Err(AcmeError::Protocol(format!(
                            "unexpected ACME authorization status {other:?}"
                        )));
                    }
                }

                let mut challenge = authz
                    .challenge(ChallengeType::Dns01)
                    .ok_or_else(|| AcmeError::Protocol("ACME order offered no dns-01 challenge".into()))?;
                let txt_value = challenge.key_authorization().dns_value();
                let challenge_fqdn = fqdn.challenge_fqdn();

                // Present TXT on ns1 and wrap immediately in TxtRecordGuard.
                let guard = TxtRecordGuard::present(
                    Arc::clone(&self.dns_client),
                    challenge_fqdn,
                    txt_value,
                )
                .await?;
                challenge_to_clean = Some(guard);

                if !self.config.propagation_delay.is_zero() {
                    tokio::time::sleep(self.config.propagation_delay).await;
                }

                if let Err(err) = challenge.set_ready().await {
                    if let Some(guard) = challenge_to_clean.take()
                        && let Err(clean_err) = guard.cleanup().await
                    {
                        warn!(fqdn = %fqdn, error = %clean_err, "DNS-01 TXT cleanup failed after set_ready error");
                    }
                    return Err(classify_instant_acme_error(err));
                }
            }
        }

        if authz_count != 1 {
            if let Some(guard) = challenge_to_clean.take() {
                let _ = guard.cleanup().await;
            }
            return Err(AcmeError::SingleSanViolation(format!(
                "expected exactly 1 ACME authorization, got {authz_count}"
            )));
        }

        // Poll order readiness and ALWAYS execute immediate DELETE cleanup afterwards
        // (success OR failure!).
        let poll_res = order.poll_ready(&self.config.order_retry_policy).await;
        if let Some(guard) = challenge_to_clean.take()
            && let Err(clean_err) = guard.cleanup().await
        {
            warn!(
                fqdn = %fqdn,
                error = %clean_err,
                "DNS-01 TXT immediate DELETE cleanup failed"
            );
        }

        let order_status = poll_res.map_err(classify_instant_acme_error)?;
        if order_status != OrderStatus::Ready {
            // Extract exact challenge problem if present so DNS validation errors
            // are accurately classified as non-failover AcmeProblem.
            let mut auths = order.authorizations();
            while let Some(Ok(authz)) = auths.next().await {
                for ch in &authz.challenges {
                    if let Some(prob) = &ch.error {
                        return Err(classify_acme_problem(prob.clone()));
                    }
                }
            }
            return Err(AcmeError::Protocol(format!(
                "ACME order ended in non-ready state {order_status:?}"
            )));
        }

        // Build and strictly validate a single-SAN ECDSA P-256 CSR before finalizing.
        let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
            .map_err(|e| AcmeError::Protocol(format!("failed to generate leaf key: {e}")))?;
        let mut params = CertificateParams::new(vec![fqdn.as_str().to_owned()])
            .map_err(|e| AcmeError::Protocol(format!("failed to build CSR params: {e}")))?;
        params.distinguished_name = DistinguishedName::new();
        let csr = params
            .serialize_request(&leaf_key)
            .map_err(|e| AcmeError::Protocol(format!("failed to serialize CSR: {e}")))?;
        verify_csr_single_san(csr.der(), fqdn)?;

        order
            .finalize_csr(csr.der())
            .await
            .map_err(classify_instant_acme_error)?;

        let cert_pem = order
            .poll_certificate(&self.config.order_retry_policy)
            .await
            .map_err(classify_instant_acme_error)?;
        if cert_pem.len() > MAX_CERT_CHAIN_BYTES {
            return Err(AcmeError::Protocol(format!(
                "ACME certificate chain size ({} bytes) exceeds maximum allowed {MAX_CERT_CHAIN_BYTES} bytes",
                cert_pem.len()
            )));
        }
        let key_pem = leaf_key.serialize_pem();

        // Parse & strictly verify the issued leaf cert (single-SAN, non-CA, matching key).
        let chain = parse_pem_cert_chain(&cert_pem)?;
        let leaf_info = verify_leaf_cert_single_san(&chain[0], fqdn)?;
        let _verified_ck = build_certified_key(&cert_pem, &key_pem)?;

        let now = (self.clock)();
        let metadata = CertMetadata {
            fqdn: fqdn.as_str().to_owned(),
            provider,
            ca_directory_url: directory_url.to_owned(),
            account_id: account.id().to_owned(),
            ari_cert_id: leaf_info.ari_cert_id,
            not_before_unix: leaf_info.not_before_unix,
            not_after_unix: leaf_info.not_after_unix,
            issued_at_unix: now,
            ari_next_check_unix: None,
            ari_window_start_unix: None,
            ari_window_end_unix: None,
            ari_selected_renew_unix: None,
            ari_explanation_url: None,
        };

        Ok(IssuedCertificate {
            fqdn: fqdn.as_str().to_owned(),
            cert_pem,
            key_pem,
            metadata,
        })
    }

    async fn get_directory_info(&self, directory_url: &str) -> Result<AcmeDirectoryInfo> {
        {
            let cache = self.directories.lock().await;
            if let Some(info) = cache.get(directory_url) {
                return Ok(info.clone());
            }
        }
        let info = fetch_directory_info(&self.http, directory_url).await?;
        let mut cache = self.directories.lock().await;
        cache.insert(directory_url.to_owned(), info.clone());
        Ok(info)
    }

    async fn load_or_create_account(
        &self,
        provider: AcmeProvider,
        directory_url: &str,
        challenge_fqdn: Option<&str>,
    ) -> Result<Account> {
        let mut guard = self.accounts.lock().await;
        let cached = match provider {
            AcmeProvider::LetsEncrypt => &mut guard.le,
            AcmeProvider::GoogleTrustServices => &mut guard.gts,
        };
        if let Some(acct) = cached.as_ref() {
            return Ok(acct.clone());
        }

        // Serialize account creation across processes sharing the same storage dir.
        let lock_key = match provider {
            AcmeProvider::LetsEncrypt => "account-le",
            AcmeProvider::GoogleTrustServices => "account-gts",
        };
        let _acct_lock = self.storage.try_lock(lock_key)?;

        // Restore existing persisted account if its directory matches.
        if let Some(stored) = self.storage.load_account(provider)?
            && stored.directory_url == directory_url
        {
            let acct = self
                .account_builder()?
                .from_credentials(stored.credentials)
                .await
                .map_err(classify_instant_acme_error)?;
            *cached = Some(acct.clone());
            return Ok(acct);
        }

        // Register a new shared account (1 LE or 1 lazy GTS per hostd/pen).
        let (acct, creds) = match provider {
            AcmeProvider::LetsEncrypt => {
                let contacts: Vec<&str> = self
                    .config
                    .primary_contact_mailto
                    .as_deref()
                    .into_iter()
                    .collect();
                self.account_builder()?
                    .create(
                        &NewAccount {
                            contact: &contacts,
                            terms_of_service_agreed: true,
                            only_return_existing: false,
                        },
                        directory_url.to_owned(),
                        None,
                    )
                    .await
                    .map_err(classify_instant_acme_error)?
            }
            AcmeProvider::GoogleTrustServices => {
                // Lazy GTS registration: mint ONE EAB from ns1 POST /v1/eab and persist
                // the resulting account to account-gts.json so future shares reuse it.
                let eab = self.dns_client.request_gts_eab(challenge_fqdn).await?;
                let eab_key = eab.to_external_account_key();
                let contact = [eab.contact_mailto.as_str()];
                self.account_builder()?
                    .create(
                        &NewAccount {
                            contact: &contact,
                            terms_of_service_agreed: true,
                            only_return_existing: false,
                        },
                        directory_url.to_owned(),
                        Some(&eab_key),
                    )
                    .await
                    .map_err(classify_instant_acme_error)?
            }
        };

        let stored = StoredAccount {
            provider,
            directory_url: directory_url.to_owned(),
            account_id: acct.id().to_owned(),
            credentials: creds,
            created_at_unix: (self.clock)(),
        };
        self.storage.save_account(&stored)?;

        *cached = Some(acct.clone());
        Ok(acct)
    }

    fn account_builder(&self) -> Result<AccountBuilder> {
        match &self.config.custom_root_pem_path {
            Some(path) => Account::builder_with_root(path)
                .map_err(|e| AcmeError::Protocol(format!("failed to load ACME root CA: {e}"))),
            None => Account::builder()
                .map_err(|e| AcmeError::Protocol(format!("failed to init ACME client: {e}"))),
        }
    }
}

/// Returns `true` **strictly** when a primary CA error justifies failing over from
/// Let's Encrypt to Google Trust Services:
/// - HTTP `429` CA rate limits (excluding duplicate-cert & too-many-failed-auth limits)
/// - HTTP `5xx` CA server errors
/// - CA transport/timeout/outage errors
///
/// Returns `false` for ALL DNS errors, invalid FQDNs / R-LDH, malformed/rejected
/// identifiers, CAA, unauthorized/client auth errors, single-SAN violations, and storage errors.
pub fn should_failover_to_fallback(err: &AcmeError) -> bool {
    matches!(err, AcmeError::CaUnavailable { .. })
}

/// Classifies an RFC 7807 ACME `Problem` into either `CaUnavailable` (failover-eligible)
/// or `AcmeProblem` (never fail over).
pub fn classify_acme_problem(problem: Problem) -> AcmeError {
    if is_duplicate_cert_rate_limit(&problem) || is_too_many_failed_auth(&problem) {
        return AcmeError::AcmeProblem {
            status: problem.status,
            problem_type: problem.r#type.clone(),
            detail: problem.to_string(),
        };
    }

    if is_non_failover_problem(&problem) {
        return AcmeError::AcmeProblem {
            status: problem.status,
            problem_type: problem.r#type.clone(),
            detail: problem.to_string(),
        };
    }

    let is_rate_limited = problem.status == Some(429)
        || problem
            .r#type
            .as_deref()
            .is_some_and(|t| t.ends_with(":rateLimited"))
        || problem
            .subproblems
            .iter()
            .any(|s| s.r#type.as_deref().is_some_and(|t| t.ends_with(":rateLimited")));

    let is_server_error = problem.status.is_some_and(|s| s >= 500)
        || problem
            .r#type
            .as_deref()
            .is_some_and(|t| t.ends_with(":serverInternal"));

    if is_rate_limited || is_server_error {
        return AcmeError::CaUnavailable {
            status: problem.status,
            message: problem.to_string(),
        };
    }

    AcmeError::AcmeProblem {
        status: problem.status,
        problem_type: problem.r#type.clone(),
        detail: problem.to_string(),
    }
}

fn classify_instant_acme_error(err: instant_acme::Error) -> AcmeError {
    match err {
        instant_acme::Error::Api(problem) => classify_acme_problem(problem),
        instant_acme::Error::Timeout(_) => AcmeError::CaUnavailable {
            status: None,
            message: "timed out waiting for ACME CA response".into(),
        },
        instant_acme::Error::Hyper(e) => AcmeError::CaUnavailable {
            status: None,
            message: format!("ACME transport error: {e}"),
        },
        instant_acme::Error::Str("error response from newNonce resource") => {
            AcmeError::CaUnavailable {
                status: None,
                message: "ACME CA newNonce resource unavailable".into(),
            }
        }
        instant_acme::Error::Other(e) => {
            let msg = e.to_string();
            if msg.contains("replaces field mismatch") {
                AcmeError::Protocol(msg)
            } else {
                AcmeError::CaUnavailable {
                    status: None,
                    message: format!("ACME CA transport/outage error: {msg}"),
                }
            }
        }
        other => AcmeError::Protocol(other.to_string()),
    }
}

fn is_duplicate_cert_rate_limit(problem: &Problem) -> bool {
    let check = |s: &str| {
        let low = s.to_ascii_lowercase();
        low.contains("exact set of identifiers") || low.contains("exact set of domains")
    };
    problem.detail.as_deref().is_some_and(check)
        || problem
            .subproblems
            .iter()
            .any(|s| s.detail.as_deref().is_some_and(check))
}

fn is_too_many_failed_auth(problem: &Problem) -> bool {
    let check = |s: &str| s.to_ascii_lowercase().contains("too many failed authorizations");
    problem.detail.as_deref().is_some_and(check)
        || problem
            .subproblems
            .iter()
            .any(|s| s.detail.as_deref().is_some_and(check))
}

fn is_non_failover_problem(problem: &Problem) -> bool {
    const NON_FAILOVER_TYPES: &[&str] = &[
        ":dns",
        ":caa",
        ":malformed",
        ":rejectedIdentifier",
        ":unauthorized",
        ":incorrectResponse",
        ":badCSR",
        ":accountDoesNotExist",
        ":badPublicKey",
        ":invalidContact",
        ":unsupportedContact",
        ":unsupportedIdentifier",
        ":externalAccountRequired",
        ":userActionRequired",
        ":alreadyReplaced",
        ":alreadyRevoked",
        ":badSignatureAlgorithm",
        ":badRevocationReason",
        ":orderNotReady",
    ];
    let matches_type = |t: &str| NON_FAILOVER_TYPES.iter().any(|suffix| t.ends_with(suffix));
    problem.r#type.as_deref().is_some_and(matches_type)
        || problem
            .subproblems
            .iter()
            .any(|s| s.r#type.as_deref().is_some_and(matches_type))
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

fn build_ca_http_client(
    custom_root_pem_path: Option<&std::path::Path>,
    allow_insecure_http: bool,
) -> Result<reqwest::Client> {
    let mut builder = reqwest::Client::builder()
        .use_rustls_tls()
        .https_only(!allow_insecure_http)
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(30));

    if let Some(pem_path) = custom_root_pem_path {
        let pem_bytes = std::fs::read(pem_path)?;
        let certs = Certificate::from_pem_bundle(&pem_bytes).map_err(|e| {
            AcmeError::Protocol(format!(
                "failed to parse custom ACME root CA {}: {e}",
                pem_path.display()
            ))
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

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_problem(status: Option<u16>, ty: Option<&str>, detail: Option<&str>) -> Problem {
        Problem {
            r#type: ty.map(str::to_owned),
            detail: detail.map(str::to_owned),
            status,
            subproblems: vec![],
        }
    }

    #[test]
    fn failover_policy_only_allows_429_5xx_and_outages() {
        // 429 rate limit -> YES failover
        let rl = classify_acme_problem(mk_problem(
            Some(429),
            Some("urn:ietf:params:acme:error:rateLimited"),
            Some("too many certificates for registered domain"),
        ));
        assert!(should_failover_to_fallback(&rl));

        // 503 server error -> YES failover
        let s503 = classify_acme_problem(mk_problem(
            Some(503),
            Some("urn:ietf:params:acme:error:serverInternal"),
            Some("service temporarily overloaded"),
        ));
        assert!(should_failover_to_fallback(&s503));

        // Transport outage -> YES failover
        assert!(should_failover_to_fallback(&AcmeError::CaUnavailable {
            status: None,
            message: "connection refused".into(),
        }));

        // Duplicate-cert 429 -> NO failover
        let dup = classify_acme_problem(mk_problem(
            Some(429),
            Some("urn:ietf:params:acme:error:rateLimited"),
            Some("too many certificates already issued for exact set of identifiers"),
        ));
        assert!(!should_failover_to_fallback(&dup));

        // Too many failed authorizations 429 -> NO failover
        let failed_auth = classify_acme_problem(mk_problem(
            Some(429),
            Some("urn:ietf:params:acme:error:rateLimited"),
            Some("too many failed authorizations recently"),
        ));
        assert!(!should_failover_to_fallback(&failed_auth));

        // Malformed / R-LDH / rejectedIdentifier / DNS / unauthorized -> NEVER failover
        for (status, ty, detail) in [
            (
                Some(400),
                "urn:ietf:params:acme:error:malformed",
                "malformed order",
            ),
            (
                Some(400),
                "urn:ietf:params:acme:error:rejectedIdentifier",
                "policy forbids issuing for name",
            ),
            (
                Some(400),
                "urn:ietf:params:acme:error:dns",
                "DNS problem: NXDOMAIN looking up TXT",
            ),
            (
                Some(403),
                "urn:ietf:params:acme:error:unauthorized",
                "incorrect TXT record",
            ),
        ] {
            let err = classify_acme_problem(mk_problem(status, Some(ty), Some(detail)));
            assert!(
                !should_failover_to_fallback(&err),
                "must NOT fail over on {ty}"
            );
        }

        // DNS client error -> NEVER failover
        assert!(!should_failover_to_fallback(&AcmeError::DnsChallenge(
            "ns1 returned HTTP 429".into()
        )));
    }

    struct DummyDnsClient;

    impl crate::ns1::Dns01Client for DummyDnsClient {
        fn present_txt<'a>(
            &'a self,
            _challenge_fqdn: &'a str,
            _value: &'a str,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send + 'a>> {
            Box::pin(async { Ok(()) })
        }

        fn delete_txt<'a>(
            &'a self,
            _challenge_fqdn: &'a str,
            _value: &'a str,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send + 'a>> {
            Box::pin(async { Ok(()) })
        }

        fn request_gts_eab<'a>(
            &'a self,
            _challenge_fqdn: Option<&'a str>,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<crate::ns1::GtsEabCredentials>> + Send + 'a>,
        > {
            Box::pin(async { Err(AcmeError::Protocol("unused".into())) })
        }
    }

    #[tokio::test]
    async fn check_ari_renewal_acquires_fqdn_lock_before_reading_or_updating_meta() {
        let nonce = hex::encode(crate::ns1::random_bytes(6).unwrap());
        let dir = std::env::temp_dir().join(format!("hogman-acme-ari-lock-{nonce}"));
        let mut cfg = AcmeConfig::new("hogmanpens.example", &dir);
        cfg.primary_ca_url = "https://acme.example/directory".into();
        cfg.fallback_ca_url = None;

        let mgr = CertManager::new(cfg, Arc::new(DummyDnsClient)).unwrap();
        let fqdn = "app--pen.hogmanpens.example";

        // Hold the per-FQDN lock externally; check_ari_renewal must fail closed with
        // Storage error instead of locklessly reading/overwriting meta.json.
        let held_lock = mgr.storage().try_lock(fqdn).unwrap();
        let err = mgr.check_ari_renewal(fqdn).await.unwrap_err();
        assert!(
            matches!(err, AcmeError::Storage(_)),
            "expected Storage lock contention error, got {err:?}"
        );
        drop(held_lock);

        // Once the lock is released, check_ari_renewal succeeds cleanly.
        let decision = mgr.check_ari_renewal(fqdn).await.unwrap();
        assert!(matches!(decision, RenewalDecision::RenewNow { .. }));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cert_manager_rejects_plaintext_http_urls_by_default_and_allows_explicit_opt_in() {
        let nonce = hex::encode(crate::ns1::random_bytes(6).unwrap());
        let dir = std::env::temp_dir().join(format!("hogman-acme-http-gate-{nonce}"));

        // 1. Default AcmeConfig has allow_insecure_http == false and refuses http:// primary CA.
        let mut primary_http = AcmeConfig::new("hogmanpens.example", &dir);
        assert!(!primary_http.allow_insecure_http);
        primary_http.primary_ca_url = "http://127.0.0.1:14000/dir".into();
        primary_http.fallback_ca_url = None;
        assert!(matches!(
            CertManager::new(primary_http, Arc::new(DummyDnsClient)),
            Err(AcmeError::Protocol(_))
        ));

        // 2. Default also refuses http:// fallback CA even when primary is https://.
        let mut fallback_http = AcmeConfig::new("hogmanpens.example", &dir);
        fallback_http.primary_ca_url = "https://acme.example/directory".into();
        fallback_http.fallback_ca_url = Some("http://127.0.0.1:14001/dir".into());
        assert!(matches!(
            CertManager::new(fallback_http, Arc::new(DummyDnsClient)),
            Err(AcmeError::Protocol(_))
        ));

        // 3. Explicit allow_insecure_http = true permits http:// for test/dev harnesses...
        let mut opt_in = AcmeConfig::new("hogmanpens.example", &dir);
        opt_in.primary_ca_url = "http://127.0.0.1:14000/dir".into();
        opt_in.fallback_ca_url = Some("http://127.0.0.1:14001/dir".into());
        opt_in.allow_insecure_http = true;
        assert!(CertManager::new(opt_in, Arc::new(DummyDnsClient)).is_ok());

        // 4. ...while still rejecting embedded credentials and non-HTTP(S) schemes.
        let mut creds_url = AcmeConfig::new("hogmanpens.example", &dir);
        creds_url.primary_ca_url = "http://user:pass@127.0.0.1:14000/dir".into();
        creds_url.fallback_ca_url = None;
        creds_url.allow_insecure_http = true;
        assert!(matches!(
            CertManager::new(creds_url, Arc::new(DummyDnsClient)),
            Err(AcmeError::Protocol(_))
        ));

        let mut ftp_url = AcmeConfig::new("hogmanpens.example", &dir);
        ftp_url.primary_ca_url = "ftp://127.0.0.1:14000/dir".into();
        ftp_url.fallback_ca_url = None;
        ftp_url.allow_insecure_http = true;
        assert!(matches!(
            CertManager::new(ftp_url, Arc::new(DummyDnsClient)),
            Err(AcmeError::Protocol(_))
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
