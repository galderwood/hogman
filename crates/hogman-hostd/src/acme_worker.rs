//! Background single-SAN ACME DNS-01 issuance and RFC 9773 ARI renewal worker.
//!
//! Architectural invariants:
//! - Builds strictly **ONE** [`hogman_acme::CertManager`] per [`crate::HostdServer`]
//!   (preserving the 1 Let's Encrypt + 1 lazy Google Trust Services account per
//!   `hostd`/pen invariant).
//! - Filters to non-[`UpstreamTarget::Game`] shares only (never requests TLS certs
//!   for Direct-Only game shares).
//! - Performs zero-network Layer-0 `CertGrant` preflight via
//!   [`AclController::find_active_cert_grant_for_scope`] **BEFORE** calling
//!   `CertManager::ensure_certificate` so missing grants never pollute `retry.json`.
//! - Hot-swaps issued/renewed single-SAN certificates live into [`ShareCertResolver`]
//!   with zero downtime and wakes immediately when `AclController` applies a new
//!   Layer-0 log entry (such as `IssueCertGrant`).

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use hogman_acme::ns1::{ClockFn, system_unix_secs};
use hogman_acme::{
    AcmeConfig, AcmeError, CertManager, Dns01Client, Ed25519HostSigner, GtsEabCredentials,
    HostKeySigner, Ns1ClientConfig, Ns1HttpClient, RenewalDecision, ShareFqdn,
};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use crate::acl::AclController;
use crate::config::{AcmeHostdConfig, ShareConfig, ShareScope, UpstreamTarget};
use crate::http_proxy::ShareCertResolver;
use crate::{HostdError, Result};

/// Default per-request HTTP timeout for `ns1` (`challenge-dns`) requests.
const DEFAULT_NS1_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

/// Live Layer-0-backed [`Dns01Client`] adapter over [`Ns1HttpClient`].
///
/// Resolves each share FQDN's [`ShareScope`], selects the active verified Layer-0
/// `CertGrant` for this host from [`AclController`], fails closed if none is active,
/// and delegates to a scoped [`Ns1HttpClient`] bound to `(grant_id, issuer_pubkey, scope_salt)`.
pub struct AclBackedNs1Client {
    acl: Arc<AclController>,
    pen_apex: String,
    host_signer: Arc<Ed25519HostSigner>,
    share_scopes: HashMap<String, ShareScope>,
    acme_config: AcmeHostdConfig,
    allow_insecure_http: bool,
    custom_root_pem: Option<Vec<u8>>,
    clock: Option<ClockFn>,
}

impl fmt::Debug for AclBackedNs1Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AclBackedNs1Client")
            .field("group_id", &self.acl.group_id())
            .field("pen_apex", &self.pen_apex)
            .field("host_pubkey", &hex::encode(self.host_signer.public_key_bytes()))
            .field("shares_count", &self.share_scopes.len())
            .field("ns1_url", &self.acme_config.ns1_url.as_str())
            .field("allow_insecure_http", &self.allow_insecure_http)
            .field("has_custom_root_pem", &self.custom_root_pem.is_some())
            .finish()
    }
}

impl AclBackedNs1Client {
    /// Constructs a new [`AclBackedNs1Client`], verifying that `host_signer` matches
    /// `acl.host_pubkey()`.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        acl: Arc<AclController>,
        pen_apex: String,
        host_signer: Arc<Ed25519HostSigner>,
        share_scopes: HashMap<String, ShareScope>,
        acme_config: AcmeHostdConfig,
        allow_insecure_http: bool,
        custom_root_pem: Option<Vec<u8>>,
        clock: Option<ClockFn>,
    ) -> Result<Self> {
        if host_signer.public_key_bytes() != *acl.host_pubkey().as_bytes() {
            return Err(HostdError::Config(
                "ACME host signer public key does not match AclController host_pubkey".to_owned(),
            ));
        }
        let normalized_scopes = share_scopes
            .into_iter()
            .map(|(fqdn, scope)| (fqdn.trim().trim_end_matches('.').to_ascii_lowercase(), scope))
            .collect();
        Ok(Self {
            acl,
            pen_apex,
            host_signer,
            share_scopes: normalized_scopes,
            acme_config,
            allow_insecure_http,
            custom_root_pem,
            clock,
        })
    }

    fn now_unix(&self) -> i64 {
        self.clock
            .as_ref()
            .map_or_else(system_unix_secs, |clock| clock())
    }

    fn resolve_challenge_scope(
        &self,
        challenge_fqdn: &str,
    ) -> hogman_acme::Result<(ShareFqdn, &ShareScope)> {
        let norm = challenge_fqdn
            .trim()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        let parsed = ShareFqdn::parse_challenge_fqdn(&norm, &self.pen_apex)
            .map_err(|err| AcmeError::InvalidFqdn(err.to_string()))?;
        let scope = self.share_scopes.get(parsed.as_str()).ok_or_else(|| {
            AcmeError::DnsChallenge(format!(
                "share FQDN {:?} is not configured on this host",
                parsed.as_str()
            ))
        })?;
        Ok((parsed, scope))
    }

    fn resolve_fqdn_or_challenge_scope(
        &self,
        fqdn_or_challenge: &str,
    ) -> hogman_acme::Result<(ShareFqdn, &ShareScope)> {
        let norm = fqdn_or_challenge
            .trim()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        let parsed = if norm.starts_with("_acme-challenge.") {
            ShareFqdn::parse_challenge_fqdn(&norm, &self.pen_apex)
        } else {
            ShareFqdn::parse(&norm, &self.pen_apex)
        }
        .map_err(|err| AcmeError::InvalidFqdn(err.to_string()))?;
        let scope = self.share_scopes.get(parsed.as_str()).ok_or_else(|| {
            AcmeError::DnsChallenge(format!(
                "share FQDN {:?} is not configured on this host",
                parsed.as_str()
            ))
        })?;
        Ok((parsed, scope))
    }

    async fn build_scoped_ns1_client(
        &self,
        scope: &ShareScope,
    ) -> hogman_acme::Result<Ns1HttpClient> {
        let now_unix = self.now_unix();
        let grant = self
            .acl
            .find_active_cert_grant_for_scope(scope, now_unix)
            .await
            .ok_or_else(|| {
                AcmeError::DnsChallenge(
                    "no active verified Layer-0 CertGrant authorizes this host for share scope"
                        .to_owned(),
                )
            })?;

        let scope_salt = match scope {
            ShareScope::RootPen => None,
            ShareScope::SubPen {
                scope_salt: Some(salt),
                ..
            } => Some(salt.to_hex()),
            ShareScope::SubPen {
                scope_salt: None, ..
            } => {
                return Err(AcmeError::DnsChallenge(
                    "Sub-Pen share is missing scope_salt required for ns1 DNS-01 authentication"
                        .to_owned(),
                ));
            }
        };

        let cfg = Ns1ClientConfig {
            base_url: self.acme_config.ns1_url.to_string(),
            pen_apex: self.pen_apex.clone(),
            group_id: self.acl.group_id().to_hex(),
            signer_pubkey: grant.issuer_pubkey.to_hex(),
            grant_id: grant.grant_id.to_hex(),
            scope_salt,
            host_signer: Arc::clone(&self.host_signer) as Arc<dyn HostKeySigner>,
            custom_root_pem: self.custom_root_pem.clone(),
            request_timeout: DEFAULT_NS1_REQUEST_TIMEOUT,
            clock: self.clock.clone(),
        };
        Ns1HttpClient::new_with_insecure_http(cfg, self.allow_insecure_http)
    }

    /// Best-effort submits cryptographic proof of a newly issued single-SAN certificate
    /// chain to `ns1` (`POST /v1/issued`) using the share's active Layer-0 `CertGrant`.
    pub async fn record_issued(&self, fqdn: &str, cert_pem: &str) -> hogman_acme::Result<()> {
        let (parsed, scope) = self.resolve_fqdn_or_challenge_scope(fqdn)?;
        let client = self.build_scoped_ns1_client(scope).await?;
        client.record_issued(parsed.as_str(), cert_pem).await
    }
}

impl Dns01Client for AclBackedNs1Client {
    fn present_txt<'a>(
        &'a self,
        challenge_fqdn: &'a str,
        txt_value: &'a str,
    ) -> Pin<Box<dyn Future<Output = hogman_acme::Result<()>> + Send + 'a>> {
        Box::pin(async move {
            let (parsed, scope) = self.resolve_challenge_scope(challenge_fqdn)?;
            let client = self.build_scoped_ns1_client(scope).await?;
            client.present_txt(&parsed.challenge_fqdn(), txt_value).await
        })
    }

    fn delete_txt<'a>(
        &'a self,
        challenge_fqdn: &'a str,
        txt_value: &'a str,
    ) -> Pin<Box<dyn Future<Output = hogman_acme::Result<()>> + Send + 'a>> {
        Box::pin(async move {
            let (parsed, scope) = self.resolve_challenge_scope(challenge_fqdn)?;
            let client = self.build_scoped_ns1_client(scope).await?;
            client.delete_txt(&parsed.challenge_fqdn(), txt_value).await
        })
    }

    fn request_gts_eab<'a>(
        &'a self,
        challenge_fqdn: Option<&'a str>,
    ) -> Pin<Box<dyn Future<Output = hogman_acme::Result<GtsEabCredentials>> + Send + 'a>> {
        Box::pin(async move {
            match challenge_fqdn {
                Some(raw) if !raw.trim().is_empty() => {
                    let (parsed, scope) = self.resolve_fqdn_or_challenge_scope(raw)?;
                    let client = self.build_scoped_ns1_client(scope).await?;
                    client
                        .request_gts_eab_for(Some(&parsed.challenge_fqdn()))
                        .await
                }
                _ => {
                    let client = self.build_scoped_ns1_client(&ShareScope::RootPen).await?;
                    client.request_gts_eab_for(None).await
                }
            }
        })
    }
}

/// Parameters for launching [`spawn_acme_worker`].
pub struct AcmeWorkerParams {
    pub acl: Arc<AclController>,
    pub cert_resolver: Arc<ShareCertResolver>,
    pub pen_apex: String,
    pub storage_dir: PathBuf,
    pub acme_config: AcmeHostdConfig,
    pub shares: Vec<ShareConfig>,
    pub host_secret_key_bytes: [u8; 32],
    pub allow_insecure_http: bool,
    pub clock: Option<ClockFn>,
}

impl fmt::Debug for AcmeWorkerParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AcmeWorkerParams")
            .field("pen_apex", &self.pen_apex)
            .field("storage_dir", &self.storage_dir)
            .field("acme_config", &self.acme_config)
            .field("shares_count", &self.shares.len())
            .field("host_secret_key_bytes", &"<redacted>")
            .field("allow_insecure_http", &self.allow_insecure_http)
            .finish()
    }
}

/// Spawns the background single-SAN ACME issuance and RFC 9773 ARI renewal worker for
/// one [`crate::HostdServer`].
///
/// Builds ONE [`CertManager`] (enforcing 1 LE + 1 lazy GTS account per `hostd`/pen),
/// garbage-collects certificates for deleted shares on startup, skips
/// [`UpstreamTarget::Game`] shares, and wakes immediately on Layer-0 state updates
/// (via `acl.subscribe_state_rev()`), shutdown (`cancel`), or self-revocation.
pub fn spawn_acme_worker(
    params: AcmeWorkerParams,
    cancel: CancellationToken,
) -> Result<tokio::task::JoinHandle<()>> {
    params.acme_config.validate(params.allow_insecure_http)?;
    let custom_root_pem = params.acme_config.load_custom_root_pem()?;
    let host_signer = Arc::new(Ed25519HostSigner::from_seed(&params.host_secret_key_bytes)?);

    let mut managed_shares: Vec<(String, ShareScope)> = Vec::new();
    let mut share_scopes: HashMap<String, ShareScope> = HashMap::new();
    let mut active_fqdns: HashSet<String> = HashSet::new();
    for share in &params.shares {
        if matches!(share.target, UpstreamTarget::Game { .. }) {
            continue;
        }
        let canonical = share.fqdn.trim().to_ascii_lowercase();
        active_fqdns.insert(canonical.clone());
        share_scopes.insert(canonical.clone(), share.scope.clone());
        managed_shares.push((canonical, share.scope.clone()));
    }

    let ns1_client = Arc::new(AclBackedNs1Client::new(
        Arc::clone(&params.acl),
        params.pen_apex.clone(),
        host_signer,
        share_scopes,
        params.acme_config.clone(),
        params.allow_insecure_http,
        custom_root_pem.clone(),
        params.clock.clone(),
    )?);

    let mut cm_cfg = AcmeConfig::new(&params.pen_apex, &params.storage_dir);
    if let Some(ref dir_url) = params.acme_config.directory_url {
        cm_cfg.primary_ca_url = dir_url.to_string();
    }
    cm_cfg.fallback_ca_url = params.acme_config.effective_fallback_directory_url();
    cm_cfg.primary_contact_mailto = params.acme_config.contact_email.clone();
    cm_cfg.custom_root_pem = custom_root_pem;
    cm_cfg.custom_root_pem_path = None;
    cm_cfg.propagation_delay = Duration::from_millis(params.acme_config.propagation_delay_ms);
    cm_cfg.allow_insecure_http = params.allow_insecure_http;
    cm_cfg.clock = params.clock.clone();

    let cert_manager = CertManager::new(cm_cfg, Arc::clone(&ns1_client) as Arc<dyn Dns01Client>)?;

    match cert_manager.gc_deleted_shares(&active_fqdns) {
        Ok(removed) if !removed.is_empty() => {
            info!(
                removed_count = removed.len(),
                "garbage-collected cached ACME certificates for deleted shares"
            );
            debug!(?removed, "garbage-collected deleted share FQDNs");
        }
        Ok(_) => {}
        Err(err) => {
            warn!(
                %err,
                "failed to garbage-collect deleted share certificates on ACME worker startup"
            );
        }
    }

    let acl = params.acl;
    let cert_resolver = params.cert_resolver;
    let renewal_check_interval_secs = params.acme_config.renewal_check_interval_secs;
    let clock = params.clock.unwrap_or_else(|| Arc::new(system_unix_secs));

    Ok(tokio::spawn(async move {
        if managed_shares.is_empty() {
            debug!("no non-game shares configured; ACME worker exiting cleanly");
            return;
        }

        let mut state_rev_rx = acl.subscribe_state_rev();
        let self_revoked = acl.self_revoked_token();

        loop {
            if self_revoked.is_cancelled() {
                quarantine_clear_certs(&cert_resolver, &cert_manager);
                break;
            }
            if cancel.is_cancelled() {
                break;
            }

            // Mark current Layer-0 state revision as observed BEFORE sweeping so any
            // entry applied mid-sweep (e.g. IssueCertGrant or RevokeGrant) immediately
            // wakes the next select.
            let _ = state_rev_rx.borrow_and_update();

            let now_unix = clock();
            let mut next_wakeup_unix = now_unix.saturating_add(
                i64::try_from(renewal_check_interval_secs).unwrap_or(3_600),
            );

            // 1. Zero-network Layer-0 CertGrant check FIRST for every managed share
            //    (BEFORE `check_ari_renewal` `UpToDate`): immediately unload cached certs
            //    whose grant was revoked/expired/invalidated and remove stale certs from
            //    disk without touching ACME CA accounts or writing `retry.json`.
            let mut shares_with_active_grant: Vec<(&str, &ShareScope)> = Vec::new();
            let mut fqdns_with_active_grant: HashSet<String> = HashSet::new();
            let mut needs_ungranted_disk_gc = false;

            for (fqdn, scope) in &managed_shares {
                if self_revoked.is_cancelled() {
                    quarantine_clear_certs(&cert_resolver, &cert_manager);
                    return;
                }
                if cancel.is_cancelled() {
                    return;
                }

                if let Some(grant) = acl.find_active_cert_grant_for_scope(scope, now_unix).await {
                    clamp_earlier_wakeup(&mut next_wakeup_unix, grant.expires_at_unix, now_unix);
                    fqdns_with_active_grant.insert(fqdn.clone());
                    shares_with_active_grant.push((fqdn.as_str(), scope));
                } else {
                    let had_mem_cert = cert_resolver.has_cert(fqdn);
                    cert_resolver.remove_cert(fqdn);
                    let has_disk_cert = cert_manager
                        .storage()
                        .cert_dir(fqdn)
                        .is_ok_and(|dir| dir.exists());
                    if had_mem_cert || has_disk_cert {
                        needs_ungranted_disk_gc = true;
                        warn!(
                            fqdn = %fqdn,
                            "unloaded cached certificate because share has no active Layer-0 CertGrant"
                        );
                    } else if matches!(scope, ShareScope::SubPen { scope_salt: None, .. }) {
                        warn!(
                            fqdn = %fqdn,
                            "Sub-Pen share is missing scope_salt; skipping ACME issuance until configured"
                        );
                    } else {
                        info!(
                            fqdn = %fqdn,
                            "waiting for active Layer-0 CertGrant before ACME issuance"
                        );
                    }
                }
            }

            if needs_ungranted_disk_gc {
                match cert_manager.gc_deleted_shares(&fqdns_with_active_grant) {
                    Ok(removed) if !removed.is_empty() => {
                        warn!(
                            removed_count = removed.len(),
                            "removed cached ACME certificates from disk for shares without active Layer-0 CertGrant"
                        );
                        debug!(?removed, "garbage-collected ungranted share FQDNs");
                    }
                    Ok(_) => {}
                    Err(err) => {
                        warn!(
                            %err,
                            "failed to remove stale cached ACME certificates for ungranted shares"
                        );
                    }
                }
            }

            // 2. Only for shares with a valid active Layer-0 CertGrant, evaluate ARI
            //    renewal / cached cert loading and issue or renew as needed.
            for (fqdn, scope) in shares_with_active_grant {
                if self_revoked.is_cancelled() {
                    quarantine_clear_certs(&cert_resolver, &cert_manager);
                    return;
                }
                if cancel.is_cancelled() {
                    return;
                }

                match cert_manager.check_ari_renewal(fqdn).await {
                    Ok(RenewalDecision::UpToDate {
                        renew_at_unix,
                        next_check_unix,
                    }) => {
                        let cert_loaded = if cert_resolver.has_cert(fqdn) {
                            true
                        } else {
                            match cert_manager.load_certified_key(fqdn) {
                                Ok(Some(ck)) => {
                                    if self_revoked.is_cancelled() {
                                        quarantine_clear_certs(&cert_resolver, &cert_manager);
                                        return;
                                    }
                                    cert_resolver.insert_cert(fqdn, ck);
                                    debug!(
                                        fqdn = %fqdn,
                                        "loaded cached single-SAN certificate into ShareCertResolver"
                                    );
                                    true
                                }
                                Ok(None) => false,
                                Err(err) => {
                                    warn!(
                                        fqdn = %fqdn,
                                        %err,
                                        "cached single-SAN certificate failed to load; attempting re-issuance"
                                    );
                                    false
                                }
                            }
                        };
                        if cert_loaded {
                            let candidate = next_check_unix
                                .map_or(renew_at_unix, |nc| nc.min(renew_at_unix));
                            clamp_earlier_wakeup(&mut next_wakeup_unix, candidate, now_unix);
                            continue;
                        }
                    }
                    Ok(RenewalDecision::RenewNow { reason }) => {
                        debug!(
                            fqdn = %fqdn,
                            reason = %reason,
                            "share certificate missing or due for renewal"
                        );
                    }
                    Err(err) => {
                        warn!(
                            fqdn = %fqdn,
                            %err,
                            "ACME ARI renewal check failed; retrying on next sweep"
                        );
                        continue;
                    }
                }

                // 3. Issue or renew via CertManager and hot-swap live into ShareCertResolver.
                match cert_manager.ensure_certificate(fqdn).await {
                    Ok(issued) => {
                        if self_revoked.is_cancelled() {
                            quarantine_clear_certs(&cert_resolver, &cert_manager);
                            return;
                        }
                        if acl
                            .find_active_cert_grant_for_scope(scope, clock())
                            .await
                            .is_none()
                        {
                            cert_resolver.remove_cert(fqdn);
                            fqdns_with_active_grant.remove(fqdn);
                            let _ = cert_manager.gc_deleted_shares(&fqdns_with_active_grant);
                            warn!(
                                fqdn = %fqdn,
                                "unloaded cached certificate because share has no active Layer-0 CertGrant"
                            );
                            continue;
                        }
                        match cert_resolver.insert_issued(&issued) {
                            Ok(()) => {
                                info!(
                                    fqdn = %fqdn,
                                    provider = ?issued.metadata.provider,
                                    not_after_unix = issued.metadata.not_after_unix,
                                    "installed single-SAN ACME certificate into live ShareCertResolver"
                                );
                            }
                            Err(err) => {
                                warn!(
                                    fqdn = %fqdn,
                                    %err,
                                    "failed installing issued ACME certificate into ShareCertResolver"
                                );
                            }
                        }
                        if let Err(err) = ns1_client.record_issued(fqdn, &issued.cert_pem).await {
                            warn!(
                                fqdn = %fqdn,
                                %err,
                                "best-effort ns1 POST /v1/issued accounting failed"
                            );
                        }
                    }
                    Err(AcmeError::BackoffActive {
                        retry_after_unix, ..
                    }) => {
                        debug!(
                            fqdn = %fqdn,
                            retry_after_unix,
                            "ACME issuance retry backoff active"
                        );
                        clamp_earlier_wakeup(&mut next_wakeup_unix, retry_after_unix, now_unix);
                    }
                    Err(err) => {
                        warn!(
                            fqdn = %fqdn,
                            %err,
                            "ACME certificate issuance/renewal failed; waiting for backoff"
                        );
                        if let Ok(retry_state) = cert_manager.storage().load_retry_state()
                            && let Some(entry) = retry_state.entries.get(fqdn)
                        {
                            clamp_earlier_wakeup(
                                &mut next_wakeup_unix,
                                entry.next_attempt_unix,
                                now_unix,
                            );
                        }
                    }
                }
            }

            if self_revoked.is_cancelled() {
                quarantine_clear_certs(&cert_resolver, &cert_manager);
                break;
            }
            if cancel.is_cancelled() {
                break;
            }

            let after_sweep_now = clock();
            let wait_secs = next_wakeup_unix
                .saturating_sub(after_sweep_now)
                .max(1)
                .min(i64::try_from(renewal_check_interval_secs).unwrap_or(3_600))
                as u64;
            let deadline = tokio::time::Instant::now() + Duration::from_secs(wait_secs);

            tokio::select! {
                biased;
                _ = self_revoked.cancelled() => {
                    quarantine_clear_certs(&cert_resolver, &cert_manager);
                    break;
                }
                _ = cancel.cancelled() => break,
                changed = state_rev_rx.changed() => {
                    if changed.is_err() {
                        break;
                    }
                    debug!("Layer-0 authority state revision changed; waking ACME worker");
                }
                _ = tokio::time::sleep_until(deadline) => {}
            }
        }
    }))
}

fn quarantine_clear_certs(cert_resolver: &ShareCertResolver, cert_manager: &CertManager) {
    cert_resolver.clear();
    let _ = cert_manager.gc_deleted_shares(&HashSet::new());
    warn!(
        "hogman-hostd quarantined by Layer-0 revocation; cleared TLS certs and stopping ACME worker"
    );
}

fn clamp_earlier_wakeup(next_wakeup_unix: &mut i64, candidate_unix: i64, now_unix: i64) {
    let clamped = candidate_unix.max(now_unix.saturating_add(1));
    if clamped < *next_wakeup_unix {
        *next_wakeup_unix = clamped;
    }
}
