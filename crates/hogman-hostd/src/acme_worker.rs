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

use arc_swap::ArcSwap;
use hogman_acme::ns1::{ClockFn, system_unix_secs};
use hogman_acme::{
    AcmeConfig, AcmeError, AcmeStorage, CertManager, Dns01Client, Ed25519HostSigner,
    GtsEabCredentials, HostKeySigner, Ns1ClientConfig, Ns1HttpClient, RenewalDecision, ShareFqdn,
};
use hogman_dag::{PenSlugBinding, PenSlugBindingStatus, SignupAdmissionVoucher};
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info, warn};

use crate::acl::AclController;
use crate::config::{
    AcmeHostdConfig, CertStatusFile, ShareCertStatus, ShareConfig, ShareScope, UpstreamTarget,
    classify_acme_error_for_cert_status, load_cert_status_file_optional, save_cert_status_file,
};
use crate::http_proxy::ShareCertResolver;
use crate::{HostdError, Result};

/// Default per-request HTTP timeout for `ns1` (`challenge-dns`) requests.
const DEFAULT_NS1_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

/// Atomically reloaded pair of owner-signed `pen_slug_binding` and optional
/// V2 signup `admission_voucher` forwarded together to `ns1` (`challenge-dns`).
///
/// Storing both fields inside a single `ArcSwap<PenAdmissionState>` guarantees
/// `SIGHUP` reloads swap the pair atomically with zero half-updated window between
/// `pen_slug_binding` and `admission_voucher` (`L1`).
#[derive(Clone, Default, PartialEq, Eq)]
pub struct PenAdmissionState {
    pub pen_slug_binding: Option<PenSlugBinding>,
    pub admission_voucher: Option<SignupAdmissionVoucher>,
}

impl fmt::Debug for PenAdmissionState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PenAdmissionState")
            .field("has_pen_slug_binding", &self.pen_slug_binding.is_some())
            .field("has_admission_voucher", &self.admission_voucher.is_some())
            .finish()
    }
}

/// Constructs a shared atomically reloadable `(pen_slug_binding, admission_voucher)` slot
/// for `HostdServer` and [`spawn_acme_worker`] (`SIGHUP` live reload after `RotateOwner`
/// or admission voucher updates).
pub fn new_pen_admission_slot(
    pen_slug_binding: Option<PenSlugBinding>,
    admission_voucher: Option<SignupAdmissionVoucher>,
) -> Arc<ArcSwap<PenAdmissionState>> {
    Arc::new(ArcSwap::from_pointee(PenAdmissionState {
        pen_slug_binding,
        admission_voucher,
    }))
}

/// Live Layer-0-backed [`Dns01Client`] adapter over [`Ns1HttpClient`].
///
/// Resolves each share FQDN's [`ShareScope`], selects the active verified Layer-0
/// `CertGrant` for this host from [`AclController`], fails closed if none is active,
/// and delegates to a scoped [`Ns1HttpClient`] bound to `(grant_id, issuer_pubkey)`.
pub struct AclBackedNs1Client {
    acl: Arc<AclController>,
    pen_apex: String,
    host_signer: Arc<Ed25519HostSigner>,
    share_scopes: ArcSwap<HashMap<String, ShareScope>>,
    acme_config: AcmeHostdConfig,
    pen_admission: Arc<ArcSwap<PenAdmissionState>>,
    allow_insecure_http: bool,
    custom_root_pem: Option<Vec<u8>>,
    clock: Option<ClockFn>,
}

impl fmt::Debug for AclBackedNs1Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let admission = self.pen_admission.load();
        f.debug_struct("AclBackedNs1Client")
            .field("group_id", &self.acl.group_id())
            .field("pen_apex", &self.pen_apex)
            .field(
                "host_pubkey",
                &hex::encode(self.host_signer.public_key_bytes()),
            )
            .field("shares_count", &self.share_scopes.load().len())
            .field("ns1_url", &self.acme_config.ns1_url.as_str())
            .field(
                "has_pen_slug_binding",
                &admission.pen_slug_binding.is_some(),
            )
            .field(
                "has_admission_voucher",
                &admission.admission_voucher.is_some(),
            )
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
        pen_admission: Arc<ArcSwap<PenAdmissionState>>,
        allow_insecure_http: bool,
        custom_root_pem: Option<Vec<u8>>,
        clock: Option<ClockFn>,
    ) -> Result<Self> {
        if host_signer.public_key_bytes() != *acl.host_pubkey().as_bytes() {
            return Err(HostdError::Config(
                "ACME host signer public key does not match AclController host_pubkey".to_owned(),
            ));
        }
        let normalized_scopes = normalize_share_scopes(share_scopes);
        Ok(Self {
            acl,
            pen_apex,
            host_signer,
            share_scopes: ArcSwap::from_pointee(normalized_scopes),
            acme_config,
            pen_admission,
            allow_insecure_http,
            custom_root_pem,
            clock,
        })
    }

    /// Atomically replaces the active share FQDN -> [`ShareScope`] lookup table
    /// (called when `hogman-hostd` reloads `shares_file` on `SIGHUP`).
    pub fn update_share_scopes(&self, share_scopes: HashMap<String, ShareScope>) {
        self.share_scopes
            .store(Arc::new(normalize_share_scopes(share_scopes)));
    }

    /// Atomically replaces the active `(pen_slug_binding, admission_voucher)` pair forwarded to `ns1`.
    pub fn update_pen_admission(
        &self,
        pen_slug_binding: Option<PenSlugBinding>,
        admission_voucher: Option<SignupAdmissionVoucher>,
    ) {
        self.pen_admission.store(Arc::new(PenAdmissionState {
            pen_slug_binding,
            admission_voucher,
        }));
    }

    /// Returns a clone of the currently loaded `(pen_slug_binding, admission_voucher)` pair.
    pub fn current_pen_admission(&self) -> PenAdmissionState {
        (**self.pen_admission.load()).clone()
    }

    fn now_unix(&self) -> i64 {
        self.clock
            .as_ref()
            .map_or_else(system_unix_secs, |clock| clock())
    }

    fn resolve_challenge_scope(
        &self,
        challenge_fqdn: &str,
    ) -> hogman_acme::Result<(ShareFqdn, ShareScope)> {
        let norm = challenge_fqdn
            .trim()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        let parsed = ShareFqdn::parse_challenge_fqdn(&norm, &self.pen_apex)
            .map_err(|err| AcmeError::InvalidFqdn(err.to_string()))?;
        let scope = self
            .share_scopes
            .load()
            .get(parsed.as_str())
            .cloned()
            .ok_or_else(|| {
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
    ) -> hogman_acme::Result<(ShareFqdn, ShareScope)> {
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
        let scope = self
            .share_scopes
            .load()
            .get(parsed.as_str())
            .cloned()
            .ok_or_else(|| {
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

        let current_admission = self.pen_admission.load_full();
        let active_binding = match current_admission.pen_slug_binding.as_ref() {
            Some(binding) => match self.acl.verify_pen_slug_binding_status(binding).await {
                Ok(PenSlugBindingStatus::Active) => Some(binding.clone()),
                Ok(PenSlugBindingStatus::Stale {
                    binding_owner_epoch,
                    active_owner_epoch,
                }) => {
                    warn!(
                        binding_owner_epoch,
                        active_owner_epoch,
                        "dropping stale pen_slug_binding in ACME worker after RotateOwner; waiting for SIGHUP reload of current-epoch binding"
                    );
                    let cleared = Arc::new(PenAdmissionState {
                        pen_slug_binding: None,
                        admission_voucher: current_admission.admission_voucher.clone(),
                    });
                    self.pen_admission
                        .compare_and_swap(&current_admission, cleared);
                    None
                }
                Err(err) => {
                    return Err(AcmeError::DnsChallenge(format!(
                        "loaded pen_slug_binding failed Layer-0 verification: {err}"
                    )));
                }
            },
            None => None,
        };

        let cfg = Ns1ClientConfig {
            base_url: self.acme_config.ns1_url.to_string(),
            pen_apex: self.pen_apex.clone(),
            group_id: self.acl.group_id().to_hex(),
            signer_pubkey: grant.issuer_pubkey.to_hex(),
            grant_id: grant.grant_id.to_hex(),
            pen_slug_binding: active_binding,
            admission_voucher: current_admission.admission_voucher.clone(),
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
        let client = self.build_scoped_ns1_client(&scope).await?;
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
            let client = self.build_scoped_ns1_client(&scope).await?;
            client
                .present_txt(&parsed.challenge_fqdn(), txt_value)
                .await
        })
    }

    fn delete_txt<'a>(
        &'a self,
        challenge_fqdn: &'a str,
        txt_value: &'a str,
    ) -> Pin<Box<dyn Future<Output = hogman_acme::Result<()>> + Send + 'a>> {
        Box::pin(async move {
            let (parsed, scope) = self.resolve_challenge_scope(challenge_fqdn)?;
            let client = self.build_scoped_ns1_client(&scope).await?;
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
                    let client = self.build_scoped_ns1_client(&scope).await?;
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
    /// Optional explicit path to the atomic `0600` `cert_status.json` file.
    /// When `None`, defaults to `<storage_dir>/cert_status.json`.
    pub cert_status_file: Option<PathBuf>,
    pub acme_config: AcmeHostdConfig,
    /// Shared atomically reloadable `(pen_slug_binding, admission_voucher)` pair forwarded
    /// to `ns1` (`challenge-dns`), updated live on `SIGHUP` when `hostd.json` refreshes.
    pub pen_admission: Arc<ArcSwap<PenAdmissionState>>,
    pub shares: Vec<ShareConfig>,
    /// Optional watch channel publishing dynamically reloaded share tables from `HostdServer`
    /// (`SIGHUP` / `reload_shares`). When `Some`, the worker stays alive even with 0 initial
    /// shares and immediately reconciles additions and removals (issuing new certs and
    /// unloading/GC'ing removed certs while preserving CA account keys).
    pub shares_watch: Option<tokio::sync::watch::Receiver<Vec<ShareConfig>>>,
    pub host_secret_key_bytes: [u8; 32],
    pub allow_insecure_http: bool,
    pub clock: Option<ClockFn>,
}

impl fmt::Debug for AcmeWorkerParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let admission = self.pen_admission.load();
        f.debug_struct("AcmeWorkerParams")
            .field("pen_apex", &self.pen_apex)
            .field("storage_dir", &self.storage_dir)
            .field("cert_status_file", &self.cert_status_file)
            .field("acme_config", &self.acme_config)
            .field(
                "has_pen_slug_binding",
                &admission.pen_slug_binding.is_some(),
            )
            .field(
                "has_admission_voucher",
                &admission.admission_voucher.is_some(),
            )
            .field("shares_count", &self.shares.len())
            .field("has_shares_watch", &self.shares_watch.is_some())
            .field("host_secret_key_bytes", &"<redacted>")
            .field("allow_insecure_http", &self.allow_insecure_http)
            .finish()
    }
}

/// Spawns the background single-SAN ACME issuance and RFC 9773 ARI renewal worker for
/// one [`crate::HostdServer`].
///
/// Builds ONE [`CertManager`] (enforcing 1 LE + 1 lazy GTS account per `hostd`/pen),
/// garbage-collects certificates for deleted shares on startup and on live share-table
/// reloads, skips [`UpstreamTarget::Game`] shares, and wakes immediately on Layer-0
/// state updates (`acl.subscribe_state_rev()`), live `SIGHUP` share reloads (`shares_watch`),
/// shutdown (`cancel`), or self-revocation.
pub fn spawn_acme_worker(
    params: AcmeWorkerParams,
    cancel: CancellationToken,
) -> Result<tokio::task::JoinHandle<()>> {
    params.acme_config.validate(params.allow_insecure_http)?;
    let custom_root_pem = params.acme_config.load_custom_root_pem()?;
    let host_signer = Arc::new(Ed25519HostSigner::from_seed(&params.host_secret_key_bytes)?);

    let mut shares_rx = params.shares_watch;
    let initial_shares = match &mut shares_rx {
        Some(rx) => rx.borrow_and_update().clone(),
        None => params.shares.clone(),
    };
    let ManagedSharesSnapshot {
        mut managed_shares,
        share_scopes,
        mut active_fqdns,
    } = extract_managed_shares(&initial_shares);

    let ns1_client = Arc::new(AclBackedNs1Client::new(
        Arc::clone(&params.acl),
        params.pen_apex.clone(),
        host_signer,
        share_scopes,
        params.acme_config.clone(),
        params.pen_admission.clone(),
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
    let cert_status_path = params
        .cert_status_file
        .unwrap_or_else(|| params.storage_dir.join("cert_status.json"));
    let mut cert_status = CertStatusTracker::load_or_new(cert_status_path);
    cert_status.prune(&active_fqdns);

    Ok(tokio::spawn(async move {
        if managed_shares.is_empty() && shares_rx.is_none() {
            debug!(
                "no non-game shares configured and no dynamic shares_watch; ACME worker exiting cleanly"
            );
            return;
        }

        let mut state_rev_rx = acl.subscribe_state_rev();
        let self_revoked = acl.self_revoked_token();

        loop {
            if self_revoked.is_cancelled() {
                quarantine_clear_certs(&acl, &cert_resolver, &cert_manager, &mut cert_status);
                break;
            }
            if cancel.is_cancelled() {
                break;
            }

            // Observe any dynamic share-table reload BEFORE sweeping so additions/removals
            // reconcile immediately and mid-sweep reloads wake the next select.
            // Note: `watch::Receiver::changed()` marks the latest value as seen before
            // returning, so compare the borrowed share table against `managed_shares`
            // directly rather than relying on `has_changed()`.
            if let Some(ref mut rx) = shares_rx {
                let latest_shares = rx.borrow_and_update().clone();
                let next = extract_managed_shares(&latest_shares);
                if next.managed_shares != managed_shares {
                    ns1_client.update_share_scopes(next.share_scopes);

                    for old_fqdn in &active_fqdns {
                        if !next.active_fqdns.contains(old_fqdn) {
                            cert_resolver.remove_cert(old_fqdn);
                            info!(
                                fqdn = %old_fqdn,
                                "unloaded single-SAN certificate for share removed via reload"
                            );
                        }
                    }
                    cert_status.prune(&next.active_fqdns);
                    match cert_manager.gc_deleted_shares(&next.active_fqdns) {
                        Ok(removed) if !removed.is_empty() => {
                            info!(
                                removed_count = removed.len(),
                                "garbage-collected cached ACME certificates for removed shares while preserving CA accounts"
                            );
                            debug!(?removed, "garbage-collected removed share FQDNs");
                        }
                        Ok(_) => {}
                        Err(err) => {
                            warn!(
                                %err,
                                "failed to garbage-collect removed share certificates after reload"
                            );
                        }
                    }
                    managed_shares = next.managed_shares;
                    active_fqdns = next.active_fqdns;
                }
            }

            // Mark current Layer-0 state revision as observed BEFORE sweeping so any
            // entry applied mid-sweep (e.g. IssueCertGrant, RevokeGrant, DeletePen,
            // CancelDelete, or equivocation freeze) immediately wakes the next select.
            let _ = state_rev_rx.borrow_and_update();

            let now_unix = clock();
            let mut next_wakeup_unix = now_unix
                .saturating_add(i64::try_from(renewal_check_interval_secs).unwrap_or(3_600));

            // Pause issuance/renewal and clear in-memory TLS certificates during reversible
            // `pending_delete` or `frozen` states WITHOUT garbage-collecting disk certs.
            let is_pending_delete = acl.is_pending_delete().await;
            let is_frozen = acl.is_frozen().await;
            let paused = is_pending_delete || is_frozen;
            if paused {
                cert_resolver.clear();
                if is_pending_delete {
                    debug!(
                        "pen is pending deletion; cleared in-memory TLS certificates and paused ACME worker while preserving disk cache"
                    );
                } else {
                    debug!(
                        "pen is frozen; cleared in-memory TLS certificates and paused ACME worker while preserving disk cache"
                    );
                }
            }

            // 1. Zero-network Layer-0 CertGrant check FIRST for every managed share
            //    (BEFORE `check_ari_renewal` `UpToDate`): immediately unload cached certs
            //    whose grant was revoked/expired/invalidated and remove stale certs from
            //    disk without touching ACME CA accounts or writing `retry.json`.
            let mut shares_with_active_grant: Vec<(String, ShareScope)> = Vec::new();
            let mut fqdns_with_active_grant: HashSet<String> = HashSet::new();
            let mut needs_ungranted_disk_gc = false;

            if !paused {
                for (fqdn, scope) in &managed_shares {
                    if self_revoked.is_cancelled() {
                        quarantine_clear_certs(
                            &acl,
                            &cert_resolver,
                            &cert_manager,
                            &mut cert_status,
                        );
                        return;
                    }
                    if cancel.is_cancelled() {
                        return;
                    }
                    if acl.is_pending_delete().await || acl.is_frozen().await {
                        cert_resolver.clear();
                        needs_ungranted_disk_gc = false;
                        shares_with_active_grant.clear();
                        break;
                    }

                    if let Some(grant) = acl.find_active_cert_grant_for_scope(scope, now_unix).await
                    {
                        clamp_earlier_wakeup(
                            &mut next_wakeup_unix,
                            grant.expires_at_unix,
                            now_unix,
                        );
                        fqdns_with_active_grant.insert(fqdn.clone());
                        shares_with_active_grant.push((fqdn.clone(), scope.clone()));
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
                            cert_status.set(
                                fqdn,
                                ShareCertStatus::error("no active Layer-0 CertGrant for share"),
                            );
                        } else {
                            info!(
                                fqdn = %fqdn,
                                "waiting for active Layer-0 CertGrant before ACME issuance"
                            );
                            cert_status.set(
                                fqdn,
                                ShareCertStatus::error("waiting for active Layer-0 CertGrant"),
                            );
                        }
                    }
                }
            }

            if needs_ungranted_disk_gc && !(acl.is_pending_delete().await || acl.is_frozen().await)
            {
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
            for (fqdn, scope) in &shares_with_active_grant {
                let fqdn = fqdn.as_str();
                if self_revoked.is_cancelled() {
                    quarantine_clear_certs(&acl, &cert_resolver, &cert_manager, &mut cert_status);
                    return;
                }
                if cancel.is_cancelled() {
                    return;
                }
                if acl.is_pending_delete().await || acl.is_frozen().await {
                    cert_resolver.clear();
                    break;
                }

                let ari_res = tokio::select! {
                    biased;
                    _ = self_revoked.cancelled() => {
                        quarantine_clear_certs(&acl, &cert_resolver, &cert_manager, &mut cert_status);
                        return;
                    }
                    _ = cancel.cancelled() => return,
                    res = cert_manager.check_ari_renewal(fqdn) => res,
                };
                match ari_res {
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
                                        quarantine_clear_certs(
                                            &acl,
                                            &cert_resolver,
                                            &cert_manager,
                                            &mut cert_status,
                                        );
                                        return;
                                    }
                                    if acl.is_pending_delete().await || acl.is_frozen().await {
                                        cert_resolver.clear();
                                        break;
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
                            let issued_at_unix = cert_manager
                                .storage()
                                .load_cert(fqdn)
                                .ok()
                                .flatten()
                                .map_or(now_unix, |stored| stored.meta.issued_at_unix);
                            cert_status.set(fqdn, ShareCertStatus::Ready { issued_at_unix });
                            let candidate =
                                next_check_unix.map_or(renew_at_unix, |nc| nc.min(renew_at_unix));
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
                        if !cert_resolver.has_cert(fqdn) {
                            cert_status.set(fqdn, classify_acme_error_for_cert_status(&err));
                        }
                        continue;
                    }
                }

                // 3. Issue or renew via CertManager and hot-swap live into ShareCertResolver.
                let attempt_now = clock();
                if !cert_resolver.has_cert(fqdn)
                    && !cert_status.is_rate_limited_after(fqdn, attempt_now)
                {
                    cert_status.set(
                        fqdn,
                        ShareCertStatus::Minting {
                            started_at_unix: attempt_now,
                        },
                    );
                }

                let ensure_res = tokio::select! {
                    biased;
                    _ = self_revoked.cancelled() => {
                        quarantine_clear_certs(&acl, &cert_resolver, &cert_manager, &mut cert_status);
                        return;
                    }
                    _ = cancel.cancelled() => return,
                    res = cert_manager.ensure_certificate(fqdn) => res,
                };
                match ensure_res {
                    Ok(issued) => {
                        if self_revoked.is_cancelled() {
                            quarantine_clear_certs(
                                &acl,
                                &cert_resolver,
                                &cert_manager,
                                &mut cert_status,
                            );
                            return;
                        }
                        if shares_rx
                            .as_ref()
                            .is_some_and(|rx| !share_list_contains_non_game(&rx.borrow(), fqdn))
                        {
                            cert_resolver.remove_cert(fqdn);
                            cert_status.remove(fqdn);
                            debug!(
                                fqdn = %fqdn,
                                "skipping certificate install because share was removed mid-issuance"
                            );
                            continue;
                        }
                        if acl.is_pending_delete().await || acl.is_frozen().await {
                            cert_resolver.clear();
                            debug!(
                                fqdn = %fqdn,
                                "pen entered pending deletion or frozen state mid-issuance; skipping cert install while preserving disk cache"
                            );
                            break;
                        }
                        if acl
                            .find_active_cert_grant_for_scope(scope, clock())
                            .await
                            .is_none()
                        {
                            cert_resolver.remove_cert(fqdn);
                            fqdns_with_active_grant.remove(fqdn);
                            if let Err(err) =
                                cert_manager.gc_deleted_shares(&fqdns_with_active_grant)
                            {
                                warn!(
                                    fqdn = %fqdn,
                                    %err,
                                    "failed wiping disk certificate files after losing active Layer-0 CertGrant"
                                );
                            }
                            cert_status.set(
                                fqdn,
                                ShareCertStatus::error("no active Layer-0 CertGrant for share"),
                            );
                            warn!(
                                fqdn = %fqdn,
                                "unloaded cached certificate because share has no active Layer-0 CertGrant"
                            );
                            continue;
                        }
                        match cert_resolver.insert_issued(&issued) {
                            Ok(()) => {
                                cert_status.set(
                                    fqdn,
                                    ShareCertStatus::Ready {
                                        issued_at_unix: issued.metadata.issued_at_unix,
                                    },
                                );
                                info!(
                                    fqdn = %fqdn,
                                    provider = ?issued.metadata.provider,
                                    not_after_unix = issued.metadata.not_after_unix,
                                    "installed single-SAN ACME certificate into live ShareCertResolver"
                                );
                            }
                            Err(err) => {
                                cert_status.set(
                                    fqdn,
                                    ShareCertStatus::error("failed installing issued certificate"),
                                );
                                warn!(
                                    fqdn = %fqdn,
                                    %err,
                                    "failed installing issued ACME certificate into ShareCertResolver"
                                );
                            }
                        }
                        let record_res = tokio::select! {
                            biased;
                            _ = self_revoked.cancelled() => {
                                quarantine_clear_certs(
                                    &acl,
                                    &cert_resolver,
                                    &cert_manager,
                                    &mut cert_status,
                                );
                                return;
                            }
                            _ = cancel.cancelled() => return,
                            res = ns1_client.record_issued(fqdn, &issued.cert_pem) => res,
                        };
                        if let Err(err) = record_res {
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
                        if let Ok(retry_state) = cert_manager.storage().load_retry_state()
                            && let Some(entry) = retry_state.entries.get(fqdn)
                        {
                            if entry.explicit_retry_after
                                && let Some(ref scope_label) = entry.rate_limit_scope
                            {
                                cert_status.set(
                                    fqdn,
                                    ShareCertStatus::rate_limited(retry_after_unix, scope_label),
                                );
                            } else if !cert_status.has_share(fqdn) {
                                cert_status.set(
                                    fqdn,
                                    ShareCertStatus::error("waiting for certificate retry backoff"),
                                );
                            }
                        }
                        clamp_earlier_wakeup(&mut next_wakeup_unix, retry_after_unix, now_unix);
                    }
                    Err(err) => {
                        warn!(
                            fqdn = %fqdn,
                            %err,
                            "ACME certificate issuance/renewal failed; waiting for backoff"
                        );
                        cert_status.set(fqdn, classify_acme_error_for_cert_status(&err));
                        if let Some((retry_after_unix, _)) = err.rate_limit_retry_after() {
                            clamp_earlier_wakeup(&mut next_wakeup_unix, retry_after_unix, now_unix);
                        } else if let Ok(retry_state) = cert_manager.storage().load_retry_state()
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
                quarantine_clear_certs(&acl, &cert_resolver, &cert_manager, &mut cert_status);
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
                    quarantine_clear_certs(&acl, &cert_resolver, &cert_manager, &mut cert_status);
                    break;
                }
                _ = cancel.cancelled() => break,
                changed = state_rev_rx.changed() => {
                    if changed.is_err() {
                        break;
                    }
                    debug!("Layer-0 authority state revision changed; waking ACME worker");
                }
                changed = wait_for_shares_change(&mut shares_rx) => {
                    if changed.is_err() {
                        shares_rx = None;
                    } else {
                        debug!("local share table changed; waking ACME worker for immediate reconciliation");
                    }
                }
                _ = tokio::time::sleep_until(deadline) => {}
            }
        }
    }))
}

/// Spawns a lightweight Layer-0 watcher for deployments using pre-cached TLS
/// certificates (`acme: None`, `acme_storage_dir: Some(...)`).
///
/// Clears in-memory [`ShareCertResolver`] entries while the pen is `pending_delete`
/// or `frozen` (without deleting disk certificates) and reloads valid cached certs
/// from [`AcmeStorage`] when the pen returns to active serving (covering both live
/// `DeletePen -> CancelDelete` and restart during `pending_delete` followed by
/// `CancelDelete`).
pub(crate) fn spawn_cached_cert_watcher(
    acl: Arc<AclController>,
    cert_resolver: Arc<ShareCertResolver>,
    storage_dir: PathBuf,
    shares_watch: tokio::sync::watch::Receiver<Vec<ShareConfig>>,
    cancel: CancellationToken,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut state_rev_rx = acl.subscribe_state_rev();
        let _ = state_rev_rx.borrow_and_update();
        let mut shares_rx = Some(shares_watch);
        let self_revoked = acl.self_revoked_token();
        if acl.is_pending_delete().await || acl.is_frozen().await {
            cert_resolver.clear();
        } else {
            let latest_shares = match &mut shares_rx {
                Some(rx) => rx.borrow_and_update().clone(),
                None => Vec::new(),
            };
            reload_cached_certs_from_storage(
                &acl,
                &cert_resolver,
                &storage_dir,
                &latest_shares,
                &self_revoked,
            )
            .await;
        }

        loop {
            tokio::select! {
                biased;
                _ = self_revoked.cancelled() => {
                    cert_resolver.clear();
                    break;
                }
                _ = cancel.cancelled() => break,
                changed = state_rev_rx.changed() => {
                    if changed.is_err() {
                        break;
                    }
                }
                changed = wait_for_shares_change(&mut shares_rx) => {
                    if changed.is_err() {
                        shares_rx = None;
                        continue;
                    }
                }
            }

            if self_revoked.is_cancelled() {
                cert_resolver.clear();
                break;
            }
            if cancel.is_cancelled() {
                break;
            }

            let _ = state_rev_rx.borrow_and_update();
            if acl.is_pending_delete().await || acl.is_frozen().await {
                cert_resolver.clear();
                continue;
            }

            let latest_shares = match &mut shares_rx {
                Some(rx) => rx.borrow_and_update().clone(),
                None => Vec::new(),
            };
            reload_cached_certs_from_storage(
                &acl,
                &cert_resolver,
                &storage_dir,
                &latest_shares,
                &self_revoked,
            )
            .await;
        }
    })
}

async fn reload_cached_certs_from_storage(
    acl: &AclController,
    cert_resolver: &ShareCertResolver,
    storage_dir: &PathBuf,
    shares: &[ShareConfig],
    self_revoked: &CancellationToken,
) {
    let ManagedSharesSnapshot {
        managed_shares,
        active_fqdns,
        ..
    } = extract_managed_shares(shares);
    cert_resolver.retain_certs(|fqdn| active_fqdns.contains(fqdn));
    if managed_shares
        .iter()
        .all(|(fqdn, _)| cert_resolver.has_cert(fqdn))
    {
        return;
    }
    let storage = match AcmeStorage::open(storage_dir) {
        Ok(s) => s,
        Err(err) => {
            warn!(
                path = %storage_dir.display(),
                %err,
                "failed to open ACME storage while reloading cached certificates after leaving pending_delete/frozen"
            );
            return;
        }
    };
    let now_unix = system_unix_secs();
    for (fqdn, _scope) in managed_shares {
        if cert_resolver.has_cert(&fqdn) {
            continue;
        }
        if self_revoked.is_cancelled() || acl.is_pending_delete().await || acl.is_frozen().await {
            cert_resolver.clear();
            return;
        }
        let stored = match storage.load_cert(&fqdn) {
            Ok(Some(s)) => s,
            Ok(None) => continue,
            Err(err) => {
                warn!(
                    fqdn = %fqdn,
                    %err,
                    "failed to load cached certificate while leaving pending_delete/frozen"
                );
                continue;
            }
        };
        if stored.meta.not_after_unix <= now_unix {
            debug!(
                fqdn = %fqdn,
                not_after_unix = stored.meta.not_after_unix,
                "skipping expired cached certificate while reloading after leaving pending_delete/frozen"
            );
            continue;
        }
        match hogman_acme::build_certified_key(&stored.cert_pem, &stored.key_pem) {
            Ok(ck) => {
                if self_revoked.is_cancelled()
                    || acl.is_pending_delete().await
                    || acl.is_frozen().await
                {
                    cert_resolver.clear();
                    return;
                }
                cert_resolver.insert_cert(&fqdn, ck);
                info!(
                    fqdn = %fqdn,
                    "reloaded cached single-SAN certificate from ACME storage after leaving pending_delete/frozen"
                );
            }
            Err(err) => {
                warn!(
                    fqdn = %fqdn,
                    %err,
                    "cached single-SAN certificate failed to parse while reloading after leaving pending_delete/frozen"
                );
            }
        }
    }
}

fn normalize_share_scopes(
    share_scopes: HashMap<String, ShareScope>,
) -> HashMap<String, ShareScope> {
    share_scopes
        .into_iter()
        .map(|(fqdn, scope)| {
            (
                fqdn.trim().trim_end_matches('.').to_ascii_lowercase(),
                scope,
            )
        })
        .collect()
}

struct ManagedSharesSnapshot {
    managed_shares: Vec<(String, ShareScope)>,
    share_scopes: HashMap<String, ShareScope>,
    active_fqdns: HashSet<String>,
}

fn extract_managed_shares(shares: &[ShareConfig]) -> ManagedSharesSnapshot {
    let mut managed_shares = Vec::new();
    let mut share_scopes = HashMap::new();
    let mut active_fqdns = HashSet::new();
    for share in shares {
        if matches!(share.target, UpstreamTarget::Game { .. }) {
            continue;
        }
        let canonical = share.fqdn.trim().to_ascii_lowercase();
        if active_fqdns.insert(canonical.clone()) {
            share_scopes.insert(canonical.clone(), share.scope.clone());
            managed_shares.push((canonical, share.scope.clone()));
        }
    }
    ManagedSharesSnapshot {
        managed_shares,
        share_scopes,
        active_fqdns,
    }
}

fn share_list_contains_non_game(shares: &[ShareConfig], fqdn: &str) -> bool {
    let target = fqdn.trim().to_ascii_lowercase();
    shares.iter().any(|share| {
        !matches!(share.target, UpstreamTarget::Game { .. })
            && share.fqdn.trim().to_ascii_lowercase() == target
    })
}

async fn wait_for_shares_change(
    rx: &mut Option<tokio::sync::watch::Receiver<Vec<ShareConfig>>>,
) -> std::result::Result<(), tokio::sync::watch::error::RecvError> {
    match rx {
        Some(r) => r.changed().await,
        None => std::future::pending().await,
    }
}

struct CertStatusTracker {
    path: PathBuf,
    file: CertStatusFile,
}

impl CertStatusTracker {
    fn load_or_new(path: PathBuf) -> Self {
        let file = match load_cert_status_file_optional(&path) {
            Ok(Some(existing)) => existing,
            Ok(None) => CertStatusFile::new(),
            Err(err) => {
                warn!(
                    path = %path.display(),
                    %err,
                    "failed loading existing cert_status.json; starting fresh"
                );
                CertStatusFile::new()
            }
        };
        Self { path, file }
    }

    fn set(&mut self, fqdn: &str, status: ShareCertStatus) {
        if self.file.set_share(fqdn, status) {
            self.flush();
        }
    }

    fn remove(&mut self, fqdn: &str) {
        if self.file.remove_share(fqdn) {
            self.flush();
        }
    }

    fn prune(&mut self, active_fqdns: &HashSet<String>) {
        if self.file.prune_to_active(active_fqdns) {
            self.flush();
        }
    }

    fn clear(&mut self) {
        if self.file.clear() {
            self.flush();
        }
    }

    fn has_share(&self, fqdn: &str) -> bool {
        let key = fqdn.trim().trim_end_matches('.').to_ascii_lowercase();
        self.file.shares.contains_key(&key)
    }

    fn is_rate_limited_after(&self, fqdn: &str, now_unix: i64) -> bool {
        let key = fqdn.trim().trim_end_matches('.').to_ascii_lowercase();
        matches!(
            self.file.shares.get(&key),
            Some(ShareCertStatus::RateLimited { retry_after_unix, .. }) if *retry_after_unix > now_unix
        )
    }

    fn flush(&self) {
        if let Err(err) = save_cert_status_file(&self.file, &self.path) {
            warn!(
                path = %self.path.display(),
                %err,
                "failed atomically saving cert_status.json"
            );
        }
    }
}

fn quarantine_clear_certs(
    acl: &AclController,
    cert_resolver: &ShareCertResolver,
    cert_manager: &CertManager,
    cert_status: &mut CertStatusTracker,
) {
    cert_resolver.clear();
    if acl.is_self_revoked() {
        let gc_res = cert_manager.gc_deleted_shares(&HashSet::new());
        cert_status.clear();
        match gc_res {
            Ok(_) => {
                warn!(
                    "hogman-hostd quarantined by Layer-0 revocation; cleared TLS certs and stopping ACME worker"
                );
            }
            Err(err) => {
                error!(
                    %err,
                    "hogman-hostd quarantined by Layer-0 revocation; in-memory TLS certs cleared, but failed wiping disk certs"
                );
            }
        }
    } else {
        warn!(
            "hogman-hostd failed closed due to unverified authority state; cleared in-memory TLS certs and stopping ACME worker without wiping cached disk certs"
        );
    }
}

fn clamp_earlier_wakeup(next_wakeup_unix: &mut i64, candidate_unix: i64, now_unix: i64) {
    let clamped = candidate_unix.max(now_unix.saturating_add(1));
    if clamped < *next_wakeup_unix {
        *next_wakeup_unix = clamped;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hogman_dag::{Ed25519SecretKey, GroupId, sign_pen_slug_binding};

    fn sample_voucher(gid: GroupId, slug: &str, nonce_byte: &str) -> SignupAdmissionVoucher {
        SignupAdmissionVoucher {
            version: "v1".to_owned(),
            group_id: gid.to_hex(),
            pen_slug: slug.to_owned(),
            tier: "paid".to_owned(),
            issued_at: 1_700_000_000,
            expires_at: 1_700_000_900,
            nonce: nonce_byte.repeat(16),
            signature_hex: "aa".repeat(64),
        }
    }

    #[test]
    fn stale_pen_slug_binding_cas_does_not_overwrite_concurrent_sighup_reload() {
        let sk1 = Ed25519SecretKey::generate().unwrap();
        let sk2 = Ed25519SecretKey::generate().unwrap();
        let gid = GroupId::generate().unwrap();
        let stale = sign_pen_slug_binding(&sk1, gid, 1, "mypen").unwrap();
        let fresh = sign_pen_slug_binding(&sk2, gid, 2, "mypen").unwrap();
        let v1 = sample_voucher(gid, "mypen", "11");
        let v2 = sample_voucher(gid, "mypen", "22");

        let slot = new_pen_admission_slot(Some(stale.clone()), Some(v1.clone()));
        let observed = slot.load_full();
        assert_eq!(observed.pen_slug_binding.as_ref(), Some(&stale));
        assert_eq!(observed.admission_voucher.as_ref(), Some(&v1));

        // Simulate concurrent SIGHUP reload swapping in a fresh (binding, voucher) pair before CAS runs.
        slot.store(Arc::new(PenAdmissionState {
            pen_slug_binding: Some(fresh.clone()),
            admission_voucher: Some(v2.clone()),
        }));
        slot.compare_and_swap(
            &observed,
            Arc::new(PenAdmissionState {
                pen_slug_binding: None,
                admission_voucher: observed.admission_voucher.clone(),
            }),
        );
        let after_race = slot.load();
        assert_eq!(
            after_race.pen_slug_binding.as_ref(),
            Some(&fresh),
            "CAS against stale Arc pointer MUST NOT overwrite concurrently reloaded fresh binding"
        );
        assert_eq!(
            after_race.admission_voucher.as_ref(),
            Some(&v2),
            "CAS against stale Arc pointer MUST NOT overwrite concurrently reloaded fresh voucher"
        );

        // When no concurrent reload happened, CAS clears only pen_slug_binding while preserving voucher.
        let current = slot.load_full();
        slot.compare_and_swap(
            &current,
            Arc::new(PenAdmissionState {
                pen_slug_binding: None,
                admission_voucher: current.admission_voucher.clone(),
            }),
        );
        let after_clear = slot.load();
        assert!(after_clear.pen_slug_binding.is_none());
        assert_eq!(after_clear.admission_voucher.as_ref(), Some(&v2));
    }

    fn make_unit_acl() -> Arc<AclController> {
        use hogman_dag::{
            AuthorityState, DirectorySnapshot, EntryHash, GeneratedRecoveryBundle, GenesisOp, Gmk,
            HybridKemKeyPair, LogOp, PROTOCOL_VERSION, SigAlg, UnsignedLogEntry, WrapAlg,
            compute_key_commit, encrypt_directory, sign_device_pop,
            sign_genesis_freshness_attestation, wrap_gmk,
        };

        let owner_sk = Ed25519SecretKey::generate().unwrap();
        let host_sk = Ed25519SecretKey::generate().unwrap();
        let host_pk = host_sk.public_key();
        let (group_id, rb) = GeneratedRecoveryBundle::generate_for_genesis(
            &owner_sk.public_key(),
            WrapAlg::X25519MlKem768,
        )
        .unwrap();
        let host_kem = HybridKemKeyPair::generate_with_alg(WrapAlg::X25519MlKem768).unwrap();
        let host_ek = host_kem.public_key().unwrap();
        let host_pop = sign_device_pop(&host_sk, &group_id, &host_ek).unwrap();
        let gmk = Gmk::generate().unwrap();
        let dir = DirectorySnapshot {
            pen_name: "Test Pen".to_owned(),
            pen_slug: "mypen".to_owned(),
            ..Default::default()
        };
        let genesis = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id,
            seq: 1,
            prev_hash: EntryHash::ZERO,
            owner_epoch: 1,
            recovery_epoch: 1,
            author: owner_sk.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::Genesis(Box::new(GenesisOp {
                pk_owner: owner_sk.public_key(),
                owner_key_alg: SigAlg::Ed25519,
                pk_recovery: rb.pk_recovery,
                recovery_key_alg: SigAlg::Ed25519,
                ek_recovery: rb.ek_recovery.clone(),
                enc_dk_recovery: rb.enc_dk_recovery.clone(),
                initial_device_pubkey: host_pk,
                initial_device_key_alg: SigAlg::Ed25519,
                initial_device_ek: host_ek.clone(),
                initial_device_pop: host_pop,
                initial_device_is_host: true,
                initial_device_wrap: wrap_gmk(&gmk, &host_ek, &group_id, 1, 1, &host_pk).unwrap(),
                recovery_wrap: wrap_gmk(&gmk, &rb.ek_recovery, &group_id, 1, 1, &rb.pk_recovery)
                    .unwrap(),
                key_commit: compute_key_commit(&group_id, 1, 1, &gmk),
                directory: encrypt_directory(
                    &gmk,
                    &group_id,
                    1,
                    1,
                    1,
                    &owner_sk.public_key(),
                    &dir,
                )
                .unwrap(),
                min_sig_alg: SigAlg::Ed25519,
                min_wrap_alg: WrapAlg::X25519MlKem768,
                freshness_attestation: sign_genesis_freshness_attestation(
                    &rb.sk_recovery,
                    group_id,
                    system_unix_secs() - 60,
                )
                .unwrap(),
                owner_ek_hash: None,
            })),
        }
        .sign(&owner_sk)
        .unwrap();
        let state = AuthorityState::from_genesis(genesis).unwrap();
        AclController::new(state, host_pk, Some(host_sk)).unwrap()
    }

    fn save_self_signed_cert(storage: &AcmeStorage, fqdn: &str, now_unix: i64) {
        use hogman_acme::{AcmeProvider, CertMetadata, StoredCertificate};

        let rcgen::CertifiedKey { cert, signing_key } =
            rcgen::generate_simple_self_signed(vec![fqdn.to_owned()]).unwrap();
        storage
            .save_cert(&StoredCertificate {
                cert_pem: cert.pem(),
                key_pem: signing_key.serialize_pem(),
                meta: CertMetadata {
                    fqdn: fqdn.to_owned(),
                    provider: AcmeProvider::LetsEncrypt,
                    ca_directory_url: "https://acme.example/directory".to_owned(),
                    account_id: "acct-1".to_owned(),
                    ari_cert_id: None,
                    issued_at_unix: now_unix - 60,
                    not_before_unix: now_unix - 60,
                    not_after_unix: now_unix + 86_400 * 60,
                    ari_next_check_unix: None,
                    ari_window_start_unix: None,
                    ari_window_end_unix: None,
                    ari_selected_renew_unix: None,
                    ari_explanation_url: None,
                },
            })
            .unwrap();
    }

    fn web_share(fqdn: &str) -> ShareConfig {
        ShareConfig {
            fqdn: fqdn.to_owned(),
            scope: ShareScope::RootPen,
            target: UpstreamTarget::Http {
                url: url::Url::parse("http://127.0.0.1:8080").unwrap(),
                upstream_host: None,
            },
            identity_headers: Default::default(),
            set_cookie_guard: Default::default(),
            direct_only: false,
            forwarded_headers: true,
        }
    }

    #[tokio::test]
    async fn cached_cert_watcher_evicts_removed_share_cert_and_retains_active_share() {
        hogman_net::ensure_crypto_provider();
        let temp_dir = std::env::temp_dir().join(format!(
            "hm-cached-evict-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&temp_dir).unwrap();

        let fqdn_keep = "keep--mypen.pens.example";
        let fqdn_drop = "drop--mypen.pens.example";
        let storage = AcmeStorage::open(&temp_dir).unwrap();
        let now_unix = system_unix_secs();
        save_self_signed_cert(&storage, fqdn_keep, now_unix);
        save_self_signed_cert(&storage, fqdn_drop, now_unix);

        let acl = make_unit_acl();
        let cert_resolver = ShareCertResolver::new();
        let (shares_tx, shares_rx) =
            tokio::sync::watch::channel(vec![web_share(fqdn_keep), web_share(fqdn_drop)]);
        let cancel = CancellationToken::new();
        let handle = spawn_cached_cert_watcher(
            acl,
            Arc::clone(&cert_resolver),
            temp_dir.clone(),
            shares_rx,
            cancel.clone(),
        );

        tokio::time::timeout(Duration::from_secs(5), async {
            while !(cert_resolver.has_cert(fqdn_keep) && cert_resolver.has_cert(fqdn_drop)) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("both cached certs should load initially");

        // Simulate a SIGHUP/shares reload removing `fqdn_drop` while retaining `fqdn_keep`.
        shares_tx.send(vec![web_share(fqdn_keep)]).unwrap();

        tokio::time::timeout(Duration::from_secs(5), async {
            while cert_resolver.has_cert(fqdn_drop) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("removed share cert must be evicted from ShareCertResolver");

        assert!(
            cert_resolver.has_cert(fqdn_keep),
            "remaining share cert must stay loaded in ShareCertResolver"
        );
        assert_eq!(cert_resolver.len(), 1);

        cancel.cancel();
        let _ = handle.await;
        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[tokio::test]
    async fn acme_worker_cancels_promptly_during_stalled_issuance() {
        use hogman_dag::{
            AuthorityState, DirectorySnapshot, EntryHash, GeneratedRecoveryBundle, GenesisOp, Gmk,
            GrantId, HybridKemKeyPair, IssueCertGrantOp, LogOp, PROTOCOL_VERSION, SigAlg,
            UnsignedLogEntry, WrapAlg, compute_key_commit, encrypt_directory, sign_acme_root_grant,
            sign_device_pop, sign_genesis_freshness_attestation, wrap_gmk,
        };
        use tokio::net::TcpListener;
        use tokio::sync::Notify;

        hogman_net::ensure_crypto_provider();
        let owner_sk = Ed25519SecretKey::generate().unwrap();
        let host_sk = Ed25519SecretKey::generate().unwrap();
        let host_pk = host_sk.public_key();
        let (group_id, rb) = GeneratedRecoveryBundle::generate_for_genesis(
            &owner_sk.public_key(),
            WrapAlg::X25519MlKem768,
        )
        .unwrap();
        let host_kem = HybridKemKeyPair::generate_with_alg(WrapAlg::X25519MlKem768).unwrap();
        let host_ek = host_kem.public_key().unwrap();
        let host_pop = sign_device_pop(&host_sk, &group_id, &host_ek).unwrap();
        let gmk = Gmk::generate().unwrap();
        let now_unix = system_unix_secs();
        let dir = DirectorySnapshot {
            pen_name: "Test Pen".to_owned(),
            pen_slug: "mypen".to_owned(),
            ..Default::default()
        };
        let genesis = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id,
            seq: 1,
            prev_hash: EntryHash::ZERO,
            owner_epoch: 1,
            recovery_epoch: 1,
            author: owner_sk.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::Genesis(Box::new(GenesisOp {
                pk_owner: owner_sk.public_key(),
                owner_key_alg: SigAlg::Ed25519,
                pk_recovery: rb.pk_recovery,
                recovery_key_alg: SigAlg::Ed25519,
                ek_recovery: rb.ek_recovery.clone(),
                enc_dk_recovery: rb.enc_dk_recovery.clone(),
                initial_device_pubkey: host_pk,
                initial_device_key_alg: SigAlg::Ed25519,
                initial_device_ek: host_ek.clone(),
                initial_device_pop: host_pop,
                initial_device_is_host: true,
                initial_device_wrap: wrap_gmk(&gmk, &host_ek, &group_id, 1, 1, &host_pk).unwrap(),
                recovery_wrap: wrap_gmk(&gmk, &rb.ek_recovery, &group_id, 1, 1, &rb.pk_recovery)
                    .unwrap(),
                key_commit: compute_key_commit(&group_id, 1, 1, &gmk),
                directory: encrypt_directory(
                    &gmk,
                    &group_id,
                    1,
                    1,
                    1,
                    &owner_sk.public_key(),
                    &dir,
                )
                .unwrap(),
                min_sig_alg: SigAlg::Ed25519,
                min_wrap_alg: WrapAlg::X25519MlKem768,
                freshness_attestation: sign_genesis_freshness_attestation(
                    &rb.sk_recovery,
                    group_id,
                    now_unix - 60,
                )
                .unwrap(),
                owner_ek_hash: None,
            })),
        }
        .sign(&owner_sk)
        .unwrap();
        let mut state = AuthorityState::from_genesis(genesis).unwrap();
        let grant_id = GrantId([0x42; 16]);
        let expires_at_unix = now_unix + 3600;
        let grant_entry = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id,
            seq: 2,
            prev_hash: state.head_hash(),
            owner_epoch: 1,
            recovery_epoch: 1,
            author: owner_sk.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: None,
            op: LogOp::IssueCertGrant(IssueCertGrantOp {
                grant_id,
                host_pubkey: host_pk,
                expires_at_unix,
                ns1_grant_sig: sign_acme_root_grant(
                    &owner_sk,
                    &group_id,
                    1,
                    &grant_id,
                    &host_pk,
                    expires_at_unix,
                ),
            }),
        }
        .sign(&owner_sk)
        .unwrap();
        state.apply_entry(grant_entry, None).unwrap();
        let acl = AclController::new(state, host_pk, Some(host_sk.clone())).unwrap();

        // Stalled CA listener: accepts TCP connection and never sends a response.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepted = Arc::new(Notify::new());
        let accepted_srv = Arc::clone(&accepted);
        let stalled_srv = tokio::spawn(async move {
            if let Ok((_sock, _)) = listener.accept().await {
                accepted_srv.notify_one();
                std::future::pending::<()>().await;
            }
        });

        let temp_dir = std::env::temp_dir().join(format!(
            "hm-worker-cancel-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let cancel = CancellationToken::new();
        let handle = spawn_acme_worker(
            AcmeWorkerParams {
                acl,
                cert_resolver: ShareCertResolver::new(),
                pen_apex: "pens.example".to_owned(),
                storage_dir: temp_dir.clone(),
                cert_status_file: None,
                acme_config: AcmeHostdConfig {
                    ns1_url: url::Url::parse(&format!("http://{addr}")).unwrap(),
                    directory_url: Some(
                        url::Url::parse(&format!("http://{addr}/directory")).unwrap(),
                    ),
                    fallback_directory_url: None,
                    disable_gts_fallback: true,
                    contact_email: None,
                    custom_root_pem_path: None,
                    propagation_delay_ms: 0,
                    renewal_check_interval_secs: 3600,
                },
                pen_admission: new_pen_admission_slot(None, None),
                shares: vec![web_share("app--mypen.pens.example")],
                shares_watch: None,
                host_secret_key_bytes: *host_sk.as_bytes(),
                allow_insecure_http: true,
                clock: Some(Arc::new(move || now_unix)),
            },
            cancel.clone(),
        )
        .unwrap();

        tokio::time::timeout(Duration::from_secs(3), accepted.notified())
            .await
            .expect("worker must enter ensure_certificate and connect to stalled CA");

        cancel.cancel();
        tokio::time::timeout(Duration::from_millis(500), handle)
            .await
            .expect("ACME worker must cancel promptly during stalled issuance instead of waiting for HTTP timeout")
            .unwrap();

        stalled_srv.abort();
        let _ = std::fs::remove_dir_all(&temp_dir);
    }
}
