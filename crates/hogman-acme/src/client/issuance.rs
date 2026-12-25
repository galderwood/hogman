use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use bytes::Bytes;
use http_body_util::BodyExt as _;
use instant_acme::{
    Account, AccountBuilder, AuthorizationStatus, BodyWrapper, BytesResponse, ChallengeType,
    HttpClient, Identifier, NewAccount, NewOrder, OrderStatus,
};
use rcgen::{CertificateParams, DistinguishedName, KeyPair, PKCS_ECDSA_P256_SHA256};
use tracing::{debug, warn};

use super::errors::{
    classify_acme_problem, classify_instant_acme_error, should_failover_to_fallback,
};
use super::{CertManager, IssuedCertificate, build_certified_key};
use crate::ari::{
    AcmeDirectoryInfo, eligible_replaces_cert_id, fetch_directory_info_at,
    should_retry_without_replaces,
};
use crate::fqdn::ShareFqdn;
use crate::ns1::TxtRecordGuard;
use crate::storage::{CertMetadata, StoredAccount};
use crate::x509::{parse_pem_cert_chain, verify_csr_single_san, verify_leaf_cert_single_san};
use crate::{AcmeError, AcmeProvider, MAX_CERT_CHAIN_BYTES, Result};

impl CertManager {
    pub(super) async fn issue_with_failover(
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

                let mut challenge = authz.challenge(ChallengeType::Dns01).ok_or_else(|| {
                    AcmeError::Protocol("ACME order offered no dns-01 challenge".into())
                })?;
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
            if let Some(guard) = challenge_to_clean.take()
                && let Err(clean_err) = guard.cleanup().await
            {
                warn!(
                    fqdn = %fqdn,
                    error = %clean_err,
                    "DNS-01 TXT cleanup failed after single-SAN authorization count mismatch"
                );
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

    pub(super) async fn get_directory_info(
        &self,
        directory_url: &str,
    ) -> Result<AcmeDirectoryInfo> {
        {
            let cache = self.directories.lock().await;
            if let Some(info) = cache.get(directory_url) {
                return Ok(info.clone());
            }
        }
        let info = fetch_directory_info_at(&self.http, directory_url, (self.clock)()).await?;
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

    pub(super) fn account_builder(&self) -> Result<AccountBuilder> {
        Ok(Account::builder_with_http(Box::new(
            ReqwestAcmeHttpClient::new(self.http.clone(), MAX_CERT_CHAIN_BYTES),
        )))
    }
}

/// Hardened [`instant_acme::HttpClient`] backed by [`CertManager`]'s `reqwest::Client`.
///
/// Enforces `connect_timeout`, total request `timeout`, `no_proxy()`, `Policy::none()`,
/// custom root CA trust, and bounded streaming body reads (`max_response_bytes`) on
/// every ACME directory, account, order, authorization, challenge, and certificate fetch.
#[derive(Clone, Debug)]
pub(super) struct ReqwestAcmeHttpClient {
    http: reqwest::Client,
    max_response_bytes: usize,
}

impl ReqwestAcmeHttpClient {
    pub(super) fn new(http: reqwest::Client, max_response_bytes: usize) -> Self {
        Self {
            http,
            max_response_bytes,
        }
    }
}

impl HttpClient for ReqwestAcmeHttpClient {
    fn request(
        &self,
        req: http::Request<BodyWrapper<Bytes>>,
    ) -> Pin<Box<dyn Future<Output = std::result::Result<BytesResponse, instant_acme::Error>> + Send>>
    {
        let http = self.http.clone();
        let max_response_bytes = self.max_response_bytes;
        Box::pin(async move {
            let (parts, body) = req.into_parts();
            let Ok(collected) = body.collect().await;
            let body_bytes = collected.to_bytes();

            let uri = parts.uri.to_string();
            let mut builder = http.request(parts.method, &uri);
            for (name, value) in &parts.headers {
                builder = builder.header(name, value);
            }
            if !body_bytes.is_empty() {
                builder = builder.body(body_bytes);
            }

            let resp = builder
                .send()
                .await
                .map_err(|err| instant_acme::Error::Other(Box::new(err)))?;

            let mut resp_builder = http::Response::builder()
                .status(resp.status())
                .version(resp.version());
            if let Some(headers) = resp_builder.headers_mut() {
                *headers = resp.headers().clone();
            }
            let (resp_parts, ()) = resp_builder
                .body(())
                .map_err(|err| instant_acme::Error::Other(Box::new(err)))?
                .into_parts();

            let resp_body = crate::read_bounded_body(resp, max_response_bytes)
                .await
                .map_err(|err| instant_acme::Error::Other(Box::new(err)))?;

            Ok(BytesResponse {
                parts: resp_parts,
                body: Box::new(Bytes::from(resp_body)),
            })
        })
    }
}
