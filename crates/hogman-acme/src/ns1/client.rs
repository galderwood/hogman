use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use data_encoding::BASE64URL_NOPAD;
use reqwest::Certificate;
use tracing::warn;
use url::Url;

use super::pop::{Ns1Action, sign_host_pop};
use super::signer::HostKeySigner;
use super::types::{
    CheckTxtRequest, Dns01Client, EabRequest, EabResponse, GtsEabCredentials, IssuedCertRequest,
    TxtRecordRequest, validate_contact_mailto, validate_txt_value,
};
use super::{
    ClockFn, compute_chain_pem_digest, decode_lower_hex_fixed, is_all_zero, normalize_fqdn,
    system_unix_secs,
};
use crate::fqdn::{ShareFqdn, validate_pen_apex};
use crate::{
    AcmeError, MAX_CERT_CHAIN_BYTES, MAX_JSON_RESPONSE_BYTES, Result, read_bounded_body,
    read_bounded_error_text,
};

/// Configuration for [`Ns1HttpClient`].
pub struct Ns1ClientConfig {
    /// Base HTTPS URL of `ns1` (e.g. `https://ns1.hogman.example`).
    pub base_url: String,
    /// Validated V2 pen apex (e.g. `hogmanpens.example`).
    pub pen_apex: String,
    /// 64 lowercase hex characters (32-byte Layer-0 `GroupID`).
    pub group_id: String,
    /// 64 lowercase hex characters (32-byte Ed25519 `CertGrant` `signer_pubkey`).
    pub signer_pubkey: String,
    /// 32 lowercase hex characters (16-byte Layer-0 revocable `CertGrant` identifier).
    pub grant_id: String,
    /// Optional 64 lowercase hex characters (32-byte Sub-Pen `scope_salt` matching `dns_scope_commit`).
    pub scope_salt: Option<String>,
    /// Optional owner-signed zero-CBOR `pen_slug` binding forwarded to `ns1` (`R3-ops-2`).
    pub pen_slug_binding: Option<hogman_dag::PenSlugBinding>,
    /// Optional Ed25519-signed V2 signup admission voucher forwarded to `ns1` (`POST /v1/txt`,
    /// `POST /v1/check`, and `POST /v1/eab` when `fqdn` is present).
    pub admission_voucher: Option<hogman_dag::SignupAdmissionVoucher>,
    /// Ed25519 host identity signer (`host_pubkey`).
    pub host_signer: Arc<dyn HostKeySigner>,
    /// Optional custom root CA PEM bytes (for local/staging PKI or tests).
    pub custom_root_pem: Option<Vec<u8>>,
    /// Per-request HTTP timeout (default 15s).
    pub request_timeout: Duration,
    /// Optional custom clock for deterministic tests.
    pub clock: Option<ClockFn>,
}

impl fmt::Debug for Ns1ClientConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ns1ClientConfig")
            .field("base_url", &self.base_url)
            .field("pen_apex", &self.pen_apex)
            .field("group_id", &self.group_id)
            .field("signer_pubkey", &self.signer_pubkey)
            .field("grant_id", &self.grant_id)
            .field("has_scope_salt", &self.scope_salt.is_some())
            .field("has_pen_slug_binding", &self.pen_slug_binding.is_some())
            .field("has_admission_voucher", &self.admission_voucher.is_some())
            .field(
                "host_pubkey",
                &hex::encode(self.host_signer.public_key_bytes()),
            )
            .field("has_custom_root_pem", &self.custom_root_pem.is_some())
            .field("request_timeout", &self.request_timeout)
            .finish()
    }
}

/// Concrete HTTPS `ns1` client on `reqwest` + `rustls` (`aws-lc-rs`) with full wire parity
/// with Go `challenge-dns`.
pub struct Ns1HttpClient {
    http: reqwest::Client,
    base_url: Url,
    pen_apex: String,
    group_id: String,
    signer_pubkey: String,
    grant_id: String,
    scope_salt: Option<String>,
    pen_slug_binding: Option<hogman_dag::PenSlugBinding>,
    admission_voucher: Option<hogman_dag::SignupAdmissionVoucher>,
    host_signer: Arc<dyn HostKeySigner>,
    clock: ClockFn,
}

impl fmt::Debug for Ns1HttpClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ns1HttpClient")
            .field("base_url", &self.base_url.as_str())
            .field("pen_apex", &self.pen_apex)
            .field("group_id", &self.group_id)
            .field("signer_pubkey", &self.signer_pubkey)
            .field("grant_id", &self.grant_id)
            .field("has_scope_salt", &self.scope_salt.is_some())
            .field("has_pen_slug_binding", &self.pen_slug_binding.is_some())
            .field("has_admission_voucher", &self.admission_voucher.is_some())
            .field(
                "host_pubkey",
                &hex::encode(self.host_signer.public_key_bytes()),
            )
            .finish()
    }
}

impl Ns1HttpClient {
    /// Creates an HTTPS-only `Ns1HttpClient` backed by `reqwest` + `rustls` (`aws-lc-rs`).
    ///
    /// Refuses plaintext `http://` URLs and disables HTTP redirects so signed
    /// `HostPoP` proofs can never be replayed to another host.
    pub fn new(config: Ns1ClientConfig) -> Result<Self> {
        Self::new_with_insecure_http(config, false)
    }

    /// Creates an `Ns1HttpClient` with an explicit `allow_insecure_http` flag.
    ///
    /// By default (`allow_insecure_http == false`, matching [`Self::new`]),
    /// plaintext `http://` URLs are rejected and TLS is enforced. Setting
    /// `allow_insecure_http = true` is strictly intended for local loopback
    /// test/dev harnesses. HTTP redirects remain disabled in all modes.
    pub fn new_with_insecure_http(
        config: Ns1ClientConfig,
        allow_insecure_http: bool,
    ) -> Result<Self> {
        validate_pen_apex(&config.pen_apex).map_err(|e| AcmeError::InvalidFqdn(e.to_string()))?;

        let _ = decode_lower_hex_fixed::<32>(&config.group_id, "group_id")?;
        let signer_pk = decode_lower_hex_fixed::<32>(&config.signer_pubkey, "signer_pubkey")?;
        if is_all_zero(&signer_pk) {
            return Err(AcmeError::DnsChallenge(
                "signer_pubkey must not be all-zero".into(),
            ));
        }
        let _ = decode_lower_hex_fixed::<16>(&config.grant_id, "grant_id")?;
        if let Some(salt) = config.scope_salt.as_deref() {
            let _ = decode_lower_hex_fixed::<32>(salt, "scope_salt")?;
        }
        if let Some(ref binding) = config.pen_slug_binding {
            if binding.group_id.to_hex() != config.group_id {
                return Err(AcmeError::DnsChallenge(
                    "pen_slug_binding group_id does not match Ns1ClientConfig group_id".into(),
                ));
            }
            hogman_dag::validate_pen_slug(&binding.pen_slug).map_err(|err| {
                AcmeError::DnsChallenge(format!("invalid pen_slug_binding pen_slug: {err}"))
            })?;
            if binding.owner_epoch < 1 {
                return Err(AcmeError::DnsChallenge(
                    "pen_slug_binding owner_epoch must be >= 1".into(),
                ));
            }
            if binding.sig_alg != hogman_dag::SigAlg::Ed25519 {
                return Err(AcmeError::DnsChallenge(format!(
                    "unsupported pen_slug_binding sig_alg {:?}",
                    binding.sig_alg
                )));
            }
            if binding.signature.len() != hogman_dag::ED25519_SIG_LEN {
                return Err(AcmeError::DnsChallenge(format!(
                    "pen_slug_binding signature must be {} bytes, got {}",
                    hogman_dag::ED25519_SIG_LEN,
                    binding.signature.len()
                )));
            }
        }
        if let Some(ref voucher) = config.admission_voucher {
            voucher.validate().map_err(|err| {
                AcmeError::DnsChallenge(format!("invalid admission_voucher: {err}"))
            })?;
            if voucher.group_id != config.group_id {
                return Err(AcmeError::DnsChallenge(
                    "admission_voucher group_id does not match Ns1ClientConfig group_id".into(),
                ));
            }
            if let Some(ref binding) = config.pen_slug_binding
                && voucher.pen_slug != binding.pen_slug
            {
                return Err(AcmeError::DnsChallenge(
                    "admission_voucher pen_slug does not match pen_slug_binding.pen_slug".into(),
                ));
            }
        }
        if is_all_zero(&config.host_signer.public_key_bytes()) {
            return Err(AcmeError::DnsChallenge(
                "host_pubkey must not be all-zero".into(),
            ));
        }

        let base_url = Url::parse(config.base_url.trim())
            .map_err(|e| AcmeError::DnsChallenge(format!("invalid ns1 URL: {e}")))?;
        let scheme_ok =
            base_url.scheme() == "https" || (allow_insecure_http && base_url.scheme() == "http");
        if !scheme_ok
            || base_url.host_str().is_none()
            || !base_url.username().is_empty()
            || base_url.password().is_some()
        {
            let expected = if allow_insecure_http {
                "an https:// (or http:// with allow_insecure_http) URL"
            } else {
                "an https:// URL"
            };
            return Err(AcmeError::DnsChallenge(format!(
                "ns1 base_url must be {expected} without embedded credentials"
            )));
        }

        let mut builder = reqwest::Client::builder()
            .no_proxy()
            .use_rustls_tls()
            .https_only(!allow_insecure_http)
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(10))
            .timeout(config.request_timeout);

        if let Some(root_pem) = &config.custom_root_pem {
            let certs = Certificate::from_pem_bundle(root_pem).map_err(|e| {
                AcmeError::DnsChallenge(format!("invalid ns1 custom root CA PEM: {e}"))
            })?;
            builder = builder.tls_certs_only(certs);
        }

        let http = builder.build().map_err(|e| {
            AcmeError::DnsChallenge(format!("failed to build ns1 HTTPS client: {e}"))
        })?;

        Ok(Self {
            http,
            base_url,
            pen_apex: config.pen_apex,
            group_id: config.group_id,
            signer_pubkey: config.signer_pubkey,
            grant_id: config.grant_id,
            scope_salt: config.scope_salt,
            pen_slug_binding: config.pen_slug_binding,
            admission_voucher: config.admission_voucher,
            host_signer: config.host_signer,
            clock: config.clock.unwrap_or_else(|| Arc::new(system_unix_secs)),
        })
    }

    fn endpoint(&self, path: &str) -> Result<Url> {
        let mut base = self.base_url.clone();
        let trimmed = base.path().trim_end_matches('/');
        let joined = format!("{trimmed}{path}");
        base.set_path(&joined);
        Ok(base)
    }

    fn scope_salt_for_share(&self, parsed: &ShareFqdn) -> Result<Option<&str>> {
        if parsed.subpen().is_some() {
            let salt = self.scope_salt.as_deref().ok_or_else(|| {
                AcmeError::DnsChallenge(
                    "subpen challenge FQDN requires 64-hex scope_salt on Ns1HttpClient".into(),
                )
            })?;
            Ok(Some(salt))
        } else {
            // Go `challenge-dns` rejects non-empty scope_salt on Root-Pen scope.
            Ok(None)
        }
    }

    async fn send_txt_op(
        &self,
        method: reqwest::Method,
        action: Ns1Action,
        challenge_fqdn: &str,
        txt_value: &str,
    ) -> Result<()> {
        let parsed = ShareFqdn::parse_challenge_fqdn(challenge_fqdn, &self.pen_apex)
            .map_err(|e| AcmeError::InvalidFqdn(e.to_string()))?;
        let canonical_challenge = parsed.challenge_fqdn();
        validate_txt_value(txt_value)?;
        let scope_salt = self.scope_salt_for_share(&parsed)?;
        if matches!(action, Ns1Action::PutTxt)
            && let Some(ref binding) = self.pen_slug_binding
            && parsed.pen() != binding.pen_slug
        {
            return Err(AcmeError::DnsChallenge(format!(
                "challenge FQDN pen {:?} does not match pen_slug_binding.pen_slug {:?}",
                parsed.pen(),
                binding.pen_slug
            )));
        }
        if matches!(action, Ns1Action::PutTxt)
            && let Some(ref voucher) = self.admission_voucher
            && parsed.pen() != voucher.pen_slug
        {
            return Err(AcmeError::DnsChallenge(format!(
                "challenge FQDN pen {:?} does not match admission_voucher.pen_slug {:?}",
                parsed.pen(),
                voucher.pen_slug
            )));
        }

        let ts = (self.clock)();
        let auth = sign_host_pop(
            self.host_signer.as_ref(),
            action,
            &canonical_challenge,
            txt_value,
            &self.group_id,
            &self.signer_pubkey,
            &self.grant_id,
            scope_salt,
            ts,
        )?;

        let url = self.endpoint("/v1/txt")?;
        let req_body = TxtRecordRequest {
            fqdn: canonical_challenge,
            value: txt_value.to_owned(),
            auth,
            admission_voucher: if matches!(action, Ns1Action::PutTxt) {
                self.admission_voucher.clone()
            } else {
                None
            },
            pen_slug_binding: if matches!(action, Ns1Action::PutTxt) {
                self.pen_slug_binding.clone()
            } else {
                None
            },
        };

        let resp = self
            .http
            .request(method, url)
            .json(&req_body)
            .send()
            .await
            .map_err(|e| AcmeError::DnsChallenge(format!("ns1 {} failed: {e}", action.as_str())))?;

        let status = resp.status();
        if !status.is_success() {
            return Err(classify_ns1_error_response(action.as_str(), resp, (self.clock)()).await);
        }
        Ok(())
    }

    /// Preflights DNS-01 grant, pen binding, and budget eligibility (`POST /v1/check`).
    pub async fn check_txt(&self, challenge_fqdn: &str) -> Result<()> {
        let parsed = ShareFqdn::parse_challenge_fqdn(challenge_fqdn, &self.pen_apex)
            .map_err(|e| AcmeError::InvalidFqdn(e.to_string()))?;
        let canonical_challenge = parsed.challenge_fqdn();
        let scope_salt = self.scope_salt_for_share(&parsed)?;
        if let Some(ref binding) = self.pen_slug_binding
            && parsed.pen() != binding.pen_slug
        {
            return Err(AcmeError::DnsChallenge(format!(
                "challenge FQDN pen {:?} does not match pen_slug_binding.pen_slug {:?}",
                parsed.pen(),
                binding.pen_slug
            )));
        }
        if let Some(ref voucher) = self.admission_voucher
            && parsed.pen() != voucher.pen_slug
        {
            return Err(AcmeError::DnsChallenge(format!(
                "challenge FQDN pen {:?} does not match admission_voucher.pen_slug {:?}",
                parsed.pen(),
                voucher.pen_slug
            )));
        }

        let ts = (self.clock)();
        let auth = sign_host_pop(
            self.host_signer.as_ref(),
            Ns1Action::CheckTxt,
            &canonical_challenge,
            "",
            &self.group_id,
            &self.signer_pubkey,
            &self.grant_id,
            scope_salt,
            ts,
        )?;

        let url = self.endpoint("/v1/check")?;
        let req_body = CheckTxtRequest {
            fqdn: canonical_challenge,
            auth,
            admission_voucher: self.admission_voucher.clone(),
            pen_slug_binding: self.pen_slug_binding.clone(),
        };

        let resp = self
            .http
            .post(url)
            .json(&req_body)
            .send()
            .await
            .map_err(|e| AcmeError::DnsChallenge(format!("ns1 POST /v1/check failed: {e}")))?;

        let status = resp.status();
        if !status.is_success() {
            return Err(classify_ns1_error_response("POST /v1/check", resp, (self.clock)()).await);
        }
        Ok(())
    }

    /// Submits cryptographic proof of a newly issued single-SAN certificate chain to `ns1`
    /// (`POST /v1/issued`) for 100-day renewal exemption accounting.
    ///
    /// Accepts either `<share-fqdn>` or `_acme-challenge.<share-fqdn>`.
    pub async fn record_issued(&self, fqdn_or_challenge: &str, chain_pem: &str) -> Result<()> {
        if chain_pem.len() > MAX_CERT_CHAIN_BYTES {
            return Err(AcmeError::DnsChallenge(format!(
                "certificate chain PEM size ({} bytes) exceeds maximum allowed {MAX_CERT_CHAIN_BYTES} bytes",
                chain_pem.len()
            )));
        }
        let norm = normalize_fqdn(fqdn_or_challenge);
        let parsed = if norm.starts_with("_acme-challenge.") {
            ShareFqdn::parse_challenge_fqdn(&norm, &self.pen_apex)
        } else {
            ShareFqdn::parse(&norm, &self.pen_apex)
        }
        .map_err(|e| AcmeError::InvalidFqdn(e.to_string()))?;

        let canonical_challenge = parsed.challenge_fqdn();
        let scope_salt = self.scope_salt_for_share(&parsed)?;
        let chain_digest = compute_chain_pem_digest(chain_pem.as_bytes());

        let ts = (self.clock)();
        let auth = sign_host_pop(
            self.host_signer.as_ref(),
            Ns1Action::RecordIssued,
            &canonical_challenge,
            &chain_digest,
            &self.group_id,
            &self.signer_pubkey,
            &self.grant_id,
            scope_salt,
            ts,
        )?;

        let url = self.endpoint("/v1/issued")?;
        let req_body = IssuedCertRequest {
            fqdn: parsed.as_str().to_owned(),
            chain_pem: chain_pem.to_owned(),
            auth,
        };

        let resp = self
            .http
            .post(url)
            .json(&req_body)
            .send()
            .await
            .map_err(|e| AcmeError::DnsChallenge(format!("ns1 POST /v1/issued failed: {e}")))?;

        let status = resp.status();
        if !status.is_success() {
            return Err(classify_ns1_error_response("POST /v1/issued", resp, (self.clock)()).await);
        }
        Ok(())
    }

    /// Requests one Google Trust Services EAB credential from `ns1` (`POST /v1/eab`).
    pub async fn request_gts_eab_for(
        &self,
        challenge_fqdn: Option<&str>,
    ) -> Result<GtsEabCredentials> {
        let (canonical_fqdn, scope_salt) = match challenge_fqdn {
            Some(raw) if !raw.trim().is_empty() => {
                let parsed = ShareFqdn::parse_challenge_fqdn(raw, &self.pen_apex)
                    .map_err(|e| AcmeError::InvalidFqdn(e.to_string()))?;
                if let Some(ref binding) = self.pen_slug_binding
                    && parsed.pen() != binding.pen_slug
                {
                    return Err(AcmeError::DnsChallenge(format!(
                        "challenge FQDN pen {:?} does not match pen_slug_binding.pen_slug {:?}",
                        parsed.pen(),
                        binding.pen_slug
                    )));
                }
                if let Some(ref voucher) = self.admission_voucher
                    && parsed.pen() != voucher.pen_slug
                {
                    return Err(AcmeError::DnsChallenge(format!(
                        "challenge FQDN pen {:?} does not match admission_voucher.pen_slug {:?}",
                        parsed.pen(),
                        voucher.pen_slug
                    )));
                }
                let salt = self.scope_salt_for_share(&parsed)?;
                (Some(parsed.challenge_fqdn()), salt)
            }
            _ => (None, None),
        };

        let ts = (self.clock)();
        let auth = sign_host_pop(
            self.host_signer.as_ref(),
            Ns1Action::MintEab,
            canonical_fqdn.as_deref().unwrap_or(""),
            "",
            &self.group_id,
            &self.signer_pubkey,
            &self.grant_id,
            scope_salt,
            ts,
        )?;

        let (admission_voucher, pen_slug_binding) = if canonical_fqdn.is_some() {
            (
                self.admission_voucher.clone(),
                self.pen_slug_binding.clone(),
            )
        } else {
            (None, None)
        };
        let url = self.endpoint("/v1/eab")?;
        let resp = self
            .http
            .post(url)
            .json(&EabRequest {
                fqdn: canonical_fqdn,
                auth,
                admission_voucher,
                pen_slug_binding,
            })
            .send()
            .await
            .map_err(|e| AcmeError::DnsChallenge(format!("ns1 POST /v1/eab failed: {e}")))?;

        let status = resp.status();
        if !status.is_success() {
            return Err(classify_ns1_error_response("POST /v1/eab", resp, (self.clock)()).await);
        }

        let body = read_bounded_body(resp, MAX_JSON_RESPONSE_BYTES)
            .await
            .map_err(|e| {
                AcmeError::DnsChallenge(format!("ns1 POST /v1/eab response body rejected: {e}"))
            })?;
        let parsed: EabResponse = serde_json::from_slice(&body).map_err(|e| {
            AcmeError::DnsChallenge(format!("invalid JSON from ns1 POST /v1/eab: {e}"))
        })?;

        if parsed.kid.trim().is_empty() {
            return Err(AcmeError::DnsChallenge(
                "ns1 POST /v1/eab returned empty kid".into(),
            ));
        }
        let hmac_key = BASE64URL_NOPAD
            .decode(parsed.hmac_b64url.trim().as_bytes())
            .map_err(|_| {
                AcmeError::DnsChallenge(
                    "ns1 POST /v1/eab returned invalid base64url hmac_b64url".into(),
                )
            })?;
        if hmac_key.is_empty() {
            return Err(AcmeError::DnsChallenge(
                "ns1 POST /v1/eab returned empty hmac_b64url".into(),
            ));
        }
        let contact_mailto = validate_contact_mailto(&parsed.contact)?;

        Ok(GtsEabCredentials {
            key_id: parsed.kid,
            hmac_key,
            contact_mailto,
        })
    }
}

impl Dns01Client for Ns1HttpClient {
    fn present_txt<'a>(
        &'a self,
        challenge_fqdn: &'a str,
        txt_value: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<()>> + Send + 'a>> {
        Box::pin(async move {
            self.send_txt_op(
                reqwest::Method::POST,
                Ns1Action::PutTxt,
                challenge_fqdn,
                txt_value,
            )
            .await
        })
    }

    fn delete_txt<'a>(
        &'a self,
        challenge_fqdn: &'a str,
        txt_value: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<()>> + Send + 'a>> {
        Box::pin(async move {
            self.send_txt_op(
                reqwest::Method::DELETE,
                Ns1Action::DeleteTxt,
                challenge_fqdn,
                txt_value,
            )
            .await
        })
    }

    fn request_gts_eab<'a>(
        &'a self,
        challenge_fqdn: Option<&'a str>,
    ) -> Pin<Box<dyn Future<Output = Result<GtsEabCredentials>> + Send + 'a>> {
        Box::pin(async move { self.request_gts_eab_for(challenge_fqdn).await })
    }
}

/// Drop-safe cleanup guard ensuring immediate `DELETE` of `_acme-challenge.<fqdn>`
/// after ACME validation finishes (on success, failure, or future cancellation).
pub struct TxtRecordGuard {
    client: Arc<dyn Dns01Client>,
    challenge_fqdn: String,
    txt_value: String,
    cleaned: bool,
}

impl fmt::Debug for TxtRecordGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TxtRecordGuard")
            .field("challenge_fqdn", &self.challenge_fqdn)
            .field("cleaned", &self.cleaned)
            .finish()
    }
}

impl TxtRecordGuard {
    /// Presents `_acme-challenge.<fqdn>` via `client` and returns a guard that
    /// guarantees immediate `DELETE` via [`Self::cleanup`] or on [`Drop`].
    pub async fn present(
        client: Arc<dyn Dns01Client>,
        challenge_fqdn: String,
        txt_value: String,
    ) -> Result<Self> {
        client.present_txt(&challenge_fqdn, &txt_value).await?;
        Ok(Self {
            client,
            challenge_fqdn,
            txt_value,
            cleaned: false,
        })
    }

    /// Deterministically awaits immediate `DELETE` of the TXT record.
    pub async fn cleanup(mut self) -> Result<()> {
        if self.cleaned {
            return Ok(());
        }
        self.cleaned = true;
        self.client
            .delete_txt(&self.challenge_fqdn, &self.txt_value)
            .await
    }
}

impl Drop for TxtRecordGuard {
    fn drop(&mut self) {
        if self.cleaned {
            return;
        }
        self.cleaned = true;
        let client = Arc::clone(&self.client);
        let fqdn = self.challenge_fqdn.clone();
        let value = self.txt_value.clone();
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                if let Err(err) = client.delete_txt(&fqdn, &value).await {
                    warn!(
                        challenge_fqdn = %fqdn,
                        error = %err,
                        "drop-safe DNS-01 TXT cleanup failed"
                    );
                }
            });
        }
    }
}

async fn classify_ns1_error_response(
    action_label: &str,
    resp: reqwest::Response,
    now_unix: i64,
) -> AcmeError {
    let status = resp.status().as_u16();
    let header_retry_after = if status == 429 {
        resp.headers()
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| crate::ari::parse_http_retry_after_unix(v, now_unix))
    } else {
        None
    };
    let body = read_bounded_error_text(resp, MAX_JSON_RESPONSE_BYTES).await;
    if status == 429 {
        let parsed_json = serde_json::from_str::<serde_json::Value>(&body).ok();
        let scope = parsed_json
            .as_ref()
            .and_then(|v| {
                v.get("scope")
                    .or_else(|| v.get("limit_scope"))
                    .and_then(|s| s.as_str())
            })
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("ns1")
            .to_owned();
        let retry_after_unix = header_retry_after.or_else(|| {
            let v = parsed_json.as_ref()?;
            if let Some(ts) = v.get("retry_after_unix").and_then(|n| n.as_i64())
                && ts >= now_unix
            {
                return Some(
                    ts.min(now_unix.saturating_add(crate::ari::MAX_HTTP_RETRY_AFTER_SECS)),
                );
            }
            if let Some(secs) = v
                .get("retry_after_secs")
                .or_else(|| v.get("retry_after"))
                .and_then(|n| n.as_u64())
            {
                return crate::ari::parse_http_retry_after_unix(&secs.to_string(), now_unix);
            }
            None
        });
        return AcmeError::RateLimited {
            retry_after_unix,
            scope,
            message: format!("ns1 {action_label} returned HTTP 429: {body}"),
        };
    }
    AcmeError::DnsChallenge(format!("ns1 {action_label} returned HTTP {status}: {body}"))
}
