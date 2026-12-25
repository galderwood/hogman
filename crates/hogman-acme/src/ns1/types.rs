use std::fmt;
use std::future::Future;
use std::pin::Pin;

use instant_acme::ExternalAccountKey;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use super::pop::HostPoP;
use crate::{AcmeError, Result};

/// Validates a DNS-01 TXT value (RFC 8555 base64url digest token, 16..=128 URL-safe chars).
pub fn validate_txt_value(value: &str) -> Result<()> {
    if !(16..=128).contains(&value.len())
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(AcmeError::DnsChallenge(format!(
            "invalid DNS-01 TXT value {value:?}"
        )));
    }
    Ok(())
}

/// Validates a `mailto:` contact URI returned by `POST /v1/eab`.
pub fn validate_contact_mailto(contact: &str) -> Result<String> {
    let trimmed = contact.trim();
    let addr = trimmed.strip_prefix("mailto:").ok_or_else(|| {
        AcmeError::DnsChallenge(format!("EAB contact must start with mailto:: {contact:?}"))
    })?;
    let (local, domain) = addr.split_once('@').ok_or_else(|| {
        AcmeError::DnsChallenge(format!("invalid EAB contact email: {contact:?}"))
    })?;
    if local.is_empty()
        || domain.is_empty()
        || !domain.contains('.')
        || addr
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control() || b == b'<' || b == b'>')
    {
        return Err(AcmeError::DnsChallenge(format!(
            "invalid EAB contact email: {contact:?}"
        )));
    }
    Ok(trimmed.to_owned())
}

/// Single-use Google Trust Services External Account Binding credentials returned by `POST /v1/eab`.
#[derive(Clone, PartialEq, Eq)]
pub struct GtsEabCredentials {
    /// External Account Binding key identifier (`kid`).
    pub key_id: String,
    /// Raw HMAC key bytes (zeroized on drop).
    pub hmac_key: Vec<u8>,
    /// Operator `mailto:` contact URI required by Google Trust Services.
    pub contact_mailto: String,
}

impl GtsEabCredentials {
    /// Converts these credentials into an `instant_acme::ExternalAccountKey`.
    pub fn to_external_account_key(&self) -> ExternalAccountKey {
        ExternalAccountKey::new(self.key_id.clone(), &self.hmac_key)
    }
}

impl Drop for GtsEabCredentials {
    fn drop(&mut self) {
        self.hmac_key.zeroize();
    }
}

impl ZeroizeOnDrop for GtsEabCredentials {}

impl fmt::Debug for GtsEabCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GtsEabCredentials")
            .field("key_id", &self.key_id)
            .field("hmac_key", &"[REDACTED]")
            .field("contact_mailto", &self.contact_mailto)
            .finish()
    }
}

/// Wire request body for `POST /v1/txt` and `DELETE /v1/txt`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TxtRecordRequest {
    pub fqdn: String,
    pub value: String,
    pub auth: HostPoP,
    /// Optional Ed25519-signed V2 signup admission voucher (wire JSON key `"voucher"`,
    /// matching Go `challenge-dns/api.go` `txtReq`).
    #[serde(rename = "voucher", default, skip_serializing_if = "Option::is_none")]
    pub admission_voucher: Option<hogman_dag::SignupAdmissionVoucher>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pen_slug_binding: Option<hogman_dag::PenSlugBinding>,
}

/// Wire request body for `POST /v1/check`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckTxtRequest {
    pub fqdn: String,
    pub auth: HostPoP,
    /// Optional Ed25519-signed V2 signup admission voucher (wire JSON key `"voucher"`,
    /// matching Go `challenge-dns/api.go` `checkReq`).
    #[serde(rename = "voucher", default, skip_serializing_if = "Option::is_none")]
    pub admission_voucher: Option<hogman_dag::SignupAdmissionVoucher>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pen_slug_binding: Option<hogman_dag::PenSlugBinding>,
}

/// Wire request body for `POST /v1/issued`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssuedCertRequest {
    pub fqdn: String,
    pub chain_pem: String,
    pub auth: HostPoP,
}

/// Wire request body for `POST /v1/eab`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EabRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fqdn: Option<String>,
    pub auth: HostPoP,
    /// Optional Ed25519-signed V2 signup admission voucher (wire JSON key `"voucher"`,
    /// matching Go `challenge-dns/api.go` `eabReq`).
    #[serde(rename = "voucher", default, skip_serializing_if = "Option::is_none")]
    pub admission_voucher: Option<hogman_dag::SignupAdmissionVoucher>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pen_slug_binding: Option<hogman_dag::PenSlugBinding>,
}

/// Wire response body from `POST /v1/eab` (exact field parity with Go `challenge-dns`).
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EabResponse {
    pub kid: String,
    pub hmac_b64url: String,
    pub contact: String,
}

impl Drop for EabResponse {
    fn drop(&mut self) {
        self.hmac_b64url.zeroize();
    }
}

impl ZeroizeOnDrop for EabResponse {}

impl fmt::Debug for EabResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EabResponse")
            .field("kid", &self.kid)
            .field("hmac_b64url", &"[REDACTED]")
            .field("contact", &self.contact)
            .finish()
    }
}

/// Object-safe async trait for DNS-01 challenge TXT management and lazy GTS EAB minting.
pub trait Dns01Client: Send + Sync {
    /// Publishes `_acme-challenge.<fqdn>` with `txt_value` on `ns1` (`POST /v1/txt`).
    fn present_txt<'a>(
        &'a self,
        challenge_fqdn: &'a str,
        txt_value: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<()>> + Send + 'a>>;

    /// Immediately deletes `_acme-challenge.<fqdn>` with `txt_value` from `ns1` (`DELETE /v1/txt`).
    fn delete_txt<'a>(
        &'a self,
        challenge_fqdn: &'a str,
        txt_value: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<()>> + Send + 'a>>;

    /// Requests one Google Trust Services EAB credential from `ns1` (`POST /v1/eab`).
    /// Passing `Some("_acme-challenge.<fqdn>")` scopes the request to that share's pen grant.
    fn request_gts_eab<'a>(
        &'a self,
        challenge_fqdn: Option<&'a str>,
    ) -> Pin<Box<dyn Future<Output = Result<GtsEabCredentials>> + Send + 'a>>;
}
