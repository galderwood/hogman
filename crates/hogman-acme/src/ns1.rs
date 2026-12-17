//! `ns1` DNS-01 challenge & Google Trust Services EAB client with strict
//! action/value/nonce-bound Ed25519 `host_pubkey` proof-of-possession (PoP).
//!
//! Wire parity with Go `challenge-dns` (`v2_pop.go`, `api.go`, `v2_grammar.go`):
//! - Routes: `POST /v1/txt`, `DELETE /v1/txt`, `POST /v1/check`,
//!   `POST /v1/issued`, `POST /v1/eab`.
//! - Request JSON: `{"fqdn","value","auth":{group_id,host_pubkey,signer_pubkey,grant_id,scope_salt,ts,nonce,signature}}`
//!   (strict lowercase hex encodings for all cryptographic fields).
//! - Exact 11-line `\n`-terminated `hogman-v2-ns1-pop` Ed25519 signing payload.
//! - `TxtRecordGuard`: deterministic awaited + drop-safe immediate `DELETE` of
//!   `_acme-challenge.<fqdn>` after ACME validation (success or failure).
//! - `POST /v1/eab` client returning `(kid, hmac_b64url, contact)` for lazy
//!   Google Trust Services account registration.

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use data_encoding::BASE64URL_NOPAD;
use instant_acme::ExternalAccountKey;
use reqwest::Certificate;
use rustls::SignatureScheme;
use rustls::sign::SigningKey;
use rustls_pki_types::PrivatePkcs8KeyDer;
use serde::{Deserialize, Serialize};
use tracing::warn;
use url::Url;
use zeroize::{Zeroize, Zeroizing};

use crate::fqdn::{ShareFqdn, validate_pen_apex};
use crate::{
    AcmeError, MAX_CERT_CHAIN_BYTES, MAX_JSON_RESPONSE_BYTES, Result, read_bounded_body,
    read_bounded_error_text,
};

/// Exact line-0 domain separator for V2 `ns1` `host_pubkey` proof-of-possession signatures.
pub const NS1_POP_DOMAIN: &str = "hogman-v2-ns1-pop";

/// Maximum allowed clock skew between client and `ns1` (seconds).
pub const NS1_POP_MAX_SKEW_SECS: i64 = 60;

/// RFC 8410 Ed25519 PKCS#8 v1 DER prefix (16 bytes) preceding a 32-byte raw seed.
const ED25519_PKCS8_V1_PREFIX: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];

/// RFC 8410 Ed25519 SubjectPublicKeyInfo DER prefix (12 bytes) preceding a 32-byte public key.
const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/// Clock abstraction for deterministic timestamp testing.
pub type ClockFn = Arc<dyn Fn() -> i64 + Send + Sync>;

/// Returns current Unix epoch seconds.
pub fn system_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

/// Generates `len` cryptographically secure random bytes using `aws-lc-rs`.
pub(crate) fn random_bytes(len: usize) -> Result<Vec<u8>> {
    let mut buf = vec![0u8; len];
    rustls::crypto::aws_lc_rs::default_provider()
        .secure_random
        .fill(&mut buf)
        .map_err(|_| AcmeError::Protocol("CSPRNG failure".into()))?;
    Ok(buf)
}

fn is_lower_hex(s: &str) -> bool {
    s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn decode_lower_hex_fixed<const N: usize>(raw: &str, field: &str) -> Result<[u8; N]> {
    if raw.len() != N * 2 || !is_lower_hex(raw) {
        return Err(AcmeError::DnsChallenge(format!(
            "{field} must be exactly {} lowercase hex characters ({N} bytes)",
            N * 2
        )));
    }
    let bytes = hex::decode(raw)
        .map_err(|e| AcmeError::DnsChallenge(format!("invalid hex in {field}: {e}")))?;
    bytes
        .try_into()
        .map_err(|_| AcmeError::DnsChallenge(format!("{field} must decode to {N} bytes")))
}

fn is_all_zero(bytes: &[u8]) -> bool {
    bytes.iter().all(|&b| b == 0)
}

fn normalize_fqdn(raw: &str) -> String {
    raw.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// Computes the lowercase 64-hex BLAKE3 digest of a PEM certificate chain payload
/// for PoP value binding on `POST /v1/issued` (matches Go `ComputeChainPEMDigest`).
pub fn compute_chain_pem_digest(chain_pem: &[u8]) -> String {
    hex::encode(blake3::hash(chain_pem).as_bytes())
}

/// Abstract Ed25519 host identity signer (`host_pubkey`) for `ns1` PoP authentication.
pub trait HostKeySigner: Send + Sync {
    /// Returns the 32-byte raw Ed25519 public key.
    fn public_key_bytes(&self) -> [u8; 32];

    /// Signs `message` with Ed25519 and returns the 64-byte signature.
    fn sign(&self, message: &[u8]) -> Result<[u8; 64]>;
}

/// Pure-Rust (`aws-lc-rs`) Ed25519 signer implementing [`HostKeySigner`].
pub struct Ed25519HostSigner {
    signing_key: Arc<dyn SigningKey>,
    public_key: [u8; 32],
}

impl fmt::Debug for Ed25519HostSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ed25519HostSigner")
            .field("public_key", &hex::encode(self.public_key))
            .finish()
    }
}

impl Ed25519HostSigner {
    /// Constructs a signer from a PKCS#8 DER-encoded Ed25519 private key.
    pub fn from_pkcs8_der(pkcs8_der: &[u8]) -> Result<Self> {
        let der = PrivatePkcs8KeyDer::from(pkcs8_der.to_vec());
        let signing_key = rustls::crypto::aws_lc_rs::sign::any_eddsa_type(&der)
            .map_err(|e| AcmeError::Protocol(format!("invalid Ed25519 PKCS#8 key: {e}")))?;
        let spki = signing_key
            .public_key()
            .ok_or_else(|| AcmeError::Protocol("Ed25519 signing key missing public key".into()))?;
        let spki_bytes = spki.as_ref();
        if spki_bytes.len() != ED25519_SPKI_PREFIX.len() + 32
            || spki_bytes[..ED25519_SPKI_PREFIX.len()] != ED25519_SPKI_PREFIX
        {
            return Err(AcmeError::Protocol(
                "unexpected Ed25519 SPKI encoding from crypto provider".into(),
            ));
        }
        let mut public_key = [0u8; 32];
        public_key.copy_from_slice(&spki_bytes[ED25519_SPKI_PREFIX.len()..]);
        Ok(Self {
            signing_key,
            public_key,
        })
    }

    /// Constructs a signer from a raw 32-byte Ed25519 private seed.
    pub fn from_seed(seed: &[u8; 32]) -> Result<Self> {
        let mut pkcs8 = Zeroizing::new(Vec::with_capacity(ED25519_PKCS8_V1_PREFIX.len() + 32));
        pkcs8.extend_from_slice(&ED25519_PKCS8_V1_PREFIX);
        pkcs8.extend_from_slice(seed);
        Self::from_pkcs8_der(&pkcs8)
    }

    /// Generates a fresh random Ed25519 host keypair.
    pub fn generate() -> Result<Self> {
        let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519)
            .map_err(|e| AcmeError::Protocol(format!("Ed25519 keygen failed: {e}")))?;
        let pkcs8 = Zeroizing::new(kp.serialize_der());
        Self::from_pkcs8_der(&pkcs8)
    }
}

impl HostKeySigner for Ed25519HostSigner {
    fn public_key_bytes(&self) -> [u8; 32] {
        self.public_key
    }

    fn sign(&self, message: &[u8]) -> Result<[u8; 64]> {
        let signer = self
            .signing_key
            .choose_scheme(&[SignatureScheme::ED25519])
            .ok_or_else(|| AcmeError::Protocol("Ed25519 signing scheme unavailable".into()))?;
        let sig = signer
            .sign(message)
            .map_err(|e| AcmeError::Protocol(format!("Ed25519 sign failed: {e}")))?;
        let sig_arr: [u8; 64] = sig
            .try_into()
            .map_err(|_| AcmeError::Protocol("Ed25519 signature was not 64 bytes".into()))?;
        Ok(sig_arr)
    }
}

/// Verifies a raw 64-byte Ed25519 signature over `message` against a 32-byte raw public key.
pub fn verify_ed25519_signature(
    public_key: &[u8; 32],
    message: &[u8],
    signature: &[u8; 64],
) -> Result<()> {
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let verifier = provider
        .signature_verification_algorithms
        .mapping
        .iter()
        .find(|(scheme, _)| *scheme == SignatureScheme::ED25519)
        .and_then(|(_, algs)| algs.first().copied())
        .ok_or_else(|| AcmeError::Protocol("Ed25519 verifier unavailable".into()))?;

    verifier
        .verify_signature(public_key, message, signature)
        .map_err(|_| AcmeError::DnsChallenge("invalid Ed25519 PoP signature".into()))
}

/// Allowed `ns1` V2 proof-of-possession actions (exact wire strings matching Go `challenge-dns`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ns1Action {
    PutTxt,
    DeleteTxt,
    CheckTxt,
    RecordIssued,
    MintEab,
}

impl Ns1Action {
    /// Canonical wire string bound into line 1 of the PoP signing payload.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PutTxt => "put_txt",
            Self::DeleteTxt => "delete_txt",
            Self::CheckTxt => "check_txt",
            Self::RecordIssued => "record_issued",
            Self::MintEab => "mint_eab",
        }
    }
}

/// Signed Ed25519 `host_pubkey` Proof-of-Possession sent in the `"auth"` JSON object
/// to Go `challenge-dns` (`ns1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostPoP {
    /// 64 lowercase hex characters (32-byte `GroupID`).
    pub group_id: String,
    /// 64 lowercase hex characters (32-byte Ed25519 `host_pubkey`).
    pub host_pubkey: String,
    /// 64 lowercase hex characters (32-byte Ed25519 `CertGrant` `signer_pubkey`).
    pub signer_pubkey: String,
    /// 32 lowercase hex characters (16-byte Layer-0 `CertGrant` ID).
    pub grant_id: String,
    /// Optional 64 lowercase hex characters (32-byte Sub-Pen `scope_salt`); omitted for Root scope.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope_salt: Option<String>,
    /// Positive Unix epoch seconds timestamp (enforced within `±60s` by `ns1`).
    pub ts: i64,
    /// 32..=64 lowercase hex single-use nonce.
    pub nonce: String,
    /// 128 lowercase hex characters (64-byte Ed25519 signature over [`canonical_host_pop_message`]).
    pub signature: String,
}

#[allow(clippy::too_many_arguments)]
fn validate_pop_fields(
    fqdn: &str,
    value: &str,
    group_id: &str,
    host_pubkey: &str,
    signer_pubkey: &str,
    grant_id: &str,
    scope_salt: Option<&str>,
    ts: i64,
    nonce: &str,
) -> Result<[u8; 32]> {
    if fqdn.contains(['\r', '\n', ' ', '\t']) || value.contains(['\r', '\n']) {
        return Err(AcmeError::DnsChallenge(
            "PoP fqdn/value must not contain control characters".into(),
        ));
    }
    let _ = decode_lower_hex_fixed::<32>(group_id, "group_id")?;
    let host_pub = decode_lower_hex_fixed::<32>(host_pubkey, "host_pubkey")?;
    if is_all_zero(&host_pub) {
        return Err(AcmeError::DnsChallenge(
            "host_pubkey must not be all-zero".into(),
        ));
    }
    let signer_pub = decode_lower_hex_fixed::<32>(signer_pubkey, "signer_pubkey")?;
    if is_all_zero(&signer_pub) {
        return Err(AcmeError::DnsChallenge(
            "signer_pubkey must not be all-zero".into(),
        ));
    }
    let _ = decode_lower_hex_fixed::<16>(grant_id, "grant_id")?;
    if let Some(salt) = scope_salt {
        let _ = decode_lower_hex_fixed::<32>(salt, "scope_salt")?;
    }
    if !(32..=64).contains(&nonce.len()) || !is_lower_hex(nonce) {
        return Err(AcmeError::DnsChallenge(
            "nonce must be 32..=64 lowercase hex characters".into(),
        ));
    }
    if ts <= 0 {
        return Err(AcmeError::DnsChallenge("ts must be positive".into()));
    }
    Ok(host_pub)
}

/// Computes the exact 11-line `\n`-terminated UTF-8 payload signed by `host_pubkey`
/// for V2 `ns1` API requests (byte-for-byte identical to Go `CanonicalHostPoPMessage`):
///
/// ```text
/// hogman-v2-ns1-pop\n
/// <action>\n
/// <group_id>\n
/// <host_pubkey>\n
/// <signer_pubkey>\n
/// <grant_id>\n
/// <scope_salt>\n
/// <fqdn>\n
/// <value>\n
/// <ts>\n
/// <nonce>\n
/// ```
#[allow(clippy::too_many_arguments)]
pub fn canonical_host_pop_message(
    action: Ns1Action,
    fqdn: &str,
    value: &str,
    group_id: &str,
    host_pubkey: &str,
    signer_pubkey: &str,
    grant_id: &str,
    scope_salt: Option<&str>,
    ts: i64,
    nonce: &str,
) -> Result<Vec<u8>> {
    let norm_fqdn = normalize_fqdn(fqdn);
    let _ = validate_pop_fields(
        &norm_fqdn,
        value,
        group_id,
        host_pubkey,
        signer_pubkey,
        grant_id,
        scope_salt,
        ts,
        nonce,
    )?;
    let salt = scope_salt.unwrap_or("");
    let payload = format!(
        "{NS1_POP_DOMAIN}\n{}\n{group_id}\n{host_pubkey}\n{signer_pubkey}\n{grant_id}\n{salt}\n{norm_fqdn}\n{value}\n{ts}\n{nonce}\n",
        action.as_str()
    );
    Ok(payload.into_bytes())
}

/// Builds and signs a fresh [`HostPoP`] with a random 128-bit lowercase hex nonce.
#[allow(clippy::too_many_arguments)]
pub fn sign_host_pop(
    signer: &dyn HostKeySigner,
    action: Ns1Action,
    fqdn: &str,
    value: &str,
    group_id: &str,
    signer_pubkey: &str,
    grant_id: &str,
    scope_salt: Option<&str>,
    ts: i64,
) -> Result<HostPoP> {
    let nonce = hex::encode(random_bytes(16)?);
    sign_host_pop_with_nonce(
        signer,
        action,
        fqdn,
        value,
        group_id,
        signer_pubkey,
        grant_id,
        scope_salt,
        ts,
        &nonce,
    )
}

/// Builds and signs a [`HostPoP`] using a caller-provided single-use lowercase hex nonce.
#[allow(clippy::too_many_arguments)]
pub fn sign_host_pop_with_nonce(
    signer: &dyn HostKeySigner,
    action: Ns1Action,
    fqdn: &str,
    value: &str,
    group_id: &str,
    signer_pubkey: &str,
    grant_id: &str,
    scope_salt: Option<&str>,
    ts: i64,
    nonce: &str,
) -> Result<HostPoP> {
    let host_pubkey = hex::encode(signer.public_key_bytes());
    let msg = canonical_host_pop_message(
        action,
        fqdn,
        value,
        group_id,
        &host_pubkey,
        signer_pubkey,
        grant_id,
        scope_salt,
        ts,
        nonce,
    )?;
    let sig = signer.sign(&msg)?;

    Ok(HostPoP {
        group_id: group_id.to_owned(),
        host_pubkey,
        signer_pubkey: signer_pubkey.to_owned(),
        grant_id: grant_id.to_owned(),
        scope_salt: scope_salt.map(str::to_owned),
        ts,
        nonce: nonce.to_owned(),
        signature: hex::encode(sig),
    })
}

/// Strictly verifies a [`HostPoP`] against expected action, FQDN, value, and current time (`±60s`).
/// Returns the verified 32-byte Ed25519 `host_pubkey`.
pub fn verify_host_pop(
    pop: &HostPoP,
    expected_action: Ns1Action,
    expected_fqdn: &str,
    expected_value: &str,
    now_unix: i64,
) -> Result<[u8; 32]> {
    let norm_fqdn = normalize_fqdn(expected_fqdn);
    let host_pub = validate_pop_fields(
        &norm_fqdn,
        expected_value,
        &pop.group_id,
        &pop.host_pubkey,
        &pop.signer_pubkey,
        &pop.grant_id,
        pop.scope_salt.as_deref(),
        pop.ts,
        &pop.nonce,
    )?;
    let sig = decode_lower_hex_fixed::<64>(&pop.signature, "signature")?;

    let skew = now_unix.saturating_sub(pop.ts).abs();
    if skew > NS1_POP_MAX_SKEW_SECS {
        return Err(AcmeError::DnsChallenge(format!(
            "PoP timestamp skew {skew}s exceeds max ±{NS1_POP_MAX_SKEW_SECS}s"
        )));
    }

    let msg = canonical_host_pop_message(
        expected_action,
        &norm_fqdn,
        expected_value,
        &pop.group_id,
        &pop.host_pubkey,
        &pop.signer_pubkey,
        &pop.grant_id,
        pop.scope_salt.as_deref(),
        pop.ts,
        &pop.nonce,
    )?;
    verify_ed25519_signature(&host_pub, &msg, &sig)?;
    Ok(host_pub)
}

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
    let (local, domain) = addr
        .split_once('@')
        .ok_or_else(|| AcmeError::DnsChallenge(format!("invalid EAB contact email: {contact:?}")))?;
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
}

/// Wire request body for `POST /v1/check`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckTxtRequest {
    pub fqdn: String,
    pub auth: HostPoP,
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
}

/// Wire response body from `POST /v1/eab` (exact field parity with Go `challenge-dns`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EabResponse {
    pub kid: String,
    pub hmac_b64url: String,
    pub contact: String,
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
    /// Passing `Some("_acme-challenge.<fqdn>")` scopes the request to that share's pen/sub-pen grant.
    fn request_gts_eab<'a>(
        &'a self,
        challenge_fqdn: Option<&'a str>,
    ) -> Pin<Box<dyn Future<Output = Result<GtsEabCredentials>> + Send + 'a>>;
}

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
            .field("host_pubkey", &hex::encode(self.host_signer.public_key_bytes()))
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
            .field("host_pubkey", &hex::encode(self.host_signer.public_key_bytes()))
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
        validate_pen_apex(&config.pen_apex)
            .map_err(|e| AcmeError::InvalidFqdn(e.to_string()))?;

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
            let body = read_bounded_error_text(resp, MAX_JSON_RESPONSE_BYTES).await;
            return Err(AcmeError::DnsChallenge(format!(
                "ns1 {} returned HTTP {}: {body}",
                action.as_str(),
                status.as_u16()
            )));
        }
        Ok(())
    }

    /// Preflights DNS-01 grant, pen binding, and budget eligibility (`POST /v1/check`).
    pub async fn check_txt(&self, challenge_fqdn: &str) -> Result<()> {
        let parsed = ShareFqdn::parse_challenge_fqdn(challenge_fqdn, &self.pen_apex)
            .map_err(|e| AcmeError::InvalidFqdn(e.to_string()))?;
        let canonical_challenge = parsed.challenge_fqdn();
        let scope_salt = self.scope_salt_for_share(&parsed)?;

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
            let body = read_bounded_error_text(resp, MAX_JSON_RESPONSE_BYTES).await;
            return Err(AcmeError::DnsChallenge(format!(
                "ns1 POST /v1/check returned HTTP {}: {body}",
                status.as_u16()
            )));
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
            let body = read_bounded_error_text(resp, MAX_JSON_RESPONSE_BYTES).await;
            return Err(AcmeError::DnsChallenge(format!(
                "ns1 POST /v1/issued returned HTTP {}: {body}",
                status.as_u16()
            )));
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

        let url = self.endpoint("/v1/eab")?;
        let resp = self
            .http
            .post(url)
            .json(&EabRequest {
                fqdn: canonical_fqdn,
                auth,
            })
            .send()
            .await
            .map_err(|e| AcmeError::DnsChallenge(format!("ns1 POST /v1/eab failed: {e}")))?;

        let status = resp.status();
        if !status.is_success() {
            let body = read_bounded_error_text(resp, MAX_JSON_RESPONSE_BYTES).await;
            return Err(AcmeError::DnsChallenge(format!(
                "ns1 POST /v1/eab returned HTTP {}: {body}",
                status.as_u16()
            )));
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ed25519_from_seed_matches_rfc8032_test_vector_1() {
        // RFC 8032 Section 7.1 Test Vector 1 (empty message)
        let seed: [u8; 32] = hex::decode(
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        )
        .unwrap()
        .try_into()
        .unwrap();
        let expected_pub: [u8; 32] = hex::decode(
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        )
        .unwrap()
        .try_into()
        .unwrap();
        let expected_sig: [u8; 64] = hex::decode(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
             5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        )
        .unwrap()
        .try_into()
        .unwrap();

        let signer = Ed25519HostSigner::from_seed(&seed).unwrap();
        assert_eq!(signer.public_key_bytes(), expected_pub);
        let sig = signer.sign(b"").unwrap();
        assert_eq!(sig, expected_sig);
        verify_ed25519_signature(&expected_pub, b"", &sig).unwrap();
    }

    #[test]
    fn go_challenge_dns_put_txt_pop_golden_vector() {
        let seed: [u8; 32] = hex::decode(
            "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
        )
        .unwrap()
        .try_into()
        .unwrap();
        let signer = Ed25519HostSigner::from_seed(&seed).unwrap();
        let expected_pubkey_hex =
            "79b5562e8fe654f94078b112e8a98ba7901f853ae695bed7e0e3910bad049664";
        assert_eq!(hex::encode(signer.public_key_bytes()), expected_pubkey_hex);

        let group_id = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";
        let signer_pubkey = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let grant_id = "0123456789abcdef0123456789abcdef";
        let scope_salt = "2122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f40";
        let fqdn = "_acme-challenge.app--eng--acme.hogmanpens.net";
        let value = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let ts = 1_700_000_000i64;
        let nonce = "fedcba9876543210fedcba9876543210";

        let expected_payload = concat!(
            "hogman-v2-ns1-pop\n",
            "put_txt\n",
            "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20\n",
            "79b5562e8fe654f94078b112e8a98ba7901f853ae695bed7e0e3910bad049664\n",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n",
            "0123456789abcdef0123456789abcdef\n",
            "2122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f40\n",
            "_acme-challenge.app--eng--acme.hogmanpens.net\n",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n",
            "1700000000\n",
            "fedcba9876543210fedcba9876543210\n",
        );

        let canonical = canonical_host_pop_message(
            Ns1Action::PutTxt,
            fqdn,
            value,
            group_id,
            expected_pubkey_hex,
            signer_pubkey,
            grant_id,
            Some(scope_salt),
            ts,
            nonce,
        )
        .unwrap();
        assert_eq!(canonical, expected_payload.as_bytes());

        let pop = sign_host_pop_with_nonce(
            &signer,
            Ns1Action::PutTxt,
            fqdn,
            value,
            group_id,
            signer_pubkey,
            grant_id,
            Some(scope_salt),
            ts,
            nonce,
        )
        .unwrap();
        assert_eq!(
            pop.signature,
            "8d7093a056b048186791d5c1462eb781338f2517dc7544fd18af37f5dd9bb414\
             9e9aac11eff4993f84a55a5e7770c828a8315635403104d33693358d83ce180b"
        );

        let verified_pub = verify_host_pop(&pop, Ns1Action::PutTxt, fqdn, value, ts).unwrap();
        assert_eq!(verified_pub, signer.public_key_bytes());

        // Verify exact wire JSON structure expected by Go `challenge-dns` `api.go`.
        let req_json = serde_json::to_value(TxtRecordRequest {
            fqdn: fqdn.to_owned(),
            value: value.to_owned(),
            auth: pop,
        })
        .unwrap();
        assert_eq!(req_json["fqdn"], fqdn);
        assert_eq!(req_json["value"], value);
        assert_eq!(req_json["auth"]["group_id"], group_id);
        assert_eq!(req_json["auth"]["host_pubkey"], expected_pubkey_hex);
        assert_eq!(req_json["auth"]["signer_pubkey"], signer_pubkey);
        assert_eq!(req_json["auth"]["grant_id"], grant_id);
        assert_eq!(req_json["auth"]["scope_salt"], scope_salt);
        assert_eq!(req_json["auth"]["ts"], ts);
        assert_eq!(req_json["auth"]["nonce"], nonce);
    }

    #[test]
    fn pop_proof_binds_action_fqdn_value_nonce_ts_grant_and_scope_salt() {
        let signer = Ed25519HostSigner::generate().unwrap();
        let group_id = "11".repeat(32);
        let signer_pubkey = "22".repeat(32);
        let grant_id = "33".repeat(16);
        let scope_salt = "44".repeat(32);
        let fqdn = "_acme-challenge.app--sub--pen.hogmanpens.example";
        let value = "abcdefghijklmnopqrstuvwxyz0123456789_-ABCDE";
        let now = 1_750_000_000;

        let pop = sign_host_pop(
            &signer,
            Ns1Action::PutTxt,
            fqdn,
            value,
            &group_id,
            &signer_pubkey,
            &grant_id,
            Some(&scope_salt),
            now,
        )
        .unwrap();

        // Valid verification within ±60s
        let pubkey = verify_host_pop(&pop, Ns1Action::PutTxt, fqdn, value, now + 60).unwrap();
        assert_eq!(pubkey, signer.public_key_bytes());

        // Action mismatch rejected
        assert!(verify_host_pop(&pop, Ns1Action::DeleteTxt, fqdn, value, now).is_err());

        // Value mismatch rejected
        assert!(
            verify_host_pop(&pop, Ns1Action::PutTxt, fqdn, "different-value-1234", now).is_err()
        );

        // Clock skew > 60s rejected
        assert!(verify_host_pop(&pop, Ns1Action::PutTxt, fqdn, value, now + 61).is_err());

        // Tampered grant_id or scope_salt rejected
        let mut tampered = pop.clone();
        tampered.grant_id = "99".repeat(16);
        assert!(verify_host_pop(&tampered, Ns1Action::PutTxt, fqdn, value, now).is_err());

        let mut tampered_salt = pop.clone();
        tampered_salt.scope_salt = None;
        assert!(verify_host_pop(&tampered_salt, Ns1Action::PutTxt, fqdn, value, now).is_err());
    }

    #[test]
    fn contact_mailto_validation() {
        assert_eq!(
            validate_contact_mailto("mailto:ops@example.com").unwrap(),
            "mailto:ops@example.com"
        );
        assert!(validate_contact_mailto("ops@example.com").is_err());
        assert!(validate_contact_mailto("mailto:not-an-email").is_err());
        assert!(validate_contact_mailto("mailto:bad <ops@example.com>").is_err());
    }

    #[tokio::test]
    async fn txt_record_guard_drop_triggers_immediate_delete() {
        use std::sync::Mutex;
        use tokio::sync::Notify;

        struct RecordingDns {
            events: Mutex<Vec<(String, String, String)>>,
            deleted: Notify,
        }

        impl Dns01Client for RecordingDns {
            fn present_txt<'a>(
                &'a self,
                challenge_fqdn: &'a str,
                txt_value: &'a str,
            ) -> Pin<Box<dyn Future<Output = Result<()>> + Send + 'a>> {
                self.events.lock().unwrap().push((
                    "present".into(),
                    challenge_fqdn.to_owned(),
                    txt_value.to_owned(),
                ));
                Box::pin(async { Ok(()) })
            }

            fn delete_txt<'a>(
                &'a self,
                challenge_fqdn: &'a str,
                txt_value: &'a str,
            ) -> Pin<Box<dyn Future<Output = Result<()>> + Send + 'a>> {
                self.events.lock().unwrap().push((
                    "delete".into(),
                    challenge_fqdn.to_owned(),
                    txt_value.to_owned(),
                ));
                self.deleted.notify_one();
                Box::pin(async { Ok(()) })
            }

            fn request_gts_eab<'a>(
                &'a self,
                _challenge_fqdn: Option<&'a str>,
            ) -> Pin<Box<dyn Future<Output = Result<GtsEabCredentials>> + Send + 'a>> {
                Box::pin(async { Err(AcmeError::DnsChallenge("unused".into())) })
            }
        }

        let dns = Arc::new(RecordingDns {
            events: Mutex::new(Vec::new()),
            deleted: Notify::new(),
        });

        let guard = TxtRecordGuard::present(
            Arc::clone(&dns) as Arc<dyn Dns01Client>,
            "_acme-challenge.app--pen.hogmanpens.example".into(),
            "0123456789abcdef0123456789abcdef".into(),
        )
        .await
        .unwrap();

        // Simulate future cancellation / early drop without calling cleanup().
        drop(guard);
        tokio::time::timeout(Duration::from_secs(2), dns.deleted.notified())
            .await
            .expect("Drop must trigger async delete_txt");

        let events = dns.events.lock().unwrap();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].0, "present");
        assert_eq!(events[1].0, "delete");
        assert_eq!(events[0].1, events[1].1);
        assert_eq!(events[0].2, events[1].2);
    }

    #[test]
    fn ns1_client_rejects_plaintext_http_by_default_and_allows_explicit_opt_in() {
        let signer = Arc::new(Ed25519HostSigner::generate().unwrap());
        let mk_cfg = |url: &str| Ns1ClientConfig {
            base_url: url.to_owned(),
            pen_apex: "hogmanpens.example".to_owned(),
            group_id: "11".repeat(32),
            signer_pubkey: "22".repeat(32),
            grant_id: "33".repeat(16),
            scope_salt: None,
            host_signer: Arc::clone(&signer) as Arc<dyn HostKeySigner>,
            custom_root_pem: None,
            request_timeout: Duration::from_secs(5),
            clock: None,
        };

        // Default constructor strictly refuses plaintext http://.
        assert!(matches!(
            Ns1HttpClient::new(mk_cfg("http://127.0.0.1:8080")),
            Err(AcmeError::DnsChallenge(_))
        ));
        assert!(matches!(
            Ns1HttpClient::new_with_insecure_http(mk_cfg("http://127.0.0.1:8080"), false),
            Err(AcmeError::DnsChallenge(_))
        ));

        // Explicit opt-in permits plaintext http:// for test/dev harnesses...
        assert!(Ns1HttpClient::new_with_insecure_http(mk_cfg("http://127.0.0.1:8080"), true).is_ok());
        // ...while still rejecting embedded credentials and non-HTTP(S) schemes.
        assert!(matches!(
            Ns1HttpClient::new_with_insecure_http(mk_cfg("http://user:pass@127.0.0.1:8080"), true),
            Err(AcmeError::DnsChallenge(_))
        ));
        assert!(matches!(
            Ns1HttpClient::new_with_insecure_http(mk_cfg("ftp://127.0.0.1:8080"), true),
            Err(AcmeError::DnsChallenge(_))
        ));
        // Standard https:// succeeds by default.
        assert!(Ns1HttpClient::new(mk_cfg("https://ns1.example")).is_ok());
    }
}
