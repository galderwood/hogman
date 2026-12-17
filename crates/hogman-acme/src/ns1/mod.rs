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

mod client;
mod pop;
mod signer;
mod types;

#[cfg(test)]
mod tests;

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::{AcmeError, Result};

pub use client::{Ns1ClientConfig, Ns1HttpClient, TxtRecordGuard};
pub use pop::{
    HostPoP, NS1_POP_DOMAIN, NS1_POP_MAX_SKEW_SECS, Ns1Action, canonical_host_pop_message,
    sign_host_pop, sign_host_pop_with_nonce, verify_host_pop,
};
pub use signer::{Ed25519HostSigner, HostKeySigner, verify_ed25519_signature};
pub use types::{
    CheckTxtRequest, Dns01Client, EabRequest, EabResponse, GtsEabCredentials, IssuedCertRequest,
    TxtRecordRequest, validate_contact_mailto, validate_txt_value,
};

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

pub(super) fn is_lower_hex(s: &str) -> bool {
    s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub(super) fn decode_lower_hex_fixed<const N: usize>(raw: &str, field: &str) -> Result<[u8; N]> {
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

pub(super) fn is_all_zero(bytes: &[u8]) -> bool {
    bytes.iter().all(|&b| b == 0)
}

pub(super) fn normalize_fqdn(raw: &str) -> String {
    raw.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// Computes the lowercase 64-hex BLAKE3 digest of a PEM certificate chain payload
/// for PoP value binding on `POST /v1/issued` (matches Go `ComputeChainPEMDigest`).
pub fn compute_chain_pem_digest(chain_pem: &[u8]) -> String {
    hex::encode(blake3::hash(chain_pem).as_bytes())
}
