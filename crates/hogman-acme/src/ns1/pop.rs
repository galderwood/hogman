use serde::{Deserialize, Serialize};

use super::signer::{HostKeySigner, verify_ed25519_signature};
use super::{decode_lower_hex_fixed, is_all_zero, is_lower_hex, normalize_fqdn, random_bytes};
use crate::{AcmeError, Result};

/// Exact line-0 domain separator for V2 `ns1` `host_pubkey` proof-of-possession signatures.
pub const NS1_POP_DOMAIN: &str = "hogman-v2-ns1-pop";

/// Maximum allowed clock skew between client and `ns1` (seconds).
pub const NS1_POP_MAX_SKEW_SECS: i64 = 60;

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
