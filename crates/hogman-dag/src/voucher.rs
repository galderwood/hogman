//! Canonical Ed25519 V2 signup admission voucher wire schema, SPKI PEM codec,
//! and multi-key rotation verifier (`hogman-v2-signup-voucher/v1`), shared
//! byte-for-byte across `hogman-signup`, `hogman-registry`, `hogman-challenge-dns`,
//! `hogman-cli`, and `hogman-hostd`.

use std::fmt;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::crypto::GroupId;
use crate::names::{validate_pen_slug, validate_v2_pen_slug_for_tier};
use crate::{DagError, ED25519_PK_LEN, ED25519_SIG_LEN, GROUP_ID_LEN, Result};

/// Exact line-0 Ed25519 domain separator shared byte-for-byte across signup,
/// registry, and challenge-dns.
pub const ADMISSION_VOUCHER_DOMAIN: &str = "hogman-v2-signup-voucher/v1";

/// Current wire version of [`SignupAdmissionVoucher`].
pub const ADMISSION_VOUCHER_VERSION: &str = "v1";

/// Maximum permitted voucher validity window (`expires_at - issued_at <= 24h`).
pub const ADMISSION_VOUCHER_MAX_TTL_SECS: i64 = 24 * 3_600;

/// Maximum permitted future clock skew on `issued_at` (`issued_at <= now + 120s`).
pub const ADMISSION_VOUCHER_MAX_SKEW_SECS: i64 = 120;

/// Maximum permitted PEM public-key bundle size (`64 KiB`).
pub const MAX_ADMISSION_VOUCHER_KEY_BYTES: usize = 64 * 1024;

/// Exact 12-byte ASN.1 DER SubjectPublicKeyInfo prefix for Ed25519 (`OID 1.3.101.112`).
pub const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/// Ed25519-signed V2 signup admission voucher minted by `deploy/signup` and verified
/// identically by `hogman-registry` (`POST /v2/pens`) and `ns1` (`challenge-dns`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignupAdmissionVoucher {
    pub version: String,
    pub group_id: String,
    pub pen_slug: String,
    pub tier: String,
    pub issued_at: i64,
    pub expires_at: i64,
    pub nonce: String,
    pub signature_hex: String,
}

impl fmt::Debug for SignupAdmissionVoucher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignupAdmissionVoucher")
            .field("version", &self.version)
            .field("group_id", &self.group_id)
            .field("pen_slug", &self.pen_slug)
            .field("tier", &self.tier)
            .field("issued_at", &self.issued_at)
            .field("expires_at", &self.expires_at)
            .field("nonce", &"<redacted>")
            .field("signature_hex", &"<redacted>")
            .finish()
    }
}

/// Cryptographically verified claims extracted from a [`SignupAdmissionVoucher`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedAdmissionVoucher {
    pub group_id: GroupId,
    pub pen_slug: String,
    /// Wire tier from `deploy/signup`: `"free"`, `"paid"`, or `"work"`.
    pub tier: String,
    pub issued_at: i64,
    pub expires_at: i64,
}

#[inline]
fn has_crlf(s: &str) -> bool {
    s.bytes().any(|b| b == b'\r' || b == b'\n')
}

#[inline]
fn is_lower_hex(s: &str) -> bool {
    s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn decode_lower_hex_fixed<const N: usize>(s: &str, field: &str) -> Result<[u8; N]> {
    let want_len = N * 2;
    if s.len() != want_len || !is_lower_hex(s) {
        return Err(DagError::Unauthorized(format!(
            "invalid admission voucher: {field} must be {want_len} lowercase hex characters"
        )));
    }
    let mut out = [0u8; N];
    hex::decode_to_slice(s, &mut out)
        .map_err(|e| DagError::Unauthorized(format!("invalid admission voucher {field}: {e}")))?;
    Ok(out)
}

/// Validates that `raw` is a canonical Ed25519 public key (`y < 2^255 - 19`),
/// decompresses onto the Edwards curve, and is NOT one of the 8 small-order torsion points.
fn validate_strict_ed25519_verifying_key(raw: &[u8; ED25519_PK_LEN]) -> Result<VerifyingKey> {
    let mut y = *raw;
    y[31] &= 0x7f;
    // Reject non-canonical y >= p = 2^255 - 19 (little-endian: 0xed, 0xff*30, 0x7f).
    if y[31] == 0x7f && y[0] >= 0xed && y[1..31].iter().all(|&b| b == 0xff) {
        return Err(DagError::InvalidKey(
            "invalid Ed25519 admission voucher public key: non-canonical encoding".to_owned(),
        ));
    }
    let vk = VerifyingKey::from_bytes(raw).map_err(|err| {
        DagError::InvalidKey(format!(
            "invalid Ed25519 admission voucher public key: {err}"
        ))
    })?;
    if vk.is_weak() {
        return Err(DagError::InvalidKey(
            "invalid Ed25519 admission voucher public key: small-order point rejected".to_owned(),
        ));
    }
    Ok(vk)
}

fn validate_voucher_fields_for_signing_or_verify(v: &SignupAdmissionVoucher) -> Result<GroupId> {
    if has_crlf(&v.version)
        || has_crlf(&v.group_id)
        || has_crlf(&v.pen_slug)
        || has_crlf(&v.tier)
        || has_crlf(&v.nonce)
    {
        return Err(DagError::Unauthorized(
            "invalid admission voucher: CR/LF control characters are not allowed".to_owned(),
        ));
    }
    if v.version != ADMISSION_VOUCHER_VERSION {
        return Err(DagError::Unauthorized(format!(
            "invalid admission voucher: unsupported version {:?} (expected {:?})",
            v.version, ADMISSION_VOUCHER_VERSION
        )));
    }
    let gid_bytes = decode_lower_hex_fixed::<GROUP_ID_LEN>(&v.group_id, "group_id")?;
    if !matches!(v.tier.as_str(), "free" | "paid" | "work") {
        return Err(DagError::Unauthorized(format!(
            "invalid admission voucher: unsupported tier {:?} (expected free, paid, or work)",
            v.tier
        )));
    }
    validate_v2_pen_slug_for_tier(&v.pen_slug, &v.tier)?;
    if !(32..=64).contains(&v.nonce.len()) || !is_lower_hex(&v.nonce) {
        return Err(DagError::Unauthorized(
            "invalid admission voucher: nonce must be 32..=64 lowercase hex characters".to_owned(),
        ));
    }
    if v.issued_at <= 0 || v.expires_at <= v.issued_at {
        return Err(DagError::Unauthorized(
            "invalid admission voucher: timestamps must satisfy issued_at > 0 and expires_at > issued_at"
                .to_owned(),
        ));
    }
    let ttl = i128::from(v.expires_at) - i128::from(v.issued_at);
    if ttl <= 0 || ttl > i128::from(ADMISSION_VOUCHER_MAX_TTL_SECS) {
        return Err(DagError::Unauthorized(format!(
            "invalid admission voucher: TTL exceeds maximum {ADMISSION_VOUCHER_MAX_TTL_SECS}s"
        )));
    }
    Ok(GroupId(gid_bytes))
}

impl SignupAdmissionVoucher {
    /// Performs strict fail-closed structural validation matching `hogman-registry` and
    /// `challenge-dns` wire rules (without checking wall-clock expiry, so already-bound
    /// pens continue restarting and renewing after the initial voucher TTL lapses).
    pub fn validate(&self) -> Result<()> {
        if has_crlf(&self.version)
            || has_crlf(&self.group_id)
            || has_crlf(&self.pen_slug)
            || has_crlf(&self.tier)
            || has_crlf(&self.nonce)
            || has_crlf(&self.signature_hex)
        {
            return Err(DagError::Unauthorized(
                "invalid admission voucher: CR/LF control characters are not allowed".to_owned(),
            ));
        }
        if self.version != ADMISSION_VOUCHER_VERSION {
            return Err(DagError::Unauthorized(format!(
                "invalid admission voucher: unsupported version {:?} (expected {:?})",
                self.version, ADMISSION_VOUCHER_VERSION
            )));
        }
        if self.group_id.len() != GROUP_ID_LEN * 2 || !is_lower_hex(&self.group_id) {
            return Err(DagError::Unauthorized(
                "invalid admission voucher: group_id must be 64 lowercase hex characters"
                    .to_owned(),
            ));
        }
        let _ = GroupId::from_hex(&self.group_id)?;
        validate_pen_slug(&self.pen_slug)?;
        if !matches!(self.tier.as_str(), "free" | "paid" | "work") {
            return Err(DagError::Unauthorized(format!(
                "invalid admission voucher: unsupported tier {:?} (expected free, paid, or work)",
                self.tier
            )));
        }
        if !(32..=64).contains(&self.nonce.len()) || !is_lower_hex(&self.nonce) {
            return Err(DagError::Unauthorized(
                "invalid admission voucher: nonce must be 32..=64 lowercase hex characters"
                    .to_owned(),
            ));
        }
        if self.signature_hex.len() != ED25519_SIG_LEN * 2 || !is_lower_hex(&self.signature_hex) {
            return Err(DagError::Unauthorized(
                "invalid admission voucher: signature_hex must be 128 lowercase hex characters"
                    .to_owned(),
            ));
        }
        if self.issued_at <= 0 || self.expires_at <= self.issued_at {
            return Err(DagError::Unauthorized(
                "invalid admission voucher: timestamps must satisfy issued_at > 0 and expires_at > issued_at"
                    .to_owned(),
            ));
        }
        Ok(())
    }
}

/// Returns the exact 8-line UTF-8 `\n`-terminated signing payload shared byte-for-byte
/// across `hogman-signup`, `hogman-registry`, and `hogman-challenge-dns`:
///
/// ```text
/// hogman-v2-signup-voucher/v1\n
/// v1\n
/// <group_id_hex64>\n
/// <pen_slug>\n
/// <tier>\n
/// <issued_at_unix>\n
/// <expires_at_unix>\n
/// <nonce_hex>\n
/// ```
pub fn canonical_admission_voucher_message(v: &SignupAdmissionVoucher) -> Vec<u8> {
    format!(
        "{ADMISSION_VOUCHER_DOMAIN}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n",
        v.version, v.group_id, v.pen_slug, v.tier, v.issued_at, v.expires_at, v.nonce
    )
    .into_bytes()
}

/// Validates and signs a [`SignupAdmissionVoucher`] with `signing_key`.
///
/// Populates `version = "v1"` if empty, validates all wire fields and tier-slug rules,
/// signs [`canonical_admission_voucher_message`], and writes lowercase 128-hex `signature_hex`.
pub fn sign_admission_voucher(
    signing_key: &SigningKey,
    mut voucher: SignupAdmissionVoucher,
) -> Result<SignupAdmissionVoucher> {
    if voucher.version.is_empty() {
        voucher.version = ADMISSION_VOUCHER_VERSION.to_owned();
    }
    let _ = validate_voucher_fields_for_signing_or_verify(&voucher)?;
    let msg = canonical_admission_voucher_message(&voucher);
    let sig = signing_key.sign(&msg);
    voucher.signature_hex = hex::encode(sig.to_bytes());
    Ok(voucher)
}

/// Encodes an Ed25519 [`VerifyingKey`] as a PKIX SPKI PEM block (`-----BEGIN PUBLIC KEY-----`).
pub fn encode_ed25519_spki_pem(vk: &VerifyingKey) -> String {
    let mut der = Vec::with_capacity(ED25519_SPKI_PREFIX.len() + ED25519_PK_LEN);
    der.extend_from_slice(&ED25519_SPKI_PREFIX);
    der.extend_from_slice(vk.as_bytes());
    let b64 = data_encoding::BASE64.encode(&der);
    format!("-----BEGIN PUBLIC KEY-----\n{b64}\n-----END PUBLIC KEY-----\n")
}

/// Decodes one or more concatenated PKIX SPKI PEM (`-----BEGIN PUBLIC KEY-----`)
/// Ed25519 public keys (supporting seamless multi-key rotation bundles), failing closed on:
/// - Empty or `> MAX_ADMISSION_VOUCHER_KEY_BYTES` (`64 KiB`) input
/// - Non-UTF-8 data, trailing/leading non-PEM data, unterminated or nested PEM blocks
/// - Invalid base64 or non-Ed25519 SPKI DER encodings
/// - Non-canonical Ed25519 field encodings (`y >= 2^255 - 19`) or small-order torsion points.
pub fn decode_ed25519_spki_pem_bundle(raw: &[u8]) -> Result<Vec<VerifyingKey>> {
    const HEADER: &str = "-----BEGIN PUBLIC KEY-----";
    const FOOTER: &str = "-----END PUBLIC KEY-----";

    if raw.is_empty() || raw.len() > MAX_ADMISSION_VOUCHER_KEY_BYTES {
        return Err(DagError::InvalidKey(format!(
            "admission voucher public key PEM bundle size {} must be in 1..={MAX_ADMISSION_VOUCHER_KEY_BYTES} bytes",
            raw.len()
        )));
    }
    let text = std::str::from_utf8(raw).map_err(|_| {
        DagError::InvalidKey("admission voucher public key PEM is not valid UTF-8".to_owned())
    })?;

    let mut rest = text;
    let mut keys = Vec::new();
    loop {
        let trimmed = rest.trim_start();
        if trimmed.is_empty() {
            break;
        }
        let Some(after_header) = trimmed.strip_prefix(HEADER) else {
            return Err(DagError::InvalidKey(
                "admission voucher public key PEM contains non-PEM or trailing data".to_owned(),
            ));
        };
        let Some(end_idx) = after_header.find(FOOTER) else {
            return Err(DagError::InvalidKey(
                "admission voucher public key PEM block missing END marker".to_owned(),
            ));
        };
        let inner = &after_header[..end_idx];
        if inner.contains("-----BEGIN") || inner.contains("-----END") {
            return Err(DagError::InvalidKey(
                "malformed nested PEM block in admission voucher public key bundle".to_owned(),
            ));
        }
        let b64: String = inner.chars().filter(|c| !c.is_ascii_whitespace()).collect();
        let der = data_encoding::BASE64.decode(b64.as_bytes()).map_err(|err| {
            DagError::InvalidKey(format!(
                "invalid base64 in admission voucher public key PEM: {err}"
            ))
        })?;
        if der.len() != ED25519_SPKI_PREFIX.len() + ED25519_PK_LEN
            || !der.starts_with(&ED25519_SPKI_PREFIX)
        {
            return Err(DagError::InvalidKey(
                "admission voucher public key is not an Ed25519 SubjectPublicKeyInfo".to_owned(),
            ));
        }
        let mut raw_pk = [0u8; ED25519_PK_LEN];
        raw_pk.copy_from_slice(&der[ED25519_SPKI_PREFIX.len()..]);
        keys.push(validate_strict_ed25519_verifying_key(&raw_pk)?);
        rest = &after_header[end_idx + FOOTER.len()..];
    }

    if keys.is_empty() {
        return Err(DagError::InvalidKey(
            "admission voucher public key PEM bundle contains no public keys".to_owned(),
        ));
    }
    Ok(keys)
}

/// Ed25519 verifier holding 1..N pinned signup admission voucher public keys
/// (supporting zero-downtime key rotation via multi-PEM bundles).
#[derive(Clone)]
pub struct AdmissionVoucherVerifier {
    keys: Vec<VerifyingKey>,
}

impl fmt::Debug for AdmissionVoucherVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AdmissionVoucherVerifier")
            .field("key_count", &self.keys.len())
            .finish()
    }
}

impl AdmissionVoucherVerifier {
    /// Constructs a verifier from one or more Ed25519 [`VerifyingKey`]s, failing closed
    /// on empty key sets, non-canonical field encodings, or small-order torsion points.
    pub fn new(keys: Vec<VerifyingKey>) -> Result<Self> {
        if keys.is_empty() {
            return Err(DagError::InvalidKey(
                "admission voucher verifier requires at least one Ed25519 public key".to_owned(),
            ));
        }
        let mut validated = Vec::with_capacity(keys.len());
        for vk in &keys {
            validated.push(validate_strict_ed25519_verifying_key(vk.as_bytes())?);
        }
        Ok(Self { keys: validated })
    }

    /// Constructs a single-key verifier from raw 32-byte Ed25519 public key bytes,
    /// rejecting non-canonical encodings and small-order torsion points.
    pub fn from_pubkey_bytes(bytes: &[u8; ED25519_PK_LEN]) -> Result<Self> {
        let vk = validate_strict_ed25519_verifying_key(bytes)?;
        Ok(Self { keys: vec![vk] })
    }

    /// Parses one or more PKIX SPKI PEM (`-----BEGIN PUBLIC KEY-----`) Ed25519 public keys.
    pub fn from_pem(raw: &[u8]) -> Result<Self> {
        let keys = decode_ed25519_spki_pem_bundle(raw)?;
        Self::new(keys)
    }

    /// Returns `true` if no verifying keys are loaded.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// Returns the number of pinned verifying keys.
    #[inline]
    pub fn key_count(&self) -> usize {
        self.keys.len()
    }

    /// Returns the pinned verifying keys.
    #[inline]
    pub fn keys(&self) -> &[VerifyingKey] {
        &self.keys
    }

    /// Fail-closed verification of a [`SignupAdmissionVoucher`] against `expected_group_id`
    /// at `now_unix`, enforcing strict wire fields, tier-appropriate pen slug grammar,
    /// TTL `<= 24h`, future skew `<= 120s`, non-expiry (`now_unix <= expires_at`), and
    /// strict Ed25519 verification against at least one pinned verifying key.
    pub fn verify(
        &self,
        voucher: &SignupAdmissionVoucher,
        expected_group_id: &GroupId,
        now_unix: i64,
    ) -> Result<VerifiedAdmissionVoucher> {
        if self.keys.is_empty() {
            return Err(DagError::Unauthorized(
                "admission voucher verifier is not configured".to_owned(),
            ));
        }
        if has_crlf(&voucher.signature_hex) {
            return Err(DagError::Unauthorized(
                "invalid admission voucher: CR/LF control characters are not allowed".to_owned(),
            ));
        }

        let group_id = validate_voucher_fields_for_signing_or_verify(voucher)?;
        if group_id != *expected_group_id {
            return Err(DagError::Unauthorized(
                "admission voucher group_id does not match expected group_id".to_owned(),
            ));
        }
        if i128::from(voucher.issued_at)
            > i128::from(now_unix) + i128::from(ADMISSION_VOUCHER_MAX_SKEW_SECS)
        {
            return Err(DagError::Unauthorized(
                "admission voucher issued_at is in the future beyond allowed skew".to_owned(),
            ));
        }
        if now_unix > voucher.expires_at {
            return Err(DagError::Unauthorized(
                "admission voucher has expired".to_owned(),
            ));
        }

        let sig_bytes =
            decode_lower_hex_fixed::<ED25519_SIG_LEN>(&voucher.signature_hex, "signature_hex")?;
        let sig = Signature::from_bytes(&sig_bytes);
        let msg = canonical_admission_voucher_message(voucher);

        let sig_ok = self
            .keys
            .iter()
            .any(|vk| vk.verify_strict(&msg, &sig).is_ok());
        if !sig_ok {
            return Err(DagError::Unauthorized(
                "admission voucher Ed25519 signature verification failed".to_owned(),
            ));
        }

        Ok(VerifiedAdmissionVoucher {
            group_id,
            pen_slug: voucher.pen_slug.clone(),
            tier: voucher.tier.clone(),
            issued_at: voucher.issued_at,
            expires_at: voucher.expires_at,
        })
    }

    /// Same as [`Self::verify`], additionally requiring exact binding to `expected_pen_slug`
    /// and `expected_tier` (accepting wire tiers `"free"`, `"paid"`, `"work"`, as well as
    /// `"personal"` as an alias for `"paid"`).
    pub fn verify_for_binding(
        &self,
        voucher: &SignupAdmissionVoucher,
        expected_group_id: &GroupId,
        expected_pen_slug: &str,
        expected_tier: &str,
        now_unix: i64,
    ) -> Result<VerifiedAdmissionVoucher> {
        let verified = self.verify(voucher, expected_group_id, now_unix)?;
        if verified.pen_slug != expected_pen_slug {
            return Err(DagError::Unauthorized(
                "admission voucher pen_slug does not match expected pen_slug".to_owned(),
            ));
        }
        let expected_wire_tier = match expected_tier {
            "free" => "free",
            "paid" | "personal" => "paid",
            "work" => "work",
            other => {
                return Err(DagError::Unauthorized(format!(
                    "unsupported expected admission voucher tier {other:?}"
                )));
            }
        };
        if verified.tier != expected_wire_tier {
            return Err(DagError::Unauthorized(
                "admission voucher tier does not match expected tier".to_owned(),
            ));
        }
        Ok(verified)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_golden_voucher() -> SignupAdmissionVoucher {
        SignupAdmissionVoucher {
            version: "v1".to_owned(),
            group_id: "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20".to_owned(),
            pen_slug: "myhouse-k7m2".to_owned(),
            tier: "free".to_owned(),
            issued_at: 1_700_000_000,
            expires_at: 1_700_000_900,
            nonce: "abcdef0123456789abcdef0123456789".to_owned(),
            signature_hex: "f7e6b21decee9cd4d2017104b3b2d82b1c6aaa4986c4b5b8b67712b93d3e87dc6dd250fadbf6ed3d2649c4be629210c5646fb2394ef5490a4964adff622e9f08".to_owned(),
        }
    }

    #[test]
    fn golden_cross_language_vector_matches_signup_registry_and_cdns() {
        let seed: [u8; 32] =
            hex::decode("0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20")
                .unwrap()
                .try_into()
                .unwrap();
        let sk = SigningKey::from_bytes(&seed);
        let vk = sk.verifying_key();
        let group_id = GroupId(seed);
        let expected = valid_golden_voucher();

        let signed = sign_admission_voucher(
            &sk,
            SignupAdmissionVoucher {
                signature_hex: String::new(),
                ..expected.clone()
            },
        )
        .unwrap();
        assert_eq!(signed, expected);

        let want_msg = format!(
            "hogman-v2-signup-voucher/v1\nv1\n{}\nmyhouse-k7m2\nfree\n1700000000\n1700000900\n{}\n",
            expected.group_id, expected.nonce
        );
        assert_eq!(
            String::from_utf8(canonical_admission_voucher_message(&signed)).unwrap(),
            want_msg
        );

        let pem = encode_ed25519_spki_pem(&vk);
        let decoded_keys = decode_ed25519_spki_pem_bundle(pem.as_bytes()).unwrap();
        assert_eq!(decoded_keys, vec![vk]);

        let verifier = AdmissionVoucherVerifier::from_pem(pem.as_bytes()).unwrap();
        assert_eq!(verifier.key_count(), 1);
        assert!(!verifier.is_empty());

        let verified = verifier.verify(&signed, &group_id, 1_700_000_100).unwrap();
        assert_eq!(verified.group_id, group_id);
        assert_eq!(verified.pen_slug, "myhouse-k7m2");
        assert_eq!(verified.tier, "free");
        assert_eq!(verified.issued_at, 1_700_000_000);
        assert_eq!(verified.expires_at, 1_700_000_900);

        // Inclusive expiry boundary: exact expires_at passes, expires_at + 1 fails.
        assert!(verifier.verify(&signed, &group_id, 1_700_000_900).is_ok());
        assert!(verifier.verify(&signed, &group_id, 1_700_000_901).is_err());

        // Inclusive future skew boundary: issued_at - 120 passes, issued_at - 121 fails.
        assert!(
            verifier
                .verify(&signed, &group_id, 1_700_000_000 - ADMISSION_VOUCHER_MAX_SKEW_SECS)
                .is_ok()
        );
        assert!(
            verifier
                .verify(
                    &signed,
                    &group_id,
                    1_700_000_000 - ADMISSION_VOUCHER_MAX_SKEW_SECS - 1
                )
                .is_err()
        );
    }

    #[test]
    fn pem_bundle_supports_key_rotation_and_rejects_malformed_or_weak_keys() {
        let sk1 = SigningKey::from_bytes(&[0x11; 32]);
        let sk2 = SigningKey::from_bytes(&[0x22; 32]);
        let multi_pem = format!(
            "{}\n{}",
            encode_ed25519_spki_pem(&sk1.verifying_key()),
            encode_ed25519_spki_pem(&sk2.verifying_key())
        );

        let verifier = AdmissionVoucherVerifier::from_pem(multi_pem.as_bytes()).unwrap();
        assert_eq!(verifier.key_count(), 2);
        assert_eq!(
            format!("{verifier:?}"),
            "AdmissionVoucherVerifier { key_count: 2 }"
        );

        let gid = GroupId([0xaa; 32]);
        for (sk, tier, bind_tier, slug) in [
            (&sk1, "paid", "personal", "myfarm"),
            (&sk2, "work", "work", "acme"),
        ] {
            let v = sign_admission_voucher(
                sk,
                SignupAdmissionVoucher {
                    version: String::new(),
                    group_id: gid.to_hex(),
                    pen_slug: slug.to_owned(),
                    tier: tier.to_owned(),
                    issued_at: 1_700_000_000,
                    expires_at: 1_700_000_900,
                    nonce: "0123456789abcdef0123456789abcdef".to_owned(),
                    signature_hex: String::new(),
                },
            )
            .unwrap();
            let verified = verifier
                .verify_for_binding(&v, &gid, slug, bind_tier, 1_700_000_100)
                .unwrap();
            assert_eq!(verified.tier, tier);
            assert!(
                verifier
                    .verify_for_binding(&v, &gid, "other", bind_tier, 1_700_000_100)
                    .is_err()
            );
            assert!(
                verifier
                    .verify_for_binding(&v, &gid, slug, "free", 1_700_000_100)
                    .is_err()
            );
        }

        // Empty, oversized, non-UTF-8, trailing garbage, unterminated, nested, wrong prefix.
        assert!(decode_ed25519_spki_pem_bundle(b"").is_err());
        assert!(decode_ed25519_spki_pem_bundle(b"   \n\t ").is_err());
        assert!(
            decode_ed25519_spki_pem_bundle(&vec![b'A'; MAX_ADMISSION_VOUCHER_KEY_BYTES + 1])
                .is_err()
        );
        assert!(decode_ed25519_spki_pem_bundle(&[0xff, 0xfe]).is_err());
        assert!(
            AdmissionVoucherVerifier::from_pem(format!("{multi_pem}\ngarbage").as_bytes()).is_err()
        );
        assert!(
            decode_ed25519_spki_pem_bundle(b"-----BEGIN PUBLIC KEY-----\nAAAA\n").is_err()
        );
        assert!(
            decode_ed25519_spki_pem_bundle(
                b"-----BEGIN PUBLIC KEY-----\n-----BEGIN PUBLIC KEY-----\n-----END PUBLIC KEY-----\n"
            )
            .is_err()
        );
        let bad_prefix_b64 = data_encoding::BASE64.encode(&[0u8; 44]);
        let bad_prefix_pem =
            format!("-----BEGIN PUBLIC KEY-----\n{bad_prefix_b64}\n-----END PUBLIC KEY-----\n");
        assert!(decode_ed25519_spki_pem_bundle(bad_prefix_pem.as_bytes()).is_err());

        // Small-order identity point [1, 0..] and non-canonical y >= 2^255 - 19 rejected.
        let make_raw_pem = |pk: [u8; 32]| {
            let mut der = Vec::with_capacity(44);
            der.extend_from_slice(&ED25519_SPKI_PREFIX);
            der.extend_from_slice(&pk);
            let b64 = data_encoding::BASE64.encode(&der);
            format!("-----BEGIN PUBLIC KEY-----\n{b64}\n-----END PUBLIC KEY-----\n")
        };
        let mut identity = [0u8; 32];
        identity[0] = 1;
        assert!(AdmissionVoucherVerifier::from_pubkey_bytes(&identity).is_err());
        assert!(AdmissionVoucherVerifier::from_pem(make_raw_pem(identity).as_bytes()).is_err());

        let mut non_canon = [0xffu8; 32];
        non_canon[0] = 0xed;
        non_canon[31] = 0x7f;
        assert!(AdmissionVoucherVerifier::from_pubkey_bytes(&non_canon).is_err());
        assert!(AdmissionVoucherVerifier::from_pem(make_raw_pem(non_canon).as_bytes()).is_err());

        // Empty key set rejected.
        assert!(AdmissionVoucherVerifier::new(Vec::new()).is_err());
    }

    #[test]
    fn verify_rejects_forged_bad_fields_free_vanity_reserved_and_excessive_ttl() {
        let sk = SigningKey::from_bytes(&[0x33; 32]);
        let wrong_sk = SigningKey::from_bytes(&[0x44; 32]);
        let verifier = AdmissionVoucherVerifier::from_pubkey_bytes(sk.verifying_key().as_bytes())
            .unwrap();
        let gid = GroupId([0x55; 32]);
        let other_gid = GroupId([0x66; 32]);
        let now = 1_700_000_500;

        let base = SignupAdmissionVoucher {
            version: "v1".to_owned(),
            group_id: gid.to_hex(),
            pen_slug: "cabin-k7m2".to_owned(),
            tier: "free".to_owned(),
            issued_at: now - 100,
            expires_at: now + 800,
            nonce: "0123456789abcdef0123456789abcdef".to_owned(),
            signature_hex: String::new(),
        };
        let valid = sign_admission_voucher(&sk, base.clone()).unwrap();
        assert!(verifier.verify(&valid, &gid, now).is_ok());

        // Wrong expected group_id and wrong signing key rejected.
        assert!(verifier.verify(&valid, &other_gid, now).is_err());
        let forged = sign_admission_voucher(&wrong_sk, base.clone()).unwrap();
        assert!(verifier.verify(&forged, &gid, now).is_err());

        // Helper signing raw malformed vouchers directly with `sk`.
        let raw_sign = |mut v: SignupAdmissionVoucher| {
            v.signature_hex =
                hex::encode(sk.sign(&canonical_admission_voucher_message(&v)).to_bytes());
            v
        };

        // CR/LF injection, free bare vanity, free reserved base, reserved paid slug, TTL > 24h.
        let mut crlf = base.clone();
        crlf.pen_slug = "cabin-k7m2\n".to_owned();
        assert!(verifier.verify(&raw_sign(crlf), &gid, now).is_err());

        let mut free_bare = base.clone();
        free_bare.pen_slug = "cabin".to_owned();
        assert!(verifier.verify(&raw_sign(free_bare), &gid, now).is_err());

        let mut free_reserved_base = base.clone();
        free_reserved_base.pen_slug = "www-ab12".to_owned();
        assert!(verifier.verify(&raw_sign(free_reserved_base), &gid, now).is_err());

        let mut paid_reserved = base.clone();
        paid_reserved.tier = "paid".to_owned();
        paid_reserved.pen_slug = "admin-ops".to_owned();
        assert!(verifier.verify(&raw_sign(paid_reserved), &gid, now).is_err());

        let mut long_ttl = base;
        long_ttl.expires_at = long_ttl.issued_at + ADMISSION_VOUCHER_MAX_TTL_SECS + 1;
        assert!(verifier.verify(&raw_sign(long_ttl), &gid, now).is_err());
    }

    #[test]
    fn signup_admission_voucher_serde_and_structural_validation() {
        let base = valid_golden_voucher();
        base.validate().expect("valid free voucher passes");

        let mut encoded = Vec::new();
        ciborium::into_writer(&base, &mut encoded).unwrap();
        let decoded: SignupAdmissionVoucher = ciborium::from_reader(encoded.as_slice()).unwrap();
        assert_eq!(decoded, base);

        // paid & work tiers accepted
        for tier in ["paid", "work"] {
            let mut v = base.clone();
            v.tier = tier.to_owned();
            v.pen_slug = "myfarm".to_owned();
            v.validate().expect("paid/work voucher passes");
        }

        // Unknown field rejected via #[serde(deny_unknown_fields)]
        let mut val = ciborium::Value::serialized(&base).unwrap();
        if let ciborium::Value::Map(ref mut entries) = val {
            entries.push((
                ciborium::Value::Text("extra".to_owned()),
                ciborium::Value::Bool(true),
            ));
        }
        assert!(val.deserialized::<SignupAdmissionVoucher>().is_err());

        // Bad version, uppercase/short group_id, invalid pen_slug, invalid tier, nonce, sig, timestamps.
        let mut v = base.clone();
        v.version = "v2".to_owned();
        assert!(v.validate().is_err());

        let mut v = base.clone();
        v.group_id = base.group_id.to_ascii_uppercase();
        assert!(v.validate().is_err());
        v.group_id = "ab".repeat(31);
        assert!(v.validate().is_err());

        for bad_slug in ["ab", "bad--slug", "myhouse\n", "myhouse\r"] {
            let mut v = base.clone();
            v.pen_slug = bad_slug.to_owned();
            assert!(v.validate().is_err(), "slug {bad_slug:?} must fail");
        }

        let mut v = base.clone();
        v.tier = "enterprise".to_owned();
        assert!(v.validate().is_err());

        for bad_nonce in [
            "a".repeat(31),
            "a".repeat(65),
            "A".repeat(32),
            format!("{}\n", "a".repeat(32)),
        ] {
            let mut v = base.clone();
            v.nonce = bad_nonce;
            assert!(v.validate().is_err());
        }

        let mut v = base.clone();
        v.signature_hex = "a".repeat(126);
        assert!(v.validate().is_err());
        v.signature_hex = "A".repeat(128);
        assert!(v.validate().is_err());

        let mut v = base.clone();
        v.issued_at = 0;
        assert!(v.validate().is_err());
        let mut v = base.clone();
        v.expires_at = v.issued_at;
        assert!(v.validate().is_err());
        let mut v = base;
        v.expires_at = v.issued_at - 1;
        assert!(v.validate().is_err());
    }

    #[test]
    fn signup_admission_voucher_debug_redacts_nonce_and_signature() {
        let voucher = valid_golden_voucher();
        let rendered = format!("{voucher:?}");
        assert!(rendered.contains(&voucher.version));
        assert!(rendered.contains(&voucher.group_id));
        assert!(rendered.contains(&voucher.pen_slug));
        assert!(rendered.contains(&voucher.tier));
        assert!(rendered.contains(&voucher.issued_at.to_string()));
        assert!(rendered.contains(&voucher.expires_at.to_string()));
        assert!(rendered.contains("<redacted>"));
        assert!(
            !rendered.contains(&voucher.nonce),
            "Debug output must redact voucher nonce: {rendered}"
        );
        assert!(
            !rendered.contains(&voucher.signature_hex),
            "Debug output must redact voucher signature_hex: {rendered}"
        );
    }
}
