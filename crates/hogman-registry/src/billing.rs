//! V2 `GroupID`-bound Ed25519 billing proof verification (`hogman-payment-proof-v2`
//! and `hogman-cancel-confirmed/v2`) matching the Go billing service byte-for-byte.

use std::fmt;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hogman_dag::{CANCEL_CONFIRMED_V2_DOMAIN, GroupId, PAYMENT_PROOF_V2_DOMAIN};
use serde::{Deserialize, Serialize};

use crate::{PlanTier, RegistryError, Result, decode_lower_hex_fixed};

/// Canonical UTF-8 domain line for V2 payment proofs (`"hogman-payment-proof-v2"`).
pub const PAYMENT_PROOF_DOMAIN: &str = "hogman-payment-proof-v2";

/// Canonical UTF-8 domain line for V2 cancellation proofs (`"hogman-cancel-confirmed/v2"`).
pub const CANCEL_PROOF_DOMAIN: &str = "hogman-cancel-confirmed/v2";

/// Maximum allowed proof validity window (`expires_at - issued_at <= 1800` seconds = 30 min).
pub const MAX_BILLING_PROOF_TTL_SECS: i64 = 1_800;

/// Maximum allowed future clock skew on `issued_at` (`issued_at <= now + 120` seconds = 2 min).
pub const MAX_BILLING_CLOCK_SKEW_SECS: i64 = 120;

/// Exact 12-byte ASN.1 DER SubjectPublicKeyInfo prefix for Ed25519 (`OID 1.3.101.112`).
const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/// Exact JSON wire request for `POST /internal/v2/set-plan-tier` (matches the Go
/// billing service `setPlanTierRequest` byte-for-byte).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetPlanTierRequest {
    pub group_id: String,
    pub tier: String,
    pub proof_type: String,
    pub proof_payload: String,
    pub signature_hex: String,
    pub event_id: String,
    pub subscription_id: String,
    pub billing_seq: u64,
}

/// Exact JSON wire response for `POST /internal/v2/set-plan-tier` (matches the Go
/// billing service `setPlanTierResponse` byte-for-byte).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetPlanTierResponse {
    pub ok: bool,
    pub group_id: String,
    pub tier: String,
    pub billing_seq: u64,
    pub already_applied: bool,
}

/// Proof kind discriminated by `proof_type` and canonical domain header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BillingProofKind {
    Payment,
    Cancel,
}

/// Cryptographically verified, parsed, and consistency-checked V2 billing proof.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedBillingProof {
    pub kind: BillingProofKind,
    pub group_id: GroupId,
    pub group_id_hex: String,
    pub target_tier: PlanTier,
    pub event_id: String,
    pub subscription_id: String,
    pub billing_seq: u64,
    pub issued_at: i64,
    pub expires_at: i64,
}

/// Ed25519 verifier holding 1..N trusted `signup-web` billing proof public keys.
#[derive(Clone)]
pub struct BillingProofVerifier {
    keys: Vec<VerifyingKey>,
}

impl fmt::Debug for BillingProofVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BillingProofVerifier")
            .field("key_count", &self.keys.len())
            .finish()
    }
}

impl BillingProofVerifier {
    /// Constructs a verifier from one or more Ed25519 [`VerifyingKey`]s.
    /// Fails closed if `keys` is empty.
    pub fn new(keys: Vec<VerifyingKey>) -> Result<Self> {
        if keys.is_empty() {
            return Err(RegistryError::Billing(
                "at least one billing Ed25519 verifying key is required".to_owned(),
            ));
        }
        Ok(Self { keys })
    }

    /// Constructs a verifier from a single 64-char lowercase hex Ed25519 public key.
    pub fn from_pubkey_hex(pubkey_hex: &str) -> Result<Self> {
        let raw = decode_lower_hex_fixed::<32>(pubkey_hex.trim(), "billing_pubkey_hex")?;
        let vk = VerifyingKey::from_bytes(&raw)
            .map_err(|err| RegistryError::Billing(format!("invalid Ed25519 billing pubkey: {err}")))?;
        Self::new(vec![vk])
    }

    /// Parses a PKIX PEM (`-----BEGIN PUBLIC KEY-----`) Ed25519 public key file
    /// (identical to Go's `ParsePaymentProofPublicKey`).
    pub fn from_pem(pem_bytes: &[u8]) -> Result<Self> {
        let vk = parse_ed25519_spki_pem(pem_bytes)?;
        Self::new(vec![vk])
    }

    /// Parses either a PKIX PEM Ed25519 key or a raw 64-hex Ed25519 public key.
    pub fn from_pem_or_hex(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        if trimmed.contains("-----BEGIN PUBLIC KEY-----") {
            Self::from_pem(trimmed.as_bytes())
        } else {
            Self::from_pubkey_hex(trimmed)
        }
    }

    /// Fail-closed verification of a `POST /internal/v2/set-plan-tier` request at `now_unix`.
    ///
    /// Enforces:
    /// - Exact Go regexes for `group_id`, `signature_hex`, `event_id`, `subscription_id`
    /// - Exact canonical payload parsing and canonical round-trip byte equality
    /// - Outer request fields match parsed canonical payload fields
    /// - `seq >= 1`, `0 < expires_at - issued_at <= 1800`, `issued_at <= now + 120`, `now <= expires_at`
    /// - Strict Ed25519 `verify_strict` over `proof_payload.as_bytes()`
    pub fn verify_request(
        &self,
        req: &SetPlanTierRequest,
        now_unix: i64,
    ) -> Result<VerifiedBillingProof> {
        debug_assert_eq!(PAYMENT_PROOF_DOMAIN.as_bytes(), PAYMENT_PROOF_V2_DOMAIN);
        debug_assert_eq!(CANCEL_PROOF_DOMAIN.as_bytes(), CANCEL_CONFIRMED_V2_DOMAIN);

        if self.keys.is_empty() {
            return Err(RegistryError::Billing(
                "billing proof verifier is unconfigured".to_owned(),
            ));
        }

        let group_bytes = decode_lower_hex_fixed::<32>(&req.group_id, "group_id")
            .map_err(|e| RegistryError::Billing(e.to_string()))?;
        let sig_bytes = decode_lower_hex_fixed::<64>(&req.signature_hex, "signature_hex")
            .map_err(|e| RegistryError::Billing(e.to_string()))?;
        validate_event_id(&req.event_id)?;
        validate_subscription_id(&req.subscription_id)?;
        if req.billing_seq == 0 {
            return Err(RegistryError::Billing("billing_seq must be >= 1".to_owned()));
        }

        let parsed = match req.proof_type.as_str() {
            "payment" => {
                let tier = PlanTier::parse_strict(&req.tier)
                    .map_err(|e| RegistryError::Billing(e.to_string()))?;
                if !tier.is_paid() {
                    return Err(RegistryError::Billing(format!(
                        "payment proof requires tier 'paid' or 'work', got {:?}",
                        req.tier
                    )));
                }
                let p = parse_payment_proof_payload(&req.proof_payload)?;
                if p.group_id_hex != req.group_id
                    || p.target_tier != tier
                    || p.event_id != req.event_id
                    || p.subscription_id != req.subscription_id
                    || p.billing_seq != req.billing_seq
                {
                    return Err(RegistryError::Billing(
                        "set-plan-tier fields do not match canonical payment proof payload"
                            .to_owned(),
                    ));
                }
                p
            }
            "cancel" => {
                if req.tier != PlanTier::Free.as_str() {
                    return Err(RegistryError::Billing(format!(
                        "cancel proof requires tier 'free', got {:?}",
                        req.tier
                    )));
                }
                let p = parse_cancel_proof_payload(&req.proof_payload)?;
                if p.group_id_hex != req.group_id
                    || p.event_id != req.event_id
                    || p.subscription_id != req.subscription_id
                    || p.billing_seq != req.billing_seq
                {
                    return Err(RegistryError::Billing(
                        "set-plan-tier fields do not match canonical cancel proof payload"
                            .to_owned(),
                    ));
                }
                p
            }
            other => {
                return Err(RegistryError::Billing(format!(
                    "unsupported proof_type {other:?} (want 'payment' or 'cancel')"
                )));
            }
        };

        // Strict Ed25519 signature verification over exact UTF-8 proof_payload bytes.
        let sig = Signature::from_bytes(&sig_bytes);
        let payload_bytes = req.proof_payload.as_bytes();
        let sig_ok = self
            .keys
            .iter()
            .any(|vk| vk.verify_strict(payload_bytes, &sig).is_ok());
        if !sig_ok {
            return Err(RegistryError::Forbidden(
                "Ed25519 billing proof signature verification failed".to_owned(),
            ));
        }

        // Timestamp skew & expiry checks (matches Go VerifyPaymentProof / VerifyCancelConfirmedProof).
        if parsed.issued_at > now_unix.saturating_add(MAX_BILLING_CLOCK_SKEW_SECS) {
            return Err(RegistryError::Billing(
                "billing proof issued_at is in the future beyond allowed clock skew".to_owned(),
            ));
        }
        if now_unix > parsed.expires_at {
            return Err(RegistryError::Billing(
                "billing proof has expired".to_owned(),
            ));
        }

        debug_assert_eq!(parsed.group_id, GroupId(group_bytes));
        Ok(parsed)
    }
}

/// Formats the canonical `hogman-payment-proof-v2` payload string matching Go byte-for-byte.
pub fn format_payment_proof_payload(
    group_id_hex: &str,
    tier: PlanTier,
    event_id: &str,
    subscription_id: &str,
    seq: u64,
    issued_at: i64,
    expires_at: i64,
) -> Result<String> {
    let _ = decode_lower_hex_fixed::<32>(group_id_hex, "group_id")
        .map_err(|e| RegistryError::Billing(e.to_string()))?;
    if !tier.is_paid() {
        return Err(RegistryError::Billing(
            "payment proof tier must be 'paid' or 'work'".to_owned(),
        ));
    }
    validate_event_id(event_id)?;
    validate_subscription_id(subscription_id)?;
    validate_seq_and_window(seq, issued_at, expires_at)?;
    Ok(format!(
        "{PAYMENT_PROOF_DOMAIN}\n{group_id_hex}\n{}\n{event_id}\n{subscription_id}\n{seq}\n{issued_at}\n{expires_at}\n",
        tier.as_str()
    ))
}

/// Formats the canonical `hogman-cancel-confirmed/v2` payload string matching Go byte-for-byte.
pub fn format_cancel_proof_payload(
    group_id_hex: &str,
    event_id: &str,
    subscription_id: &str,
    seq: u64,
    issued_at: i64,
    expires_at: i64,
) -> Result<String> {
    let _ = decode_lower_hex_fixed::<32>(group_id_hex, "group_id")
        .map_err(|e| RegistryError::Billing(e.to_string()))?;
    validate_event_id(event_id)?;
    validate_subscription_id(subscription_id)?;
    validate_seq_and_window(seq, issued_at, expires_at)?;
    Ok(format!(
        "{CANCEL_PROOF_DOMAIN}\n{group_id_hex}\n{event_id}\n{subscription_id}\n{seq}\n{issued_at}\n{expires_at}\n"
    ))
}

/// Builds and signs a canonical `SetPlanTierRequest` for a `hogman-payment-proof-v2` proof.
#[allow(clippy::too_many_arguments)]
pub fn sign_payment_set_plan_tier_request(
    signing_key: &SigningKey,
    group_id_hex: &str,
    tier: PlanTier,
    event_id: &str,
    subscription_id: &str,
    seq: u64,
    issued_at: i64,
    expires_at: i64,
) -> Result<SetPlanTierRequest> {
    let payload = format_payment_proof_payload(
        group_id_hex,
        tier,
        event_id,
        subscription_id,
        seq,
        issued_at,
        expires_at,
    )?;
    let sig = signing_key.sign(payload.as_bytes());
    Ok(SetPlanTierRequest {
        group_id: group_id_hex.to_owned(),
        tier: tier.as_str().to_owned(),
        proof_type: "payment".to_owned(),
        proof_payload: payload,
        signature_hex: hex::encode(sig.to_bytes()),
        event_id: event_id.to_owned(),
        subscription_id: subscription_id.to_owned(),
        billing_seq: seq,
    })
}

/// Builds and signs a canonical `SetPlanTierRequest` for a `hogman-cancel-confirmed/v2` proof.
pub fn sign_cancel_set_plan_tier_request(
    signing_key: &SigningKey,
    group_id_hex: &str,
    event_id: &str,
    subscription_id: &str,
    seq: u64,
    issued_at: i64,
    expires_at: i64,
) -> Result<SetPlanTierRequest> {
    let payload = format_cancel_proof_payload(
        group_id_hex,
        event_id,
        subscription_id,
        seq,
        issued_at,
        expires_at,
    )?;
    let sig = signing_key.sign(payload.as_bytes());
    Ok(SetPlanTierRequest {
        group_id: group_id_hex.to_owned(),
        tier: PlanTier::Free.as_str().to_owned(),
        proof_type: "cancel".to_owned(),
        proof_payload: payload,
        signature_hex: hex::encode(sig.to_bytes()),
        event_id: event_id.to_owned(),
        subscription_id: subscription_id.to_owned(),
        billing_seq: seq,
    })
}

/// Strictly parses a canonical `hogman-payment-proof-v2` payload and verifies
/// exact canonical round-trip equality.
pub fn parse_payment_proof_payload(payload: &str) -> Result<VerifiedBillingProof> {
    if !payload.ends_with('\n') {
        return Err(RegistryError::Billing(
            "payment proof payload missing trailing newline".to_owned(),
        ));
    }
    let body = &payload[..payload.len() - 1];
    let lines: Vec<&str> = body.split('\n').collect();
    if lines.len() != 8 || lines[0] != PAYMENT_PROOF_DOMAIN {
        return Err(RegistryError::Billing(
            "unexpected payment proof payload format".to_owned(),
        ));
    }
    let group_id_hex = lines[1];
    let tier_str = lines[2];
    let event_id = lines[3];
    let subscription_id = lines[4];
    let seq: u64 = lines[5]
        .parse()
        .map_err(|_| RegistryError::Billing("invalid seq in payment proof".to_owned()))?;
    let issued_at: i64 = lines[6]
        .parse()
        .map_err(|_| RegistryError::Billing("invalid issued_at in payment proof".to_owned()))?;
    let expires_at: i64 = lines[7]
        .parse()
        .map_err(|_| RegistryError::Billing("invalid expires_at in payment proof".to_owned()))?;

    let group_bytes = decode_lower_hex_fixed::<32>(group_id_hex, "group_id")
        .map_err(|e| RegistryError::Billing(e.to_string()))?;
    let tier = PlanTier::parse_strict(tier_str)
        .map_err(|e| RegistryError::Billing(e.to_string()))?;
    if !tier.is_paid() {
        return Err(RegistryError::Billing(format!(
            "payment proof tier must be 'paid' or 'work', got {tier_str:?}"
        )));
    }
    validate_event_id(event_id)?;
    validate_subscription_id(subscription_id)?;
    validate_seq_and_window(seq, issued_at, expires_at)?;

    let rebuilt = format_payment_proof_payload(
        group_id_hex,
        tier,
        event_id,
        subscription_id,
        seq,
        issued_at,
        expires_at,
    )?;
    if rebuilt != payload {
        return Err(RegistryError::Billing(
            "non-canonical payment proof payload encoding".to_owned(),
        ));
    }

    Ok(VerifiedBillingProof {
        kind: BillingProofKind::Payment,
        group_id: GroupId(group_bytes),
        group_id_hex: group_id_hex.to_owned(),
        target_tier: tier,
        event_id: event_id.to_owned(),
        subscription_id: subscription_id.to_owned(),
        billing_seq: seq,
        issued_at,
        expires_at,
    })
}

/// Strictly parses a canonical `hogman-cancel-confirmed/v2` payload and verifies
/// exact canonical round-trip equality.
pub fn parse_cancel_proof_payload(payload: &str) -> Result<VerifiedBillingProof> {
    if !payload.ends_with('\n') {
        return Err(RegistryError::Billing(
            "cancel proof payload missing trailing newline".to_owned(),
        ));
    }
    let body = &payload[..payload.len() - 1];
    let lines: Vec<&str> = body.split('\n').collect();
    if lines.len() != 7 || lines[0] != CANCEL_PROOF_DOMAIN {
        return Err(RegistryError::Billing(
            "unexpected cancel proof payload format".to_owned(),
        ));
    }
    let group_id_hex = lines[1];
    let event_id = lines[2];
    let subscription_id = lines[3];
    let seq: u64 = lines[4]
        .parse()
        .map_err(|_| RegistryError::Billing("invalid seq in cancel proof".to_owned()))?;
    let issued_at: i64 = lines[5]
        .parse()
        .map_err(|_| RegistryError::Billing("invalid issued_at in cancel proof".to_owned()))?;
    let expires_at: i64 = lines[6]
        .parse()
        .map_err(|_| RegistryError::Billing("invalid expires_at in cancel proof".to_owned()))?;

    let group_bytes = decode_lower_hex_fixed::<32>(group_id_hex, "group_id")
        .map_err(|e| RegistryError::Billing(e.to_string()))?;
    validate_event_id(event_id)?;
    validate_subscription_id(subscription_id)?;
    validate_seq_and_window(seq, issued_at, expires_at)?;

    let rebuilt = format_cancel_proof_payload(
        group_id_hex,
        event_id,
        subscription_id,
        seq,
        issued_at,
        expires_at,
    )?;
    if rebuilt != payload {
        return Err(RegistryError::Billing(
            "non-canonical cancel proof payload encoding".to_owned(),
        ));
    }

    Ok(VerifiedBillingProof {
        kind: BillingProofKind::Cancel,
        group_id: GroupId(group_bytes),
        group_id_hex: group_id_hex.to_owned(),
        target_tier: PlanTier::Free,
        event_id: event_id.to_owned(),
        subscription_id: subscription_id.to_owned(),
        billing_seq: seq,
        issued_at,
        expires_at,
    })
}

/// Validates `event_id` against `^[A-Za-z0-9_.-]{1,128}$`.
pub fn validate_event_id(event_id: &str) -> Result<()> {
    let bytes = event_id.as_bytes();
    if bytes.is_empty() || bytes.len() > 128 {
        return Err(RegistryError::Billing(
            "event_id must be 1..=128 characters".to_owned(),
        ));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    {
        return Err(RegistryError::Billing(
            "event_id contains invalid characters".to_owned(),
        ));
    }
    Ok(())
}

/// Validates `subscription_id` against `^sub_[A-Za-z0-9_-]{1,120}$`.
pub fn validate_subscription_id(sub_id: &str) -> Result<()> {
    let Some(rest) = sub_id.strip_prefix("sub_") else {
        return Err(RegistryError::Billing(
            "subscription_id must start with 'sub_'".to_owned(),
        ));
    };
    let bytes = rest.as_bytes();
    if bytes.is_empty() || bytes.len() > 120 {
        return Err(RegistryError::Billing(
            "subscription_id suffix must be 1..=120 characters".to_owned(),
        ));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return Err(RegistryError::Billing(
            "subscription_id contains invalid characters".to_owned(),
        ));
    }
    Ok(())
}

fn validate_seq_and_window(seq: u64, issued_at: i64, expires_at: i64) -> Result<()> {
    if seq == 0 {
        return Err(RegistryError::Billing("seq must be >= 1".to_owned()));
    }
    if issued_at <= 0 || expires_at <= issued_at {
        return Err(RegistryError::Billing(
            "invalid billing proof timestamps".to_owned(),
        ));
    }
    let ttl = expires_at.saturating_sub(issued_at);
    if ttl <= 0 || ttl > MAX_BILLING_PROOF_TTL_SECS {
        return Err(RegistryError::Billing(format!(
            "billing proof TTL {ttl}s outside allowed range (0, {MAX_BILLING_PROOF_TTL_SECS}]"
        )));
    }
    Ok(())
}

/// Parses a single PKIX PEM-encoded Ed25519 public key (`-----BEGIN PUBLIC KEY-----`).
pub fn parse_ed25519_spki_pem(raw: &[u8]) -> Result<VerifyingKey> {
    let text = std::str::from_utf8(raw)
        .map_err(|_| RegistryError::Billing("billing pubkey PEM is not valid UTF-8".to_owned()))?;
    let trimmed = text.trim();
    let header = "-----BEGIN PUBLIC KEY-----";
    let footer = "-----END PUBLIC KEY-----";
    if !trimmed.starts_with(header) || !trimmed.ends_with(footer) {
        return Err(RegistryError::Billing(
            "billing pubkey must be a single PKIX PUBLIC KEY PEM block".to_owned(),
        ));
    }
    let inner = &trimmed[header.len()..trimmed.len() - footer.len()];
    if inner.contains("-----BEGIN") || inner.contains("-----END") {
        return Err(RegistryError::Billing(
            "billing pubkey PEM must contain exactly one block".to_owned(),
        ));
    }
    let b64: String = inner.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    let der = data_encoding::BASE64
        .decode(b64.as_bytes())
        .map_err(|err| RegistryError::Billing(format!("invalid base64 in PEM: {err}")))?;
    if der.len() != ED25519_SPKI_PREFIX.len() + 32 || der[..12] != ED25519_SPKI_PREFIX {
        return Err(RegistryError::Billing(
            "PEM public key is not an Ed25519 SubjectPublicKeyInfo".to_owned(),
        ));
    }
    let mut raw_pk = [0u8; 32];
    raw_pk.copy_from_slice(&der[12..44]);
    VerifyingKey::from_bytes(&raw_pk)
        .map_err(|err| RegistryError::Billing(format!("invalid Ed25519 key in PEM: {err}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Exact Go golden test vector seed, pubkey, payment proof, and cancel proof
    /// verifying 100% byte-for-byte Go↔Rust Ed25519 + canonical payload parity.
    const GOLDEN_SEED_HEX: &str =
        "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";
    const GOLDEN_PUBKEY_HEX: &str =
        "79b5562e8fe654f94078b112e8a98ba7901f853ae695bed7e0e3910bad049664";
    const GOLDEN_GROUP_ID: &str =
        "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";

    const GOLDEN_PAYMENT_PAYLOAD: &str = "hogman-payment-proof-v2\n0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20\nwork\ncs_test_vector_0001\nsub_vector_0001\n7\n1700000000\n1700000900\n";
    const GOLDEN_PAYMENT_SIG_HEX: &str = "7d59c019f135d05879693d88d7aade713fa71c89daea32ab0cb82c7969800eeb03ec0b3e6d7f06ed14419a4dfbd3fd92e10e06143a53ac2f89469d8f74d6e602";

    const GOLDEN_CANCEL_PAYLOAD: &str = "hogman-cancel-confirmed/v2\n0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20\nevt_cancel_vector_0001\nsub_vector_0001\n8\n1700000000\n1700000900\n";
    const GOLDEN_CANCEL_SIG_HEX: &str = "88587cbaf1792c96131afab46ddb53b781feaaa1f19a12c5000200046f497b043112b99273c105695037d919c33250bf0c431af3cadcbf71537af9b00a6f9d09";

    #[test]
    fn golden_go_rust_billing_proof_parity() {
        let seed_bytes = decode_lower_hex_fixed::<32>(GOLDEN_SEED_HEX, "seed").unwrap();
        let sk = SigningKey::from_bytes(&seed_bytes);
        assert_eq!(hex::encode(sk.verifying_key().to_bytes()), GOLDEN_PUBKEY_HEX);

        let verifier = BillingProofVerifier::from_pubkey_hex(GOLDEN_PUBKEY_HEX).unwrap();
        let now = 1_700_000_100;

        // 1. Verify exact Go-signed payment proof vector + verify Rust signing produces exact same bytes.
        let pay_req = SetPlanTierRequest {
            group_id: GOLDEN_GROUP_ID.to_owned(),
            tier: "work".to_owned(),
            proof_type: "payment".to_owned(),
            proof_payload: GOLDEN_PAYMENT_PAYLOAD.to_owned(),
            signature_hex: GOLDEN_PAYMENT_SIG_HEX.to_owned(),
            event_id: "cs_test_vector_0001".to_owned(),
            subscription_id: "sub_vector_0001".to_owned(),
            billing_seq: 7,
        };
        let verified_pay = verifier.verify_request(&pay_req, now).unwrap();
        assert_eq!(verified_pay.kind, BillingProofKind::Payment);
        assert_eq!(verified_pay.target_tier, PlanTier::Work);
        assert_eq!(verified_pay.billing_seq, 7);

        let rust_signed_pay = sign_payment_set_plan_tier_request(
            &sk,
            GOLDEN_GROUP_ID,
            PlanTier::Work,
            "cs_test_vector_0001",
            "sub_vector_0001",
            7,
            1_700_000_000,
            1_700_000_900,
        )
        .unwrap();
        assert_eq!(rust_signed_pay.proof_payload, GOLDEN_PAYMENT_PAYLOAD);
        assert_eq!(rust_signed_pay.signature_hex, GOLDEN_PAYMENT_SIG_HEX);

        // 2. Verify exact Go-signed cancel proof vector + verify Rust signing produces exact same bytes.
        let cancel_req = SetPlanTierRequest {
            group_id: GOLDEN_GROUP_ID.to_owned(),
            tier: "free".to_owned(),
            proof_type: "cancel".to_owned(),
            proof_payload: GOLDEN_CANCEL_PAYLOAD.to_owned(),
            signature_hex: GOLDEN_CANCEL_SIG_HEX.to_owned(),
            event_id: "evt_cancel_vector_0001".to_owned(),
            subscription_id: "sub_vector_0001".to_owned(),
            billing_seq: 8,
        };
        let verified_cancel = verifier.verify_request(&cancel_req, now).unwrap();
        assert_eq!(verified_cancel.kind, BillingProofKind::Cancel);
        assert_eq!(verified_cancel.target_tier, PlanTier::Free);
        assert_eq!(verified_cancel.billing_seq, 8);

        let rust_signed_cancel = sign_cancel_set_plan_tier_request(
            &sk,
            GOLDEN_GROUP_ID,
            "evt_cancel_vector_0001",
            "sub_vector_0001",
            8,
            1_700_000_000,
            1_700_000_900,
        )
        .unwrap();
        assert_eq!(rust_signed_cancel.proof_payload, GOLDEN_CANCEL_PAYLOAD);
        assert_eq!(rust_signed_cancel.signature_hex, GOLDEN_CANCEL_SIG_HEX);

        // 3. Reject expired, future-skewed, tampered, and PKIX PEM round-trip check.
        assert!(verifier.verify_request(&pay_req, 1_700_000_901).is_err());
        assert!(verifier.verify_request(&pay_req, 1_699_999_800).is_err());

        let mut tampered = pay_req.clone();
        tampered.tier = "paid".to_owned();
        assert!(verifier.verify_request(&tampered, now).is_err());

        // Verify PKIX PEM parsing produces identical verifier.
        let mut spki = Vec::with_capacity(44);
        spki.extend_from_slice(&ED25519_SPKI_PREFIX);
        spki.extend_from_slice(&sk.verifying_key().to_bytes());
        let pem = format!(
            "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
            data_encoding::BASE64.encode(&spki)
        );
        let pem_verifier = BillingProofVerifier::from_pem_or_hex(&pem).unwrap();
        assert!(pem_verifier.verify_request(&pay_req, now).is_ok());
        assert!(pem_verifier.verify_request(&cancel_req, now).is_ok());
    }

    #[test]
    fn rejects_invalid_fields_and_non_canonical_payloads() {
        let seed_bytes = decode_lower_hex_fixed::<32>(GOLDEN_SEED_HEX, "seed").unwrap();
        let sk = SigningKey::from_bytes(&seed_bytes);
        let verifier = BillingProofVerifier::from_pubkey_hex(GOLDEN_PUBKEY_HEX).unwrap();
        let now = 1_700_000_100;

        // Invalid subscription_id (missing sub_ prefix).
        assert!(validate_subscription_id("not_a_sub").is_err());
        assert!(validate_subscription_id("sub_").is_err());
        assert!(validate_subscription_id("sub_valid-123_abc").is_ok());

        // Invalid event_id.
        assert!(validate_event_id("").is_err());
        assert!(validate_event_id("evt with space").is_err());
        assert!(validate_event_id("evt_ok.1-2").is_ok());

        // TTL > 1800 rejected.
        assert!(
            format_payment_proof_payload(
                GOLDEN_GROUP_ID,
                PlanTier::Paid,
                "evt_1",
                "sub_1",
                1,
                1_700_000_000,
                1_700_001_801,
            )
            .is_err()
        );

        // Non-canonical leading zero on seq rejected even if validly signed!
        let bad_payload = format!(
            "{PAYMENT_PROOF_DOMAIN}\n{GOLDEN_GROUP_ID}\npaid\nevt_1\nsub_1\n07\n1700000000\n1700000900\n"
        );
        let sig = sk.sign(bad_payload.as_bytes());
        let bad_req = SetPlanTierRequest {
            group_id: GOLDEN_GROUP_ID.to_owned(),
            tier: "paid".to_owned(),
            proof_type: "payment".to_owned(),
            proof_payload: bad_payload,
            signature_hex: hex::encode(sig.to_bytes()),
            event_id: "evt_1".to_owned(),
            subscription_id: "sub_1".to_owned(),
            billing_seq: 7,
        };
        assert!(verifier.verify_request(&bad_req, now).is_err());
    }
}
