//! 1-key `hoginv_` token encoding, versioned `blake3::derive_key` KDFs,
//! handle normalization, and 6-digit verify codes.

use data_encoding::BASE64URL_NOPAD;
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use super::{
    BindKey, FetchToken, FetchTokenHash, INVITE_BIND_KDF_CONTEXT, INVITE_FETCH_HASH_KDF_CONTEXT,
    INVITE_FETCH_KDF_CONTEXT, INVITE_ID_KDF_CONTEXT, INVITE_META_KDF_CONTEXT,
    INVITE_SUBMIT_HASH_KDF_CONTEXT, INVITE_SUBMIT_KDF_CONTEXT, INVITE_TOKEN_PREFIX,
    INVITE_TOKEN_VERSION_V1, INVITE_VERIFY_CODE_KDF_CONTEXT, InviteId, InviteSecret,
    MAX_MEMBER_HANDLE_LEN, SubmitToken, SubmitTokenHash,
};
use crate::crypto::Ed25519PublicKey;
use crate::{DagError, INVITE_ID_LEN, Result};

/// Raw payload byte length inside a `hoginv_` token (`1` version byte + `32` secret bytes).
const INVITE_TOKEN_RAW_LEN: usize = 33;

/// Formats an [`InviteSecret`] as a 1-key token:
/// `"hoginv_" || base64url_nopad([INVITE_TOKEN_VERSION_V1] || secret)`.
pub fn format_invite_token(secret: &InviteSecret) -> String {
    let mut raw = [0u8; INVITE_TOKEN_RAW_LEN];
    raw[0] = INVITE_TOKEN_VERSION_V1;
    raw[1..INVITE_TOKEN_RAW_LEN].copy_from_slice(secret.as_bytes());
    let encoded = BASE64URL_NOPAD.encode(&raw);
    raw.zeroize();
    format!("{INVITE_TOKEN_PREFIX}{encoded}")
}

/// Strictly parses a 1-key `hoginv_` invite token:
/// - Trims surrounding whitespace
/// - Requires exact `"hoginv_"` prefix
/// - Decodes canonical unpadded RFC 4648 URL-safe Base64 (rejecting padding & non-canonical bits)
/// - Requires exact 33 decoded bytes with version byte `0x01`
/// - Rejects an all-zero 32-byte secret
pub fn parse_invite_token(raw: &str) -> Result<InviteSecret> {
    let trimmed = raw.trim();
    let Some(encoded) = trimmed.strip_prefix(INVITE_TOKEN_PREFIX) else {
        return Err(DagError::InvalidInvite(format!(
            "invite token must start with {INVITE_TOKEN_PREFIX:?}"
        )));
    };
    let mut decoded = BASE64URL_NOPAD
        .decode(encoded.as_bytes())
        .map_err(|e| DagError::InvalidInvite(format!("invalid base64url invite token: {e}")))?;

    if decoded.len() != INVITE_TOKEN_RAW_LEN {
        let len = decoded.len();
        decoded.zeroize();
        return Err(DagError::InvalidInvite(format!(
            "invite token payload must be {INVITE_TOKEN_RAW_LEN} bytes, got {len}"
        )));
    }
    if BASE64URL_NOPAD.encode(&decoded) != encoded {
        decoded.zeroize();
        return Err(DagError::InvalidInvite(
            "non-canonical base64url encoding in invite token".to_owned(),
        ));
    }
    if decoded[0] != INVITE_TOKEN_VERSION_V1 {
        let ver = decoded[0];
        decoded.zeroize();
        return Err(DagError::InvalidInvite(format!(
            "unsupported invite token version 0x{ver:02x} (expected 0x{INVITE_TOKEN_VERSION_V1:02x})"
        )));
    }

    let mut secret_bytes = [0u8; 32];
    secret_bytes.copy_from_slice(&decoded[1..INVITE_TOKEN_RAW_LEN]);
    decoded.zeroize();

    if bool::from(secret_bytes.ct_eq(&[0u8; 32])) {
        secret_bytes.zeroize();
        return Err(DagError::InvalidInvite(
            "invite secret must not be all zeros".to_owned(),
        ));
    }

    let secret = InviteSecret::from_bytes(secret_bytes);
    secret_bytes.zeroize();
    Ok(secret)
}

/// Derives `invite_id = blake3::derive_key("hogman v2 2026 invite id", secret)[..16]`.
pub fn derive_invite_id(secret: &InviteSecret) -> InviteId {
    let derived = blake3::derive_key(INVITE_ID_KDF_CONTEXT, secret.as_bytes());
    let mut id = [0u8; INVITE_ID_LEN];
    id.copy_from_slice(&derived[..INVITE_ID_LEN]);
    InviteId(id)
}

/// Derives `fetch_token = blake3::derive_key("hogman v2 2026 invite fetch", secret)`.
pub fn derive_fetch_token(secret: &InviteSecret) -> FetchToken {
    FetchToken::from_bytes(blake3::derive_key(
        INVITE_FETCH_KDF_CONTEXT,
        secret.as_bytes(),
    ))
}

/// Computes `blake3::derive_key("hogman v2 2026 invite fetch hash", token)`.
pub fn hash_fetch_token(token: &FetchToken) -> FetchTokenHash {
    FetchTokenHash(blake3::derive_key(
        INVITE_FETCH_HASH_KDF_CONTEXT,
        token.as_bytes(),
    ))
}

/// Constant-time verification of a bundle `fetch_token` against the registry's stored [`FetchTokenHash`].
pub fn verify_fetch_token(
    presented: &FetchToken,
    registered_hash: &FetchTokenHash,
) -> Result<()> {
    let computed = hash_fetch_token(presented);
    if computed.ct_eq(registered_hash) {
        Ok(())
    } else {
        Err(DagError::InvalidInvite(
            "invite fetch_token hash mismatch".to_owned(),
        ))
    }
}

/// Derives `submit_token = blake3::derive_key("hogman v2 2026 invite submit", secret)`.
pub fn derive_submit_token(invite_secret: &InviteSecret) -> SubmitToken {
    SubmitToken::from_bytes(blake3::derive_key(
        INVITE_SUBMIT_KDF_CONTEXT,
        invite_secret.as_bytes(),
    ))
}

/// Computes `blake3::derive_key("hogman v2 2026 invite submit hash", token)`.
pub fn hash_submit_token(submit_token: &SubmitToken) -> SubmitTokenHash {
    SubmitTokenHash(blake3::derive_key(
        INVITE_SUBMIT_HASH_KDF_CONTEXT,
        submit_token.as_bytes(),
    ))
}

/// Alias for [`hash_submit_token`] computing the registry-stored Step-2 token hash.
#[inline]
pub fn compute_submit_token_hash(submit_token: &SubmitToken) -> SubmitTokenHash {
    hash_submit_token(submit_token)
}

/// Constant-time verification of a Step-2 `submit_token` against the registry's
/// stored [`SubmitTokenHash`].
pub fn verify_submit_token(
    presented: &SubmitToken,
    registered_hash: &SubmitTokenHash,
) -> Result<()> {
    let computed = hash_submit_token(presented);
    if computed.ct_eq(registered_hash) {
        Ok(())
    } else {
        Err(DagError::InvalidInvite(
            "invite submit_token hash mismatch".to_owned(),
        ))
    }
}

/// Derives `bind_key = blake3::derive_key("hogman v2 2026 invite bind", secret)`.
pub fn derive_bind_key(invite_secret: &InviteSecret) -> BindKey {
    BindKey::from_bytes(blake3::derive_key(
        INVITE_BIND_KDF_CONTEXT,
        invite_secret.as_bytes(),
    ))
}

/// Derives `invite_meta_key = blake3::derive_key("hogman v2 2026 invite meta", secret)`.
pub fn derive_invite_meta_key(secret: &InviteSecret) -> [u8; 32] {
    blake3::derive_key(INVITE_META_KDF_CONTEXT, secret.as_bytes())
}

/// Normalizes and validates a pen member handle:
/// - Trims leading/trailing ASCII whitespace (`' '`, `'\t'`, `'\n'`, `'\x0C'`, `'\r'`)
/// - Lowercases ASCII letters
/// - Requires `1..=32` characters strictly in `[a-z0-9_-]` starting with `[a-z0-9]`
/// - Rejects control chars, Unicode BiDi/line controls, internal spaces, and non-ASCII characters
pub fn normalize_member_handle(raw: &str) -> Result<String> {
    let norm = raw.trim_ascii().to_ascii_lowercase();
    if norm.is_empty() || norm.len() > MAX_MEMBER_HANDLE_LEN {
        return Err(DagError::InvalidName(format!(
            "member handle must be 1..={MAX_MEMBER_HANDLE_LEN} ASCII characters, got {}",
            norm.len()
        )));
    }
    let bytes = norm.as_bytes();
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return Err(DagError::InvalidName(format!(
            "member handle {norm:?} must start with [a-z0-9]"
        )));
    }
    if !bytes
        .iter()
        .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
    {
        return Err(DagError::InvalidName(format!(
            "member handle {norm:?} may contain only [a-z0-9_-]"
        )));
    }
    Ok(norm)
}

/// Derives the 6-digit out-of-band verification code (`0..1_000_000`) committing to
/// `(bind_key, device_pubkey, requested_server, normalized_handle)`:
///
/// `input = bind_key (32B) || device_pubkey (32B) || [requested_server as u8] || normalized_handle.as_bytes()`
/// `digest = blake3::derive_key("hogman v2 2026 invite verify code", &input)`
/// `(u64::from_be_bytes(digest[..8]) % 1_000_000) as u32`
pub fn derive_invite_verify_code(
    bind_key: &BindKey,
    device_pubkey: &Ed25519PublicKey,
    normalized_handle: &str,
    requested_server: bool,
) -> u32 {
    let mut hasher = blake3::Hasher::new_derive_key(INVITE_VERIFY_CODE_KDF_CONTEXT);
    hasher.update(bind_key.as_bytes());
    hasher.update(device_pubkey.as_bytes());
    hasher.update(&[u8::from(requested_server)]);
    hasher.update(normalized_handle.as_bytes());
    let digest = hasher.finalize();
    let mut first8 = [0u8; 8];
    first8.copy_from_slice(&digest.as_bytes()[..8]);
    (u64::from_be_bytes(first8) % 1_000_000) as u32
}

/// Formats a 6-digit verification code (`0..1_000_000`) as `"DDD-DDD"`.
pub fn format_verify_code(code: u32) -> String {
    format!("{:03}-{:03}", code / 1000, code % 1000)
}

/// Strictly parses a 6-digit verification code in `"DDD-DDD"` or `"DDDDDD"` format
/// (6 ASCII digits only; rejects everything else).
pub fn parse_verify_code(raw: &str) -> Result<u32> {
    let trimmed = raw.trim();
    let bytes = trimmed.as_bytes();
    let digits: [u8; 6] = match bytes.len() {
        6 => bytes.try_into().expect("checked len 6"),
        7 if bytes[3] == b'-' => [
            bytes[0], bytes[1], bytes[2], bytes[4], bytes[5], bytes[6],
        ],
        _ => {
            return Err(DagError::InvalidInvite(
                "verify code must be 6 ASCII digits in DDD-DDD or DDDDDD format".to_owned(),
            ));
        }
    };
    if !digits.iter().all(u8::is_ascii_digit) {
        return Err(DagError::InvalidInvite(
            "verify code must contain only ASCII digits".to_owned(),
        ));
    }
    let mut value: u32 = 0;
    for d in digits {
        value = value * 10 + u32::from(d - b'0');
    }
    Ok(value)
}

pub(super) fn validate_canonical_handle(field: &str, handle: &str) -> Result<()> {
    let norm = normalize_member_handle(handle)?;
    if norm != handle {
        return Err(DagError::InvalidInvite(format!(
            "{field} {handle:?} must be canonical normalized form {norm:?}"
        )));
    }
    Ok(())
}
