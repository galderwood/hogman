//! Domain-separated 1-key 2-step invite protocol preventing registry MITM key
//! substitution and keeping invitee metadata (`handle`, `device_name`,
//! `requested_server`) encrypted end-to-end between Owner and Invitee.
//!
//! A single 32-byte random `InviteSecret` (encoded as `hoginv_<base64url(0x01 || secret)>`)
//! derives all sub-keys via versioned `blake3::derive_key` KDFs:
//! - `invite_id = blake3::derive_key("hogman v2 2026 invite id", secret)[..16]`
//! - `fetch_token = blake3::derive_key("hogman v2 2026 invite fetch", secret)`
//!   (hash stored on registry to serve the encrypted `InviteBundle` read-only)
//! - `submit_token = blake3::derive_key("hogman v2 2026 invite submit", secret)`
//!   (hash stored on registry to authenticate single-use Step-2 POST)
//! - `bind_key = blake3::derive_key("hogman v2 2026 invite bind", secret)`
//!   (NEVER sent to registry; computes keyed BLAKE3 `bind_mac` and 6-digit verify code)
//! - `invite_meta_key = blake3::derive_key("hogman v2 2026 invite meta", secret)`
//!   (NEVER sent to registry; encrypts `InviteBundle` and `InviteSubmissionMeta` with
//!   `XChaCha20-Poly1305`)

use std::fmt;

use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::crypto::random_bytes;
use crate::{DagError, INVITE_ID_LEN, Result};

mod bundle;
mod device_add;
mod kdf;
mod submission;

pub use bundle::{
    EncryptedInviteBundle, INVITE_BUNDLE_OWNER_SIG_DOMAIN, INVITE_BUNDLE_REQUESTER_SIG_DOMAIN,
    InviteBundle, decrypt_invite_bundle, encrypt_invite_bundle,
};
pub use device_add::{
    DEVICE_ADD_AAD_DOMAIN, DEVICE_ADD_CT_LEN, DEVICE_ADD_ENVELOPE_SIG_DOMAIN,
    DEVICE_ADD_ENVELOPE_VERSION_V1, DEVICE_ADD_ENVELOPE_VERSION_V2, DEVICE_ADD_KEM_DOMAIN,
    DEVICE_ADD_SECRETS_LEN, DOOR_DEVICE_ADD_PADDED_LEN, DeviceAddOwnerSecrets,
    DoorDeviceAddPayload, MAX_DEVICE_ADD_V2_CT_LEN, SealedDeviceAddEnvelope,
    seal_device_add_envelope, seal_door_device_add_envelope,
};
pub use kdf::{
    compute_submit_token_hash, derive_bind_key, derive_fetch_token, derive_invite_id,
    derive_invite_meta_key, derive_invite_verify_code, derive_submit_token, format_invite_token,
    format_verify_code, hash_fetch_token, hash_submit_token, normalize_member_handle,
    parse_invite_token, parse_verify_code, verify_fetch_token, verify_submit_token,
};
pub use submission::{
    EncryptedSubmissionMeta, InviteSubmission, InviteSubmissionMeta, compute_bind_mac,
    decrypt_submission_meta, encrypt_submission_meta,
};

use kdf::validate_canonical_handle;

/// Prefix for 1-key V2 invite tokens (`hoginv_<base64url(0x01 || secret)>`).
pub const INVITE_TOKEN_PREFIX: &str = "hoginv_";

/// Format version byte for V1 `hoginv_` invite tokens and AEAD envelopes.
pub const INVITE_TOKEN_VERSION_V1: u8 = 0x01;

/// Maximum canonical CBOR byte size of an [`EncryptedInviteBundle`] (`4096` bytes).
pub const INVITE_BUNDLE_MAX_BYTES: usize = 4096;

/// Fixed plaintext padding buckets (in bytes) applied to [`InviteBundle`] before AEAD sealing
/// (`#4419 85a-L2`). Even the largest bucket (`3840` B + 16 B tag + CBOR envelope) fits strictly
/// within [`INVITE_BUNDLE_MAX_BYTES`] (`4096` B).
pub const INVITE_BUNDLE_PAD_BUCKETS: &[usize] = &[512, 1024, 2048, 3840];

/// Maximum canonical CBOR byte size of an [`EncryptedSubmissionMeta`] (`1024` bytes).
pub const INVITE_SUBMISSION_META_MAX_BYTES: usize = 1024;

/// Fixed plaintext padding buckets (in bytes) applied to [`InviteSubmissionMeta`] before AEAD
/// sealing (`#4419 85a-L2`). Even the largest bucket (`960` B + 16 B tag + CBOR envelope) fits
/// strictly within [`INVITE_SUBMISSION_META_MAX_BYTES`] (`1024` B).
pub const INVITE_SUBMISSION_META_PAD_BUCKETS: &[usize] = &[256, 512, 960];

/// Domain separator prefixed to keyed BLAKE3 [`InviteBindMac`] input (`#4419 85a-N1`).
pub const INVITE_BIND_MAC_DOMAIN: &[u8] = b"hogman-v2-invite-bind-mac\x01";

/// Maximum invite TTL in seconds (`7` days).
pub const MAX_INVITE_TTL_SECS: i64 = 7 * 86_400;

/// Maximum normalized member handle length in ASCII bytes.
pub const MAX_MEMBER_HANDLE_LEN: usize = 32;

/// `blake3::derive_key` context for deriving the 16-byte `InviteId`.
pub const INVITE_ID_KDF_CONTEXT: &str = "hogman v2 2026 invite id";

/// `blake3::derive_key` context for deriving the 32-byte `FetchToken`.
pub const INVITE_FETCH_KDF_CONTEXT: &str = "hogman v2 2026 invite fetch";

/// `blake3::derive_key` context for hashing a `FetchToken` into `FetchTokenHash`.
pub const INVITE_FETCH_HASH_KDF_CONTEXT: &str = "hogman v2 2026 invite fetch hash";

/// `blake3::derive_key` context for deriving the 32-byte `SubmitToken`.
pub const INVITE_SUBMIT_KDF_CONTEXT: &str = "hogman v2 2026 invite submit";

/// `blake3::derive_key` context for hashing a `SubmitToken` into `SubmitTokenHash`.
pub const INVITE_SUBMIT_HASH_KDF_CONTEXT: &str = "hogman v2 2026 invite submit hash";

/// `blake3::derive_key` context for deriving the 32-byte registry-blind `BindKey`.
pub const INVITE_BIND_KDF_CONTEXT: &str = "hogman v2 2026 invite bind";

/// `blake3::derive_key` context for deriving the 32-byte registry-blind `invite_meta_key`.
pub const INVITE_META_KDF_CONTEXT: &str = "hogman v2 2026 invite meta";

/// `blake3::derive_key` context for deriving the out-of-band 6-digit verify code.
pub const INVITE_VERIFY_CODE_KDF_CONTEXT: &str = "hogman v2 2026 invite verify code";

/// AEAD Associated Data domain prefix for [`EncryptedInviteBundle`].
pub const INVITE_BUNDLE_AAD_DOMAIN: &[u8] = b"hogman-v2-invite-bundle";

/// AEAD Associated Data domain prefix for [`EncryptedSubmissionMeta`].
pub const INVITE_SUBMISSION_META_AAD_DOMAIN: &[u8] = b"hogman-v2-invite-submission-meta";

pub(super) mod serde_fixed {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<const N: usize, S: Serializer>(
        bytes: &[u8; N],
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            serializer.serialize_str(&hex::encode(bytes))
        } else {
            serde_bytes::serialize(bytes.as_slice(), serializer)
        }
    }

    pub fn deserialize<'de, const N: usize, D: Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<[u8; N], D::Error> {
        if deserializer.is_human_readable() {
            let s = String::deserialize(deserializer)?;
            let raw = hex::decode(&s).map_err(serde::de::Error::custom)?;
            raw.try_into().map_err(|v: Vec<u8>| {
                serde::de::Error::invalid_length(v.len(), &format!("{N}").as_str())
            })
        } else {
            let raw: serde_bytes::ByteBuf = Deserialize::deserialize(deserializer)?;
            raw.into_vec().try_into().map_err(|v: Vec<u8>| {
                serde::de::Error::invalid_length(v.len(), &format!("{N}").as_str())
            })
        }
    }
}

/// 16-byte invite identifier (derived via [`derive_invite_id`] or randomly generated).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct InviteId(
    #[serde(
        serialize_with = "serde_fixed::serialize",
        deserialize_with = "serde_fixed::deserialize"
    )]
    pub [u8; INVITE_ID_LEN],
);

impl InviteId {
    /// Generates a fresh 16-byte random `InviteId`.
    pub fn generate() -> Result<Self> {
        Ok(Self(random_bytes()?))
    }

    /// Wraps raw 16 bytes.
    #[inline]
    pub const fn from_bytes(bytes: [u8; INVITE_ID_LEN]) -> Self {
        Self(bytes)
    }

    /// Returns the raw 16 bytes.
    #[inline]
    pub const fn as_bytes(&self) -> &[u8; INVITE_ID_LEN] {
        &self.0
    }

    /// Encodes as 32 lowercase hex characters.
    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }
}

impl fmt::Debug for InviteId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "InviteId({})", hex::encode(self.0))
    }
}

/// 32-byte random out-of-band invite secret, zeroized on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct InviteSecret {
    bytes: [u8; 32],
}

impl fmt::Debug for InviteSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InviteSecret").finish_non_exhaustive()
    }
}

impl InviteSecret {
    /// Generates a fresh non-zero 32-byte random invite secret using OS CSPRNG.
    pub fn generate() -> Result<Self> {
        let bytes: [u8; 32] = random_bytes()?;
        if bool::from(bytes.ct_eq(&[0u8; 32])) {
            return Err(DagError::Crypto(
                "OS CSPRNG returned all-zero InviteSecret".to_owned(),
            ));
        }
        Ok(Self { bytes })
    }

    /// Wraps a raw 32-byte invite secret.
    #[inline]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self { bytes }
    }

    /// Returns the raw 32-byte secret.
    #[inline]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.bytes
    }

    /// Formats this secret as a canonical `hoginv_...` 1-key invite token.
    pub fn to_token_string(&self) -> String {
        format_invite_token(self)
    }

    /// Parses a canonical `hoginv_...` 1-key invite token into an [`InviteSecret`].
    pub fn from_token_string(raw: &str) -> Result<Self> {
        parse_invite_token(raw)
    }

    /// Derives the deterministic 16-byte [`InviteId`] for this secret.
    pub fn invite_id(&self) -> InviteId {
        derive_invite_id(self)
    }

    /// Derives the read-only bundle [`FetchToken`] for this secret.
    pub fn fetch_token(&self) -> FetchToken {
        derive_fetch_token(self)
    }

    /// Derives the Step-2 [`SubmitToken`] for this secret.
    pub fn submit_token(&self) -> SubmitToken {
        derive_submit_token(self)
    }

    /// Derives the registry-blind [`BindKey`] for this secret.
    pub fn bind_key(&self) -> BindKey {
        derive_bind_key(self)
    }

    /// Derives the registry-blind 32-byte `invite_meta_key` for bundle/meta AEAD encryption.
    pub fn meta_key(&self) -> [u8; 32] {
        derive_invite_meta_key(self)
    }
}

/// 32-byte read-only bearer token used to fetch an [`EncryptedInviteBundle`] from `hogman-registry`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct FetchToken {
    bytes: [u8; 32],
}

impl fmt::Debug for FetchToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FetchToken").finish_non_exhaustive()
    }
}

impl FetchToken {
    /// Wraps raw 32-byte fetch token.
    #[inline]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self { bytes }
    }

    /// Returns raw 32 bytes.
    #[inline]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.bytes
    }

    /// Computes [`FetchTokenHash`] for registry storage / verification.
    pub fn hash(&self) -> FetchTokenHash {
        hash_fetch_token(self)
    }
}

/// Registry-stored hash of a [`FetchToken`] (`blake3::derive_key("hogman v2 2026 invite fetch hash", token)`).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct FetchTokenHash(
    #[serde(
        serialize_with = "serde_fixed::serialize",
        deserialize_with = "serde_fixed::deserialize"
    )]
    pub [u8; 32],
);

impl FetchTokenHash {
    /// Wraps raw 32 bytes.
    #[inline]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Returns raw 32 bytes.
    #[inline]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Constant-time equality comparison.
    #[inline]
    pub fn ct_eq(&self, other: &Self) -> bool {
        bool::from(self.0.ct_eq(&other.0))
    }
}

impl fmt::Debug for FetchTokenHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "FetchTokenHash({})", hex::encode(self.0))
    }
}

/// Step-2 bearer submission token presented by the invitee to `hogman-registry`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SubmitToken {
    bytes: [u8; 32],
}

impl fmt::Debug for SubmitToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SubmitToken").finish_non_exhaustive()
    }
}

impl SubmitToken {
    /// Wraps raw 32-byte submit token.
    #[inline]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self { bytes }
    }

    /// Returns raw 32 bytes.
    #[inline]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.bytes
    }

    /// Computes [`SubmitTokenHash`] for registry storage / verification.
    pub fn hash(&self) -> SubmitTokenHash {
        hash_submit_token(self)
    }
}

/// Registry-stored hash of a [`SubmitToken`] (`blake3::derive_key("hogman v2 2026 invite submit hash", token)`).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct SubmitTokenHash(
    #[serde(
        serialize_with = "serde_fixed::serialize",
        deserialize_with = "serde_fixed::deserialize"
    )]
    pub [u8; 32],
);

impl SubmitTokenHash {
    /// Wraps raw 32 bytes.
    #[inline]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Returns raw 32 bytes.
    #[inline]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Constant-time equality comparison.
    #[inline]
    pub fn ct_eq(&self, other: &Self) -> bool {
        bool::from(self.0.ct_eq(&other.0))
    }
}

impl fmt::Debug for SubmitTokenHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SubmitTokenHash({})", hex::encode(self.0))
    }
}

/// Registry-blind 32-byte MAC key derived via `blake3::derive_key("hogman v2 2026 invite bind", secret)`,
/// zeroized on drop and NEVER transmitted to `hogman-registry`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct BindKey {
    bytes: [u8; 32],
}

impl fmt::Debug for BindKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BindKey").finish_non_exhaustive()
    }
}

impl BindKey {
    /// Wraps a raw 32-byte registry-blind MAC key.
    #[inline]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self { bytes }
    }

    /// Returns raw 32-byte MAC key.
    #[inline]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.bytes
    }
}

/// 32-byte keyed BLAKE3 MAC authenticating the invitee's key bundle and encrypted
/// submission metadata to the Owner.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct InviteBindMac(
    #[serde(
        serialize_with = "serde_fixed::serialize",
        deserialize_with = "serde_fixed::deserialize"
    )]
    pub [u8; 32],
);

impl InviteBindMac {
    /// Returns raw 32 bytes.
    #[inline]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Constant-time comparison.
    #[inline]
    pub fn ct_eq(&self, other: &Self) -> bool {
        bool::from(self.0.ct_eq(&other.0))
    }
}

impl fmt::Debug for InviteBindMac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "InviteBindMac({})", hex::encode(self.0))
    }
}
