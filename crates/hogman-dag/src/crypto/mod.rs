//! Cryptographic primitives, Ed25519 strict verification, per-pen HKDF transport
//! key derivation, post-quantum hybrid `X25519 + ML-KEM-768` (`aws-lc-rs`) `GMK`
//! wrapping, `key_commit`, and Layer-1 `GMK` directory encryption.

mod directory;
mod host_shares;
mod hybrid_kem;
mod hybrid_seal;
mod keys;
mod padding;
mod signed_directory;
mod types;
mod wrap;

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Deserializer, Serializer};

use crate::{DagError, Result};

pub use directory::{
    DIRECTORY_SNAPSHOT_SIGNING_CONTEXT, DefaultDeviceNameProposal, DirectorySnapshot,
    EncryptedDirectory, MAX_DEVICE_NAME_LEN, MAX_DIRECTORY_CIPHERTEXT_BYTES,
    MAX_DIRECTORY_DISPLAY_LEN, MAX_DIRECTORY_RELAY_URL_BYTES, MAX_DIRECTORY_RELAY_URLS,
    MAX_RETIRED_HANDLES, MEMBER_ID_LEN, MemberProfile, ShareDefinition, decrypt_directory,
    decrypt_directory_bytes, encrypt_directory, encrypt_directory_bytes,
    format_device_name_for_render, is_forbidden_display_char, is_safe_device_name_display,
    normalize_and_validate_device_name, propose_default_device_name_from_hostname,
    sanitize_default_device_name_from_hostname, sanitize_device_name_for_render,
    validate_directory_display_str, validate_relay_url,
};
pub use host_shares::{
    GameProtocol, HOST_SHARES_AAD_DOMAIN, HOST_SHARES_AEAD_KEY_CONTEXT, HOST_SHARES_MAX_BYTES,
    HOST_SHARES_MAX_ENTRIES, HOST_SHARES_MIN_GAME_PORT, HOST_SHARES_PAD_BUCKETS,
    HOST_SHARES_SIGNING_CONTEXT, HOST_SHARES_VERSION_V1, HostShareEntry, HostShareKind,
    HostSharesPayload, SignedHostShares, derive_host_shares_key, encrypt_and_sign_host_shares,
    verify_and_decrypt_host_shares,
};
pub use hybrid_kem::{
    HybridKemKeyPair, HybridKemPublicKey, MlKem768KeyPair, X25519SecretKey, compute_owner_ek_hash,
    validate_mlkem_ek, validate_x25519_public_key,
};
pub use hybrid_seal::{
    AEAD_TAG_LEN, HYBRID_SEAL_AAD_HASH_DOMAIN, HYBRID_SEAL_KDF_CONTEXT, HybridSealedBox,
    MAX_HYBRID_SEALED_BOX_BYTES,
};
pub(crate) use hybrid_seal::{open_hybrid_raw, seal_hybrid_raw};
pub use keys::{
    DeviceKeyPop, Ed25519SecretKey, derive_pen_transport_key, sign_device_pop, verify_device_pop,
};
pub(crate) use keys::verify_device_pop_with_validated_ek;
pub use padding::{PAD_LEN_PREFIX_BYTES, pad_to_buckets, unpad_from_buckets};
pub use signed_directory::{DirectorySnapshotBody, SignedDirectorySnapshot};
pub use types::{
    Ed25519PublicKey, Ed25519Signature, EntryHash, GrantId, GroupId, KeyCommit,
    MlKem768EncapsulationKey, SigAlg, WrapAlg, X25519PublicKey,
};
pub use wrap::{Gmk, WRAPPED_GMK_CT_LEN, WrappedGmk, compute_key_commit, unwrap_gmk, wrap_gmk};

/// Fills a fixed-size byte array from the OS CSPRNG (`aws-lc-rs::rand::SystemRandom`).
pub fn random_bytes<const N: usize>() -> Result<[u8; N]> {
    let mut out = [0u8; N];
    SystemRandom::new()
        .fill(&mut out)
        .map_err(|_| DagError::Crypto("OS CSPRNG fill failed".to_owned()))?;
    Ok(out)
}

/// Helper to serialize fixed byte arrays as hex for human-readable formats (JSON)
/// and raw byte strings for binary formats (CBOR).
pub(crate) fn serialize_fixed_bytes<const N: usize, S: Serializer>(
    bytes: &[u8; N],
    serializer: S,
) -> std::result::Result<S::Ok, S::Error> {
    if serializer.is_human_readable() {
        serializer.serialize_str(&hex::encode(bytes))
    } else {
        serde_bytes::serialize(bytes.as_slice(), serializer)
    }
}

pub(crate) fn deserialize_fixed_bytes<'de, const N: usize, D: Deserializer<'de>>(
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

/// Helper to serialize `Option<[u8; N]>` as optional lowercase hex for human-readable
/// formats (JSON) and optional raw byte strings for binary formats (CBOR).
pub(crate) fn serialize_opt_fixed_bytes<const N: usize, S: Serializer>(
    opt: &Option<[u8; N]>,
    serializer: S,
) -> std::result::Result<S::Ok, S::Error> {
    match opt {
        Some(bytes) => {
            if serializer.is_human_readable() {
                serializer.serialize_some(&hex::encode(bytes))
            } else {
                serializer.serialize_some(serde_bytes::Bytes::new(bytes.as_slice()))
            }
        }
        None => serializer.serialize_none(),
    }
}

pub(crate) fn deserialize_opt_fixed_bytes<'de, const N: usize, D: Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<[u8; N]>, D::Error> {
    if deserializer.is_human_readable() {
        let opt = Option::<String>::deserialize(deserializer)?;
        match opt {
            Some(s) => {
                let raw = hex::decode(&s).map_err(serde::de::Error::custom)?;
                raw.try_into().map(Some).map_err(|v: Vec<u8>| {
                    serde::de::Error::invalid_length(v.len(), &format!("{N}").as_str())
                })
            }
            None => Ok(None),
        }
    } else {
        let opt = Option::<serde_bytes::ByteBuf>::deserialize(deserializer)?;
        match opt {
            Some(raw) => raw.into_vec().try_into().map(Some).map_err(|v: Vec<u8>| {
                serde::de::Error::invalid_length(v.len(), &format!("{N}").as_str())
            }),
            None => Ok(None),
        }
    }
}

/// Helper to serialize variable-length byte slices as lowercase hex for human-readable
/// formats (JSON) and raw byte strings for binary formats (CBOR).
pub(crate) fn serialize_hex_bytes<S: Serializer>(
    bytes: &[u8],
    serializer: S,
) -> std::result::Result<S::Ok, S::Error> {
    if serializer.is_human_readable() {
        serializer.serialize_str(&hex::encode(bytes))
    } else {
        serde_bytes::serialize(bytes, serializer)
    }
}

pub(crate) fn deserialize_hex_bytes<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Vec<u8>, D::Error> {
    if deserializer.is_human_readable() {
        let s = String::deserialize(deserializer)?;
        hex::decode(&s).map_err(serde::de::Error::custom)
    } else {
        let raw: serde_bytes::ByteBuf = Deserialize::deserialize(deserializer)?;
        Ok(raw.into_vec())
    }
}
