use serde::{Deserialize, Serialize};

use crate::crypto::{
    Ed25519PublicKey, Ed25519Signature, GrantId, GroupId, HybridKemPublicKey, SigAlg,
};
use crate::{DagError, Result};

/// Canonical out-of-line wrap blob storage key on `hogman-registry` (Quint fix #3).
///
/// Includes `owner_epoch` alongside `(group_id, gmk_epoch, device_pubkey)` so
/// post-`RotateOwner` wraps never collide with superseded thief epochs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct WrapBlobKey {
    pub group_id: GroupId,
    pub owner_epoch: u64,
    pub gmk_epoch: u64,
    pub device_pubkey: Ed25519PublicKey,
}

impl WrapBlobKey {
    /// Constructs a new [`WrapBlobKey`].
    #[inline]
    pub const fn new(
        group_id: GroupId,
        owner_epoch: u64,
        gmk_epoch: u64,
        device_pubkey: Ed25519PublicKey,
    ) -> Self {
        Self {
            group_id,
            owner_epoch,
            gmk_epoch,
            device_pubkey,
        }
    }

    /// Deterministic 80-byte big-endian binary key:
    /// `group_id(32) || owner_epoch_be(8) || gmk_epoch_be(8) || device_pubkey(32)`.
    pub fn to_storage_bytes(&self) -> [u8; 80] {
        let mut out = [0u8; 80];
        out[0..32].copy_from_slice(self.group_id.as_bytes());
        out[32..40].copy_from_slice(&self.owner_epoch.to_be_bytes());
        out[40..48].copy_from_slice(&self.gmk_epoch.to_be_bytes());
        out[48..80].copy_from_slice(self.device_pubkey.as_bytes());
        out
    }

    /// Lowercase hex encoding of [`Self::to_storage_bytes`].
    pub fn to_storage_hex(&self) -> String {
        hex::encode(self.to_storage_bytes())
    }
}

crate::cbor_map!(WrapBlobKey {
    0 => group_id,
    1 => owner_epoch,
    2 => gmk_epoch,
    3 => device_pubkey,
});

/// Long-lived Layer-0-revocable ACME certificate issuance grant with zero-CBOR `ns1`
/// cryptographic attestation and mandatory positive expiry timestamp (`#4322 #3`, `#4324 #4`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CertGrant {
    pub grant_id: GrantId,
    pub host_pubkey: Ed25519PublicKey,
    pub issuer_pubkey: Ed25519PublicKey,
    pub owner_epoch: u64,
    pub ns1_grant_sig: Ed25519Signature,
    pub expires_at_unix: i64,
}

impl CertGrant {
    fn validate_decode(&self) -> Result<()> {
        if self.expires_at_unix <= 0 {
            return Err(DagError::CanonicalCbor(
                "CertGrant expires_at_unix must be > 0".to_owned(),
            ));
        }
        Ok(())
    }
}

crate::cbor_map!(CertGrant, validate_decode = Self::validate_decode {
    0 => grant_id,
    1 => host_pubkey,
    3 => issuer_pubkey,
    4 => owner_epoch,
    5 => ns1_grant_sig,
    6 => expires_at_unix,
});

/// Active device record stored in Layer-0 state and `CheckpointBlob`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceRecord {
    pub device_pubkey: Ed25519PublicKey,
    pub key_alg: SigAlg,
    pub ek: HybridKemPublicKey,
    pub is_host: bool,
}

crate::cbor_map!(DeviceRecord {
    0 => device_pubkey,
    1 => key_alg,
    2 => ek,
    3 => is_host,
});
