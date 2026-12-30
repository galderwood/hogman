use std::fmt;

use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use super::hybrid_kem::HybridKemPublicKey;
use super::random_bytes;
use super::types::{Ed25519PublicKey, Ed25519Signature, GroupId};
use crate::{DEVICE_POP_DOMAIN, DagError, ED25519_PK_LEN, PEN_TRANSPORT_KEY_CONTEXT, Result};

impl Ed25519PublicKey {
    /// Validates that this public key is a valid canonical, non-weak Ed25519 point.
    pub fn validate(&self) -> Result<VerifyingKey> {
        let vk = VerifyingKey::from_bytes(&self.0)
            .map_err(|e| DagError::InvalidKey(format!("invalid Ed25519 public key: {e}")))?;
        if vk.is_weak() {
            return Err(DagError::InvalidKey(
                "weak/small-order Ed25519 public key rejected".to_owned(),
            ));
        }
        Ok(vk)
    }

    /// Strictly verifies `sig` over `message` using `ed25519-dalek` `verify_strict`
    /// (never malleable `verify`).
    pub fn verify_strict(&self, message: &[u8], sig: &Ed25519Signature) -> Result<()> {
        let vk = self.validate()?;
        let dalek_sig = Signature::from_bytes(&sig.0);
        vk.verify_strict(message, &dalek_sig)
            .map_err(|_| DagError::Crypto("Ed25519 strict signature verification failed".to_owned()))
    }
}

/// Zeroizing wrapper around a 32-byte Ed25519 private signing seed.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Ed25519SecretKey {
    seed: [u8; ED25519_PK_LEN],
}

impl fmt::Debug for Ed25519SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ed25519SecretKey")
            .field("public_key", &self.public_key())
            .finish_non_exhaustive()
    }
}

impl Ed25519SecretKey {
    /// Generates a fresh Ed25519 secret key using OS CSPRNG.
    pub fn generate() -> Result<Self> {
        Ok(Self {
            seed: random_bytes()?,
        })
    }

    /// Wraps an existing 32-byte Ed25519 secret seed.
    pub const fn from_bytes(seed: [u8; ED25519_PK_LEN]) -> Self {
        Self { seed }
    }

    /// Returns the raw 32-byte secret seed.
    pub const fn as_bytes(&self) -> &[u8; ED25519_PK_LEN] {
        &self.seed
    }

    /// Derives the corresponding Ed25519 public key.
    pub fn public_key(&self) -> Ed25519PublicKey {
        let sk = SigningKey::from_bytes(&self.seed);
        Ed25519PublicKey(sk.verifying_key().to_bytes())
    }

    /// Signs `message` with Ed25519.
    pub fn sign(&self, message: &[u8]) -> Ed25519Signature {
        let sk = SigningKey::from_bytes(&self.seed);
        let sig: Signature = sk.sign(message);
        Ed25519Signature(sig.to_bytes())
    }
}

/// Derives an independent per-pen Ed25519 transport signing key from a device's
/// 32-byte master seed and the pen's `GroupId` using BLAKE3 `derive_key`.
pub fn derive_pen_transport_key(
    device_master_seed: &[u8; 32],
    group_id: &GroupId,
) -> Ed25519SecretKey {
    let mut hasher = blake3::Hasher::new_derive_key(PEN_TRANSPORT_KEY_CONTEXT);
    hasher.update(device_master_seed);
    hasher.update(group_id.as_bytes());
    let mut derived = [0u8; 32];
    derived.copy_from_slice(hasher.finalize().as_bytes());
    let sk = Ed25519SecretKey::from_bytes(derived);
    derived.zeroize();
    sk
}

/// Proof-of-Possession signature proving a device controls `device_pubkey` and
/// binds its hybrid `(ek_x25519, ek_mlkem, wrap_alg)` to `group_id`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceKeyPop {
    pub signature: Ed25519Signature,
}

impl crate::cbor::CborField for DeviceKeyPop {
    #[inline]
    fn to_cbor_field(&self) -> Result<ciborium::Value> {
        self.signature.to_cbor_field()
    }

    #[inline]
    fn from_cbor_field(value: &ciborium::Value) -> Result<Self> {
        Ok(Self {
            signature: Ed25519Signature::from_cbor_field(value)?,
        })
    }
}

fn device_pop_digest(
    group_id: &GroupId,
    device_pubkey: &Ed25519PublicKey,
    ek: &HybridKemPublicKey,
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(DEVICE_POP_DOMAIN);
    hasher.update(group_id.as_bytes());
    hasher.update(device_pubkey.as_bytes());
    hasher.update(ek.ek_x25519.as_bytes());
    hasher.update(ek.ek_mlkem.as_bytes());
    hasher.update(&ek.wrap_alg.as_u16().to_be_bytes());
    *hasher.finalize().as_bytes()
}

/// Creates a [`DeviceKeyPop`] signed by `sk_device`.
pub fn sign_device_pop(
    sk_device: &Ed25519SecretKey,
    group_id: &GroupId,
    ek: &HybridKemPublicKey,
) -> Result<DeviceKeyPop> {
    ek.validate()?;
    let pk = sk_device.public_key();
    let digest = device_pop_digest(group_id, &pk, ek);
    Ok(DeviceKeyPop {
        signature: sk_device.sign(&digest),
    })
}

/// Verifies a [`DeviceKeyPop`] with strict Ed25519 verification assuming `ek` was already
/// validated by the caller via [`HybridKemPublicKey::validate`].
pub(crate) fn verify_device_pop_with_validated_ek(
    device_pubkey: &Ed25519PublicKey,
    group_id: &GroupId,
    ek: &HybridKemPublicKey,
    pop: &DeviceKeyPop,
) -> Result<()> {
    let digest = device_pop_digest(group_id, device_pubkey, ek);
    device_pubkey.verify_strict(&digest, &pop.signature)
}

/// Verifies a [`DeviceKeyPop`] with strict Ed25519 verification and validates `ek`.
pub fn verify_device_pop(
    device_pubkey: &Ed25519PublicKey,
    group_id: &GroupId,
    ek: &HybridKemPublicKey,
    pop: &DeviceKeyPop,
) -> Result<()> {
    ek.validate()?;
    verify_device_pop_with_validated_ek(device_pubkey, group_id, ek, pop)
}
