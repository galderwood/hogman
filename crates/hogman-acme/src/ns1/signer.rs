use std::fmt;

use hogman_dag::{Ed25519PublicKey, Ed25519SecretKey, Ed25519Signature};

use crate::{AcmeError, Result};

/// Abstract Ed25519 host identity signer (`host_pubkey`) for `ns1` PoP authentication.
pub trait HostKeySigner: Send + Sync {
    /// Returns the 32-byte raw Ed25519 public key.
    fn public_key_bytes(&self) -> [u8; 32];

    /// Signs `message` with Ed25519 and returns the 64-byte signature.
    fn sign(&self, message: &[u8]) -> Result<[u8; 64]>;
}

/// Zeroizing Ed25519 signer wrapping [`hogman_dag::Ed25519SecretKey`] for [`HostKeySigner`].
pub struct Ed25519HostSigner {
    secret: Ed25519SecretKey,
}

impl fmt::Debug for Ed25519HostSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ed25519HostSigner")
            .field("public_key", &self.secret.public_key().to_hex())
            .finish()
    }
}

impl Ed25519HostSigner {
    /// Constructs a signer from a raw 32-byte Ed25519 private seed.
    pub fn from_seed(seed: &[u8; 32]) -> Result<Self> {
        Ok(Self {
            secret: Ed25519SecretKey::from_bytes(*seed),
        })
    }

    /// Generates a fresh random Ed25519 host keypair.
    pub fn generate() -> Result<Self> {
        let secret = Ed25519SecretKey::generate()
            .map_err(|e| AcmeError::Protocol(format!("Ed25519 keygen failed: {e}")))?;
        Ok(Self { secret })
    }
}

impl HostKeySigner for Ed25519HostSigner {
    fn public_key_bytes(&self) -> [u8; 32] {
        *self.secret.public_key().as_bytes()
    }

    fn sign(&self, message: &[u8]) -> Result<[u8; 64]> {
        Ok(*self.secret.sign(message).as_bytes())
    }
}

/// Strictly verifies a raw 64-byte Ed25519 signature over `message` against a 32-byte raw public key.
pub fn verify_ed25519_signature(
    public_key: &[u8; 32],
    message: &[u8],
    signature: &[u8; 64],
) -> Result<()> {
    Ed25519PublicKey::from_bytes(*public_key)
        .verify_strict(message, &Ed25519Signature::from_bytes(*signature))
        .map_err(|_| AcmeError::DnsChallenge("invalid Ed25519 PoP signature".into()))
}
