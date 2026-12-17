use std::fmt;
use std::sync::Arc;

use rustls::SignatureScheme;
use rustls::sign::SigningKey;
use rustls_pki_types::PrivatePkcs8KeyDer;
use zeroize::Zeroizing;

use crate::{AcmeError, Result};

/// RFC 8410 Ed25519 PKCS#8 v1 DER prefix (16 bytes) preceding a 32-byte raw seed.
const ED25519_PKCS8_V1_PREFIX: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];

/// RFC 8410 Ed25519 SubjectPublicKeyInfo DER prefix (12 bytes) preceding a 32-byte public key.
const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/// Abstract Ed25519 host identity signer (`host_pubkey`) for `ns1` PoP authentication.
pub trait HostKeySigner: Send + Sync {
    /// Returns the 32-byte raw Ed25519 public key.
    fn public_key_bytes(&self) -> [u8; 32];

    /// Signs `message` with Ed25519 and returns the 64-byte signature.
    fn sign(&self, message: &[u8]) -> Result<[u8; 64]>;
}

/// Pure-Rust (`aws-lc-rs`) Ed25519 signer implementing [`HostKeySigner`].
pub struct Ed25519HostSigner {
    signing_key: Arc<dyn SigningKey>,
    public_key: [u8; 32],
}

impl fmt::Debug for Ed25519HostSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ed25519HostSigner")
            .field("public_key", &hex::encode(self.public_key))
            .finish()
    }
}

impl Ed25519HostSigner {
    /// Constructs a signer from a PKCS#8 DER-encoded Ed25519 private key.
    pub fn from_pkcs8_der(pkcs8_der: &[u8]) -> Result<Self> {
        let der = PrivatePkcs8KeyDer::from(pkcs8_der.to_vec());
        let signing_key = rustls::crypto::aws_lc_rs::sign::any_eddsa_type(&der)
            .map_err(|e| AcmeError::Protocol(format!("invalid Ed25519 PKCS#8 key: {e}")))?;
        let spki = signing_key
            .public_key()
            .ok_or_else(|| AcmeError::Protocol("Ed25519 signing key missing public key".into()))?;
        let spki_bytes = spki.as_ref();
        if spki_bytes.len() != ED25519_SPKI_PREFIX.len() + 32
            || spki_bytes[..ED25519_SPKI_PREFIX.len()] != ED25519_SPKI_PREFIX
        {
            return Err(AcmeError::Protocol(
                "unexpected Ed25519 SPKI encoding from crypto provider".into(),
            ));
        }
        let mut public_key = [0u8; 32];
        public_key.copy_from_slice(&spki_bytes[ED25519_SPKI_PREFIX.len()..]);
        Ok(Self {
            signing_key,
            public_key,
        })
    }

    /// Constructs a signer from a raw 32-byte Ed25519 private seed.
    pub fn from_seed(seed: &[u8; 32]) -> Result<Self> {
        let mut pkcs8 = Zeroizing::new(Vec::with_capacity(ED25519_PKCS8_V1_PREFIX.len() + 32));
        pkcs8.extend_from_slice(&ED25519_PKCS8_V1_PREFIX);
        pkcs8.extend_from_slice(seed);
        Self::from_pkcs8_der(&pkcs8)
    }

    /// Generates a fresh random Ed25519 host keypair.
    pub fn generate() -> Result<Self> {
        let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519)
            .map_err(|e| AcmeError::Protocol(format!("Ed25519 keygen failed: {e}")))?;
        let pkcs8 = Zeroizing::new(kp.serialize_der());
        Self::from_pkcs8_der(&pkcs8)
    }
}

impl HostKeySigner for Ed25519HostSigner {
    fn public_key_bytes(&self) -> [u8; 32] {
        self.public_key
    }

    fn sign(&self, message: &[u8]) -> Result<[u8; 64]> {
        let signer = self
            .signing_key
            .choose_scheme(&[SignatureScheme::ED25519])
            .ok_or_else(|| AcmeError::Protocol("Ed25519 signing scheme unavailable".into()))?;
        let sig = signer
            .sign(message)
            .map_err(|e| AcmeError::Protocol(format!("Ed25519 sign failed: {e}")))?;
        let sig_arr: [u8; 64] = sig
            .try_into()
            .map_err(|_| AcmeError::Protocol("Ed25519 signature was not 64 bytes".into()))?;
        Ok(sig_arr)
    }
}

/// Verifies a raw 64-byte Ed25519 signature over `message` against a 32-byte raw public key.
pub fn verify_ed25519_signature(
    public_key: &[u8; 32],
    message: &[u8],
    signature: &[u8; 64],
) -> Result<()> {
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let verifier = provider
        .signature_verification_algorithms
        .mapping
        .iter()
        .find(|(scheme, _)| *scheme == SignatureScheme::ED25519)
        .and_then(|(_, algs)| algs.first().copied())
        .ok_or_else(|| AcmeError::Protocol("Ed25519 verifier unavailable".into()))?;

    verifier
        .verify_signature(public_key, message, signature)
        .map_err(|_| AcmeError::DnsChallenge("invalid Ed25519 PoP signature".into()))
}
