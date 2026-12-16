//! Canonical RFC 8949 CBOR codec, linear Layer-0 signed authority log,
//! hybrid `X25519 + ML-KEM-768` (`aws-lc-rs`) `GMK` wrapping, and 24-word
//! offline recovery for Hogman V2.

#![forbid(unsafe_code)]

use thiserror::Error;

/// Hogman V2 wire/authority protocol version.
pub const PROTOCOL_VERSION: u16 = 2;

/// Crate semantic version compiled into binaries and telemetry.
pub const CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// ALPN for HTTPS/WebSocket streams over per-pen `iroh` connections.
pub const ALPN_WEB: &[u8] = b"hogman-web/2";

/// ALPN for dedicated direct-only game port sharing connections.
pub const ALPN_GAME: &[u8] = b"hogman-game/2";

/// Domain separator for `GMK` key commitment hashes.
pub const KEY_COMMIT_DOMAIN: &[u8] = b"hogman-v2-key-commit";

/// Domain separator for 2-step invite submission tokens.
pub const INVITE_SUBMIT_DOMAIN: &[u8] = b"hogman-v2-invite-submit";

/// Domain separator for 2-step invite binding keys.
pub const INVITE_BIND_DOMAIN: &[u8] = b"hogman-v2-invite-bind";

/// Domain separator for V2 `GroupID`-bound billing proofs.
pub const PAYMENT_PROOF_V2_DOMAIN: &[u8] = b"hogman-payment-proof-v2";

/// Domain separator for V2 `GroupID`-bound cancellation proofs.
pub const CANCEL_CONFIRMED_V2_DOMAIN: &[u8] = b"hogman-cancel-confirmed/v2";

/// NIST FIPS 203 ML-KEM-768 raw public encapsulation key size in bytes.
pub const ML_KEM_768_EK_LEN: usize = 1184;

/// NIST FIPS 203 ML-KEM-768 raw secret decapsulation key size in bytes.
pub const ML_KEM_768_DK_LEN: usize = 2400;

/// NIST FIPS 203 ML-KEM-768 ciphertext size in bytes.
pub const ML_KEM_768_CT_LEN: usize = 1088;

/// X25519 raw public/private key size in bytes.
pub const X25519_KEY_LEN: usize = 32;

/// Top-level error type for `hogman-dag` authority and cryptographic operations.
#[derive(Debug, Error)]
pub enum DagError {
    #[error("invalid canonical CBOR encoding: {0}")]
    CanonicalCbor(String),

    #[error("cryptographic operation failed: {0}")]
    Crypto(String),

    #[error("invalid key material: {0}")]
    InvalidKey(String),

    #[error("authority log invariant violated: {0}")]
    InvalidLog(String),

    #[error("equivocation detected at seq {seq} in owner_epoch {owner_epoch}")]
    Equivocation { owner_epoch: u64, seq: u64 },
}

pub type Result<T> = std::result::Result<T, DagError>;

#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::agreement::{
        self, EphemeralPrivateKey, PrivateKey, UnparsedPublicKey, X25519,
    };
    use aws_lc_rs::encoding::{AsBigEndian, Curve25519SeedBin};
    use aws_lc_rs::kem::{Ciphertext, DecapsulationKey, EncapsulationKey, ML_KEM_768};
    use aws_lc_rs::rand::SystemRandom;

    #[test]
    fn aws_lc_rs_ml_kem_768_and_x25519_round_trip() {
        // Verify FIPS 203 ML-KEM-768 keygen, serialization, restoration, encapsulate, decapsulate.
        let dk = DecapsulationKey::generate(&ML_KEM_768).expect("ml-kem-768 keygen");
        let ek = dk.encapsulation_key().expect("extract ek");
        let ek_bytes = ek.key_bytes().expect("ek bytes");
        let dk_bytes = dk.key_bytes().expect("dk bytes");
        assert_eq!(ek_bytes.as_ref().len(), ML_KEM_768_EK_LEN);
        assert_eq!(dk_bytes.as_ref().len(), ML_KEM_768_DK_LEN);

        let restored_ek =
            EncapsulationKey::new(&ML_KEM_768, ek_bytes.as_ref()).expect("restore ek");
        let restored_dk =
            DecapsulationKey::new(&ML_KEM_768, dk_bytes.as_ref()).expect("restore dk");

        let (ct, ss_sender) = restored_ek.encapsulate().expect("encapsulate");
        assert_eq!(ct.as_ref().len(), ML_KEM_768_CT_LEN);
        let ss_receiver = restored_dk
            .decapsulate(Ciphertext::from(ct.as_ref()))
            .expect("decapsulate");
        assert_eq!(ss_sender.as_ref(), ss_receiver.as_ref());

        // Verify X25519 static keygen, raw seed export/restore, and ephemeral-static ECDH.
        let static_priv = PrivateKey::generate(&X25519).expect("x25519 keygen");
        let static_pub = static_priv.compute_public_key().expect("x25519 pubkey");
        let seed: Curve25519SeedBin<'static> =
            static_priv.as_be_bytes().expect("x25519 seed bytes");
        assert_eq!(static_pub.as_ref().len(), X25519_KEY_LEN);
        assert_eq!(seed.as_ref().len(), X25519_KEY_LEN);

        let restored_priv =
            PrivateKey::from_private_key(&X25519, seed.as_ref()).expect("restore x25519");
        let rng = SystemRandom::new();
        let eph_priv = EphemeralPrivateKey::generate(&X25519, &rng).expect("ephemeral x25519");
        let eph_pub = eph_priv.compute_public_key().expect("ephemeral pubkey");

        let sender_ss: Vec<u8> = agreement::agree_ephemeral(
            eph_priv,
            UnparsedPublicKey::new(&X25519, static_pub.as_ref()),
            aws_lc_rs::error::Unspecified,
            |secret| Ok(secret.to_vec()),
        )
        .expect("sender x25519 agree");

        let receiver_ss: Vec<u8> = agreement::agree(
            &restored_priv,
            UnparsedPublicKey::new(&X25519, eph_pub.as_ref()),
            aws_lc_rs::error::Unspecified,
            |secret| Ok(secret.to_vec()),
        )
        .expect("receiver x25519 agree");

        assert_eq!(sender_ss, receiver_ss);
    }
}
