use std::fmt;
use std::sync::OnceLock;

use aws_lc_rs::agreement::{self, EphemeralPrivateKey, PrivateKey, UnparsedPublicKey, X25519};
use aws_lc_rs::encoding::{AsBigEndian, Curve25519SeedBin};
use aws_lc_rs::kem::{Ciphertext, DecapsulationKey, EncapsulationKey, ML_KEM_768};
use aws_lc_rs::rand::SystemRandom;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use super::types::{MlKem768EncapsulationKey, WrapAlg, X25519PublicKey};
use crate::cbor::CanonicalCbor;
use crate::{
    DagError, ML_KEM_768_CT_LEN, ML_KEM_768_DK_LEN, ML_KEM_768_EK_LEN, Result, X25519_KEY_LEN,
};

/// Known Curve25519 / X25519 small-order u-coordinates (with bit 255 cleared).
const X25519_SMALL_ORDER_POINTS: [[u8; X25519_KEY_LEN]; 7] = [
    // 0 (order 1)
    [0u8; 32],
    // 1 (order 2)
    [
        1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0,
    ],
    // 325606250916557431795983626356110631294008115727848805560023387167927233504 (order 8)
    [
        0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4,
        0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49,
        0xb8, 0x00,
    ],
    // 39382357235489614581723060781553021112529911719440698176882885853963445705823 (order 8)
    [
        0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83, 0xef,
        0x5b, 0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd, 0xd0, 0x9f,
        0x11, 0x57,
    ],
    // p - 1 (order 4)
    [
        0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    // p (order 1 mod p)
    [
        0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    // p + 1 (order 2 mod p)
    [
        0xee, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
];

/// Validates an X25519 public key, rejecting all-zero and all Curve25519
/// small-order points (both canonical and non-canonical representations).
pub fn validate_x25519_public_key(pk: &X25519PublicKey) -> Result<()> {
    let mut masked = pk.0;
    masked[31] &= 0x7f;

    let mut is_small = subtle::Choice::from(0u8);
    for point in &X25519_SMALL_ORDER_POINTS {
        is_small |= masked.ct_eq(point);
    }
    if bool::from(is_small) {
        return Err(DagError::InvalidKey(
            "small-order or all-zero X25519 public key rejected".to_owned(),
        ));
    }

    // Defense-in-depth: run an X25519 scalar multiplication with a fixed non-zero
    // probe scalar. Every clamped X25519 scalar is a multiple of 8, so any point of
    // order dividing 8 yields an all-zero shared secret which aws-lc-rs rejects.
    static X25519_PROBE_KEY: OnceLock<Option<PrivateKey>> = OnceLock::new();
    let probe = X25519_PROBE_KEY
        .get_or_init(|| PrivateKey::from_private_key(&X25519, &[0x42u8; X25519_KEY_LEN]).ok())
        .as_ref()
        .ok_or_else(|| {
            DagError::Crypto("internal X25519 probe key construction failed".to_owned())
        })?;
    agreement::agree(
        probe,
        UnparsedPublicKey::new(&X25519, pk.as_bytes()),
        DagError::InvalidKey("small-order X25519 public key rejected by ECDH probe".to_owned()),
        |shared| {
            let all_zero = bool::from(shared.ct_eq(&[0u8; X25519_KEY_LEN]));
            if all_zero {
                Err(DagError::InvalidKey(
                    "all-zero X25519 ECDH output rejected".to_owned(),
                ))
            } else {
                Ok(())
            }
        },
    )
}

impl X25519PublicKey {
    /// Validates this X25519 public key (rejecting small-order and all-zero points).
    pub fn validate(&self) -> Result<()> {
        validate_x25519_public_key(self)
    }
}

/// ML-KEM prime modulus `q = 3329` per NIST FIPS 203.
const ML_KEM_Q: u16 = 3329;
/// Byte length of the encoded polynomial vector `t_hat` in ML-KEM-768 (`384 * k = 384 * 3 = 1152`).
const ML_KEM_768_POLYVEC_BYTES: usize = 1152;

/// Validates a NIST FIPS 203 ML-KEM-768 encapsulation key:
/// 1. Enforces the FIPS 203 §7.2 modulus check on all 768 packed 12-bit coefficients
///    in `ek[0..1152]` (`c < q = 3329`), catching non-canonical keys immediately on
///    admission (since `aws-lc-rs`'s `EncapsulationKey::new` defers modulus validation
///    until `encapsulate()`).
/// 2. Validates construction via `aws-lc-rs` `EncapsulationKey::new(&ML_KEM_768, ...)`.
pub fn validate_mlkem_ek(ek: &MlKem768EncapsulationKey) -> Result<()> {
    for chunk in ek.as_bytes()[..ML_KEM_768_POLYVEC_BYTES].as_chunks::<3>().0 {
        let c0 = u16::from(chunk[0]) | ((u16::from(chunk[1]) & 0x0f) << 8);
        let c1 = (u16::from(chunk[1]) >> 4) | (u16::from(chunk[2]) << 4);
        if c0 >= ML_KEM_Q || c1 >= ML_KEM_Q {
            return Err(DagError::InvalidKey(
                "invalid FIPS 203 ML-KEM-768 encapsulation key: 12-bit coefficient >= 3329"
                    .to_owned(),
            ));
        }
    }
    EncapsulationKey::new(&ML_KEM_768, ek.as_bytes()).map_err(|_| {
        DagError::InvalidKey("invalid FIPS 203 ML-KEM-768 encapsulation key".to_owned())
    })?;
    Ok(())
}

/// Zeroizing wrapper around a 32-byte X25519 static secret seed.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct X25519SecretKey {
    seed: [u8; X25519_KEY_LEN],
}

impl fmt::Debug for X25519SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("X25519SecretKey").finish_non_exhaustive()
    }
}

impl X25519SecretKey {
    /// Generates a fresh X25519 static secret key via `aws-lc-rs`.
    pub fn generate() -> Result<Self> {
        let priv_key = PrivateKey::generate(&X25519)
            .map_err(|_| DagError::Crypto("X25519 key generation failed".to_owned()))?;
        let seed_bin: Curve25519SeedBin<'static> = priv_key
            .as_be_bytes()
            .map_err(|_| DagError::Crypto("X25519 seed export failed".to_owned()))?;
        let seed: [u8; X25519_KEY_LEN] = seed_bin
            .as_ref()
            .try_into()
            .map_err(|_| DagError::Crypto("unexpected X25519 seed length".to_owned()))?;
        Ok(Self { seed })
    }

    /// Restores an X25519 static secret key from a 32-byte seed, validating it via `aws-lc-rs`.
    pub fn from_bytes(seed: [u8; X25519_KEY_LEN]) -> Result<Self> {
        let priv_key = PrivateKey::from_private_key(&X25519, &seed)
            .map_err(|_| DagError::InvalidKey("invalid X25519 secret seed".to_owned()))?;
        let pub_key = priv_key
            .compute_public_key()
            .map_err(|_| DagError::InvalidKey("failed computing X25519 public key".to_owned()))?;
        let pk = X25519PublicKey::from_slice(pub_key.as_ref())?;
        pk.validate()?;
        Ok(Self { seed })
    }

    /// Returns the raw 32-byte secret seed.
    pub const fn as_bytes(&self) -> &[u8; X25519_KEY_LEN] {
        &self.seed
    }

    /// Computes the corresponding X25519 public key.
    pub fn public_key(&self) -> Result<X25519PublicKey> {
        let priv_key = PrivateKey::from_private_key(&X25519, &self.seed)
            .map_err(|_| DagError::InvalidKey("invalid X25519 secret seed".to_owned()))?;
        let pub_key = priv_key
            .compute_public_key()
            .map_err(|_| DagError::Crypto("X25519 public key derivation failed".to_owned()))?;
        X25519PublicKey::from_slice(pub_key.as_ref())
    }

    /// Performs static-ephemeral X25519 key agreement with `peer_pub`, rejecting small-order keys.
    pub fn agree(&self, peer_pub: &X25519PublicKey) -> Result<Zeroizing<[u8; 32]>> {
        peer_pub.validate()?;
        let priv_key = PrivateKey::from_private_key(&X25519, &self.seed)
            .map_err(|_| DagError::InvalidKey("invalid X25519 secret seed".to_owned()))?;
        agreement::agree(
            &priv_key,
            UnparsedPublicKey::new(&X25519, peer_pub.as_bytes()),
            DagError::Crypto("X25519 key agreement failed".to_owned()),
            |secret| {
                let mut out = Zeroizing::new([0u8; 32]);
                if secret.len() != 32 {
                    return Err(DagError::Crypto(
                        "unexpected X25519 shared secret length".to_owned(),
                    ));
                }
                out.copy_from_slice(secret);
                if bool::from(out.ct_eq(&[0u8; 32])) {
                    return Err(DagError::InvalidKey(
                        "all-zero X25519 shared secret rejected".to_owned(),
                    ));
                }
                Ok(out)
            },
        )
    }
}

/// ML-KEM-768 keypair storing BOTH `dk_mlkem` (2400 B, zeroized on drop) AND
/// `ek_mlkem` (1184 B), because `aws-lc-rs` `DecapsulationKey::encapsulation_key()`
/// returns `Err` on deserialized keys.
#[derive(Clone)]
pub struct MlKem768KeyPair {
    dk_bytes: Zeroizing<[u8; ML_KEM_768_DK_LEN]>,
    ek: MlKem768EncapsulationKey,
}

impl fmt::Debug for MlKem768KeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlKem768KeyPair")
            .field("ek", &self.ek)
            .finish_non_exhaustive()
    }
}

impl MlKem768KeyPair {
    /// Generates a fresh FIPS 203 ML-KEM-768 keypair.
    pub fn generate() -> Result<Self> {
        let dk = DecapsulationKey::generate(&ML_KEM_768)
            .map_err(|_| DagError::Crypto("ML-KEM-768 key generation failed".to_owned()))?;
        let ek = dk.encapsulation_key().map_err(|_| {
            DagError::Crypto("ML-KEM-768 encapsulation key export failed".to_owned())
        })?;
        let dk_raw = dk
            .key_bytes()
            .map_err(|_| DagError::Crypto("ML-KEM-768 dk bytes export failed".to_owned()))?;
        let ek_raw = ek
            .key_bytes()
            .map_err(|_| DagError::Crypto("ML-KEM-768 ek bytes export failed".to_owned()))?;

        let mut dk_arr = Zeroizing::new([0u8; ML_KEM_768_DK_LEN]);
        if dk_raw.as_ref().len() != ML_KEM_768_DK_LEN {
            return Err(DagError::Crypto(
                "unexpected ML-KEM-768 dk length".to_owned(),
            ));
        }
        dk_arr.copy_from_slice(dk_raw.as_ref());

        let ek_key = MlKem768EncapsulationKey::from_slice(ek_raw.as_ref())?;
        Ok(Self {
            dk_bytes: dk_arr,
            ek: ek_key,
        })
    }

    /// Restores an ML-KEM-768 keypair from serialized `(dk_bytes, ek_bytes)` and
    /// verifies both FIPS 203 validity and `(dk, ek)` pair consistency.
    pub fn from_raw_parts(
        dk_bytes: [u8; ML_KEM_768_DK_LEN],
        ek_bytes: [u8; ML_KEM_768_EK_LEN],
    ) -> Result<Self> {
        let dk_zero = Zeroizing::new(dk_bytes);
        let ek_wrapped = MlKem768EncapsulationKey(ek_bytes);
        validate_mlkem_ek(&ek_wrapped)?;
        let dk = DecapsulationKey::new(&ML_KEM_768, dk_zero.as_ref())
            .map_err(|_| DagError::InvalidKey("invalid ML-KEM-768 decapsulation key".to_owned()))?;
        let ek_obj = EncapsulationKey::new(&ML_KEM_768, ek_wrapped.as_bytes())
            .map_err(|_| DagError::InvalidKey("invalid ML-KEM-768 encapsulation key".to_owned()))?;

        // Verify that the serialized `ek` actually corresponds to `dk`.
        let (ct, ss_enc) = ek_obj.encapsulate().map_err(|_| {
            DagError::Crypto("ML-KEM-768 consistency encapsulate failed".to_owned())
        })?;
        let ss_dec = dk.decapsulate(Ciphertext::from(ct.as_ref())).map_err(|_| {
            DagError::Crypto("ML-KEM-768 consistency decapsulate failed".to_owned())
        })?;
        if !bool::from(ss_enc.as_ref().ct_eq(ss_dec.as_ref())) {
            return Err(DagError::InvalidKey(
                "ML-KEM-768 decapsulation key does not match encapsulation key".to_owned(),
            ));
        }

        Ok(Self {
            dk_bytes: dk_zero,
            ek: MlKem768EncapsulationKey(ek_bytes),
        })
    }

    /// Returns the raw 2400-byte decapsulation key bytes.
    pub fn dk_bytes(&self) -> &[u8; ML_KEM_768_DK_LEN] {
        &self.dk_bytes
    }

    /// Returns the stored 1184-byte encapsulation key.
    pub fn ek(&self) -> &MlKem768EncapsulationKey {
        &self.ek
    }

    /// Decapsulates an ML-KEM-768 ciphertext into a 32-byte shared secret.
    pub fn decapsulate(&self, ct: &[u8; ML_KEM_768_CT_LEN]) -> Result<Zeroizing<[u8; 32]>> {
        let dk = DecapsulationKey::new(&ML_KEM_768, self.dk_bytes.as_ref())
            .map_err(|_| DagError::InvalidKey("invalid ML-KEM-768 decapsulation key".to_owned()))?;
        let ss = dk
            .decapsulate(Ciphertext::from(ct.as_slice()))
            .map_err(|_| DagError::Crypto("ML-KEM-768 decapsulation failed".to_owned()))?;
        let mut out = Zeroizing::new([0u8; 32]);
        if ss.as_ref().len() != 32 {
            return Err(DagError::Crypto(
                "unexpected ML-KEM-768 shared secret length".to_owned(),
            ));
        }
        out.copy_from_slice(ss.as_ref());
        Ok(out)
    }
}

/// Public hybrid KEM key (`X25519 + ML-KEM-768`) registered in Layer-0 for devices
/// and offline recovery keys.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct HybridKemPublicKey {
    pub wrap_alg: WrapAlg,
    pub ek_x25519: X25519PublicKey,
    pub ek_mlkem: MlKem768EncapsulationKey,
}

impl HybridKemPublicKey {
    /// Validates both `ek_x25519` (small-order/all-zero rejected) and `ek_mlkem`
    /// (FIPS 203 `EncapsulationKey::new`).
    pub fn validate(&self) -> Result<()> {
        self.ek_x25519.validate()?;
        self.ek_mlkem.validate()?;
        Ok(())
    }
}

/// Computes the canonical Layer-0 commitment hash for an Owner's hybrid KEM encapsulation key:
/// `BLAKE3("hogman-v2-owner-ek-hash" || ek.to_canonical_cbor()?)`.
///
/// Validates both `ek_x25519` and `ek_mlkem` before hashing so malformed or weak keys
/// fail closed.
pub fn compute_owner_ek_hash(ek: &HybridKemPublicKey) -> Result<[u8; 32]> {
    ek.validate()?;
    let cbor = ek.to_canonical_cbor()?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(crate::OWNER_EK_HASH_DOMAIN);
    hasher.update(&cbor);
    Ok(*hasher.finalize().as_bytes())
}

crate::cbor_map!(HybridKemPublicKey {
    0 => wrap_alg,
    1 => ek_x25519,
    2 => ek_mlkem,
});

/// Output of hybrid `X25519 + ML-KEM-768` encapsulation prior to domain-separated KDF combining.
pub(crate) struct HybridKemEncapOutput {
    pub ct_mlkem: [u8; ML_KEM_768_CT_LEN],
    pub eph_x25519_pk: X25519PublicKey,
    pub ss_mlkem: Zeroizing<[u8; 32]>,
    pub ss_x25519: Zeroizing<[u8; 32]>,
}

/// Validates `recipient_ek` and performs ML-KEM-768 encapsulation + ephemeral X25519 agreement.
pub(crate) fn hybrid_kem_encap(recipient_ek: &HybridKemPublicKey) -> Result<HybridKemEncapOutput> {
    recipient_ek.validate()?;

    let mlkem_ek = EncapsulationKey::new(&ML_KEM_768, recipient_ek.ek_mlkem.as_bytes())
        .map_err(|_| DagError::InvalidKey("invalid ML-KEM-768 encapsulation key".to_owned()))?;
    let (ct_raw, ss_mlkem_raw) = mlkem_ek
        .encapsulate()
        .map_err(|_| DagError::Crypto("ML-KEM-768 encapsulation failed".to_owned()))?;
    let ct_mlkem: [u8; ML_KEM_768_CT_LEN] = ct_raw
        .as_ref()
        .try_into()
        .map_err(|_| DagError::Crypto("unexpected ML-KEM-768 ciphertext length".to_owned()))?;
    let mut ss_mlkem = Zeroizing::new([0u8; 32]);
    if ss_mlkem_raw.as_ref().len() != 32 {
        return Err(DagError::Crypto(
            "unexpected ML-KEM-768 shared secret length".to_owned(),
        ));
    }
    ss_mlkem.copy_from_slice(ss_mlkem_raw.as_ref());

    let rng = SystemRandom::new();
    let eph_priv = EphemeralPrivateKey::generate(&X25519, &rng)
        .map_err(|_| DagError::Crypto("ephemeral X25519 keygen failed".to_owned()))?;
    let eph_pub_raw = eph_priv
        .compute_public_key()
        .map_err(|_| DagError::Crypto("ephemeral X25519 pubkey failed".to_owned()))?;
    let eph_x25519_pk = X25519PublicKey::from_slice(eph_pub_raw.as_ref())?;
    let ss_x25519: Zeroizing<[u8; 32]> = agreement::agree_ephemeral(
        eph_priv,
        UnparsedPublicKey::new(&X25519, recipient_ek.ek_x25519.as_bytes()),
        DagError::Crypto("ephemeral X25519 agreement failed".to_owned()),
        |secret| {
            let mut out = Zeroizing::new([0u8; 32]);
            if secret.len() != 32 {
                return Err(DagError::Crypto(
                    "unexpected X25519 shared secret length".to_owned(),
                ));
            }
            out.copy_from_slice(secret);
            if bool::from(out.ct_eq(&[0u8; 32])) {
                return Err(DagError::InvalidKey(
                    "all-zero X25519 shared secret rejected".to_owned(),
                ));
            }
            Ok(out)
        },
    )?;

    Ok(HybridKemEncapOutput {
        ct_mlkem,
        eph_x25519_pk,
        ss_mlkem,
        ss_x25519,
    })
}

/// Output of hybrid `X25519 + ML-KEM-768` decapsulation prior to domain-separated KDF combining.
pub(crate) struct HybridKemDecapOutput {
    pub recipient_ek_x25519: X25519PublicKey,
    pub ss_mlkem: Zeroizing<[u8; 32]>,
    pub ss_x25519: Zeroizing<[u8; 32]>,
}

/// Verifies `wrap_alg` match and performs ML-KEM-768 decapsulation + static-ephemeral X25519 agreement.
pub(crate) fn hybrid_kem_decap(
    recipient_kp: &HybridKemKeyPair,
    envelope_wrap_alg: WrapAlg,
    ct_mlkem: &[u8; ML_KEM_768_CT_LEN],
    eph_x25519_pk: &X25519PublicKey,
) -> Result<HybridKemDecapOutput> {
    if envelope_wrap_alg != recipient_kp.wrap_alg() {
        return Err(DagError::Crypto(format!(
            "wrap_alg mismatch: envelope has {:?}, keypair has {:?}",
            envelope_wrap_alg,
            recipient_kp.wrap_alg()
        )));
    }
    let recipient_ek_x25519 = recipient_kp.x25519_secret().public_key()?;
    let ss_mlkem = recipient_kp.mlkem().decapsulate(ct_mlkem)?;
    let ss_x25519 = recipient_kp.x25519_secret().agree(eph_x25519_pk)?;
    Ok(HybridKemDecapOutput {
        recipient_ek_x25519,
        ss_mlkem,
        ss_x25519,
    })
}

/// Secret hybrid KEM keypair (`X25519 + ML-KEM-768`), always storing `ek_mlkem`
/// alongside `dk_mlkem` and zeroizing secret material on drop.
#[derive(Clone)]
pub struct HybridKemKeyPair {
    wrap_alg: WrapAlg,
    x25519: X25519SecretKey,
    mlkem: MlKem768KeyPair,
}

impl fmt::Debug for HybridKemKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HybridKemKeyPair")
            .field("wrap_alg", &self.wrap_alg)
            .field("mlkem_ek", self.mlkem.ek())
            .finish_non_exhaustive()
    }
}

impl HybridKemKeyPair {
    /// Generates a fresh hybrid `X25519 + ML-KEM-768` keypair.
    pub fn generate() -> Result<Self> {
        Ok(Self {
            wrap_alg: WrapAlg::X25519MlKem768,
            x25519: X25519SecretKey::generate()?,
            mlkem: MlKem768KeyPair::generate()?,
        })
    }

    /// Generates a hybrid keypair tagged with a specific `WrapAlg` tier (useful
    /// when preparing/testing algorithm floor transitions).
    pub fn generate_with_alg(wrap_alg: WrapAlg) -> Result<Self> {
        Ok(Self {
            wrap_alg,
            x25519: X25519SecretKey::generate()?,
            mlkem: MlKem768KeyPair::generate()?,
        })
    }

    /// Restores a hybrid keypair from raw serialized parts, validating both keys
    /// and checking `(dk_mlkem, ek_mlkem)` and `(sk_x25519, ek_x25519)` consistency.
    pub fn from_raw_parts(
        wrap_alg: WrapAlg,
        dk_mlkem: [u8; ML_KEM_768_DK_LEN],
        ek_mlkem: [u8; ML_KEM_768_EK_LEN],
        sk_x25519: [u8; X25519_KEY_LEN],
        expected_ek_x25519: [u8; X25519_KEY_LEN],
    ) -> Result<Self> {
        let x25519 = X25519SecretKey::from_bytes(sk_x25519)?;
        let derived_ek_x25519 = x25519.public_key()?;
        if !bool::from(derived_ek_x25519.as_bytes().ct_eq(&expected_ek_x25519)) {
            return Err(DagError::InvalidKey(
                "X25519 secret key does not match stored public key".to_owned(),
            ));
        }
        let mlkem = MlKem768KeyPair::from_raw_parts(dk_mlkem, ek_mlkem)?;
        Ok(Self {
            wrap_alg,
            x25519,
            mlkem,
        })
    }

    /// Returns the configured [`WrapAlg`].
    #[inline]
    pub const fn wrap_alg(&self) -> WrapAlg {
        self.wrap_alg
    }

    /// Returns the X25519 secret key component.
    #[inline]
    pub const fn x25519_secret(&self) -> &X25519SecretKey {
        &self.x25519
    }

    /// Returns the ML-KEM-768 keypair component.
    #[inline]
    pub const fn mlkem(&self) -> &MlKem768KeyPair {
        &self.mlkem
    }

    /// Computes the public [`HybridKemPublicKey`].
    pub fn public_key(&self) -> Result<HybridKemPublicKey> {
        Ok(HybridKemPublicKey {
            wrap_alg: self.wrap_alg,
            ek_x25519: self.x25519.public_key()?,
            ek_mlkem: self.mlkem.ek().clone(),
        })
    }
}
