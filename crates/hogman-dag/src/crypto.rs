//! Cryptographic primitives, Ed25519 strict verification, per-pen HKDF transport
//! key derivation, post-quantum hybrid `X25519 + ML-KEM-768` (`aws-lc-rs`) `GMK`
//! wrapping, `key_commit`, and Layer-1 `GMK` directory encryption.

use std::collections::BTreeMap;
use std::fmt;

use aws_lc_rs::agreement::{self, EphemeralPrivateKey, PrivateKey, UnparsedPublicKey, X25519};
use aws_lc_rs::encoding::{AsBigEndian, Curve25519SeedBin};
use aws_lc_rs::kem::{Ciphertext, DecapsulationKey, EncapsulationKey, ML_KEM_768};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ciborium::Value;
use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::cbor::{
    CanonicalCbor, CborMapBuilder, CborMapReader, cbor_bytes, cbor_text, cbor_u16, expect_bytes,
    expect_fixed_bytes, expect_text, expect_u16,
};
use crate::{
    DEVICE_POP_DOMAIN, DIRECTORY_AAD_DOMAIN, DagError, ED25519_PK_LEN, ED25519_SIG_LEN, GMK_LEN,
    GRANT_ID_LEN, GROUP_ID_LEN, HYBRID_KEM_DOMAIN, KEY_COMMIT_DOMAIN, ML_KEM_768_CT_LEN,
    ML_KEM_768_DK_LEN, ML_KEM_768_EK_LEN, PEN_TRANSPORT_KEY_CONTEXT, Result, SCOPE_SALT_LEN,
    SUBPEN_ID_LEN, WRAPPED_GMK_AAD_DOMAIN, X25519_KEY_LEN, XCHACHA20_NONCE_LEN,
};

/// Length of a `WrappedGmk` AEAD ciphertext (`32 B GMK + 16 B Poly1305 tag`).
pub const WRAPPED_GMK_CT_LEN: usize = GMK_LEN + 16;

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
fn serialize_fixed_bytes<const N: usize, S: Serializer>(
    bytes: &[u8; N],
    serializer: S,
) -> std::result::Result<S::Ok, S::Error> {
    if serializer.is_human_readable() {
        serializer.serialize_str(&hex::encode(bytes))
    } else {
        serde_bytes::serialize(bytes.as_slice(), serializer)
    }
}

fn deserialize_fixed_bytes<'de, const N: usize, D: Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<[u8; N], D::Error> {
    if deserializer.is_human_readable() {
        let s = String::deserialize(deserializer)?;
        let raw = hex::decode(&s).map_err(serde::de::Error::custom)?;
        raw.try_into()
            .map_err(|v: Vec<u8>| serde::de::Error::invalid_length(v.len(), &format!("{N}").as_str()))
    } else {
        let raw: serde_bytes::ByteBuf = Deserialize::deserialize(deserializer)?;
        raw.into_vec()
            .try_into()
            .map_err(|v: Vec<u8>| serde::de::Error::invalid_length(v.len(), &format!("{N}").as_str()))
    }
}

macro_rules! define_fixed_bytes {
    ($(#[$meta:meta])* $name:ident, $len:expr) => {
        $(#[$meta])*
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(pub [u8; $len]);

        impl $name {
            /// Zero-filled constant value.
            pub const ZERO: Self = Self([0u8; $len]);

            /// Constructs from raw fixed-size bytes.
            #[inline]
            pub const fn from_bytes(bytes: [u8; $len]) -> Self {
                Self(bytes)
            }

            /// Constructs from a byte slice, checking exact length.
            pub fn from_slice(slice: &[u8]) -> Result<Self> {
                let arr: [u8; $len] = slice.try_into().map_err(|_| {
                    DagError::InvalidKey(format!(
                        "{} must be {} bytes, got {}",
                        stringify!($name),
                        $len,
                        slice.len()
                    ))
                })?;
                Ok(Self(arr))
            }

            /// Returns the underlying byte array reference.
            #[inline]
            pub const fn as_bytes(&self) -> &[u8; $len] {
                &self.0
            }

            /// Constant-time equality comparison.
            #[inline]
            pub fn ct_eq(&self, other: &Self) -> bool {
                bool::from(self.0.ct_eq(&other.0))
            }

            /// Encodes as lowercase hex.
            pub fn to_hex(&self) -> String {
                hex::encode(self.0)
            }

            /// Decodes from lowercase/uppercase hex.
            pub fn from_hex(s: &str) -> Result<Self> {
                let raw = hex::decode(s).map_err(|e| {
                    DagError::InvalidKey(format!("invalid hex for {}: {e}", stringify!($name)))
                })?;
                Self::from_slice(&raw)
            }
        }

        impl AsRef<[u8]> for $name {
            #[inline]
            fn as_ref(&self) -> &[u8] {
                &self.0
            }
        }

        impl From<[u8; $len]> for $name {
            #[inline]
            fn from(bytes: [u8; $len]) -> Self {
                Self(bytes)
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&hex::encode(self.0))
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}({})", stringify!($name), hex::encode(self.0))
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
                serialize_fixed_bytes(&self.0, serializer)
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
                deserialize_fixed_bytes::<$len, D>(deserializer).map(Self)
            }
        }
    };
}

define_fixed_bytes!(
    /// 32-byte unique pen identifier (`GroupID`).
    GroupId,
    GROUP_ID_LEN
);

define_fixed_bytes!(
    /// 32-byte BLAKE3 hash of a canonical Layer-0 unsigned entry or out-of-line blob.
    EntryHash,
    32
);

define_fixed_bytes!(
    /// 32-byte BLAKE3 commitment to `(group_id, owner_epoch, gmk_epoch, GMK)`.
    KeyCommit,
    32
);

define_fixed_bytes!(
    /// 32-byte salted Layer-0 commitment to `(group_id, subpen_slug, scope_salt)`.
    DnsScopeCommit,
    32
);

define_fixed_bytes!(
    /// 16-byte unique Layer-0 `CertGrant` identifier (never reusable).
    GrantId,
    GRANT_ID_LEN
);

define_fixed_bytes!(
    /// 16-byte opaque Layer-0 Sub-Pen identifier (contains zero human names).
    SubPenId,
    SUBPEN_ID_LEN
);

define_fixed_bytes!(
    /// 32-byte random salt protecting Sub-Pen slug privacy in `dns_scope_commit`.
    ScopeSalt,
    SCOPE_SALT_LEN
);

define_fixed_bytes!(
    /// 32-byte Ed25519 public verifying key.
    Ed25519PublicKey,
    ED25519_PK_LEN
);

define_fixed_bytes!(
    /// 32-byte X25519 public encapsulation key.
    X25519PublicKey,
    X25519_KEY_LEN
);

impl GroupId {
    /// Generates a fresh random 32-byte `GroupId`.
    pub fn generate() -> Result<Self> {
        Ok(Self(random_bytes()?))
    }
}

impl GrantId {
    /// Generates a fresh random 16-byte `GrantId`.
    pub fn generate() -> Result<Self> {
        Ok(Self(random_bytes()?))
    }
}

impl SubPenId {
    /// Generates a fresh random 16-byte `SubPenId`.
    pub fn generate() -> Result<Self> {
        Ok(Self(random_bytes()?))
    }
}

impl ScopeSalt {
    /// Generates a fresh random 16-byte `ScopeSalt`.
    pub fn generate() -> Result<Self> {
        Ok(Self(random_bytes()?))
    }
}

/// 64-byte Ed25519 signature.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Ed25519Signature(pub [u8; ED25519_SIG_LEN]);

impl Ed25519Signature {
    /// Constructs from raw 64-byte signature.
    #[inline]
    pub const fn from_bytes(bytes: [u8; ED25519_SIG_LEN]) -> Self {
        Self(bytes)
    }

    /// Constructs from a byte slice, checking exact 64-byte length.
    pub fn from_slice(slice: &[u8]) -> Result<Self> {
        let arr: [u8; ED25519_SIG_LEN] = slice.try_into().map_err(|_| {
            DagError::InvalidKey(format!(
                "Ed25519Signature must be {ED25519_SIG_LEN} bytes, got {}",
                slice.len()
            ))
        })?;
        Ok(Self(arr))
    }

    /// Returns the underlying 64-byte slice.
    #[inline]
    pub const fn as_bytes(&self) -> &[u8; ED25519_SIG_LEN] {
        &self.0
    }
}

impl AsRef<[u8]> for Ed25519Signature {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for Ed25519Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Ed25519Signature({}..64B)", hex::encode(&self.0[..8]))
    }
}

impl Serialize for Ed25519Signature {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serialize_fixed_bytes(&self.0, serializer)
    }
}

impl<'de> Deserialize<'de> for Ed25519Signature {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        deserialize_fixed_bytes::<ED25519_SIG_LEN, D>(deserializer).map(Self)
    }
}

/// 1184-byte NIST FIPS 203 ML-KEM-768 encapsulation key.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MlKem768EncapsulationKey(pub [u8; ML_KEM_768_EK_LEN]);

impl MlKem768EncapsulationKey {
    /// Constructs from raw 1184-byte encapsulation key.
    #[inline]
    pub const fn from_bytes(bytes: [u8; ML_KEM_768_EK_LEN]) -> Self {
        Self(bytes)
    }

    /// Constructs from a byte slice, checking exact 1184-byte length.
    pub fn from_slice(slice: &[u8]) -> Result<Self> {
        let arr: [u8; ML_KEM_768_EK_LEN] = slice.try_into().map_err(|_| {
            DagError::InvalidKey(format!(
                "MlKem768EncapsulationKey must be {ML_KEM_768_EK_LEN} bytes, got {}",
                slice.len()
            ))
        })?;
        Ok(Self(arr))
    }

    /// Returns the underlying 1184-byte slice.
    #[inline]
    pub const fn as_bytes(&self) -> &[u8; ML_KEM_768_EK_LEN] {
        &self.0
    }

    /// Validates this encapsulation key against FIPS 203 (`aws-lc-rs` `EncapsulationKey::new`).
    pub fn validate(&self) -> Result<()> {
        validate_mlkem_ek(self)
    }
}

impl AsRef<[u8]> for MlKem768EncapsulationKey {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for MlKem768EncapsulationKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "MlKem768EncapsulationKey({}..{}B)",
            hex::encode(&self.0[..8]),
            ML_KEM_768_EK_LEN
        )
    }
}

impl Serialize for MlKem768EncapsulationKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serialize_fixed_bytes(&self.0, serializer)
    }
}

impl<'de> Deserialize<'de> for MlKem768EncapsulationKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        deserialize_fixed_bytes::<ML_KEM_768_EK_LEN, D>(deserializer).map(Self)
    }
}

/// Per-key signature algorithm agility tier (monotonically enforceable via `RaiseAlgFloor`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[repr(u16)]
pub enum SigAlg {
    /// Ed25519 with strict verification (`ed25519-dalek` `verify_strict`).
    Ed25519 = 1,
    /// Reserved for future hybrid `Ed25519 + ML-DSA-65` signatures.
    HybridEd25519MlDsa65 = 2,
    /// Reserved higher post-quantum signature tier.
    ReservedTier3 = 3,
}

impl SigAlg {
    /// Numeric wire identifier.
    #[inline]
    pub const fn as_u16(self) -> u16 {
        self as u16
    }

    /// Parses from wire `u16`, failing closed on unknown values.
    pub fn from_u16(v: u16) -> Result<Self> {
        match v {
            1 => Ok(Self::Ed25519),
            2 => Ok(Self::HybridEd25519MlDsa65),
            3 => Ok(Self::ReservedTier3),
            other => Err(DagError::InvalidKey(format!(
                "unknown signature algorithm id {other}"
            ))),
        }
    }

    /// Returns `true` if implemented for V2.0 cryptographic verification.
    #[inline]
    pub const fn is_implemented_v2_0(self) -> bool {
        matches!(self, Self::Ed25519)
    }
}

/// Per-key hybrid KEM wrapping algorithm tier (monotonically enforceable via `RaiseAlgFloor`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[repr(u16)]
pub enum WrapAlg {
    /// Hybrid `X25519 + ML-KEM-768` with full-transcript BLAKE3 combiner + `XChaCha20-Poly1305`.
    X25519MlKem768 = 1,
    /// Reserved future hybrid `X25519 + ML-KEM-1024` tier.
    ReservedHybridTier2 = 2,
    /// Reserved higher post-quantum wrap tier.
    ReservedHybridTier3 = 3,
}

impl WrapAlg {
    /// Numeric wire identifier.
    #[inline]
    pub const fn as_u16(self) -> u16 {
        self as u16
    }

    /// Parses from wire `u16`, failing closed on unknown values.
    pub fn from_u16(v: u16) -> Result<Self> {
        match v {
            1 => Ok(Self::X25519MlKem768),
            2 => Ok(Self::ReservedHybridTier2),
            3 => Ok(Self::ReservedHybridTier3),
            other => Err(DagError::InvalidKey(format!(
                "unknown wrap algorithm id {other}"
            ))),
        }
    }

    /// Returns `true` if implemented for V2.0 hybrid wrapping.
    #[inline]
    pub const fn is_implemented_v2_0(self) -> bool {
        matches!(self, Self::X25519MlKem768)
    }
}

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
    let probe = PrivateKey::from_private_key(&X25519, &[0x42u8; X25519_KEY_LEN])
        .map_err(|_| DagError::Crypto("internal X25519 probe key construction failed".to_owned()))?;
    agreement::agree(
        &probe,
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
        let ek = dk
            .encapsulation_key()
            .map_err(|_| DagError::Crypto("ML-KEM-768 encapsulation key export failed".to_owned()))?;
        let dk_raw = dk
            .key_bytes()
            .map_err(|_| DagError::Crypto("ML-KEM-768 dk bytes export failed".to_owned()))?;
        let ek_raw = ek
            .key_bytes()
            .map_err(|_| DagError::Crypto("ML-KEM-768 ek bytes export failed".to_owned()))?;

        let mut dk_arr = Zeroizing::new([0u8; ML_KEM_768_DK_LEN]);
        if dk_raw.as_ref().len() != ML_KEM_768_DK_LEN {
            return Err(DagError::Crypto("unexpected ML-KEM-768 dk length".to_owned()));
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
        let (ct, ss_enc) = ek_obj
            .encapsulate()
            .map_err(|_| DagError::Crypto("ML-KEM-768 consistency encapsulate failed".to_owned()))?;
        let ss_dec = dk
            .decapsulate(Ciphertext::from(ct.as_ref()))
            .map_err(|_| DagError::Crypto("ML-KEM-768 consistency decapsulate failed".to_owned()))?;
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

impl CanonicalCbor for HybridKemPublicKey {
    fn to_cbor_value(&self) -> Result<Value> {
        let mut map = CborMapBuilder::new();
        map.insert(0, cbor_u16(self.wrap_alg.as_u16()))
            .insert(1, cbor_bytes(self.ek_x25519.as_bytes().as_slice()))
            .insert(2, cbor_bytes(self.ek_mlkem.as_bytes().as_slice()));
        Ok(map.build())
    }

    fn from_cbor_value(value: &Value) -> Result<Self> {
        let mut r = CborMapReader::new(value)?;
        let wrap_alg = WrapAlg::from_u16(expect_u16(r.take_required(0)?)?)?;
        let ek_x25519 = X25519PublicKey(expect_fixed_bytes::<X25519_KEY_LEN>(r.take_required(1)?)?);
        let ek_mlkem =
            MlKem768EncapsulationKey(expect_fixed_bytes::<ML_KEM_768_EK_LEN>(r.take_required(2)?)?);
        r.finish()?;
        Ok(Self {
            wrap_alg,
            ek_x25519,
            ek_mlkem,
        })
    }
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

/// 32-byte Group Metadata Key (`GMK`), zeroized automatically on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Gmk {
    bytes: [u8; GMK_LEN],
}

impl fmt::Debug for Gmk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Gmk").finish_non_exhaustive()
    }
}

impl PartialEq for Gmk {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.bytes.ct_eq(&other.bytes))
    }
}

impl Eq for Gmk {}

impl Gmk {
    /// Generates a fresh random 32-byte `GMK`.
    pub fn generate() -> Result<Self> {
        Ok(Self {
            bytes: random_bytes()?,
        })
    }

    /// Wraps a raw 32-byte key.
    #[inline]
    pub const fn from_bytes(bytes: [u8; GMK_LEN]) -> Self {
        Self { bytes }
    }

    /// Returns the raw 32-byte key material.
    #[inline]
    pub const fn as_bytes(&self) -> &[u8; GMK_LEN] {
        &self.bytes
    }
}

/// Computes `key_commit = BLAKE3("hogman-v2-key-commit" || group_id || owner_epoch_be || gmk_epoch_be || gmk)`.
pub fn compute_key_commit(
    group_id: &GroupId,
    owner_epoch: u64,
    gmk_epoch: u64,
    gmk: &Gmk,
) -> KeyCommit {
    let mut hasher = blake3::Hasher::new();
    hasher.update(KEY_COMMIT_DOMAIN);
    hasher.update(group_id.as_bytes());
    hasher.update(&owner_epoch.to_be_bytes());
    hasher.update(&gmk_epoch.to_be_bytes());
    hasher.update(gmk.as_bytes());
    KeyCommit(*hasher.finalize().as_bytes())
}

/// ~1.16 KB hybrid `X25519 + ML-KEM-768` + `XChaCha20-Poly1305` envelope wrapping a 32-byte `GMK`.
#[derive(Clone, PartialEq, Eq)]
pub struct WrappedGmk {
    pub wrap_alg: WrapAlg,
    pub ct_mlkem: [u8; ML_KEM_768_CT_LEN],
    pub eph_x25519_pk: X25519PublicKey,
    pub nonce: [u8; XCHACHA20_NONCE_LEN],
    pub ciphertext: [u8; WRAPPED_GMK_CT_LEN],
}

impl fmt::Debug for WrappedGmk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WrappedGmk")
            .field("wrap_alg", &self.wrap_alg)
            .field("eph_x25519_pk", &self.eph_x25519_pk)
            .field("ct_mlkem_len", &self.ct_mlkem.len())
            .field("ciphertext_len", &self.ciphertext.len())
            .finish()
    }
}

impl Serialize for WrappedGmk {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct Wire<'a> {
            wrap_alg: WrapAlg,
            #[serde(serialize_with = "serialize_fixed_bytes")]
            ct_mlkem: &'a [u8; ML_KEM_768_CT_LEN],
            eph_x25519_pk: &'a X25519PublicKey,
            #[serde(serialize_with = "serialize_fixed_bytes")]
            nonce: &'a [u8; XCHACHA20_NONCE_LEN],
            #[serde(serialize_with = "serialize_fixed_bytes")]
            ciphertext: &'a [u8; WRAPPED_GMK_CT_LEN],
        }
        Wire {
            wrap_alg: self.wrap_alg,
            ct_mlkem: &self.ct_mlkem,
            eph_x25519_pk: &self.eph_x25519_pk,
            nonce: &self.nonce,
            ciphertext: &self.ciphertext,
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for WrappedGmk {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct Wire {
            wrap_alg: WrapAlg,
            #[serde(deserialize_with = "deserialize_fixed_bytes")]
            ct_mlkem: [u8; ML_KEM_768_CT_LEN],
            eph_x25519_pk: X25519PublicKey,
            #[serde(deserialize_with = "deserialize_fixed_bytes")]
            nonce: [u8; XCHACHA20_NONCE_LEN],
            #[serde(deserialize_with = "deserialize_fixed_bytes")]
            ciphertext: [u8; WRAPPED_GMK_CT_LEN],
        }
        let w = Wire::deserialize(deserializer)?;
        Ok(Self {
            wrap_alg: w.wrap_alg,
            ct_mlkem: w.ct_mlkem,
            eph_x25519_pk: w.eph_x25519_pk,
            nonce: w.nonce,
            ciphertext: w.ciphertext,
        })
    }
}

impl CanonicalCbor for WrappedGmk {
    fn to_cbor_value(&self) -> Result<Value> {
        let mut map = CborMapBuilder::new();
        map.insert(0, cbor_u16(self.wrap_alg.as_u16()))
            .insert(1, cbor_bytes(self.ct_mlkem.as_slice()))
            .insert(2, cbor_bytes(self.eph_x25519_pk.as_bytes().as_slice()))
            .insert(3, cbor_bytes(self.nonce.as_slice()))
            .insert(4, cbor_bytes(self.ciphertext.as_slice()));
        Ok(map.build())
    }

    fn from_cbor_value(value: &Value) -> Result<Self> {
        let mut r = CborMapReader::new(value)?;
        let wrap_alg = WrapAlg::from_u16(expect_u16(r.take_required(0)?)?)?;
        let ct_mlkem = expect_fixed_bytes::<ML_KEM_768_CT_LEN>(r.take_required(1)?)?;
        let eph_x25519_pk =
            X25519PublicKey(expect_fixed_bytes::<X25519_KEY_LEN>(r.take_required(2)?)?);
        let nonce = expect_fixed_bytes::<XCHACHA20_NONCE_LEN>(r.take_required(3)?)?;
        let ciphertext = expect_fixed_bytes::<WRAPPED_GMK_CT_LEN>(r.take_required(4)?)?;
        r.finish()?;
        Ok(Self {
            wrap_alg,
            ct_mlkem,
            eph_x25519_pk,
            nonce,
            ciphertext,
        })
    }
}

/// Full-transcript X-Wing-style hybrid KEM combiner:
/// `BLAKE3("hogman-v2-hybrid-kem" || ss_mlkem || ss_x25519 || ct_mlkem || ek_mlkem || eph_x25519_pk || ek_x25519 || group_id || owner_epoch_be || gmk_epoch_be || wrap_alg_be)`
#[allow(clippy::too_many_arguments)]
fn combine_hybrid_kem(
    ss_mlkem: &[u8; 32],
    ss_x25519: &[u8; 32],
    ct_mlkem: &[u8; ML_KEM_768_CT_LEN],
    ek_mlkem: &MlKem768EncapsulationKey,
    eph_x25519_pk: &X25519PublicKey,
    ek_x25519: &X25519PublicKey,
    group_id: &GroupId,
    owner_epoch: u64,
    gmk_epoch: u64,
    wrap_alg: WrapAlg,
) -> Zeroizing<[u8; 32]> {
    let mut hasher = blake3::Hasher::new();
    hasher.update(HYBRID_KEM_DOMAIN);
    hasher.update(ss_mlkem);
    hasher.update(ss_x25519);
    hasher.update(ct_mlkem);
    hasher.update(ek_mlkem.as_bytes());
    hasher.update(eph_x25519_pk.as_bytes());
    hasher.update(ek_x25519.as_bytes());
    hasher.update(group_id.as_bytes());
    hasher.update(&owner_epoch.to_be_bytes());
    hasher.update(&gmk_epoch.to_be_bytes());
    hasher.update(&wrap_alg.as_u16().to_be_bytes());
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(hasher.finalize().as_bytes());
    out
}

fn wrapped_gmk_aad(
    group_id: &GroupId,
    owner_epoch: u64,
    gmk_epoch: u64,
    wrap_alg: WrapAlg,
    target_pubkey: &Ed25519PublicKey,
) -> Vec<u8> {
    let mut aad =
        Vec::with_capacity(WRAPPED_GMK_AAD_DOMAIN.len() + GROUP_ID_LEN + 8 + 8 + 2 + ED25519_PK_LEN);
    aad.extend_from_slice(WRAPPED_GMK_AAD_DOMAIN);
    aad.extend_from_slice(group_id.as_bytes());
    aad.extend_from_slice(&owner_epoch.to_be_bytes());
    aad.extend_from_slice(&gmk_epoch.to_be_bytes());
    aad.extend_from_slice(&wrap_alg.as_u16().to_be_bytes());
    aad.extend_from_slice(target_pubkey.as_bytes());
    aad
}

/// Wraps a 32-byte `GMK` for `recipient_ek` using hybrid `X25519 + ML-KEM-768`
/// and `XChaCha20-Poly1305` with full-transcript combiner and full AAD.
pub fn wrap_gmk(
    gmk: &Gmk,
    recipient_ek: &HybridKemPublicKey,
    group_id: &GroupId,
    owner_epoch: u64,
    gmk_epoch: u64,
    target_pubkey: &Ed25519PublicKey,
) -> Result<WrappedGmk> {
    recipient_ek.validate()?;

    // 1. ML-KEM-768 encapsulation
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

    // 2. Ephemeral X25519 agreement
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

    // 3. Full-transcript hybrid KEM combiner -> 32-byte KEK
    let kek = combine_hybrid_kem(
        &ss_mlkem,
        &ss_x25519,
        &ct_mlkem,
        &recipient_ek.ek_mlkem,
        &eph_x25519_pk,
        &recipient_ek.ek_x25519,
        group_id,
        owner_epoch,
        gmk_epoch,
        recipient_ek.wrap_alg,
    );

    // 4. XChaCha20-Poly1305 AEAD wrap with random 192-bit nonce and full AAD
    let nonce: [u8; XCHACHA20_NONCE_LEN] = random_bytes()?;
    let aad = wrapped_gmk_aad(
        group_id,
        owner_epoch,
        gmk_epoch,
        recipient_ek.wrap_alg,
        target_pubkey,
    );
    let cipher = XChaCha20Poly1305::new_from_slice(kek.as_ref())
        .map_err(|_| DagError::Crypto("XChaCha20-Poly1305 key init failed".to_owned()))?;
    let ct_vec = cipher
        .encrypt(
            &XNonce::from(nonce),
            Payload {
                msg: gmk.as_bytes(),
                aad: &aad,
            },
        )
        .map_err(|_| DagError::Crypto("XChaCha20-Poly1305 wrap encryption failed".to_owned()))?;
    let ciphertext: [u8; WRAPPED_GMK_CT_LEN] = ct_vec
        .try_into()
        .map_err(|_| DagError::Crypto("unexpected WrappedGmk ciphertext length".to_owned()))?;

    Ok(WrappedGmk {
        wrap_alg: recipient_ek.wrap_alg,
        ct_mlkem,
        eph_x25519_pk,
        nonce,
        ciphertext,
    })
}

/// Unwraps a [`WrappedGmk`] envelope using `recipient_kp` and fails closed unless
/// AEAD authentication succeeds AND `compute_key_commit(...) == expected_key_commit`.
pub fn unwrap_gmk(
    wrapped: &WrappedGmk,
    recipient_kp: &HybridKemKeyPair,
    group_id: &GroupId,
    owner_epoch: u64,
    gmk_epoch: u64,
    target_pubkey: &Ed25519PublicKey,
    expected_key_commit: &KeyCommit,
) -> Result<Gmk> {
    if wrapped.wrap_alg != recipient_kp.wrap_alg() {
        return Err(DagError::Crypto(format!(
            "wrap_alg mismatch: envelope has {:?}, keypair has {:?}",
            wrapped.wrap_alg,
            recipient_kp.wrap_alg()
        )));
    }

    let recipient_ek = recipient_kp.public_key()?;
    let ss_mlkem = recipient_kp.mlkem().decapsulate(&wrapped.ct_mlkem)?;
    let ss_x25519 = recipient_kp
        .x25519_secret()
        .agree(&wrapped.eph_x25519_pk)?;

    let kek = combine_hybrid_kem(
        &ss_mlkem,
        &ss_x25519,
        &wrapped.ct_mlkem,
        &recipient_ek.ek_mlkem,
        &wrapped.eph_x25519_pk,
        &recipient_ek.ek_x25519,
        group_id,
        owner_epoch,
        gmk_epoch,
        wrapped.wrap_alg,
    );

    let aad = wrapped_gmk_aad(
        group_id,
        owner_epoch,
        gmk_epoch,
        wrapped.wrap_alg,
        target_pubkey,
    );
    let cipher = XChaCha20Poly1305::new_from_slice(kek.as_ref())
        .map_err(|_| DagError::Crypto("XChaCha20-Poly1305 key init failed".to_owned()))?;
    let pt = Zeroizing::new(
        cipher
            .decrypt(
                &XNonce::from(wrapped.nonce),
                Payload {
                    msg: &wrapped.ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| DagError::Crypto("WrappedGmk AEAD decryption failed".to_owned()))?,
    );

    let mut gmk_arr = [0u8; GMK_LEN];
    if pt.len() != GMK_LEN {
        return Err(DagError::Crypto(
            "unwrapped GMK has unexpected length".to_owned(),
        ));
    }
    gmk_arr.copy_from_slice(&pt);
    let gmk = Gmk::from_bytes(gmk_arr);
    gmk_arr.zeroize();

    let actual_commit = compute_key_commit(group_id, owner_epoch, gmk_epoch, &gmk);
    if !actual_commit.ct_eq(expected_key_commit) {
        return Err(DagError::Crypto(
            "unwrapped GMK failed key_commit verification (split-key or corrupted wrap)".to_owned(),
        ));
    }

    Ok(gmk)
}

/// Proof-of-Possession signature proving a device controls `device_pubkey` and
/// binds its hybrid `(ek_x25519, ek_mlkem, wrap_alg)` to `group_id`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceKeyPop {
    pub signature: Ed25519Signature,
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

/// Verifies a [`DeviceKeyPop`] with strict Ed25519 verification and validates `ek`.
pub fn verify_device_pop(
    device_pubkey: &Ed25519PublicKey,
    group_id: &GroupId,
    ek: &HybridKemPublicKey,
    pop: &DeviceKeyPop,
) -> Result<()> {
    ek.validate()?;
    let digest = device_pop_digest(group_id, device_pubkey, ek);
    device_pubkey.verify_strict(&digest, &pop.signature)
}

/// Layer-1 human-readable member/device metadata (encrypted under `GMK`, never in Layer-0).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberProfile {
    pub handle: String,
    pub device_name: String,
}

impl CanonicalCbor for MemberProfile {
    fn to_cbor_value(&self) -> Result<Value> {
        let mut map = CborMapBuilder::new();
        map.insert(0, cbor_text(&self.handle))
            .insert(1, cbor_text(&self.device_name));
        Ok(map.build())
    }

    fn from_cbor_value(value: &Value) -> Result<Self> {
        let mut r = CborMapReader::new(value)?;
        let handle = expect_text(r.take_required(0)?)?.to_owned();
        let device_name = expect_text(r.take_required(1)?)?.to_owned();
        r.finish()?;
        Ok(Self {
            handle,
            device_name,
        })
    }
}

/// Layer-1 Sub-Pen metadata (encrypted under `GMK`, never in Layer-0).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubPenProfile {
    pub name: String,
    pub slug: String,
    pub scope_salt: ScopeSalt,
}

impl CanonicalCbor for SubPenProfile {
    fn to_cbor_value(&self) -> Result<Value> {
        let mut map = CborMapBuilder::new();
        map.insert(0, cbor_text(&self.name))
            .insert(1, cbor_text(&self.slug))
            .insert(2, cbor_bytes(self.scope_salt.as_bytes().as_slice()));
        Ok(map.build())
    }

    fn from_cbor_value(value: &Value) -> Result<Self> {
        let mut r = CborMapReader::new(value)?;
        let name = expect_text(r.take_required(0)?)?.to_owned();
        let slug = expect_text(r.take_required(1)?)?.to_owned();
        let scope_salt = ScopeSalt(expect_fixed_bytes::<SCOPE_SALT_LEN>(r.take_required(2)?)?);
        r.finish()?;
        Ok(Self {
            name,
            slug,
            scope_salt,
        })
    }
}

/// Layer-1 share definition (encrypted under `GMK`, never in Layer-0).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShareDefinition {
    pub share_slug: String,
    pub display_name: String,
    pub subpen_id: Option<SubPenId>,
    pub host_pubkey: Ed25519PublicKey,
    pub grant_id: Option<GrantId>,
}

impl CanonicalCbor for ShareDefinition {
    fn to_cbor_value(&self) -> Result<Value> {
        let mut map = CborMapBuilder::new();
        map.insert(0, cbor_text(&self.share_slug))
            .insert(1, cbor_text(&self.display_name))
            .insert_opt(
                2,
                self.subpen_id
                    .map(|id| cbor_bytes(id.as_bytes().as_slice())),
            )
            .insert(3, cbor_bytes(self.host_pubkey.as_bytes().as_slice()))
            .insert_opt(
                4,
                self.grant_id
                    .map(|id| cbor_bytes(id.as_bytes().as_slice())),
            );
        Ok(map.build())
    }

    fn from_cbor_value(value: &Value) -> Result<Self> {
        let mut r = CborMapReader::new(value)?;
        let share_slug = expect_text(r.take_required(0)?)?.to_owned();
        let display_name = expect_text(r.take_required(1)?)?.to_owned();
        let subpen_id = match r.take_optional(2) {
            Some(v) => Some(SubPenId(expect_fixed_bytes::<SUBPEN_ID_LEN>(v)?)),
            None => None,
        };
        let host_pubkey =
            Ed25519PublicKey(expect_fixed_bytes::<ED25519_PK_LEN>(r.take_required(3)?)?);
        let grant_id = match r.take_optional(4) {
            Some(v) => Some(GrantId(expect_fixed_bytes::<GRANT_ID_LEN>(v)?)),
            None => None,
        };
        r.finish()?;
        Ok(Self {
            share_slug,
            display_name,
            subpen_id,
            host_pubkey,
            grant_id,
        })
    }
}

/// Complete Layer-1 pen directory snapshot encrypted under `GMK`.
///
/// Contains ALL human-readable names (pen name, member handles, device display
/// names, Sub-Pen names/slugs/salts, and share definitions) so `hogman-registry`
/// remains provably payload-blind.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectorySnapshot {
    pub pen_name: String,
    pub pen_slug: String,
    pub members: BTreeMap<Ed25519PublicKey, MemberProfile>,
    pub subpens: BTreeMap<SubPenId, SubPenProfile>,
    pub shares: BTreeMap<String, ShareDefinition>,
}

impl CanonicalCbor for DirectorySnapshot {
    fn to_cbor_value(&self) -> Result<Value> {
        let mut members_arr = Vec::with_capacity(self.members.len());
        for (pk, profile) in &self.members {
            let mut item = CborMapBuilder::new();
            item.insert(0, cbor_bytes(pk.as_bytes().as_slice()))
                .insert(1, profile.to_cbor_value()?);
            members_arr.push(item.build());
        }

        let mut subpens_arr = Vec::with_capacity(self.subpens.len());
        for (id, profile) in &self.subpens {
            let mut item = CborMapBuilder::new();
            item.insert(0, cbor_bytes(id.as_bytes().as_slice()))
                .insert(1, profile.to_cbor_value()?);
            subpens_arr.push(item.build());
        }

        let mut shares_arr = Vec::with_capacity(self.shares.len());
        for (key, share) in &self.shares {
            let mut item = CborMapBuilder::new();
            item.insert(0, cbor_text(key))
                .insert(1, share.to_cbor_value()?);
            shares_arr.push(item.build());
        }

        let mut map = CborMapBuilder::new();
        map.insert(0, cbor_text(&self.pen_name))
            .insert(1, cbor_text(&self.pen_slug))
            .insert(2, Value::Array(members_arr))
            .insert(3, Value::Array(subpens_arr))
            .insert(4, Value::Array(shares_arr));
        Ok(map.build())
    }

    fn from_cbor_value(value: &Value) -> Result<Self> {
        let mut r = CborMapReader::new(value)?;
        let pen_name = expect_text(r.take_required(0)?)?.to_owned();
        let pen_slug = expect_text(r.take_required(1)?)?.to_owned();

        let mut members = BTreeMap::new();
        let mut prev_member: Option<Ed25519PublicKey> = None;
        for item in crate::cbor::expect_array(r.take_required(2)?)? {
            let mut ir = CborMapReader::new(item)?;
            let pk = Ed25519PublicKey(expect_fixed_bytes::<ED25519_PK_LEN>(ir.take_required(0)?)?);
            let prof = MemberProfile::from_cbor_value(ir.take_required(1)?)?;
            ir.finish()?;
            if let Some(prev) = prev_member
                && pk <= prev
            {
                return Err(DagError::CanonicalCbor(
                    "DirectorySnapshot members must be strictly sorted and unique".to_owned(),
                ));
            }
            prev_member = Some(pk);
            members.insert(pk, prof);
        }

        let mut subpens = BTreeMap::new();
        let mut prev_subpen: Option<SubPenId> = None;
        for item in crate::cbor::expect_array(r.take_required(3)?)? {
            let mut ir = CborMapReader::new(item)?;
            let id = SubPenId(expect_fixed_bytes::<SUBPEN_ID_LEN>(ir.take_required(0)?)?);
            let prof = SubPenProfile::from_cbor_value(ir.take_required(1)?)?;
            ir.finish()?;
            if let Some(prev) = prev_subpen
                && id <= prev
            {
                return Err(DagError::CanonicalCbor(
                    "DirectorySnapshot subpens must be strictly sorted and unique".to_owned(),
                ));
            }
            prev_subpen = Some(id);
            subpens.insert(id, prof);
        }

        let mut shares = BTreeMap::new();
        let mut prev_share: Option<String> = None;
        for item in crate::cbor::expect_array(r.take_required(4)?)? {
            let mut ir = CborMapReader::new(item)?;
            let key = expect_text(ir.take_required(0)?)?.to_owned();
            let def = ShareDefinition::from_cbor_value(ir.take_required(1)?)?;
            ir.finish()?;
            if let Some(ref prev) = prev_share
                && key.as_str() <= prev.as_str()
            {
                return Err(DagError::CanonicalCbor(
                    "DirectorySnapshot shares must be strictly sorted and unique".to_owned(),
                ));
            }
            prev_share = Some(key.clone());
            shares.insert(key, def);
        }

        r.finish()?;
        Ok(Self {
            pen_name,
            pen_slug,
            members,
            subpens,
            shares,
        })
    }

    fn from_canonical_cbor(bytes: &[u8]) -> Result<Self> {
        let value = crate::cbor::decode_canonical_value_int_keys(bytes)?;
        let decoded = Self::from_cbor_value(&value)?;
        let reencoded = decoded.to_canonical_cbor()?;
        if reencoded.as_slice() != bytes {
            return Err(DagError::CanonicalCbor(
                "non-canonical DirectorySnapshot CBOR encoding rejected by round-trip byte check"
                    .to_owned(),
            ));
        }
        Ok(decoded)
    }
}

/// Encrypted Layer-1 pen directory snapshot (`XChaCha20-Poly1305`, random 192-bit nonce).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedDirectory {
    #[serde(
        serialize_with = "serialize_fixed_bytes",
        deserialize_with = "deserialize_fixed_bytes"
    )]
    pub nonce: [u8; XCHACHA20_NONCE_LEN],
    #[serde(with = "serde_bytes")]
    pub ciphertext: Vec<u8>,
}

impl CanonicalCbor for EncryptedDirectory {
    fn to_cbor_value(&self) -> Result<Value> {
        let mut map = CborMapBuilder::new();
        map.insert(0, cbor_bytes(self.nonce.as_slice()))
            .insert(1, cbor_bytes(self.ciphertext.as_slice()));
        Ok(map.build())
    }

    fn from_cbor_value(value: &Value) -> Result<Self> {
        let mut r = CborMapReader::new(value)?;
        let nonce = expect_fixed_bytes::<XCHACHA20_NONCE_LEN>(r.take_required(0)?)?;
        let ciphertext = expect_bytes(r.take_required(1)?)?.to_vec();
        r.finish()?;
        if ciphertext.len() < 16 {
            return Err(DagError::Crypto(
                "EncryptedDirectory ciphertext shorter than Poly1305 tag".to_owned(),
            ));
        }
        Ok(Self { nonce, ciphertext })
    }
}

fn directory_aad(
    group_id: &GroupId,
    owner_epoch: u64,
    gmk_epoch: u64,
    seq: u64,
    author_pubkey: &Ed25519PublicKey,
) -> Vec<u8> {
    let mut aad =
        Vec::with_capacity(DIRECTORY_AAD_DOMAIN.len() + GROUP_ID_LEN + 8 + 8 + 8 + ED25519_PK_LEN);
    aad.extend_from_slice(DIRECTORY_AAD_DOMAIN);
    aad.extend_from_slice(group_id.as_bytes());
    aad.extend_from_slice(&owner_epoch.to_be_bytes());
    aad.extend_from_slice(&gmk_epoch.to_be_bytes());
    aad.extend_from_slice(&seq.to_be_bytes());
    aad.extend_from_slice(author_pubkey.as_bytes());
    aad
}

/// Encrypts raw directory plaintext bytes under `GMK` using `XChaCha20-Poly1305`
/// with a random 192-bit nonce and full AAD `(group_id, owner_epoch, gmk_epoch, seq, author_pubkey)`.
pub fn encrypt_directory_bytes(
    gmk: &Gmk,
    group_id: &GroupId,
    owner_epoch: u64,
    gmk_epoch: u64,
    seq: u64,
    author_pubkey: &Ed25519PublicKey,
    plaintext: &[u8],
) -> Result<EncryptedDirectory> {
    let nonce: [u8; XCHACHA20_NONCE_LEN] = random_bytes()?;
    let aad = directory_aad(group_id, owner_epoch, gmk_epoch, seq, author_pubkey);
    let cipher = XChaCha20Poly1305::new_from_slice(gmk.as_bytes())
        .map_err(|_| DagError::Crypto("XChaCha20-Poly1305 key init failed".to_owned()))?;
    let ciphertext = cipher
        .encrypt(
            &XNonce::from(nonce),
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| DagError::Crypto("directory AEAD encryption failed".to_owned()))?;
    Ok(EncryptedDirectory { nonce, ciphertext })
}

/// Decrypts an [`EncryptedDirectory`] under `GMK` and verifies the full AAD.
pub fn decrypt_directory_bytes(
    gmk: &Gmk,
    group_id: &GroupId,
    owner_epoch: u64,
    gmk_epoch: u64,
    seq: u64,
    author_pubkey: &Ed25519PublicKey,
    encrypted: &EncryptedDirectory,
) -> Result<Vec<u8>> {
    let aad = directory_aad(group_id, owner_epoch, gmk_epoch, seq, author_pubkey);
    let cipher = XChaCha20Poly1305::new_from_slice(gmk.as_bytes())
        .map_err(|_| DagError::Crypto("XChaCha20-Poly1305 key init failed".to_owned()))?;
    cipher
        .decrypt(
            &XNonce::from(encrypted.nonce),
            Payload {
                msg: &encrypted.ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| DagError::Crypto("directory AEAD decryption failed".to_owned()))
}

/// Encrypts a canonical [`DirectorySnapshot`] under `GMK`.
pub fn encrypt_directory(
    gmk: &Gmk,
    group_id: &GroupId,
    owner_epoch: u64,
    gmk_epoch: u64,
    seq: u64,
    author_pubkey: &Ed25519PublicKey,
    snapshot: &DirectorySnapshot,
) -> Result<EncryptedDirectory> {
    let plaintext = snapshot.to_canonical_cbor()?;
    encrypt_directory_bytes(
        gmk,
        group_id,
        owner_epoch,
        gmk_epoch,
        seq,
        author_pubkey,
        &plaintext,
    )
}

/// Decrypts and canonically decodes a [`DirectorySnapshot`] under `GMK`.
pub fn decrypt_directory(
    gmk: &Gmk,
    group_id: &GroupId,
    owner_epoch: u64,
    gmk_epoch: u64,
    seq: u64,
    author_pubkey: &Ed25519PublicKey,
    encrypted: &EncryptedDirectory,
) -> Result<DirectorySnapshot> {
    let plaintext = decrypt_directory_bytes(
        gmk,
        group_id,
        owner_epoch,
        gmk_epoch,
        seq,
        author_pubkey,
        encrypted,
    )?;
    DirectorySnapshot::from_canonical_cbor(&plaintext)
}
