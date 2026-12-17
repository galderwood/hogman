use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use subtle::ConstantTimeEq;

use super::hybrid_kem::validate_mlkem_ek;
use super::{deserialize_fixed_bytes, random_bytes, serialize_fixed_bytes};
use crate::{
    DagError, ED25519_PK_LEN, ED25519_SIG_LEN, GRANT_ID_LEN, GROUP_ID_LEN, ML_KEM_768_EK_LEN,
    Result, SCOPE_SALT_LEN, SUBPEN_ID_LEN, X25519_KEY_LEN,
};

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
