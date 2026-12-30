use std::fmt;

use ciborium::Value;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use subtle::ConstantTimeEq;

use super::hybrid_kem::validate_mlkem_ek;
use super::{deserialize_fixed_bytes, random_bytes, serialize_fixed_bytes};
use crate::cbor::{CborField, cbor_bytes, cbor_u16, expect_fixed_bytes, expect_u16};
use crate::{
    DagError, ED25519_PK_LEN, ED25519_SIG_LEN, GRANT_ID_LEN, GROUP_ID_LEN, ML_KEM_768_EK_LEN,
    Result, X25519_KEY_LEN,
};

macro_rules! define_fixed_bytes_common {
    ($name:ident, $len:expr) => {
        impl $name {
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
        }

        impl AsRef<[u8]> for $name {
            #[inline]
            fn as_ref(&self) -> &[u8] {
                &self.0
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(
                &self,
                serializer: S,
            ) -> std::result::Result<S::Ok, S::Error> {
                serialize_fixed_bytes(&self.0, serializer)
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(
                deserializer: D,
            ) -> std::result::Result<Self, D::Error> {
                deserialize_fixed_bytes::<$len, D>(deserializer).map(Self)
            }
        }

        impl CborField for $name {
            #[inline]
            fn to_cbor_field(&self) -> Result<Value> {
                Ok(cbor_bytes(self.0.as_slice()))
            }

            #[inline]
            fn from_cbor_field(value: &Value) -> Result<Self> {
                Ok(Self(expect_fixed_bytes::<$len>(value)?))
            }
        }
    };
}

macro_rules! define_fixed_bytes {
    ($(#[$meta:meta])* $name:ident, $len:expr) => {
        $(#[$meta])*
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(pub [u8; $len]);

        define_fixed_bytes_common!($name, $len);

        impl $name {
            /// Zero-filled constant value.
            pub const ZERO: Self = Self([0u8; $len]);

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
    };
    ($(#[$meta:meta])* abbreviated copy $name:ident, $len:expr) => {
        $(#[$meta])*
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(pub [u8; $len]);

        define_fixed_bytes_common!($name, $len);

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(
                    f,
                    "{}({}..{}B)",
                    stringify!($name),
                    hex::encode(&self.0[..8]),
                    $len
                )
            }
        }
    };
    ($(#[$meta:meta])* abbreviated $name:ident, $len:expr) => {
        $(#[$meta])*
        #[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(pub [u8; $len]);

        define_fixed_bytes_common!($name, $len);

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(
                    f,
                    "{}({}..{}B)",
                    stringify!($name),
                    hex::encode(&self.0[..8]),
                    $len
                )
            }
        }
    };
}

macro_rules! define_secret_bytes {
    ($(#[$meta:meta])* $name:ident, $len:expr) => {
        $(#[$meta])*
        #[derive(Clone, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
        pub struct $name([u8; $len]);

        impl $name {
            /// Generates a fresh random secret from the OS CSPRNG.
            pub fn generate() -> $crate::Result<Self> {
                Ok(Self($crate::crypto::random_bytes()?))
            }

            /// Wraps raw fixed-size secret bytes.
            #[inline]
            pub const fn from_bytes(bytes: [u8; $len]) -> Self {
                Self(bytes)
            }

            /// Returns the raw fixed-size secret byte array.
            #[inline]
            pub const fn as_bytes(&self) -> &[u8; $len] {
                &self.0
            }
        }

        impl subtle::ConstantTimeEq for $name {
            #[inline]
            fn ct_eq(&self, other: &Self) -> subtle::Choice {
                self.0.ct_eq(&other.0)
            }
        }

        impl PartialEq for $name {
            #[inline]
            fn eq(&self, other: &Self) -> bool {
                bool::from(subtle::ConstantTimeEq::ct_eq(self, other))
            }
        }

        impl Eq for $name {}

        impl std::fmt::Debug for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.debug_struct(stringify!($name)).finish_non_exhaustive()
            }
        }
    };
}

pub(crate) use define_secret_bytes;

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
    /// 16-byte unique Layer-0 `CertGrant` identifier (never reusable).
    GrantId,
    GRANT_ID_LEN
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

define_fixed_bytes!(
    /// 64-byte Ed25519 signature.
    abbreviated copy Ed25519Signature,
    ED25519_SIG_LEN
);

define_fixed_bytes!(
    /// 1184-byte NIST FIPS 203 ML-KEM-768 encapsulation key.
    abbreviated MlKem768EncapsulationKey,
    ML_KEM_768_EK_LEN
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

impl MlKem768EncapsulationKey {
    /// Validates this encapsulation key against FIPS 203 (`aws-lc-rs` `EncapsulationKey::new`).
    pub fn validate(&self) -> Result<()> {
        validate_mlkem_ek(self)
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

impl CborField for SigAlg {
    #[inline]
    fn to_cbor_field(&self) -> Result<Value> {
        Ok(cbor_u16(self.as_u16()))
    }

    #[inline]
    fn from_cbor_field(value: &Value) -> Result<Self> {
        Self::from_u16(expect_u16(value)?)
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

impl CborField for WrapAlg {
    #[inline]
    fn to_cbor_field(&self) -> Result<Value> {
        Ok(cbor_u16(self.as_u16()))
    }

    #[inline]
    fn from_cbor_field(value: &Value) -> Result<Self> {
        Self::from_u16(expect_u16(value)?)
    }
}
