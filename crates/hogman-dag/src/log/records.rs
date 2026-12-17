use ciborium::Value;
use serde::{Deserialize, Serialize};

use crate::cbor::{
    CanonicalCbor, CborMapBuilder, CborMapReader, cbor_bytes, cbor_i64, cbor_u16, cbor_u64,
    expect_bool, expect_fixed_bytes, expect_i64, expect_u16, expect_u64,
};
use crate::crypto::{
    DnsScopeCommit, Ed25519PublicKey, Ed25519Signature, GrantId, GroupId, HybridKemPublicKey,
    SigAlg, SubPenId,
};
use crate::{
    DagError, ED25519_PK_LEN, ED25519_SIG_LEN, GRANT_ID_LEN, GROUP_ID_LEN, Result, SUBPEN_ID_LEN,
};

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

impl CanonicalCbor for WrapBlobKey {
    fn to_cbor_value(&self) -> Result<Value> {
        let mut map = CborMapBuilder::new();
        map.insert(0, cbor_bytes(self.group_id.as_bytes().as_slice()))
            .insert(1, cbor_u64(self.owner_epoch))
            .insert(2, cbor_u64(self.gmk_epoch))
            .insert(3, cbor_bytes(self.device_pubkey.as_bytes().as_slice()));
        Ok(map.build())
    }

    fn from_cbor_value(value: &Value) -> Result<Self> {
        let mut r = CborMapReader::new(value)?;
        let group_id = GroupId(expect_fixed_bytes::<GROUP_ID_LEN>(r.take_required(0)?)?);
        let owner_epoch = expect_u64(r.take_required(1)?)?;
        let gmk_epoch = expect_u64(r.take_required(2)?)?;
        let device_pubkey =
            Ed25519PublicKey(expect_fixed_bytes::<ED25519_PK_LEN>(r.take_required(3)?)?);
        r.finish()?;
        Ok(Self {
            group_id,
            owner_epoch,
            gmk_epoch,
            device_pubkey,
        })
    }
}

/// Layer-0 scope of an ACME [`CertGrant`] (zero cleartext human names).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CertGrantScope {
    /// Root-pen certificate scope (Owner-only; authorizes `<share>--<pen>.<apex>`).
    RootPen,
    /// Sub-Pen certificate scope (Owner or delegated `SubPenAdmin`; authorizes
    /// `<share>--<subpen>--<pen>.<apex>` matching `dns_scope_commit`).
    SubPen {
        subpen_id: SubPenId,
        dns_scope_commit: DnsScopeCommit,
    },
}

impl CanonicalCbor for CertGrantScope {
    fn to_cbor_value(&self) -> Result<Value> {
        let mut map = CborMapBuilder::new();
        match self {
            Self::RootPen => {
                map.insert(0, cbor_u64(0));
            }
            Self::SubPen {
                subpen_id,
                dns_scope_commit,
            } => {
                map.insert(0, cbor_u64(1))
                    .insert(1, cbor_bytes(subpen_id.as_bytes().as_slice()))
                    .insert(2, cbor_bytes(dns_scope_commit.as_bytes().as_slice()));
            }
        }
        Ok(map.build())
    }

    fn from_cbor_value(value: &Value) -> Result<Self> {
        let mut r = CborMapReader::new(value)?;
        let kind = expect_u64(r.take_required(0)?)?;
        match kind {
            0 => {
                r.finish()?;
                Ok(Self::RootPen)
            }
            1 => {
                let subpen_id = SubPenId(expect_fixed_bytes::<SUBPEN_ID_LEN>(r.take_required(1)?)?);
                let dns_scope_commit =
                    DnsScopeCommit(expect_fixed_bytes::<32>(r.take_required(2)?)?);
                r.finish()?;
                Ok(Self::SubPen {
                    subpen_id,
                    dns_scope_commit,
                })
            }
            other => Err(DagError::CanonicalCbor(format!(
                "unknown CertGrantScope kind {other}"
            ))),
        }
    }
}

/// Long-lived Layer-0-revocable ACME certificate issuance grant with zero-CBOR `ns1`
/// cryptographic attestation and mandatory positive expiry timestamp (`#4322 #3`, `#4324 #4`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CertGrant {
    pub grant_id: GrantId,
    pub host_pubkey: Ed25519PublicKey,
    pub scope: CertGrantScope,
    pub issuer_pubkey: Ed25519PublicKey,
    pub owner_epoch: u64,
    pub ns1_grant_sig: Ed25519Signature,
    pub expires_at_unix: i64,
}

impl CanonicalCbor for CertGrant {
    fn to_cbor_value(&self) -> Result<Value> {
        let mut map = CborMapBuilder::new();
        map.insert(0, cbor_bytes(self.grant_id.as_bytes().as_slice()))
            .insert(1, cbor_bytes(self.host_pubkey.as_bytes().as_slice()))
            .insert(2, self.scope.to_cbor_value()?)
            .insert(3, cbor_bytes(self.issuer_pubkey.as_bytes().as_slice()))
            .insert(4, cbor_u64(self.owner_epoch))
            .insert(5, cbor_bytes(self.ns1_grant_sig.as_bytes().as_slice()))
            .insert(6, cbor_i64(self.expires_at_unix));
        Ok(map.build())
    }

    fn from_cbor_value(value: &Value) -> Result<Self> {
        let mut r = CborMapReader::new(value)?;
        let grant_id = GrantId(expect_fixed_bytes::<GRANT_ID_LEN>(r.take_required(0)?)?);
        let host_pubkey =
            Ed25519PublicKey(expect_fixed_bytes::<ED25519_PK_LEN>(r.take_required(1)?)?);
        let scope = CertGrantScope::from_cbor_value(r.take_required(2)?)?;
        let issuer_pubkey =
            Ed25519PublicKey(expect_fixed_bytes::<ED25519_PK_LEN>(r.take_required(3)?)?);
        let owner_epoch = expect_u64(r.take_required(4)?)?;
        let ns1_grant_sig =
            Ed25519Signature(expect_fixed_bytes::<ED25519_SIG_LEN>(r.take_required(5)?)?);
        let expires_at_unix = expect_i64(r.take_required(6)?)?;
        if expires_at_unix <= 0 {
            return Err(DagError::CanonicalCbor(
                "CertGrant expires_at_unix must be > 0".to_owned(),
            ));
        }
        r.finish()?;
        Ok(Self {
            grant_id,
            host_pubkey,
            scope,
            issuer_pubkey,
            owner_epoch,
            ns1_grant_sig,
            expires_at_unix,
        })
    }
}

/// Persisted Owner -> `SubPenAdmin` zero-CBOR `ns1` delegation attestation record (`#4322 #3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SubPenAdminDelegation {
    pub owner_epoch: u64,
    pub ns1_delegation_sig: Ed25519Signature,
}

impl CanonicalCbor for SubPenAdminDelegation {
    fn to_cbor_value(&self) -> Result<Value> {
        let mut map = CborMapBuilder::new();
        map.insert(0, cbor_u64(self.owner_epoch))
            .insert(1, cbor_bytes(self.ns1_delegation_sig.as_bytes().as_slice()));
        Ok(map.build())
    }

    fn from_cbor_value(value: &Value) -> Result<Self> {
        let mut r = CborMapReader::new(value)?;
        let owner_epoch = expect_u64(r.take_required(0)?)?;
        let ns1_delegation_sig =
            Ed25519Signature(expect_fixed_bytes::<ED25519_SIG_LEN>(r.take_required(1)?)?);
        r.finish()?;
        Ok(Self {
            owner_epoch,
            ns1_delegation_sig,
        })
    }
}

/// Active device record stored in Layer-0 state and `CheckpointBlob`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceRecord {
    pub device_pubkey: Ed25519PublicKey,
    pub key_alg: SigAlg,
    pub ek: HybridKemPublicKey,
    pub is_host: bool,
}

impl CanonicalCbor for DeviceRecord {
    fn to_cbor_value(&self) -> Result<Value> {
        let mut map = CborMapBuilder::new();
        map.insert(0, cbor_bytes(self.device_pubkey.as_bytes().as_slice()))
            .insert(1, cbor_u16(self.key_alg.as_u16()))
            .insert(2, self.ek.to_cbor_value()?)
            .insert(3, Value::Bool(self.is_host));
        Ok(map.build())
    }

    fn from_cbor_value(value: &Value) -> Result<Self> {
        let mut r = CborMapReader::new(value)?;
        let device_pubkey =
            Ed25519PublicKey(expect_fixed_bytes::<ED25519_PK_LEN>(r.take_required(0)?)?);
        let key_alg = SigAlg::from_u16(expect_u16(r.take_required(1)?)?)?;
        let ek = HybridKemPublicKey::from_cbor_value(r.take_required(2)?)?;
        let is_host = expect_bool(r.take_required(3)?)?;
        r.finish()?;
        Ok(Self {
            device_pubkey,
            key_alg,
            ek,
            is_host,
        })
    }
}
