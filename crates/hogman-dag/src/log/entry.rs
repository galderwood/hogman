use ciborium::Value;
use serde::{Deserialize, Serialize};

use super::ops::LogOp;
use crate::cbor::{
    CanonicalCbor, CborMapBuilder, CborMapReader, cbor_bytes, cbor_u16, cbor_u64, entry_hash,
    expect_fixed_bytes, expect_u16, expect_u64,
};
use crate::crypto::{
    Ed25519PublicKey, Ed25519SecretKey, Ed25519Signature, EntryHash, GroupId, SigAlg, WrapAlg,
};
use crate::{DagError, ED25519_PK_LEN, ED25519_SIG_LEN, GROUP_ID_LEN, PROTOCOL_VERSION, Result};

/// Unsigned Layer-0 linear authority log entry body.
///
/// Its canonical integer-keyed CBOR bytes are hashed as
/// `entry_hash = BLAKE3("hogman-v2-entry-hash" || canonical_cbor(self))`, which is
/// then signed by `author` (and `co_signer` for `RotateRecoveryKey`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnsignedLogEntry {
    pub protocol_version: u16,
    pub group_id: GroupId,
    pub seq: u64,
    pub prev_hash: EntryHash,
    pub owner_epoch: u64,
    pub recovery_epoch: u64,
    pub author: Ed25519PublicKey,
    pub co_signer: Option<Ed25519PublicKey>,
    pub sig_alg: SigAlg,
    pub wrap_alg: Option<WrapAlg>,
    pub op: LogOp,
}

impl UnsignedLogEntry {
    /// Computes the canonical unsigned body hash `BLAKE3("hogman-v2-entry-hash" || canonical_cbor)`.
    pub fn entry_hash(&self) -> Result<EntryHash> {
        let bytes = self.to_canonical_cbor()?;
        Ok(EntryHash(entry_hash(&bytes)))
    }

    /// Signs a single-signer Layer-0 entry (`co_signer` must be `None`).
    pub fn sign(self, author_sk: &Ed25519SecretKey) -> Result<SignedLogEntry> {
        if self.co_signer.is_some() {
            return Err(DagError::InvalidLog(
                "cannot use single-signer sign() when co_signer is set".to_owned(),
            ));
        }
        if author_sk.public_key() != self.author {
            return Err(DagError::InvalidKey(
                "signing key does not match entry author".to_owned(),
            ));
        }
        let hash = self.entry_hash()?;
        let signature = author_sk.sign(hash.as_bytes());
        Ok(SignedLogEntry {
            body: self,
            signature,
            co_signature: None,
        })
    }

    /// Co-signs a `RotateRecoveryKey` entry with BOTH `pk_owner` (`author_sk`)
    /// and `pk_recovery` (`co_signer_sk`).
    pub fn co_sign(
        self,
        author_sk: &Ed25519SecretKey,
        co_signer_sk: &Ed25519SecretKey,
    ) -> Result<SignedLogEntry> {
        let Some(expected_co) = self.co_signer else {
            return Err(DagError::InvalidLog(
                "co_sign() requires co_signer to be Some".to_owned(),
            ));
        };
        if author_sk.public_key() != self.author {
            return Err(DagError::InvalidKey(
                "author signing key does not match entry author".to_owned(),
            ));
        }
        if co_signer_sk.public_key() != expected_co {
            return Err(DagError::InvalidKey(
                "co_signer signing key does not match entry co_signer".to_owned(),
            ));
        }
        let hash = self.entry_hash()?;
        let signature = author_sk.sign(hash.as_bytes());
        let co_signature = co_signer_sk.sign(hash.as_bytes());
        Ok(SignedLogEntry {
            body: self,
            signature,
            co_signature: Some(co_signature),
        })
    }
}

impl CanonicalCbor for UnsignedLogEntry {
    fn to_cbor_value(&self) -> Result<Value> {
        let mut map = CborMapBuilder::new();
        map.insert(0, cbor_u16(self.protocol_version))
            .insert(1, cbor_bytes(self.group_id.as_bytes().as_slice()))
            .insert(2, cbor_u64(self.seq))
            .insert(3, cbor_bytes(self.prev_hash.as_bytes().as_slice()))
            .insert(4, cbor_u64(self.owner_epoch))
            .insert(5, cbor_u64(self.recovery_epoch))
            .insert(6, cbor_bytes(self.author.as_bytes().as_slice()))
            .insert_opt(
                7,
                self.co_signer
                    .map(|pk| cbor_bytes(pk.as_bytes().as_slice())),
            )
            .insert(8, cbor_u16(self.sig_alg.as_u16()))
            .insert_opt(9, self.wrap_alg.map(|wa| cbor_u16(wa.as_u16())))
            .insert(10, self.op.to_cbor_value()?);
        Ok(map.build())
    }

    fn from_cbor_value(value: &Value) -> Result<Self> {
        let mut r = CborMapReader::new(value)?;
        let protocol_version = expect_u16(r.take_required(0)?)?;
        let group_id = GroupId(expect_fixed_bytes::<GROUP_ID_LEN>(r.take_required(1)?)?);
        let seq = expect_u64(r.take_required(2)?)?;
        let prev_hash = EntryHash(expect_fixed_bytes::<32>(r.take_required(3)?)?);
        let owner_epoch = expect_u64(r.take_required(4)?)?;
        let recovery_epoch = expect_u64(r.take_required(5)?)?;
        let author = Ed25519PublicKey(expect_fixed_bytes::<ED25519_PK_LEN>(r.take_required(6)?)?);
        let co_signer = match r.take_optional(7) {
            Some(v) => Some(Ed25519PublicKey(expect_fixed_bytes::<ED25519_PK_LEN>(v)?)),
            None => None,
        };
        let sig_alg = SigAlg::from_u16(expect_u16(r.take_required(8)?)?)?;
        let wrap_alg = match r.take_optional(9) {
            Some(v) => Some(WrapAlg::from_u16(expect_u16(v)?)?),
            None => None,
        };
        let op = LogOp::from_cbor_value(r.take_required(10)?)?;
        r.finish()?;
        Ok(Self {
            protocol_version,
            group_id,
            seq,
            prev_hash,
            owner_epoch,
            recovery_epoch,
            author,
            co_signer,
            sig_alg,
            wrap_alg,
            op,
        })
    }
}

/// Signed Layer-0 authority log entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedLogEntry {
    pub body: UnsignedLogEntry,
    pub signature: Ed25519Signature,
    pub co_signature: Option<Ed25519Signature>,
}

impl SignedLogEntry {
    /// Computes the canonical unsigned body hash `entry_hash`.
    pub fn entry_hash(&self) -> Result<EntryHash> {
        self.body.entry_hash()
    }

    /// Performs strict V2.0 signature and co-signature verification (`verify_strict`),
    /// returning the canonical `EntryHash`.
    pub fn verify_signatures_strict(&self) -> Result<EntryHash> {
        if self.body.protocol_version != PROTOCOL_VERSION {
            return Err(DagError::InvalidLog(format!(
                "unsupported protocol_version {}, expected {PROTOCOL_VERSION}",
                self.body.protocol_version
            )));
        }
        if !self.body.sig_alg.is_implemented_v2_0() {
            return Err(DagError::Crypto(format!(
                "unsupported V2.0 signature algorithm {:?}",
                self.body.sig_alg
            )));
        }
        self.verify_ed25519_signatures_inner()
    }

    /// Verifies Ed25519 signature(s) and co-signature rules without checking `is_implemented_v2_0`
    /// (used internally by custom [`crate::state::EntryVerifier`] implementations).
    pub(crate) fn verify_ed25519_signatures_inner(&self) -> Result<EntryHash> {
        if self.body.protocol_version != PROTOCOL_VERSION {
            return Err(DagError::InvalidLog(format!(
                "unsupported protocol_version {}, expected {PROTOCOL_VERSION}",
                self.body.protocol_version
            )));
        }
        let hash = self.body.entry_hash()?;
        self.body
            .author
            .verify_strict(hash.as_bytes(), &self.signature)?;

        let requires_cosig = matches!(self.body.op, LogOp::RotateRecoveryKey(_));
        if requires_cosig {
            let co_pk = self.body.co_signer.ok_or_else(|| {
                DagError::Unauthorized("RotateRecoveryKey requires co_signer pk_recovery".to_owned())
            })?;
            let co_sig = self.co_signature.as_ref().ok_or_else(|| {
                DagError::Unauthorized(
                    "RotateRecoveryKey requires co_signature from pk_recovery".to_owned(),
                )
            })?;
            if co_pk == self.body.author {
                return Err(DagError::Unauthorized(
                    "RotateRecoveryKey author and co_signer must be distinct keys".to_owned(),
                ));
            }
            co_pk.verify_strict(hash.as_bytes(), co_sig)?;
        } else if self.body.co_signer.is_some() || self.co_signature.is_some() {
            return Err(DagError::InvalidLog(format!(
                "operation {} must not carry co_signer or co_signature",
                self.body.op.op_name()
            )));
        }

        Ok(hash)
    }
}

impl CanonicalCbor for SignedLogEntry {
    fn to_cbor_value(&self) -> Result<Value> {
        let mut map = CborMapBuilder::new();
        map.insert(0, self.body.to_cbor_value()?)
            .insert(1, cbor_bytes(self.signature.as_bytes().as_slice()))
            .insert_opt(
                2,
                self.co_signature
                    .map(|s| cbor_bytes(s.as_bytes().as_slice())),
            );
        Ok(map.build())
    }

    fn from_cbor_value(value: &Value) -> Result<Self> {
        let mut r = CborMapReader::new(value)?;
        let body = UnsignedLogEntry::from_cbor_value(r.take_required(0)?)?;
        let signature =
            Ed25519Signature(expect_fixed_bytes::<ED25519_SIG_LEN>(r.take_required(1)?)?);
        let co_signature = match r.take_optional(2) {
            Some(v) => Some(Ed25519Signature(expect_fixed_bytes::<ED25519_SIG_LEN>(v)?)),
            None => None,
        };
        r.finish()?;
        Ok(Self {
            body,
            signature,
            co_signature,
        })
    }
}
