use serde::{Deserialize, Serialize};

use super::ops::LogOp;
use crate::cbor::{CanonicalCbor, entry_hash};
use crate::crypto::{
    Ed25519PublicKey, Ed25519SecretKey, Ed25519Signature, EntryHash, GroupId, SigAlg, WrapAlg,
};
use crate::{DagError, PROTOCOL_VERSION, Result};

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

crate::cbor_map!(UnsignedLogEntry {
    0 => protocol_version,
    1 => group_id,
    2 => seq,
    3 => prev_hash,
    4 => owner_epoch,
    5 => recovery_epoch,
    6 => author,
    7 => opt co_signer,
    8 => sig_alg,
    9 => opt wrap_alg,
    10 => op,
});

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

crate::cbor_map!(SignedLogEntry {
    0 => body,
    1 => signature,
    2 => opt co_signature,
});
