use ciborium::Value;
use serde::{Deserialize, Serialize};

use crate::cbor::{
    CanonicalCbor, CborMapBuilder, CborMapReader, cbor_bytes, cbor_u64, expect_fixed_bytes,
    expect_u64,
};
use crate::crypto::{Ed25519PublicKey, Ed25519SecretKey, Ed25519Signature, EntryHash, GroupId};
use crate::{DagError, ED25519_PK_LEN, ED25519_SIG_LEN, GROUP_ID_LEN, REVOCATION_ACK_DOMAIN, Result};

/// Unsigned body of an out-of-log [`RevocationAck`] receipt overwritten per
/// `(group_id, host_pubkey)` on `hogman-registry`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevocationAckBody {
    pub group_id: GroupId,
    pub host_pubkey: Ed25519PublicKey,
    pub owner_epoch: u64,
    pub acked_seq: u64,
    pub acked_entry_hash: EntryHash,
    pub timestamp_unix: u64,
}

impl RevocationAckBody {
    /// Computes `BLAKE3("hogman-v2-revocation-ack" || canonical_cbor(self))`.
    pub fn digest(&self) -> Result<[u8; 32]> {
        let bytes = self.to_canonical_cbor()?;
        let mut hasher = blake3::Hasher::new();
        hasher.update(REVOCATION_ACK_DOMAIN);
        hasher.update(&bytes);
        Ok(*hasher.finalize().as_bytes())
    }

    /// Signs this receipt with the host's Ed25519 signing key.
    pub fn sign(self, host_sk: &Ed25519SecretKey) -> Result<RevocationAck> {
        if host_sk.public_key() != self.host_pubkey {
            return Err(DagError::InvalidKey(
                "host signing key does not match RevocationAckBody.host_pubkey".to_owned(),
            ));
        }
        let digest = self.digest()?;
        let signature = host_sk.sign(&digest);
        Ok(RevocationAck {
            body: self,
            signature,
        })
    }
}

impl CanonicalCbor for RevocationAckBody {
    fn to_cbor_value(&self) -> Result<Value> {
        let mut map = CborMapBuilder::new();
        map.insert(0, cbor_bytes(self.group_id.as_bytes().as_slice()))
            .insert(1, cbor_bytes(self.host_pubkey.as_bytes().as_slice()))
            .insert(2, cbor_u64(self.owner_epoch))
            .insert(3, cbor_u64(self.acked_seq))
            .insert(4, cbor_bytes(self.acked_entry_hash.as_bytes().as_slice()))
            .insert(5, cbor_u64(self.timestamp_unix));
        Ok(map.build())
    }

    fn from_cbor_value(value: &Value) -> Result<Self> {
        let mut r = CborMapReader::new(value)?;
        let group_id = GroupId(expect_fixed_bytes::<GROUP_ID_LEN>(r.take_required(0)?)?);
        let host_pubkey =
            Ed25519PublicKey(expect_fixed_bytes::<ED25519_PK_LEN>(r.take_required(1)?)?);
        let owner_epoch = expect_u64(r.take_required(2)?)?;
        let acked_seq = expect_u64(r.take_required(3)?)?;
        let acked_entry_hash = EntryHash(expect_fixed_bytes::<32>(r.take_required(4)?)?);
        let timestamp_unix = expect_u64(r.take_required(5)?)?;
        r.finish()?;
        Ok(Self {
            group_id,
            host_pubkey,
            owner_epoch,
            acked_seq,
            acked_entry_hash,
            timestamp_unix,
        })
    }
}

/// Signed receipt emitted by `hostd` confirming local enforcement of Layer-0
/// revocations up to `acked_seq`. Stored outside the Layer-0 hash chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevocationAck {
    pub body: RevocationAckBody,
    pub signature: Ed25519Signature,
}

impl RevocationAck {
    /// Verifies the receipt signature using strict Ed25519 verification.
    pub fn verify(&self) -> Result<()> {
        let digest = self.body.digest()?;
        self.body
            .host_pubkey
            .verify_strict(&digest, &self.signature)
    }
}

impl CanonicalCbor for RevocationAck {
    fn to_cbor_value(&self) -> Result<Value> {
        let mut map = CborMapBuilder::new();
        map.insert(0, self.body.to_cbor_value()?)
            .insert(1, cbor_bytes(self.signature.as_bytes().as_slice()));
        Ok(map.build())
    }

    fn from_cbor_value(value: &Value) -> Result<Self> {
        let mut r = CborMapReader::new(value)?;
        let body = RevocationAckBody::from_cbor_value(r.take_required(0)?)?;
        let signature =
            Ed25519Signature(expect_fixed_bytes::<ED25519_SIG_LEN>(r.take_required(1)?)?);
        r.finish()?;
        Ok(Self { body, signature })
    }
}
