use serde::{Deserialize, Serialize};

use crate::cbor::CanonicalCbor;
use crate::crypto::{Ed25519PublicKey, Ed25519SecretKey, Ed25519Signature, EntryHash, GroupId};
use crate::{DagError, REVOCATION_ACK_DOMAIN, Result};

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

crate::cbor_map!(RevocationAckBody {
    0 => group_id,
    1 => host_pubkey,
    2 => owner_epoch,
    3 => acked_seq,
    4 => acked_entry_hash,
    5 => timestamp_unix,
});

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

crate::cbor_map!(RevocationAck {
    0 => body,
    1 => signature,
});
