use ciborium::Value;
use serde::{Deserialize, Serialize};

use super::directory::{
    DIRECTORY_SNAPSHOT_SIGNING_CONTEXT, DirectorySnapshot, EncryptedDirectory, decrypt_directory,
    encrypt_directory,
};
use super::keys::Ed25519SecretKey;
use super::types::{Ed25519PublicKey, Ed25519Signature, GroupId};
use super::wrap::Gmk;
use crate::cbor::{
    CanonicalCbor, CborMapBuilder, CborMapReader, cbor_bytes, cbor_u64, expect_fixed_bytes,
    expect_u64,
};
use crate::{DagError, ED25519_PK_LEN, ED25519_SIG_LEN, GROUP_ID_LEN, Result};

/// Unsigned canonical body of an out-of-log owner-signed directory snapshot.
///
/// Stored outside the 14-op Layer-0 authority log at `PUT/GET /v2/pens/{group_id}/directory`
/// so owners can publish share definitions, Sub-Pen names, and member profiles without
/// rotating `GMK` or modifying Layer-0 ops.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectorySnapshotBody {
    pub group_id: GroupId,
    pub owner_epoch: u64,
    pub gmk_epoch: u64,
    pub dir_seq: u64,
    pub author: Ed25519PublicKey,
    pub directory: EncryptedDirectory,
}

impl DirectorySnapshotBody {
    fn signing_payload(&self) -> Result<Vec<u8>> {
        if self.dir_seq == 0 {
            return Err(DagError::InvalidLog(
                "DirectorySnapshotBody dir_seq must be >= 1".to_owned(),
            ));
        }
        let body_cbor = self.to_canonical_cbor()?;
        let mut msg =
            Vec::with_capacity(DIRECTORY_SNAPSHOT_SIGNING_CONTEXT.len() + body_cbor.len());
        msg.extend_from_slice(DIRECTORY_SNAPSHOT_SIGNING_CONTEXT);
        msg.extend_from_slice(&body_cbor);
        Ok(msg)
    }
}

impl CanonicalCbor for DirectorySnapshotBody {
    fn to_cbor_value(&self) -> Result<Value> {
        if self.dir_seq == 0 {
            return Err(DagError::CanonicalCbor(
                "DirectorySnapshotBody dir_seq must be >= 1".to_owned(),
            ));
        }
        let mut map = CborMapBuilder::new();
        map.insert(0, cbor_bytes(self.group_id.as_bytes().as_slice()))
            .insert(1, cbor_u64(self.owner_epoch))
            .insert(2, cbor_u64(self.gmk_epoch))
            .insert(3, cbor_u64(self.dir_seq))
            .insert(4, cbor_bytes(self.author.as_bytes().as_slice()))
            .insert(5, self.directory.to_cbor_value()?);
        Ok(map.build())
    }

    fn from_cbor_value(value: &Value) -> Result<Self> {
        let mut r = CborMapReader::new(value)?;
        let group_id = GroupId(expect_fixed_bytes::<GROUP_ID_LEN>(r.take_required(0)?)?);
        let owner_epoch = expect_u64(r.take_required(1)?)?;
        let gmk_epoch = expect_u64(r.take_required(2)?)?;
        let dir_seq = expect_u64(r.take_required(3)?)?;
        if dir_seq == 0 {
            return Err(DagError::CanonicalCbor(
                "DirectorySnapshotBody dir_seq must be >= 1".to_owned(),
            ));
        }
        let author = Ed25519PublicKey(expect_fixed_bytes::<ED25519_PK_LEN>(r.take_required(4)?)?);
        let directory = EncryptedDirectory::from_cbor_value(r.take_required(5)?)?;
        r.finish()?;
        Ok(Self {
            group_id,
            owner_epoch,
            gmk_epoch,
            dir_seq,
            author,
            directory,
        })
    }
}

/// Owner-signed out-of-log encrypted pen directory snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedDirectorySnapshot {
    pub body: DirectorySnapshotBody,
    pub signature: Ed25519Signature,
}

impl SignedDirectorySnapshot {
    /// Encrypts `snapshot` under `gmk` bound to `(group_id, owner_epoch, gmk_epoch, dir_seq, pk_owner)`
    /// and signs `DIRECTORY_SNAPSHOT_SIGNING_CONTEXT || body.to_canonical_cbor()` with `owner_sk`.
    #[allow(clippy::too_many_arguments)]
    pub fn sign(
        owner_sk: &Ed25519SecretKey,
        group_id: GroupId,
        owner_epoch: u64,
        gmk_epoch: u64,
        dir_seq: u64,
        gmk: &Gmk,
        snapshot: &DirectorySnapshot,
    ) -> Result<Self> {
        if dir_seq == 0 {
            return Err(DagError::InvalidLog(
                "SignedDirectorySnapshot dir_seq must be >= 1".to_owned(),
            ));
        }
        let owner_pk = owner_sk.public_key();
        let directory = encrypt_directory(
            gmk,
            &group_id,
            owner_epoch,
            gmk_epoch,
            dir_seq,
            &owner_pk,
            snapshot,
        )?;
        let body = DirectorySnapshotBody {
            group_id,
            owner_epoch,
            gmk_epoch,
            dir_seq,
            author: owner_pk,
            directory,
        };
        let msg = body.signing_payload()?;
        let signature = owner_sk.sign(&msg);
        Ok(Self { body, signature })
    }

    /// Verifies `dir_seq >= 1`, `body.author == expected_pk_owner`, and the strict Ed25519
    /// signature over `DIRECTORY_SNAPSHOT_SIGNING_CONTEXT || body.to_canonical_cbor()`.
    pub fn verify_signature(&self, expected_pk_owner: &Ed25519PublicKey) -> Result<()> {
        if self.body.dir_seq == 0 {
            return Err(DagError::InvalidLog(
                "SignedDirectorySnapshot dir_seq must be >= 1".to_owned(),
            ));
        }
        if self.body.author != *expected_pk_owner {
            return Err(DagError::Unauthorized(
                "SignedDirectorySnapshot author does not match expected pk_owner".to_owned(),
            ));
        }
        let msg = self.body.signing_payload()?;
        expected_pk_owner.verify_strict(&msg, &self.signature)
    }

    /// Verifies all metadata bindings (`group_id`, `pk_owner`, `owner_epoch`, `gmk_epoch`,
    /// `dir_seq >= 1`), checks the strict Ed25519 signature, and decrypts the [`DirectorySnapshot`]
    /// under `gmk`.
    pub fn verify_and_decrypt(
        &self,
        expected_group_id: &GroupId,
        expected_pk_owner: &Ed25519PublicKey,
        expected_owner_epoch: u64,
        expected_gmk_epoch: u64,
        gmk: &Gmk,
    ) -> Result<DirectorySnapshot> {
        if self.body.group_id != *expected_group_id {
            return Err(DagError::InvalidLog(
                "SignedDirectorySnapshot group_id mismatch".to_owned(),
            ));
        }
        if self.body.owner_epoch != expected_owner_epoch {
            return Err(DagError::InvalidLog(format!(
                "SignedDirectorySnapshot owner_epoch {} != expected {expected_owner_epoch}",
                self.body.owner_epoch
            )));
        }
        if self.body.gmk_epoch != expected_gmk_epoch {
            return Err(DagError::InvalidLog(format!(
                "SignedDirectorySnapshot gmk_epoch {} != expected {expected_gmk_epoch}",
                self.body.gmk_epoch
            )));
        }
        self.verify_signature(expected_pk_owner)?;
        decrypt_directory(
            gmk,
            &self.body.group_id,
            self.body.owner_epoch,
            self.body.gmk_epoch,
            self.body.dir_seq,
            &self.body.author,
            &self.body.directory,
        )
    }
}

impl CanonicalCbor for SignedDirectorySnapshot {
    fn to_cbor_value(&self) -> Result<Value> {
        let mut map = CborMapBuilder::new();
        map.insert(0, self.body.to_cbor_value()?)
            .insert(1, cbor_bytes(self.signature.as_bytes().as_slice()));
        Ok(map.build())
    }

    fn from_cbor_value(value: &Value) -> Result<Self> {
        let mut r = CborMapReader::new(value)?;
        let body = DirectorySnapshotBody::from_cbor_value(r.take_required(0)?)?;
        let signature =
            Ed25519Signature(expect_fixed_bytes::<ED25519_SIG_LEN>(r.take_required(1)?)?);
        r.finish()?;
        Ok(Self { body, signature })
    }
}
