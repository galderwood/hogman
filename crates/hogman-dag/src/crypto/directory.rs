use std::collections::BTreeMap;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ciborium::Value;
use serde::{Deserialize, Serialize};

use super::keys::Ed25519SecretKey;
use super::types::{Ed25519PublicKey, Ed25519Signature, GrantId, GroupId, ScopeSalt, SubPenId};
use super::wrap::Gmk;
use super::{deserialize_fixed_bytes, random_bytes, serialize_fixed_bytes};
use crate::cbor::{
    CanonicalCbor, CborMapBuilder, CborMapReader, cbor_bytes, cbor_text, cbor_u64, expect_bytes,
    expect_fixed_bytes, expect_text, expect_u64,
};
use crate::{
    DIRECTORY_AAD_DOMAIN, DagError, ED25519_PK_LEN, ED25519_SIG_LEN, GRANT_ID_LEN, GROUP_ID_LEN,
    Result, SCOPE_SALT_LEN, SUBPEN_ID_LEN, XCHACHA20_NONCE_LEN,
};

/// Domain separator for out-of-log owner-signed [`SignedDirectorySnapshot`] payloads.
pub const DIRECTORY_SNAPSHOT_SIGNING_CONTEXT: &[u8] = b"hogman-v2-directory-snapshot";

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
