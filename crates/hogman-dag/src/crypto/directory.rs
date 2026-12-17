use std::collections::BTreeMap;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ciborium::Value;
use serde::{Deserialize, Serialize};

use super::types::{Ed25519PublicKey, GrantId, GroupId, ScopeSalt, SubPenId};
use super::wrap::Gmk;
use super::{deserialize_fixed_bytes, random_bytes, serialize_fixed_bytes};
use crate::cbor::{
    CanonicalCbor, CborMapBuilder, CborMapReader, cbor_bytes, cbor_text, expect_bytes,
    expect_fixed_bytes, expect_text,
};
use crate::{
    DIRECTORY_AAD_DOMAIN, DagError, ED25519_PK_LEN, GRANT_ID_LEN, GROUP_ID_LEN, Result,
    SCOPE_SALT_LEN, SUBPEN_ID_LEN, XCHACHA20_NONCE_LEN,
};

/// Domain separator for out-of-log owner-signed [`SignedDirectorySnapshot`] payloads.
pub const DIRECTORY_SNAPSHOT_SIGNING_CONTEXT: &[u8] = b"hogman-v2-directory-snapshot";

/// Maximum length (in Unicode scalar values) of a human-readable directory display string.
pub const MAX_DIRECTORY_DISPLAY_LEN: usize = 64;

/// Validates a human-readable Layer-1 directory display string (`pen_name`, `handle`,
/// `device_name`, `subpen.name`, `share.display_name`): `<= 64` chars, printable, rejecting
/// all ASCII control chars (`< 0x20`, `0x7F`), C1 controls (`U+0080..=U+009F`), Unicode
/// BiDi/line controls (`U+202A..=U+202E`, `U+2066..=U+2069`, `U+200E`, `U+200F`, `U+061C`,
/// `U+2028`, `U+2029`), and any other Unicode control characters.
pub fn validate_directory_display_str(field: &str, s: &str) -> Result<()> {
    if s.chars().count() > MAX_DIRECTORY_DISPLAY_LEN {
        return Err(DagError::InvalidName(format!(
            "{field} exceeds maximum length of {MAX_DIRECTORY_DISPLAY_LEN} characters"
        )));
    }
    for ch in s.chars() {
        let cp = ch as u32;
        if cp < 0x20
            || cp == 0x7F
            || (0x80..=0x9F).contains(&cp)
            || matches!(
                cp,
                0x202A..=0x202E | 0x2066..=0x2069 | 0x200E | 0x200F | 0x061C | 0x2028 | 0x2029
            )
            || ch.is_control()
        {
            return Err(DagError::InvalidName(format!(
                "{field} contains forbidden control or bidirectional character U+{cp:04X}"
            )));
        }
    }
    Ok(())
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

impl DirectorySnapshot {
    /// Validates all human-readable display fields in this snapshot against
    /// [`validate_directory_display_str`].
    pub fn validate_display_fields(&self) -> Result<()> {
        validate_directory_display_str("pen_name", &self.pen_name)?;
        validate_directory_display_str("pen_slug", &self.pen_slug)?;
        for profile in self.members.values() {
            validate_directory_display_str("member.handle", &profile.handle)?;
            validate_directory_display_str("member.device_name", &profile.device_name)?;
        }
        for profile in self.subpens.values() {
            validate_directory_display_str("subpen.name", &profile.name)?;
            validate_directory_display_str("subpen.slug", &profile.slug)?;
        }
        for (key, share) in &self.shares {
            validate_directory_display_str("share.key", key)?;
            validate_directory_display_str("share.share_slug", &share.share_slug)?;
            validate_directory_display_str("share.display_name", &share.display_name)?;
        }
        Ok(())
    }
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
    snapshot.validate_display_fields()?;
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
    let snapshot = DirectorySnapshot::from_canonical_cbor(&plaintext)?;
    snapshot.validate_display_fields()?;
    Ok(snapshot)
}
