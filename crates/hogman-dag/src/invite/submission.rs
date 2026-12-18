//! Step-2 [`InviteSubmission`] and end-to-end encrypted [`InviteSubmissionMeta`].

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ciborium::Value;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::{
    BindKey, INVITE_BIND_MAC_DOMAIN, INVITE_SUBMISSION_META_AAD_DOMAIN,
    INVITE_SUBMISSION_META_MAX_BYTES, INVITE_SUBMISSION_META_PAD_BUCKETS, INVITE_TOKEN_VERSION_V1,
    InviteBindMac, InviteId, InviteSecret, derive_invite_meta_key, normalize_member_handle,
    serde_fixed, validate_canonical_handle,
};
use crate::cbor::{
    CanonicalCbor, CborMapBuilder, CborMapReader, cbor_bytes, cbor_text, cbor_u16, cbor_u64,
    decode_canonical_value_int_keys, encode_canonical_value_int_keys, expect_bool, expect_bytes,
    expect_fixed_bytes, expect_text, expect_u16, expect_u64,
};
use crate::crypto::{
    DeviceKeyPop, Ed25519PublicKey, Ed25519SecretKey, Ed25519Signature, EntryHash, GroupId,
    HybridKemPublicKey, SigAlg, normalize_and_validate_device_name, pad_to_buckets, random_bytes,
    sign_device_pop, unpad_from_buckets, verify_device_pop,
};
use crate::{
    DagError, ED25519_PK_LEN, ED25519_SIG_LEN, GROUP_ID_LEN, INVITE_ID_LEN, INVITE_POP_DOMAIN,
    Result, XCHACHA20_NONCE_LEN,
};

/// Plaintext invitee metadata encrypted inside [`InviteSubmission::enc_meta`] so
/// `hogman-registry` never sees `handle`, `device_name`, or `requested_server`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InviteSubmissionMeta {
    pub handle: String,
    pub device_name: String,
    pub requested_server: bool,
}

impl InviteSubmissionMeta {
    /// Constructs a validated [`InviteSubmissionMeta`], normalizing `handle` via
    /// [`normalize_member_handle`] and normalizing/validating `device_name` via
    /// [`normalize_and_validate_device_name`].
    pub fn new(handle: &str, device_name: &str, requested_server: bool) -> Result<Self> {
        let meta = Self {
            handle: normalize_member_handle(handle)?,
            device_name: normalize_and_validate_device_name(device_name)?,
            requested_server,
        };
        meta.validate()?;
        Ok(meta)
    }

    /// Validates that `handle` is canonical normalized form and `device_name` strictly
    /// satisfies canonical [`normalize_and_validate_device_name`] (`^[a-z0-9][a-z0-9-]{0,31}$`).
    pub fn validate(&self) -> Result<()> {
        validate_canonical_handle("InviteSubmissionMeta handle", &self.handle)?;
        let canonical_device_name = normalize_and_validate_device_name(&self.device_name)?;
        if canonical_device_name != self.device_name {
            return Err(DagError::InvalidInvite(format!(
                "InviteSubmissionMeta device_name {:?} must be canonical normalized form {canonical_device_name:?}",
                self.device_name
            )));
        }
        Ok(())
    }
}

impl CanonicalCbor for InviteSubmissionMeta {
    fn to_cbor_value(&self) -> Result<Value> {
        self.validate()?;
        let mut map = CborMapBuilder::new();
        map.insert(0, cbor_text(&self.handle))
            .insert(1, cbor_text(&self.device_name))
            .insert(2, Value::Bool(self.requested_server));
        Ok(map.build())
    }

    fn from_cbor_value(value: &Value) -> Result<Self> {
        let mut r = CborMapReader::new(value)?;
        let handle = expect_text(r.take_required(0)?)?.to_owned();
        let device_name = expect_text(r.take_required(1)?)?.to_owned();
        let requested_server = expect_bool(r.take_required(2)?)?;
        r.finish()?;
        let meta = Self {
            handle,
            device_name,
            requested_server,
        };
        meta.validate()?;
        Ok(meta)
    }
}

/// Canonical CBOR `XChaCha20-Poly1305` envelope holding an encrypted [`InviteSubmissionMeta`]
/// (strictly bounded to [`INVITE_SUBMISSION_META_MAX_BYTES`] = 1024 bytes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedSubmissionMeta {
    pub version: u8,
    #[serde(
        serialize_with = "serde_fixed::serialize",
        deserialize_with = "serde_fixed::deserialize"
    )]
    pub nonce: [u8; XCHACHA20_NONCE_LEN],
    #[serde(with = "serde_bytes")]
    pub ciphertext: Vec<u8>,
}

impl EncryptedSubmissionMeta {
    fn validate_envelope(&self) -> Result<()> {
        if self.version != INVITE_TOKEN_VERSION_V1 {
            return Err(DagError::InvalidInvite(format!(
                "unsupported EncryptedSubmissionMeta version 0x{:02x}",
                self.version
            )));
        }
        if self.ciphertext.len() < 16 {
            return Err(DagError::InvalidInvite(
                "EncryptedSubmissionMeta ciphertext shorter than Poly1305 tag".to_owned(),
            ));
        }
        Ok(())
    }
}

impl CanonicalCbor for EncryptedSubmissionMeta {
    fn to_cbor_value(&self) -> Result<Value> {
        self.validate_envelope()?;
        let mut map = CborMapBuilder::new();
        map.insert(0, cbor_u64(u64::from(self.version)))
            .insert(1, cbor_bytes(self.nonce.as_slice()))
            .insert(2, cbor_bytes(self.ciphertext.as_slice()));
        Ok(map.build())
    }

    fn from_cbor_value(value: &Value) -> Result<Self> {
        let mut r = CborMapReader::new(value)?;
        let version_u64 = expect_u64(r.take_required(0)?)?;
        let version = u8::try_from(version_u64).map_err(|_| {
            DagError::InvalidInvite(format!(
                "EncryptedSubmissionMeta version {version_u64} out of u8 range"
            ))
        })?;
        let nonce = expect_fixed_bytes::<XCHACHA20_NONCE_LEN>(r.take_required(1)?)?;
        let ciphertext = expect_bytes(r.take_required(2)?)?.to_vec();
        r.finish()?;

        let enc = Self {
            version,
            nonce,
            ciphertext,
        };
        enc.validate_envelope()?;
        let encoded = encode_canonical_value_int_keys(&enc.to_cbor_value()?)?;
        if encoded.len() > INVITE_SUBMISSION_META_MAX_BYTES {
            return Err(DagError::InvalidInvite(format!(
                "EncryptedSubmissionMeta exceeds maximum size of {INVITE_SUBMISSION_META_MAX_BYTES} bytes (got {})",
                encoded.len()
            )));
        }
        Ok(enc)
    }

    fn to_canonical_cbor(&self) -> Result<Vec<u8>> {
        let value = self.to_cbor_value()?;
        let encoded = encode_canonical_value_int_keys(&value)?;
        if encoded.len() > INVITE_SUBMISSION_META_MAX_BYTES {
            return Err(DagError::InvalidInvite(format!(
                "EncryptedSubmissionMeta exceeds maximum size of {INVITE_SUBMISSION_META_MAX_BYTES} bytes (got {})",
                encoded.len()
            )));
        }
        Ok(encoded)
    }

    fn from_canonical_cbor(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > INVITE_SUBMISSION_META_MAX_BYTES {
            return Err(DagError::InvalidInvite(format!(
                "EncryptedSubmissionMeta exceeds maximum size of {INVITE_SUBMISSION_META_MAX_BYTES} bytes (got {})",
                bytes.len()
            )));
        }
        let value = decode_canonical_value_int_keys(bytes)?;
        Self::from_cbor_value(&value)
    }
}

fn submission_meta_aad(invite_id: &InviteId, device_pubkey: &Ed25519PublicKey) -> Vec<u8> {
    let mut aad = Vec::with_capacity(
        INVITE_SUBMISSION_META_AAD_DOMAIN.len() + 1 + INVITE_ID_LEN + ED25519_PK_LEN,
    );
    aad.extend_from_slice(INVITE_SUBMISSION_META_AAD_DOMAIN);
    aad.push(INVITE_TOKEN_VERSION_V1);
    aad.extend_from_slice(invite_id.as_bytes());
    aad.extend_from_slice(device_pubkey.as_bytes());
    aad
}

/// Encrypts [`InviteSubmissionMeta`] with `XChaCha20-Poly1305` under `invite_meta_key`
/// using AAD `b"hogman-v2-invite-submission-meta" || [INVITE_TOKEN_VERSION_V1] || invite_id || device_pubkey`.
pub fn encrypt_submission_meta(
    invite_meta_key: &[u8; 32],
    invite_id: &InviteId,
    device_pubkey: &Ed25519PublicKey,
    meta: &InviteSubmissionMeta,
) -> Result<EncryptedSubmissionMeta> {
    let raw_cbor = Zeroizing::new(meta.to_canonical_cbor()?);
    let plaintext = Zeroizing::new(pad_to_buckets(
        raw_cbor.as_slice(),
        INVITE_SUBMISSION_META_PAD_BUCKETS,
    )?);
    let nonce: [u8; XCHACHA20_NONCE_LEN] = random_bytes()?;
    let aad = submission_meta_aad(invite_id, device_pubkey);

    let cipher = XChaCha20Poly1305::new_from_slice(invite_meta_key)
        .map_err(|_| DagError::Crypto("XChaCha20-Poly1305 key init failed".to_owned()))?;
    let ciphertext = cipher
        .encrypt(
            &XNonce::from(nonce),
            Payload {
                msg: plaintext.as_slice(),
                aad: &aad,
            },
        )
        .map_err(|_| DagError::Crypto("InviteSubmissionMeta AEAD encryption failed".to_owned()))?;

    let enc = EncryptedSubmissionMeta {
        version: INVITE_TOKEN_VERSION_V1,
        nonce,
        ciphertext,
    };
    let encoded_len = enc.to_canonical_cbor()?.len();
    debug_assert!(encoded_len <= INVITE_SUBMISSION_META_MAX_BYTES);
    Ok(enc)
}

/// Decrypts, unpads, and validates an [`EncryptedSubmissionMeta`] under `invite_meta_key`.
pub fn decrypt_submission_meta(
    invite_meta_key: &[u8; 32],
    invite_id: &InviteId,
    device_pubkey: &Ed25519PublicKey,
    enc: &EncryptedSubmissionMeta,
) -> Result<InviteSubmissionMeta> {
    enc.validate_envelope()?;
    let _ = enc.to_canonical_cbor()?;

    let aad = submission_meta_aad(invite_id, device_pubkey);
    let cipher = XChaCha20Poly1305::new_from_slice(invite_meta_key)
        .map_err(|_| DagError::Crypto("XChaCha20-Poly1305 key init failed".to_owned()))?;
    let padded = Zeroizing::new(
        cipher
            .decrypt(
                &XNonce::from(enc.nonce),
                Payload {
                    msg: enc.ciphertext.as_slice(),
                    aad: &aad,
                },
            )
            .map_err(|_| {
                DagError::Crypto("InviteSubmissionMeta AEAD decryption failed".to_owned())
            })?,
    );
    let plaintext = Zeroizing::new(unpad_from_buckets(
        padded.as_slice(),
        INVITE_SUBMISSION_META_PAD_BUCKETS,
    )?);

    InviteSubmissionMeta::from_canonical_cbor(plaintext.as_slice())
}

/// Computes the keyed BLAKE3 MAC over
/// `(group_id, genesis_hash, pk_owner, invite_id, pk_device, ek_x25519, ek_mlkem, wrap_alg, enc_meta_cbor)`.
#[allow(clippy::too_many_arguments)]
pub fn compute_bind_mac(
    bind_key: &BindKey,
    group_id: &GroupId,
    genesis_hash: &EntryHash,
    pk_owner: &Ed25519PublicKey,
    invite_id: &InviteId,
    pk_device: &Ed25519PublicKey,
    device_ek: &HybridKemPublicKey,
    enc_meta: &EncryptedSubmissionMeta,
) -> Result<InviteBindMac> {
    let enc_meta_cbor = enc_meta.to_canonical_cbor()?;
    Ok(compute_bind_mac_raw(
        bind_key,
        group_id,
        genesis_hash,
        pk_owner,
        invite_id,
        pk_device,
        device_ek,
        &enc_meta_cbor,
    ))
}

#[allow(clippy::too_many_arguments)]
fn compute_bind_mac_raw(
    bind_key: &BindKey,
    group_id: &GroupId,
    genesis_hash: &EntryHash,
    pk_owner: &Ed25519PublicKey,
    invite_id: &InviteId,
    pk_device: &Ed25519PublicKey,
    device_ek: &HybridKemPublicKey,
    enc_meta_cbor: &[u8],
) -> InviteBindMac {
    let mut hasher = blake3::Hasher::new_keyed(bind_key.as_bytes());
    hasher.update(INVITE_BIND_MAC_DOMAIN);
    hasher.update(group_id.as_bytes());
    hasher.update(genesis_hash.as_bytes());
    hasher.update(pk_owner.as_bytes());
    hasher.update(invite_id.as_bytes());
    hasher.update(pk_device.as_bytes());
    hasher.update(device_ek.ek_x25519.as_bytes());
    hasher.update(device_ek.ek_mlkem.as_bytes());
    hasher.update(&device_ek.wrap_alg.as_u16().to_be_bytes());
    hasher.update(&(enc_meta_cbor.len() as u32).to_be_bytes());
    hasher.update(enc_meta_cbor);
    InviteBindMac(*hasher.finalize().as_bytes())
}

fn invite_pop_digest(
    group_id: &GroupId,
    genesis_hash: &EntryHash,
    pk_owner: &Ed25519PublicKey,
    invite_id: &InviteId,
    pk_device: &Ed25519PublicKey,
    device_ek: &HybridKemPublicKey,
    enc_meta_cbor: &[u8],
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(INVITE_POP_DOMAIN);
    hasher.update(group_id.as_bytes());
    hasher.update(genesis_hash.as_bytes());
    hasher.update(pk_owner.as_bytes());
    hasher.update(invite_id.as_bytes());
    hasher.update(pk_device.as_bytes());
    hasher.update(device_ek.ek_x25519.as_bytes());
    hasher.update(device_ek.ek_mlkem.as_bytes());
    hasher.update(&device_ek.wrap_alg.as_u16().to_be_bytes());
    hasher.update(&(enc_meta_cbor.len() as u32).to_be_bytes());
    hasher.update(enc_meta_cbor);
    *hasher.finalize().as_bytes()
}

/// Step-2 invitee submission payload posted to `hogman-registry` and verified by
/// the Owner with the registry-blind `bind_key` and `invite_meta_key` before
/// countersigning `AddDevice`.
///
/// - Pins `genesis_hash` and `pk_owner` inside both the payload and `bind_mac` / `invitee_pop`
///   so a malicious registry cannot swap the target pen for a fake Genesis log (`#4322 #1`).
/// - Encrypts `{ handle, device_name, requested_server }` inside `enc_meta` under
///   `invite_meta_key` and binds `enc_meta` into BOTH `bind_mac` and `invitee_pop` so
///   `hogman-registry` remains 100% payload-blind (`#4385`, `#4391`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InviteSubmission {
    pub group_id: GroupId,
    pub genesis_hash: EntryHash,
    pub pk_owner: Ed25519PublicKey,
    pub invite_id: InviteId,
    pub device_pubkey: Ed25519PublicKey,
    pub device_key_alg: SigAlg,
    pub device_ek: HybridKemPublicKey,
    pub enc_meta: EncryptedSubmissionMeta,
    pub bind_mac: InviteBindMac,
    pub invitee_pop: Ed25519Signature,
    pub device_pop: DeviceKeyPop,
}

impl InviteSubmission {
    /// Creates a signed, MAC-bound Step-2 invite submission from the invitee's keys
    /// and metadata `{ handle, device_name, requested_server }`, pinning `genesis_hash`
    /// and `pk_owner` from the decrypted [`super::InviteBundle`].
    #[allow(clippy::too_many_arguments)]
    pub fn create(
        invite_secret: &InviteSecret,
        group_id: GroupId,
        genesis_hash: EntryHash,
        pk_owner: Ed25519PublicKey,
        invite_id: InviteId,
        sk_device: &Ed25519SecretKey,
        device_key_alg: SigAlg,
        device_ek: HybridKemPublicKey,
        meta: &InviteSubmissionMeta,
    ) -> Result<Self> {
        if genesis_hash == EntryHash::ZERO {
            return Err(DagError::InvalidInvite(
                "invite submission genesis_hash must be non-zero".to_owned(),
            ));
        }
        pk_owner.validate()?;
        device_ek.validate()?;
        meta.validate()?;

        let device_pubkey = sk_device.public_key();
        let meta_key = Zeroizing::new(derive_invite_meta_key(invite_secret));
        let enc_meta = encrypt_submission_meta(&meta_key, &invite_id, &device_pubkey, meta)?;
        let enc_meta_cbor = enc_meta.to_canonical_cbor()?;

        let bind_key = invite_secret.bind_key();
        let bind_mac = compute_bind_mac_raw(
            &bind_key,
            &group_id,
            &genesis_hash,
            &pk_owner,
            &invite_id,
            &device_pubkey,
            &device_ek,
            &enc_meta_cbor,
        );
        let pop_digest = invite_pop_digest(
            &group_id,
            &genesis_hash,
            &pk_owner,
            &invite_id,
            &device_pubkey,
            &device_ek,
            &enc_meta_cbor,
        );
        let invitee_pop = sk_device.sign(&pop_digest);
        let device_pop = sign_device_pop(sk_device, &group_id, &device_ek)?;

        Ok(Self {
            group_id,
            genesis_hash,
            pk_owner,
            invite_id,
            device_pubkey,
            device_key_alg,
            device_ek,
            enc_meta,
            bind_mac,
            invitee_pop,
            device_pop,
        })
    }

    /// Registry-side (blind) verification of key validity, canonical `enc_meta` envelope bounds,
    /// strict Ed25519 `invitee_pop` (including `enc_meta`), and Layer-0 `device_pop`.
    /// Never decrypts `enc_meta` and never needs `bind_key` or `invite_meta_key`.
    pub fn verify_public_pops(&self) -> Result<()> {
        if self.genesis_hash == EntryHash::ZERO {
            return Err(DagError::InvalidInvite(
                "invite submission genesis_hash must be non-zero".to_owned(),
            ));
        }
        self.pk_owner.validate()?;
        self.device_pubkey.validate()?;
        self.device_ek.validate()?;
        let enc_meta_cbor = self.enc_meta.to_canonical_cbor()?;

        let pop_digest = invite_pop_digest(
            &self.group_id,
            &self.genesis_hash,
            &self.pk_owner,
            &self.invite_id,
            &self.device_pubkey,
            &self.device_ek,
            &enc_meta_cbor,
        );
        self.device_pubkey
            .verify_strict(&pop_digest, &self.invitee_pop)
            .map_err(|_| DagError::InvalidInvite("invitee Ed25519 PoP failed".to_owned()))?;
        verify_device_pop(
            &self.device_pubkey,
            &self.group_id,
            &self.device_ek,
            &self.device_pop,
        )
        .map_err(|_| DagError::InvalidInvite("device key PoP failed".to_owned()))?;
        Ok(())
    }

    /// Owner-side verification of an invitee's Step-2 submission using the local
    /// registry-blind `bind_key`, rejecting any MITM key substitution, metadata swap,
    /// fake-pen swap, or PoP forgery.
    pub fn verify(
        &self,
        bind_key: &BindKey,
        expected_group_id: &GroupId,
        expected_genesis_hash: &EntryHash,
        expected_pk_owner: &Ed25519PublicKey,
        expected_invite_id: &InviteId,
    ) -> Result<()> {
        if *expected_genesis_hash == EntryHash::ZERO || self.genesis_hash == EntryHash::ZERO {
            return Err(DagError::InvalidInvite(
                "invite submission genesis_hash must be non-zero".to_owned(),
            ));
        }
        if self.group_id != *expected_group_id {
            return Err(DagError::InvalidInvite(
                "invite submission group_id mismatch".to_owned(),
            ));
        }
        if self.genesis_hash != *expected_genesis_hash {
            return Err(DagError::InvalidInvite(
                "invite submission genesis_hash mismatch (possible fake-pen swap)".to_owned(),
            ));
        }
        if self.pk_owner != *expected_pk_owner {
            return Err(DagError::InvalidInvite(
                "invite submission pk_owner mismatch (possible fake-pen swap)".to_owned(),
            ));
        }
        if self.invite_id != *expected_invite_id {
            return Err(DagError::InvalidInvite(
                "invite submission invite_id mismatch".to_owned(),
            ));
        }

        self.pk_owner.validate()?;
        self.device_pubkey.validate()?;
        self.device_ek.validate()?;
        let enc_meta_cbor = self.enc_meta.to_canonical_cbor()?;

        // Verify keyed BLAKE3 MAC in constant time (kills registry MITM substitution,
        // metadata tampering, and fake-pen swaps).
        let expected_mac = compute_bind_mac_raw(
            bind_key,
            &self.group_id,
            &self.genesis_hash,
            &self.pk_owner,
            &self.invite_id,
            &self.device_pubkey,
            &self.device_ek,
            &enc_meta_cbor,
        );
        if !self.bind_mac.ct_eq(&expected_mac) {
            return Err(DagError::InvalidInvite(
                "invite bind_mac mismatch (possible MITM key substitution)".to_owned(),
            ));
        }

        // Verify strict Ed25519 PoP over invite transcript (including enc_meta) AND Layer-0 device PoP.
        self.verify_public_pops()
    }

    /// Decrypts this submission's [`EncryptedSubmissionMeta`] using `invite_meta_key`.
    pub fn decrypt_meta(&self, invite_meta_key: &[u8; 32]) -> Result<InviteSubmissionMeta> {
        decrypt_submission_meta(
            invite_meta_key,
            &self.invite_id,
            &self.device_pubkey,
            &self.enc_meta,
        )
    }

    /// Verifies `bind_mac`, PoPs, and pins using `invite_secret`, then decrypts and returns
    /// the validated [`InviteSubmissionMeta`].
    pub fn verify_and_decrypt(
        &self,
        invite_secret: &InviteSecret,
        expected_group_id: &GroupId,
        expected_genesis_hash: &EntryHash,
        expected_pk_owner: &Ed25519PublicKey,
        expected_invite_id: &InviteId,
    ) -> Result<InviteSubmissionMeta> {
        let bind_key = invite_secret.bind_key();
        self.verify(
            &bind_key,
            expected_group_id,
            expected_genesis_hash,
            expected_pk_owner,
            expected_invite_id,
        )?;
        let meta_key = Zeroizing::new(derive_invite_meta_key(invite_secret));
        self.decrypt_meta(&meta_key)
    }
}

impl CanonicalCbor for InviteSubmission {
    fn to_cbor_value(&self) -> Result<Value> {
        let _ = self.enc_meta.to_canonical_cbor()?;
        let mut map = CborMapBuilder::new();
        map.insert(0, cbor_bytes(self.group_id.as_bytes().as_slice()))
            .insert(1, cbor_bytes(self.invite_id.as_bytes().as_slice()))
            .insert(2, cbor_bytes(self.device_pubkey.as_bytes().as_slice()))
            .insert(3, cbor_u16(self.device_key_alg.as_u16()))
            .insert(4, self.device_ek.to_cbor_value()?)
            .insert(5, cbor_bytes(self.bind_mac.as_bytes().as_slice()))
            .insert(6, cbor_bytes(self.invitee_pop.as_bytes().as_slice()))
            .insert(
                7,
                cbor_bytes(self.device_pop.signature.as_bytes().as_slice()),
            )
            .insert(8, cbor_bytes(self.genesis_hash.as_bytes().as_slice()))
            .insert(9, cbor_bytes(self.pk_owner.as_bytes().as_slice()))
            .insert(10, self.enc_meta.to_cbor_value()?);
        Ok(map.build())
    }

    fn from_cbor_value(value: &Value) -> Result<Self> {
        let mut r = CborMapReader::new(value)?;
        let group_id = GroupId(expect_fixed_bytes::<GROUP_ID_LEN>(r.take_required(0)?)?);
        let invite_id = InviteId(expect_fixed_bytes::<INVITE_ID_LEN>(r.take_required(1)?)?);
        let device_pubkey =
            Ed25519PublicKey(expect_fixed_bytes::<ED25519_PK_LEN>(r.take_required(2)?)?);
        let device_key_alg = SigAlg::from_u16(expect_u16(r.take_required(3)?)?)?;
        let device_ek = HybridKemPublicKey::from_cbor_value(r.take_required(4)?)?;
        let bind_mac = InviteBindMac(expect_fixed_bytes::<32>(r.take_required(5)?)?);
        let invitee_pop =
            Ed25519Signature(expect_fixed_bytes::<ED25519_SIG_LEN>(r.take_required(6)?)?);
        let device_pop = DeviceKeyPop {
            signature: Ed25519Signature(expect_fixed_bytes::<ED25519_SIG_LEN>(
                r.take_required(7)?,
            )?),
        };
        let genesis_hash = EntryHash(expect_fixed_bytes::<32>(r.take_required(8)?)?);
        let pk_owner = Ed25519PublicKey(expect_fixed_bytes::<ED25519_PK_LEN>(r.take_required(9)?)?);
        let enc_meta = EncryptedSubmissionMeta::from_cbor_value(r.take_required(10)?)?;
        r.finish()?;
        Ok(Self {
            group_id,
            genesis_hash,
            pk_owner,
            invite_id,
            device_pubkey,
            device_key_alg,
            device_ek,
            enc_meta,
            bind_mac,
            invitee_pop,
            device_pop,
        })
    }
}
