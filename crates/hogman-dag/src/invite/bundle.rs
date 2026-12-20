//! Encrypted 1-key [`InviteBundle`] and [`EncryptedInviteBundle`] (`XChaCha20-Poly1305`).

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ciborium::Value;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::{
    INVITE_BUNDLE_AAD_DOMAIN, INVITE_BUNDLE_MAX_BYTES, INVITE_BUNDLE_PAD_BUCKETS,
    INVITE_TOKEN_VERSION_V1, InviteId, InviteSecret, MAX_INVITE_TTL_SECS, derive_invite_meta_key,
    serde_fixed, validate_canonical_handle,
};
use crate::cbor::{
    CanonicalCbor, CborMapBuilder, CborMapReader, cbor_bytes, cbor_i64, cbor_text, cbor_u64,
    decode_canonical_value_int_keys, encode_canonical_value_int_keys, expect_array, expect_bool,
    expect_bytes, expect_fixed_bytes, expect_i64, expect_text, expect_u64,
};
use crate::crypto::{
    Ed25519PublicKey, Ed25519SecretKey, Ed25519Signature, EntryHash, GroupId, pad_to_buckets,
    random_bytes, unpad_from_buckets,
};
use crate::names::{validate_pen_apex, validate_pen_slug};
use crate::{
    DagError, ED25519_PK_LEN, ED25519_SIG_LEN, GROUP_ID_LEN, INVITE_ID_LEN, Result,
    XCHACHA20_NONCE_LEN,
};

const MAX_BUNDLE_URL_LEN: usize = 512;

/// Domain-separation prefix for optional Pen Owner Ed25519 signature over [`InviteBundle`]
/// bound strictly to `invite_id` and active `(owner_epoch, active_pk_owner, owner_dir_seq)`.
pub const INVITE_BUNDLE_OWNER_SIG_DOMAIN: &[u8] = b"hogman-v2-invite-bundle-owner-sig\x02";

/// Domain-separation prefix for member-device requester Ed25519 signature over a `device add`
/// [`InviteBundle`] bound strictly to `invite_id` and all pen bootstrap fields (`#4664`, `#4665`).
pub const INVITE_BUNDLE_REQUESTER_SIG_DOMAIN: &[u8] = b"hogman-v2-device-add-bundle-sig";

/// Plaintext pen bootstrap bundle encrypted end-to-end under `invite_meta_key`
/// and fetched read-only from `hogman-registry` using `fetch_token`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InviteBundle {
    pub group_id: GroupId,
    pub genesis_hash: EntryHash,
    /// Immutable Genesis `pk_owner` (epoch 1) committed in `group_id` and `InviteSubmission`.
    pub pk_owner: Ed25519PublicKey,
    pub pen_slug: String,
    pub pen_apex: String,
    pub expires_at_unix: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registry_url: Option<String>,
    #[serde(default)]
    pub relay_urls: Vec<String>,
    /// Optional canonical normalized handle pinned by `hogman invite --for <handle>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned_handle: Option<String>,
    /// Optional Pen Owner (`sk_owner`) Ed25519 signature authenticating `invite_id` plus all
    /// unsigned bundle fields (including `owner_epoch`, `owner_dir_seq`, `active_pk_owner`,
    /// and owner-signed `relay_urls`) against [`Self::effective_active_pk_owner`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_sig: Option<Ed25519Signature>,
    /// Current active `owner_epoch` at invite creation (`>= 1`, CBOR key 10).
    /// Used by `hogman join` to initialize `PenClientRecord.{owner_epoch, min_owner_epoch}`.
    pub owner_epoch: u64,
    /// Owner's current out-of-log `DirectorySnapshot.dir_seq` at invite creation (CBOR key 11).
    /// Covered by `owner_sig`; blocks directory-rollback clearing of owner-signed relays (`R2-1`).
    pub owner_dir_seq: u64,
    /// Current active `pk_owner` at `owner_epoch` (CBOR key 12).
    /// `None` is allowed only when `owner_epoch == 1` (meaning `pk_owner`); when `owner_epoch > 1`
    /// this MUST be `Some(active)` with `active != pk_owner`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_pk_owner: Option<Ed25519PublicKey>,
    /// Marks a member-initiated personal `device add` invite bundle (CBOR key 13, omitted
    /// when `false` for byte-exact pre-v0.2.2 compatibility).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub is_device_add: bool,
    /// Active member device Ed25519 public key that initiated a `device add` invite (CBOR key 14,
    /// omitted when `None`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requester_device_pubkey: Option<Ed25519PublicKey>,
    /// Requester device Ed25519 signature over a `device add` [`InviteBundle`] under
    /// [`INVITE_BUNDLE_REQUESTER_SIG_DOMAIN`] (CBOR key 15, omitted when `None`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requester_sig: Option<Ed25519Signature>,
}

impl InviteBundle {
    /// Returns the active `pk_owner` for [`Self::owner_epoch`] (`active_pk_owner` if present,
    /// otherwise Genesis `pk_owner` at epoch 1).
    pub fn effective_active_pk_owner(&self) -> Ed25519PublicKey {
        self.active_pk_owner.unwrap_or(self.pk_owner)
    }

    /// Returns the domain-separated canonical signing bytes authenticated by [`Self::owner_sig`],
    /// strictly binding `invite_id` so a signed bundle can never be re-wrapped under another
    /// invite ID.
    pub fn owner_signing_bytes(&self, invite_id: &InviteId) -> Result<Vec<u8>> {
        let mut unsigned = self.clone();
        unsigned.owner_sig = None;
        let cbor = unsigned.to_canonical_cbor()?;
        let mut out =
            Vec::with_capacity(INVITE_BUNDLE_OWNER_SIG_DOMAIN.len() + INVITE_ID_LEN + cbor.len());
        out.extend_from_slice(INVITE_BUNDLE_OWNER_SIG_DOMAIN);
        out.extend_from_slice(invite_id.as_bytes());
        out.extend_from_slice(&cbor);
        Ok(out)
    }

    /// Signs this [`InviteBundle`] with the current active Pen Owner's Ed25519 secret key
    /// (`sk_owner`), binding `invite_id` and failing closed if `sk_owner.public_key() !=
    /// self.effective_active_pk_owner()`.
    pub fn sign_by_owner(
        &mut self,
        sk_owner: &Ed25519SecretKey,
        invite_id: &InviteId,
    ) -> Result<()> {
        self.validate()?;
        let expected_pk = self.effective_active_pk_owner();
        if sk_owner.public_key() != expected_pk {
            return Err(DagError::InvalidInvite(
                "cannot sign InviteBundle as owner: sk_owner does not match bundle active_pk_owner"
                    .to_owned(),
            ));
        }
        let msg = self.owner_signing_bytes(invite_id)?;
        self.owner_sig = Some(sk_owner.sign(&msg));
        Ok(())
    }

    /// Strictly verifies [`Self::owner_sig`] against `expected_pk_owner` and exact `invite_id`,
    /// failing closed on missing signature, active key mismatch, re-wrapped `invite_id`, or
    /// invalid signature.
    pub fn verify_owner_signature(
        &self,
        expected_pk_owner: &Ed25519PublicKey,
        invite_id: &InviteId,
    ) -> Result<()> {
        self.validate()?;
        expected_pk_owner.validate()?;
        if self.effective_active_pk_owner() != *expected_pk_owner {
            return Err(DagError::Unauthorized(
                "InviteBundle active_pk_owner does not match expected active pk_owner".to_owned(),
            ));
        }
        let Some(ref sig) = self.owner_sig else {
            return Err(DagError::Unauthorized(
                "InviteBundle is missing owner_sig".to_owned(),
            ));
        };
        let msg = self.owner_signing_bytes(invite_id)?;
        expected_pk_owner.verify_strict(&msg, sig).map_err(|_| {
            DagError::Unauthorized("invalid InviteBundle owner_sig signature".to_owned())
        })
    }

    /// Returns `true` ONLY when `self.owner_sig` is present and strictly verifies against
    /// [`Self::effective_active_pk_owner`] and exact `invite_id`.
    pub fn has_verified_owner_signature(&self, invite_id: &InviteId) -> bool {
        self.verify_owner_signature(&self.effective_active_pk_owner(), invite_id)
            .is_ok()
    }

    /// Returns the domain-separated canonical signing bytes authenticated by [`Self::requester_sig`]
    /// for a member-initiated `device add` [`InviteBundle`], strictly binding `invite_id`,
    /// `group_id`, `genesis_hash`, `pk_owner`, `active_pk_owner`, `owner_epoch`, `owner_dir_seq`,
    /// `pen_slug`, `pen_apex`, `expires_at_unix`, `registry_url`, `relay_urls`, and
    /// `requester_device_pubkey`.
    pub fn requester_signing_bytes(&self, invite_id: &InviteId) -> Result<Vec<u8>> {
        if !self.is_device_add {
            return Err(DagError::InvalidInvite(
                "requester_signing_bytes requires is_device_add == true".to_owned(),
            ));
        }
        let mut unsigned = self.clone();
        unsigned.owner_sig = None;
        unsigned.requester_sig = None;
        let cbor = unsigned.to_canonical_cbor()?;
        let mut out = Vec::with_capacity(
            INVITE_BUNDLE_REQUESTER_SIG_DOMAIN.len() + INVITE_ID_LEN + cbor.len(),
        );
        out.extend_from_slice(INVITE_BUNDLE_REQUESTER_SIG_DOMAIN);
        out.extend_from_slice(invite_id.as_bytes());
        out.extend_from_slice(&cbor);
        Ok(out)
    }

    /// Signs a `device add` [`InviteBundle`] as `requester_sk`, setting/verifying
    /// `requester_device_pubkey` and binding `invite_id` under [`INVITE_BUNDLE_REQUESTER_SIG_DOMAIN`].
    pub fn sign_as_requester(
        &mut self,
        requester_sk: &Ed25519SecretKey,
        invite_id: &InviteId,
    ) -> Result<()> {
        if !self.is_device_add {
            return Err(DagError::InvalidInvite(
                "cannot sign InviteBundle as requester when is_device_add is false".to_owned(),
            ));
        }
        let requester_pk = requester_sk.public_key();
        match self.requester_device_pubkey {
            Some(existing) if existing != requester_pk => {
                return Err(DagError::InvalidInvite(
                    "cannot sign InviteBundle as requester: requester_sk does not match requester_device_pubkey"
                        .to_owned(),
                ));
            }
            None => {
                self.requester_device_pubkey = Some(requester_pk);
            }
            Some(_) => {}
        }
        self.validate()?;
        let msg = self.requester_signing_bytes(invite_id)?;
        self.requester_sig = Some(requester_sk.sign(&msg));
        Ok(())
    }

    /// Strictly verifies [`Self::requester_sig`] against [`Self::requester_device_pubkey`] and
    /// exact `invite_id`, failing closed if `is_device_add` is `false`, `pinned_handle` is set,
    /// or the signature/pubkey is missing or invalid.
    pub fn verify_requester_signature(&self, invite_id: &InviteId) -> Result<()> {
        if !self.is_device_add {
            return Err(DagError::Unauthorized(
                "InviteBundle is not a device-add bundle".to_owned(),
            ));
        }
        self.validate()?;
        let Some(ref requester_pk) = self.requester_device_pubkey else {
            return Err(DagError::Unauthorized(
                "device-add InviteBundle is missing requester_device_pubkey".to_owned(),
            ));
        };
        let Some(ref sig) = self.requester_sig else {
            return Err(DagError::Unauthorized(
                "device-add InviteBundle is missing requester_sig".to_owned(),
            ));
        };
        let msg = self.requester_signing_bytes(invite_id)?;
        requester_pk.verify_strict(&msg, sig).map_err(|_| {
            DagError::Unauthorized("invalid InviteBundle requester_sig signature".to_owned())
        })
    }

    /// Strictly validates all bundle fields, names, keys, epoch bindings, and pinned handle.
    pub fn validate(&self) -> Result<()> {
        if self.genesis_hash == EntryHash::ZERO {
            return Err(DagError::InvalidInvite(
                "InviteBundle genesis_hash must be non-zero".to_owned(),
            ));
        }
        self.pk_owner.validate()?;
        if self.owner_epoch < 1 {
            return Err(DagError::InvalidInvite(
                "InviteBundle owner_epoch must be >= 1".to_owned(),
            ));
        }
        match self.active_pk_owner {
            Some(ref active) => {
                active.validate()?;
                if self.owner_epoch == 1 && *active != self.pk_owner {
                    return Err(DagError::InvalidInvite(
                        "InviteBundle active_pk_owner must equal genesis pk_owner at owner_epoch 1"
                            .to_owned(),
                    ));
                }
                if self.owner_epoch > 1 && *active == self.pk_owner {
                    return Err(DagError::InvalidInvite(
                        "InviteBundle active_pk_owner must differ from retired genesis pk_owner when owner_epoch > 1"
                            .to_owned(),
                    ));
                }
            }
            None if self.owner_epoch > 1 => {
                return Err(DagError::InvalidInvite(
                    "InviteBundle active_pk_owner is required when owner_epoch > 1".to_owned(),
                ));
            }
            None => {}
        }
        validate_pen_slug(&self.pen_slug)?;
        validate_pen_apex(&self.pen_apex)?;
        if self.expires_at_unix <= 0 {
            return Err(DagError::InvalidInvite(
                "InviteBundle expires_at_unix must be positive".to_owned(),
            ));
        }
        if let Some(ref url) = self.registry_url {
            validate_bundle_url("InviteBundle registry_url", url)?;
        }
        for url in &self.relay_urls {
            validate_bundle_url("InviteBundle relay_urls entry", url)?;
        }
        if let Some(ref pinned) = self.pinned_handle {
            if self.is_device_add {
                return Err(DagError::InvalidInvite(
                    "device-add InviteBundle must not set pinned_handle".to_owned(),
                ));
            }
            validate_canonical_handle("InviteBundle pinned_handle", pinned)?;
        }
        if self.is_device_add {
            let Some(ref req_pk) = self.requester_device_pubkey else {
                return Err(DagError::InvalidInvite(
                    "device-add InviteBundle requires requester_device_pubkey".to_owned(),
                ));
            };
            req_pk.validate()?;
        } else if self.requester_device_pubkey.is_some() || self.requester_sig.is_some() {
            return Err(DagError::InvalidInvite(
                "non-device-add InviteBundle must not carry requester_device_pubkey or requester_sig"
                    .to_owned(),
            ));
        }
        Ok(())
    }
}

impl CanonicalCbor for InviteBundle {
    fn to_cbor_value(&self) -> Result<Value> {
        self.validate()?;
        let relay_arr = self.relay_urls.iter().map(cbor_text).collect();

        let mut map = CborMapBuilder::new();
        map.insert(0, cbor_bytes(self.group_id.as_bytes().as_slice()))
            .insert(1, cbor_bytes(self.genesis_hash.as_bytes().as_slice()))
            .insert(2, cbor_bytes(self.pk_owner.as_bytes().as_slice()))
            .insert(3, cbor_text(&self.pen_slug))
            .insert(4, cbor_text(&self.pen_apex))
            .insert(5, cbor_i64(self.expires_at_unix))
            .insert_opt(6, self.registry_url.as_deref().map(cbor_text))
            .insert(7, Value::Array(relay_arr))
            .insert_opt(8, self.pinned_handle.as_deref().map(cbor_text))
            .insert_opt(
                9,
                self.owner_sig
                    .as_ref()
                    .map(|s| cbor_bytes(s.as_bytes().as_slice())),
            )
            .insert(10, cbor_u64(self.owner_epoch))
            .insert(11, cbor_u64(self.owner_dir_seq))
            .insert_opt(
                12,
                self.active_pk_owner
                    .as_ref()
                    .map(|k| cbor_bytes(k.as_bytes().as_slice())),
            )
            .insert_opt(13, self.is_device_add.then_some(Value::Bool(true)))
            .insert_opt(
                14,
                self.requester_device_pubkey
                    .as_ref()
                    .map(|k| cbor_bytes(k.as_bytes().as_slice())),
            )
            .insert_opt(
                15,
                self.requester_sig
                    .as_ref()
                    .map(|s| cbor_bytes(s.as_bytes().as_slice())),
            );
        Ok(map.build())
    }

    fn from_cbor_value(value: &Value) -> Result<Self> {
        let mut r = CborMapReader::new(value)?;
        let group_id = GroupId(expect_fixed_bytes::<GROUP_ID_LEN>(r.take_required(0)?)?);
        let genesis_hash = EntryHash(expect_fixed_bytes::<32>(r.take_required(1)?)?);
        let pk_owner = Ed25519PublicKey(expect_fixed_bytes::<ED25519_PK_LEN>(r.take_required(2)?)?);
        let pen_slug = expect_text(r.take_required(3)?)?.to_owned();
        let pen_apex = expect_text(r.take_required(4)?)?.to_owned();
        let expires_at_unix = expect_i64(r.take_required(5)?)?;
        let registry_url = match r.take_optional(6) {
            Some(v) => Some(expect_text(v)?.to_owned()),
            None => None,
        };
        let relay_items = expect_array(r.take_required(7)?)?;
        let mut relay_urls = Vec::with_capacity(relay_items.len());
        for item in relay_items {
            relay_urls.push(expect_text(item)?.to_owned());
        }
        let pinned_handle = match r.take_optional(8) {
            Some(v) => Some(expect_text(v)?.to_owned()),
            None => None,
        };
        let owner_sig = match r.take_optional(9) {
            Some(v) => Some(Ed25519Signature(expect_fixed_bytes::<ED25519_SIG_LEN>(v)?)),
            None => None,
        };
        let owner_epoch = expect_u64(r.take_required(10)?)?;
        let owner_dir_seq = expect_u64(r.take_required(11)?)?;
        let active_pk_owner = match r.take_optional(12) {
            Some(v) => Some(Ed25519PublicKey(expect_fixed_bytes::<ED25519_PK_LEN>(v)?)),
            None => None,
        };
        let is_device_add = match r.take_optional(13) {
            Some(v) => {
                let flag = expect_bool(v)?;
                if !flag {
                    return Err(DagError::CanonicalCbor(
                        "InviteBundle is_device_add must be omitted when false".to_owned(),
                    ));
                }
                true
            }
            None => false,
        };
        let requester_device_pubkey = match r.take_optional(14) {
            Some(v) => Some(Ed25519PublicKey(expect_fixed_bytes::<ED25519_PK_LEN>(v)?)),
            None => None,
        };
        let requester_sig = match r.take_optional(15) {
            Some(v) => Some(Ed25519Signature(expect_fixed_bytes::<ED25519_SIG_LEN>(v)?)),
            None => None,
        };
        r.finish()?;

        let bundle = Self {
            group_id,
            genesis_hash,
            pk_owner,
            pen_slug,
            pen_apex,
            expires_at_unix,
            registry_url,
            relay_urls,
            pinned_handle,
            owner_sig,
            owner_epoch,
            owner_dir_seq,
            active_pk_owner,
            is_device_add,
            requester_device_pubkey,
            requester_sig,
        };
        bundle.validate()?;
        Ok(bundle)
    }
}

/// Canonical CBOR `XChaCha20-Poly1305` envelope holding an encrypted [`InviteBundle`]
/// (strictly bounded to [`INVITE_BUNDLE_MAX_BYTES`] = 4096 bytes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedInviteBundle {
    pub version: u8,
    #[serde(
        serialize_with = "serde_fixed::serialize",
        deserialize_with = "serde_fixed::deserialize"
    )]
    pub nonce: [u8; XCHACHA20_NONCE_LEN],
    #[serde(with = "serde_bytes")]
    pub ciphertext: Vec<u8>,
}

impl EncryptedInviteBundle {
    fn validate_envelope(&self) -> Result<()> {
        if self.version != INVITE_TOKEN_VERSION_V1 {
            return Err(DagError::InvalidInvite(format!(
                "unsupported EncryptedInviteBundle version 0x{:02x}",
                self.version
            )));
        }
        if self.ciphertext.len() < 16 {
            return Err(DagError::InvalidInvite(
                "EncryptedInviteBundle ciphertext shorter than Poly1305 tag".to_owned(),
            ));
        }
        Ok(())
    }
}

impl CanonicalCbor for EncryptedInviteBundle {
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
                "EncryptedInviteBundle version {version_u64} out of u8 range"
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
        if encoded.len() > INVITE_BUNDLE_MAX_BYTES {
            return Err(DagError::InvalidInvite(format!(
                "EncryptedInviteBundle exceeds maximum size of {INVITE_BUNDLE_MAX_BYTES} bytes (got {})",
                encoded.len()
            )));
        }
        Ok(enc)
    }

    fn to_canonical_cbor(&self) -> Result<Vec<u8>> {
        let value = self.to_cbor_value()?;
        let encoded = encode_canonical_value_int_keys(&value)?;
        if encoded.len() > INVITE_BUNDLE_MAX_BYTES {
            return Err(DagError::InvalidInvite(format!(
                "EncryptedInviteBundle exceeds maximum size of {INVITE_BUNDLE_MAX_BYTES} bytes (got {})",
                encoded.len()
            )));
        }
        Ok(encoded)
    }

    fn from_canonical_cbor(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > INVITE_BUNDLE_MAX_BYTES {
            return Err(DagError::InvalidInvite(format!(
                "EncryptedInviteBundle exceeds maximum size of {INVITE_BUNDLE_MAX_BYTES} bytes (got {})",
                bytes.len()
            )));
        }
        let value = decode_canonical_value_int_keys(bytes)?;
        Self::from_cbor_value(&value)
    }
}

fn invite_bundle_aad(invite_id: &InviteId) -> Vec<u8> {
    let mut aad = Vec::with_capacity(INVITE_BUNDLE_AAD_DOMAIN.len() + 1 + INVITE_ID_LEN);
    aad.extend_from_slice(INVITE_BUNDLE_AAD_DOMAIN);
    aad.push(INVITE_TOKEN_VERSION_V1);
    aad.extend_from_slice(invite_id.as_bytes());
    aad
}

fn validate_bundle_expiry(expires_at_unix: i64, now_unix: i64) -> Result<()> {
    if expires_at_unix <= 0 || now_unix >= expires_at_unix {
        return Err(DagError::InvalidInvite(
            "InviteBundle has expired".to_owned(),
        ));
    }
    if expires_at_unix > now_unix.saturating_add(MAX_INVITE_TTL_SECS) {
        return Err(DagError::InvalidInvite(format!(
            "InviteBundle expires_at_unix exceeds maximum TTL of {MAX_INVITE_TTL_SECS} seconds"
        )));
    }
    Ok(())
}

fn validate_bundle_url(field: &str, url: &str) -> Result<()> {
    if url.is_empty() || url.len() > MAX_BUNDLE_URL_LEN {
        return Err(DagError::InvalidInvite(format!(
            "{field} must be 1..={MAX_BUNDLE_URL_LEN} bytes"
        )));
    }
    if url.bytes().any(|b| b <= 0x20 || b == 0x7F) || url.chars().any(char::is_control) {
        return Err(DagError::InvalidInvite(format!(
            "{field} must not contain whitespace or control characters"
        )));
    }
    Ok(())
}

/// Validates and encrypts an [`InviteBundle`] under `derive_invite_meta_key(secret)` using
/// `XChaCha20-Poly1305` (random 24-byte nonce) with AAD
/// `b"hogman-v2-invite-bundle" || [INVITE_TOKEN_VERSION_V1] || invite_id`.
pub fn encrypt_invite_bundle(
    secret: &InviteSecret,
    invite_id: &InviteId,
    bundle: &InviteBundle,
    now_unix: i64,
) -> Result<EncryptedInviteBundle> {
    validate_bundle_expiry(bundle.expires_at_unix, now_unix)?;
    let raw_cbor = Zeroizing::new(bundle.to_canonical_cbor()?);
    let plaintext = Zeroizing::new(pad_to_buckets(
        raw_cbor.as_slice(),
        INVITE_BUNDLE_PAD_BUCKETS,
    )?);
    let meta_key = Zeroizing::new(derive_invite_meta_key(secret));
    let nonce: [u8; XCHACHA20_NONCE_LEN] = random_bytes()?;
    let aad = invite_bundle_aad(invite_id);

    let cipher = XChaCha20Poly1305::new_from_slice(&*meta_key)
        .map_err(|_| DagError::Crypto("XChaCha20-Poly1305 key init failed".to_owned()))?;
    let ciphertext = cipher
        .encrypt(
            &XNonce::from(nonce),
            Payload {
                msg: plaintext.as_slice(),
                aad: &aad,
            },
        )
        .map_err(|_| DagError::Crypto("InviteBundle AEAD encryption failed".to_owned()))?;

    let enc = EncryptedInviteBundle {
        version: INVITE_TOKEN_VERSION_V1,
        nonce,
        ciphertext,
    };
    let encoded_len = enc.to_canonical_cbor()?.len();
    debug_assert!(encoded_len <= INVITE_BUNDLE_MAX_BYTES);
    Ok(enc)
}

/// Verifies envelope bounds, decrypts an [`EncryptedInviteBundle`] under `derive_invite_meta_key(secret)`,
/// unpads its fixed-bucket plaintext, decodes canonical CBOR with zero unknown fields, and enforces
/// expiry/TTL bounds against `now_unix`.
pub fn decrypt_invite_bundle(
    secret: &InviteSecret,
    invite_id: &InviteId,
    enc: &EncryptedInviteBundle,
    now_unix: i64,
) -> Result<InviteBundle> {
    enc.validate_envelope()?;
    let _ = enc.to_canonical_cbor()?;

    let meta_key = Zeroizing::new(derive_invite_meta_key(secret));
    let aad = invite_bundle_aad(invite_id);
    let cipher = XChaCha20Poly1305::new_from_slice(&*meta_key)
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
            .map_err(|_| DagError::Crypto("InviteBundle AEAD decryption failed".to_owned()))?,
    );
    let plaintext = Zeroizing::new(unpad_from_buckets(
        padded.as_slice(),
        INVITE_BUNDLE_PAD_BUCKETS,
    )?);

    let bundle = InviteBundle::from_canonical_cbor(plaintext.as_slice())?;
    validate_bundle_expiry(bundle.expires_at_unix, now_unix)?;
    Ok(bundle)
}
