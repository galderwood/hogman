//! Wire types, canonical CBOR encodings, validation rules, door key formatting,
//! and full-transcript SAS derivation for the Unified PO Box (Draft v5).

use std::collections::BTreeSet;

use ciborium::Value;
use data_encoding::BASE64URL_NOPAD;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use super::wake::MAX_WAKE_CONFIG_BYTES;
use crate::cbor::{
    CanonicalCbor, CborMapBuilder, CborMapReader, cbor_bytes, cbor_i64, cbor_text, cbor_u16,
    cbor_u64, decode_canonical_value_int_keys, encode_canonical_value_int_keys, expect_array,
    expect_bool, expect_bytes, expect_fixed_bytes, expect_i64, expect_text, expect_u16, expect_u64,
    zeroize_cbor_value,
};
use crate::crypto::{
    AEAD_TAG_LEN, DeviceKeyPop, Ed25519PublicKey, Ed25519SecretKey, Ed25519Signature, EntryHash,
    GroupId, HybridKemPublicKey, HybridSealedBox, SigAlg, normalize_and_validate_device_name,
    validate_relay_url, verify_device_pop,
};
use crate::names::{normalize_member_handle, validate_pen_apex, validate_pen_slug};
use crate::{DagError, ED25519_PK_LEN, ED25519_SIG_LEN, GROUP_ID_LEN, Result, XCHACHA20_NONCE_LEN};

/// PO Box wire schema version.
pub const POBOX_VERSION: u16 = 1;

/// Fixed 4 KiB bucket padding table for PO Box sealed payloads (up to 48 KiB).
pub const POBOX_PAD_BUCKETS: &[usize] = &[
    4096, 8192, 12288, 16384, 20480, 24576, 28672, 32768, 36864, 40960, 45056, 49152,
];

/// Fixed 4 KiB bucket padding table for `#pen` shout payloads (max 16 KiB `TextMessage` -> `20480 B` bucket).
pub const POBOX_SHOUT_PAD_BUCKETS: &[usize] = &[4096, 8192, 12288, 16384, 20480];

/// Maximum UTF-8 byte length for `MailBody::TextMessage`.
pub const MAX_TEXT_MESSAGE_BYTES: usize = 16 * 1024;

/// Maximum raw byte length for `MailBody::SecretDrop`.
pub const MAX_SECRET_DROP_BYTES: usize = 44 * 1024;

/// Maximum raw byte length for `MailBody::AgentResult`.
pub const MAX_AGENT_RESULT_BYTES: usize = 44 * 1024;

/// Maximum opaque CBOR byte length for `MailBody::SendOffer` (tag `6`, v0.2.16 async send).
/// Matches `hogman-net`'s 16 KiB `TransferOffer` wire cap and fits cleanly inside `POBOX_PAD_BUCKETS`.
pub const MAX_SEND_OFFER_BYTES: usize = 16 * 1024;

/// Maximum opaque CBOR byte length for `MailBody::SendDecision` (tag `7`, v0.2.16 async send).
pub const MAX_SEND_DECISION_BYTES: usize = 4 * 1024;

/// Maximum canonical CBOR byte length for a single `DirectEnvelope` / `OwnerEnvelope` / `ShoutEnvelope` / `SignedMailPayload`.
pub const MAX_POBOX_ENVELOPE_BYTES: usize = 56 * 1024;

/// Maximum canonical CBOR byte length for a single door-drop `HybridSealedBox`, `DoorOpenPayload`, or `KnockPayload`.
pub const MAX_DOOR_DROP_BYTES: usize = 8 * 1024;

/// Exact padded plaintext bucket size allowed inside a public door drop (`4096 B` + `16 B` tag + KEM < `8 KiB`).
pub const DOOR_DROP_PAD_BUCKET: usize = 4096;

/// Maximum retention / door lifetime in seconds (7 days).
pub const POBOX_TTL_SECS: i64 = 7 * 86_400;

/// Maximum allowed clock skew in seconds (±120 s).
pub const POBOX_CLOCK_SKEW_SECS: i64 = 120;

/// Default maximum pending (unacknowledged) drops buffered on an open public door.
pub const POBOX_DEFAULT_MAX_DROPS: u8 = 100;

/// Hard upper bound on `DoorOpenPayload.max_drops` (pending buffered drops ≈ 550 KiB).
pub const POBOX_MAX_DROPS_LIMIT: u8 = 100;

/// Maximum number of relay hint URLs embedded in `DoorOpenPayload`.
pub const POBOX_MAX_RELAY_URLS: usize = 8;

/// Prefix for pasteable hash-pinned door keys (`hgd1.<door_id>.<payload_pin>.<door_secret>`).
/// Uses `.` because `BASE64URL_NOPAD` includes both `-` and `_`.
pub const POBOX_DOOR_KEY_PREFIX: &str = "hgd1.";

/// BLAKE3 `derive_key` context for pinning `DoorOpenPayload` canonical CBOR inside `hgd1.` door keys.
pub const POBOX_DOOR_KEY_HASH_CONTEXT: &str = "hogman-pobox-door-key-v1";

/// BLAKE3 `derive_key` context for content-addressed door-drop IDs used by `/drops/ack`.
pub const POBOX_DOOR_DROP_ID_CONTEXT: &str = "hogman-pobox-door-drop-id-v1";

/// Length of a PO Box `door_id`, `door_secret`, or `msg_id` in bytes (128 bits).
pub const POBOX_ID_LEN: usize = 16;

/// Exact unpadded base64url character length of a 16-byte `door_id`.
const DOOR_ID_B64_LEN: usize = 22;

/// Exact unpadded base64url character length of a 32-byte BLAKE3 derived pin.
const DOOR_HASH_B64_LEN: usize = 43;

/// Exact unpadded base64url character length of a 16-byte `door_secret`.
const DOOR_SECRET_B64_LEN: usize = 22;

/// Signature domain for `DoorOpenPayload`.
pub const POBOX_DOOR_OPEN_DOMAIN: &[u8] = b"hogman-pobox-door-open-v1";

/// Signature domain for `KnockPayload`.
pub const POBOX_KNOCK_DOMAIN: &[u8] = b"hogman-pobox-knock-v1";

/// AEAD AAD domain for door drops (`HybridSealedBox`).
pub const POBOX_DOOR_DROP_AAD_DOMAIN: &[u8] = b"hogman-pobox-door-drop-v1";

/// Hash domain for full-transcript 6-digit door verification SAS.
pub const POBOX_DOOR_SAS_DOMAIN: &[u8] = b"hogman-door-sas-v1";

/// Signature domain for `SignedMailPayload`.
pub const POBOX_MAIL_DOMAIN: &[u8] = b"hogman-pobox-mail-v1";

/// AEAD AAD domain for direct device-to-device envelopes.
pub const POBOX_DIRECT_AAD_DOMAIN: &[u8] = b"hogman-pobox-direct-v1";

/// AEAD AAD domain for owner-lane envelopes (`DeviceAddRequest`).
pub const POBOX_OWNER_AAD_DOMAIN: &[u8] = b"hogman-pobox-owner-v1";

/// BLAKE3 `derive_key` context for `O(1)` `GMK`-encrypted `#pen` shouts.
pub const POBOX_SHOUT_KDF_CONTEXT: &str = "hogman-pobox-shout-v1";

/// AEAD AAD domain for `#pen` shout envelopes (including owner-pinned shouts).
pub const POBOX_SHOUT_AAD_DOMAIN: &[u8] = b"hogman-pobox-shout-aad-v1";

pub(super) fn ensure_bounded_cbor(bytes: &[u8], max_bytes: usize, label: &str) -> Result<()> {
    if bytes.len() > max_bytes {
        return Err(DagError::CanonicalCbor(format!(
            "{label} ({} bytes) exceeds maximum {max_bytes}",
            bytes.len()
        )));
    }
    Ok(())
}

/// 16-byte registry-invisible secret bound into door-drop AAD, zeroized automatically on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct DoorSecret([u8; POBOX_ID_LEN]);

impl DoorSecret {
    /// Generates a fresh random 16-byte door secret using the OS CSPRNG.
    pub fn generate() -> Result<Self> {
        Ok(Self(crate::crypto::random_bytes()?))
    }

    /// Wraps a raw 16-byte door secret.
    #[inline]
    pub const fn from_bytes(bytes: [u8; POBOX_ID_LEN]) -> Self {
        Self(bytes)
    }

    /// Returns the raw 16-byte door secret material.
    #[inline]
    pub const fn as_bytes(&self) -> &[u8; POBOX_ID_LEN] {
        &self.0
    }
}

impl ConstantTimeEq for DoorSecret {
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        self.0.ct_eq(&other.0)
    }
}

impl PartialEq for DoorSecret {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for DoorSecret {}

impl std::fmt::Debug for DoorSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DoorSecret").finish_non_exhaustive()
    }
}

pub(crate) fn check_pobox_ciphertext_bucket(ciphertext_len: usize, label: &str) -> Result<()> {
    check_ciphertext_in_buckets(
        ciphertext_len,
        POBOX_PAD_BUCKETS,
        label,
        "POBOX_PAD_BUCKETS",
    )
}

pub(crate) fn check_shout_ciphertext_bucket(ciphertext_len: usize, label: &str) -> Result<()> {
    check_ciphertext_in_buckets(
        ciphertext_len,
        POBOX_SHOUT_PAD_BUCKETS,
        label,
        "POBOX_SHOUT_PAD_BUCKETS",
    )
}

fn check_ciphertext_in_buckets(
    ciphertext_len: usize,
    buckets: &[usize],
    label: &str,
    bucket_name: &str,
) -> Result<()> {
    let pt_len = ciphertext_len.checked_sub(AEAD_TAG_LEN).ok_or_else(|| {
        DagError::Crypto(format!(
            "{label} ciphertext too short ({ciphertext_len} bytes, minimum {AEAD_TAG_LEN})"
        ))
    })?;
    if !buckets.contains(&pt_len) {
        return Err(DagError::Crypto(format!(
            "{label} padded plaintext length {pt_len} is not an exact {bucket_name} member"
        )));
    }
    Ok(())
}

/// Distinguishes owner-opened new-member doors from member-opened own-device doors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DoorKind {
    /// Opened by `pk_owner` to enroll a new member or server.
    JoinPen = 1,
    /// Opened by an active member device to pair another personal device of the same member.
    AddOwnDevice = 2,
}

impl DoorKind {
    pub const fn as_u16(self) -> u16 {
        self as u16
    }

    pub fn from_u16(v: u16) -> Result<Self> {
        match v {
            1 => Ok(Self::JoinPen),
            2 => Ok(Self::AddOwnDevice),
            other => Err(DagError::CanonicalCbor(format!(
                "invalid PO Box DoorKind discriminant {other}"
            ))),
        }
    }
}

/// Signed metadata describing a temporary Public Drop Slot, pinned inside `hgd1.<door_id>.<payload_pin>.<door_secret>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoorOpenPayload {
    pub version: u16,
    pub door_id: [u8; POBOX_ID_LEN],
    pub group_id: GroupId,
    pub genesis_hash: EntryHash,
    pub owner_epoch: u64,
    pub pk_owner: Ed25519PublicKey,
    pub genesis_pk_owner: Option<Ed25519PublicKey>,
    pub owner_ek_hash: Option<[u8; 32]>,
    pub pen_slug: String,
    pub pen_apex: String,
    pub relay_urls: Vec<String>,
    pub door_kind: DoorKind,
    pub opener_pubkey: Ed25519PublicKey,
    pub door_ek: HybridKemPublicKey,
    pub opened_at_unix: i64,
    pub expires_at_unix: i64,
    pub max_drops: u8,
    pub sig: Ed25519Signature,
}

impl DoorOpenPayload {
    fn encode_body_map(&self, include_sig: bool) -> Result<Value> {
        let mut map = CborMapBuilder::new();
        map.insert(1, cbor_u16(self.version))
            .insert(2, cbor_bytes(self.door_id.as_slice()))
            .insert(3, cbor_bytes(self.group_id.as_bytes().as_slice()))
            .insert(4, cbor_bytes(self.genesis_hash.as_bytes().as_slice()))
            .insert(5, cbor_u64(self.owner_epoch))
            .insert(6, cbor_bytes(self.pk_owner.as_bytes().as_slice()))
            .insert_opt(
                7,
                self.genesis_pk_owner
                    .map(|pk| cbor_bytes(pk.as_bytes().as_slice())),
            )
            .insert_opt(8, self.owner_ek_hash.map(|h| cbor_bytes(h.as_slice())))
            .insert(9, cbor_text(self.pen_slug.clone()))
            .insert(10, cbor_text(self.pen_apex.clone()))
            .insert(
                11,
                Value::Array(
                    self.relay_urls
                        .iter()
                        .cloned()
                        .map(cbor_text)
                        .collect::<Vec<_>>(),
                ),
            )
            .insert(12, cbor_u16(self.door_kind.as_u16()))
            .insert(13, cbor_bytes(self.opener_pubkey.as_bytes().as_slice()))
            .insert(14, self.door_ek.to_cbor_value()?)
            .insert(15, cbor_i64(self.opened_at_unix))
            .insert(16, cbor_i64(self.expires_at_unix))
            .insert(17, cbor_u16(u16::from(self.max_drops)));
        if include_sig {
            map.insert(18, cbor_bytes(self.sig.as_bytes().as_slice()));
        }
        Ok(map.build())
    }

    fn signing_bytes(&self) -> Result<Zeroizing<Vec<u8>>> {
        let mut body_map = self.encode_body_map(false)?;
        let body_res = encode_canonical_value_int_keys(&body_map);
        zeroize_cbor_value(&mut body_map);
        let body = Zeroizing::new(body_res?);
        let mut msg = Zeroizing::new(Vec::with_capacity(
            POBOX_DOOR_OPEN_DOMAIN.len() + body.len(),
        ));
        msg.extend_from_slice(POBOX_DOOR_OPEN_DOMAIN);
        msg.extend_from_slice(&body);
        Ok(msg)
    }

    /// Validates all structural, range, URL, timestamp, epoch, and key invariants (without verifying `sig`).
    pub fn validate(&self) -> Result<()> {
        if self.version != POBOX_VERSION {
            return Err(DagError::InvalidInvite(format!(
                "unsupported DoorOpenPayload version {}",
                self.version
            )));
        }
        if self.genesis_hash == EntryHash::ZERO {
            return Err(DagError::InvalidInvite(
                "DoorOpenPayload genesis_hash must not be zero".to_owned(),
            ));
        }
        if self.owner_epoch == 0 {
            return Err(DagError::InvalidInvite(
                "DoorOpenPayload owner_epoch must be >= 1".to_owned(),
            ));
        }
        self.pk_owner.validate()?;
        if let Some(ref gpk) = self.genesis_pk_owner {
            gpk.validate()?;
            if self.owner_epoch == 1 {
                return Err(DagError::InvalidInvite(
                    "DoorOpenPayload genesis_pk_owner must be omitted at owner_epoch 1".to_owned(),
                ));
            }
            if *gpk == self.pk_owner {
                return Err(DagError::InvalidInvite(
                    "DoorOpenPayload genesis_pk_owner must differ from rotated pk_owner".to_owned(),
                ));
            }
        }
        if self.door_kind == DoorKind::AddOwnDevice
            && self.owner_epoch > 1
            && self.genesis_pk_owner.is_none()
        {
            return Err(DagError::InvalidInvite(
                "AddOwnDevice door at owner_epoch > 1 must include genesis_pk_owner".to_owned(),
            ));
        }
        if self.door_kind == DoorKind::JoinPen && self.opener_pubkey != self.pk_owner {
            return Err(DagError::InvalidInvite(
                "JoinPen door opener_pubkey must equal pk_owner".to_owned(),
            ));
        }
        validate_pen_slug(&self.pen_slug)?;
        validate_pen_apex(&self.pen_apex)?;
        if self.relay_urls.len() > POBOX_MAX_RELAY_URLS {
            return Err(DagError::InvalidInvite(format!(
                "DoorOpenPayload relay_urls count {} exceeds maximum {POBOX_MAX_RELAY_URLS}",
                self.relay_urls.len()
            )));
        }
        let mut seen_relays = BTreeSet::new();
        for url in &self.relay_urls {
            validate_relay_url(url)?;
            let norm = url.trim().trim_end_matches('/').to_ascii_lowercase();
            if !seen_relays.insert(norm) {
                return Err(DagError::InvalidInvite(
                    "DoorOpenPayload relay_urls must not contain duplicates".to_owned(),
                ));
            }
        }
        self.opener_pubkey.validate()?;
        if !self.door_ek.wrap_alg.is_implemented_v2_0() {
            return Err(DagError::AlgFloorViolation(format!(
                "unimplemented DoorOpenPayload door_ek wrap_alg {:?}",
                self.door_ek.wrap_alg
            )));
        }
        self.door_ek.validate()?;
        if self.max_drops == 0 || self.max_drops > POBOX_MAX_DROPS_LIMIT {
            return Err(DagError::InvalidInvite(format!(
                "DoorOpenPayload max_drops {} must be in 1..={POBOX_MAX_DROPS_LIMIT}",
                self.max_drops
            )));
        }
        if self.opened_at_unix <= 0 {
            return Err(DagError::InvalidInvite(
                "DoorOpenPayload opened_at_unix must be > 0".to_owned(),
            ));
        }
        if self.expires_at_unix <= self.opened_at_unix {
            return Err(DagError::InvalidInvite(
                "DoorOpenPayload expires_at_unix must be > opened_at_unix".to_owned(),
            ));
        }
        let ttl = self
            .expires_at_unix
            .checked_sub(self.opened_at_unix)
            .ok_or_else(|| DagError::InvalidInvite("DoorOpenPayload TTL overflow".to_owned()))?;
        if ttl > POBOX_TTL_SECS {
            return Err(DagError::InvalidInvite(format!(
                "DoorOpenPayload TTL {ttl}s exceeds maximum {POBOX_TTL_SECS}s"
            )));
        }
        Ok(())
    }

    /// Checks whether `now_unix` falls within `[opened_at_unix - 120s, expires_at_unix + 120s]`.
    pub fn verify_active_at(&self, now_unix: i64) -> Result<()> {
        let min_ts = self.opened_at_unix.saturating_sub(POBOX_CLOCK_SKEW_SECS);
        let max_ts = self.expires_at_unix.saturating_add(POBOX_CLOCK_SKEW_SECS);
        if now_unix < min_ts || now_unix > max_ts {
            return Err(DagError::InvalidInvite(
                "DoorOpenPayload is not active at the provided timestamp".to_owned(),
            ));
        }
        Ok(())
    }

    /// Validates `self` and signs it with `opener_sk` (which must match `opener_pubkey`).
    pub fn sign(&mut self, opener_sk: &Ed25519SecretKey) -> Result<()> {
        if opener_sk.public_key() != self.opener_pubkey {
            return Err(DagError::Unauthorized(
                "opener secret key does not match DoorOpenPayload.opener_pubkey".to_owned(),
            ));
        }
        self.validate()?;
        let msg = self.signing_bytes()?;
        self.sig = opener_sk.sign(&msg);
        Ok(())
    }

    /// Validates all fields and strictly verifies `sig` under `opener_pubkey`.
    pub fn verify(&self) -> Result<()> {
        self.validate()?;
        let msg = self.signing_bytes()?;
        self.opener_pubkey.verify_strict(&msg, &self.sig)
    }

    /// Verifies `self` (rejecting unsigned/invalid doors) and formats
    /// `hgd1.<b64url(door_id)>.<b64url(derive_key(cbor))>.<b64url(door_secret)>`.
    ///
    /// `door_secret` is generated locally by the opener and must NEVER be sent to `hogman-registry`.
    pub fn format_door_key(&self, door_secret: &DoorSecret) -> Result<Zeroizing<String>> {
        self.verify()?;
        let cbor = self.to_canonical_cbor()?;
        let pin = blake3::derive_key(POBOX_DOOR_KEY_HASH_CONTEXT, &cbor);
        let secret_b64 = Zeroizing::new(BASE64URL_NOPAD.encode(door_secret.as_bytes()));
        Ok(Zeroizing::new(format!(
            "{POBOX_DOOR_KEY_PREFIX}{}.{}.{}",
            BASE64URL_NOPAD.encode(&self.door_id),
            BASE64URL_NOPAD.encode(&pin),
            secret_b64.as_str()
        )))
    }
}

impl CanonicalCbor for DoorOpenPayload {
    fn to_cbor_value(&self) -> Result<Value> {
        self.validate()?;
        self.encode_body_map(true)
    }

    fn from_cbor_value(value: &Value) -> Result<Self> {
        let mut r = CborMapReader::new(value)?;
        let version = expect_u16(r.take_required(1)?)?;
        let door_id = expect_fixed_bytes::<POBOX_ID_LEN>(r.take_required(2)?)?;
        let group_id = GroupId(expect_fixed_bytes::<GROUP_ID_LEN>(r.take_required(3)?)?);
        let genesis_hash = EntryHash(expect_fixed_bytes::<32>(r.take_required(4)?)?);
        let owner_epoch = expect_u64(r.take_required(5)?)?;
        let pk_owner = Ed25519PublicKey(expect_fixed_bytes::<ED25519_PK_LEN>(r.take_required(6)?)?);
        let genesis_pk_owner = match r.take_optional(7) {
            Some(v) => Some(Ed25519PublicKey(expect_fixed_bytes::<ED25519_PK_LEN>(v)?)),
            None => None,
        };
        let owner_ek_hash = match r.take_optional(8) {
            Some(v) => Some(expect_fixed_bytes::<32>(v)?),
            None => None,
        };
        let pen_slug = expect_text(r.take_required(9)?)?.to_owned();
        let pen_apex = expect_text(r.take_required(10)?)?.to_owned();
        let relay_items = expect_array(r.take_required(11)?)?;
        if relay_items.len() > POBOX_MAX_RELAY_URLS {
            return Err(DagError::InvalidInvite(format!(
                "DoorOpenPayload relay_urls count {} exceeds maximum {POBOX_MAX_RELAY_URLS}",
                relay_items.len()
            )));
        }
        let mut relay_urls = Vec::with_capacity(relay_items.len());
        for item in relay_items {
            relay_urls.push(expect_text(item)?.to_owned());
        }
        let door_kind = DoorKind::from_u16(expect_u16(r.take_required(12)?)?)?;
        let opener_pubkey =
            Ed25519PublicKey(expect_fixed_bytes::<ED25519_PK_LEN>(r.take_required(13)?)?);
        let door_ek = HybridKemPublicKey::from_cbor_value(r.take_required(14)?)?;
        let opened_at_unix = expect_i64(r.take_required(15)?)?;
        let expires_at_unix = expect_i64(r.take_required(16)?)?;
        let max_drops_u16 = expect_u16(r.take_required(17)?)?;
        let max_drops = u8::try_from(max_drops_u16).map_err(|_| {
            DagError::CanonicalCbor(format!("max_drops {max_drops_u16} out of u8 range"))
        })?;
        let sig = Ed25519Signature(expect_fixed_bytes::<ED25519_SIG_LEN>(r.take_required(18)?)?);
        r.finish()?;

        let payload = Self {
            version,
            door_id,
            group_id,
            genesis_hash,
            owner_epoch,
            pk_owner,
            genesis_pk_owner,
            owner_ek_hash,
            pen_slug,
            pen_apex,
            relay_urls,
            door_kind,
            opener_pubkey,
            door_ek,
            opened_at_unix,
            expires_at_unix,
            max_drops,
            sig,
        };
        payload.validate()?;
        Ok(payload)
    }

    fn to_canonical_cbor(&self) -> Result<Vec<u8>> {
        let value = self.to_cbor_value()?;
        let bytes = encode_canonical_value_int_keys(&value)?;
        ensure_bounded_cbor(&bytes, MAX_DOOR_DROP_BYTES, "DoorOpenPayload")?;
        Ok(bytes)
    }

    fn from_canonical_cbor(bytes: &[u8]) -> Result<Self> {
        ensure_bounded_cbor(bytes, MAX_DOOR_DROP_BYTES, "DoorOpenPayload")?;
        let value = decode_canonical_value_int_keys(bytes)?;
        Self::from_cbor_value(&value)
    }
}

/// Parses a pasteable `hgd1.<door_id>.<payload_pin>.<door_secret>` door key into
/// `(door_id, payload_pin, door_secret)`. Rejects unknown versions, non-canonical base64url,
/// padding, any leading/trailing/internal whitespace (ASCII or Unicode), and legacy door code
/// formats with no fallback.
pub fn parse_door_key(raw: &str) -> Result<([u8; POBOX_ID_LEN], [u8; 32], DoorSecret)> {
    let Some(rest) = raw.strip_prefix(POBOX_DOOR_KEY_PREFIX) else {
        return Err(DagError::InvalidInvite(
            "door key must start with 'hgd1.'".to_owned(),
        ));
    };
    let mut parts = rest.split('.');
    let (Some(id_b64), Some(hash_b64), Some(secret_b64), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(DagError::InvalidInvite(
            "door key must have format hgd1.<door_id>.<payload_pin>.<door_secret>".to_owned(),
        ));
    };
    if id_b64.len() != DOOR_ID_B64_LEN
        || hash_b64.len() != DOOR_HASH_B64_LEN
        || secret_b64.len() != DOOR_SECRET_B64_LEN
    {
        return Err(DagError::InvalidInvite(
            "door key segment length is invalid".to_owned(),
        ));
    }
    let id_vec = BASE64URL_NOPAD
        .decode(id_b64.as_bytes())
        .map_err(|_| DagError::InvalidInvite("invalid base64url door_id".to_owned()))?;
    let hash_vec = BASE64URL_NOPAD
        .decode(hash_b64.as_bytes())
        .map_err(|_| DagError::InvalidInvite("invalid base64url payload pin".to_owned()))?;
    let secret_vec = Zeroizing::new(
        BASE64URL_NOPAD
            .decode(secret_b64.as_bytes())
            .map_err(|_| DagError::InvalidInvite("invalid base64url door_secret".to_owned()))?,
    );
    let door_id: [u8; POBOX_ID_LEN] = id_vec.try_into().map_err(|_| {
        DagError::InvalidInvite(format!("door_id must decode to {POBOX_ID_LEN} bytes"))
    })?;
    let payload_hash: [u8; 32] = hash_vec.try_into().map_err(|_| {
        DagError::InvalidInvite("door payload pin must decode to 32 bytes".to_owned())
    })?;
    if secret_vec.len() != POBOX_ID_LEN {
        return Err(DagError::InvalidInvite(format!(
            "door_secret must decode to {POBOX_ID_LEN} bytes"
        )));
    }
    let mut secret_arr = Zeroizing::new([0u8; POBOX_ID_LEN]);
    secret_arr.copy_from_slice(&secret_vec);
    Ok((door_id, payload_hash, DoorSecret::from_bytes(*secret_arr)))
}

/// Verifies `cbor` against `(expected_door_id, expected_pin)` in constant time using
/// domain-separated `BLAKE3::derive_key("hogman-pobox-door-key-v1", cbor)` BEFORE decoding,
/// then strictly verifies `DoorOpenPayload` invariants and signature.
pub fn verify_door_payload_bytes(
    cbor: &[u8],
    expected_door_id: &[u8; POBOX_ID_LEN],
    expected_hash: &[u8; 32],
) -> Result<DoorOpenPayload> {
    ensure_bounded_cbor(cbor, MAX_DOOR_DROP_BYTES, "DoorOpenPayload")?;
    let actual_hash = blake3::derive_key(POBOX_DOOR_KEY_HASH_CONTEXT, cbor);
    if !bool::from(actual_hash.ct_eq(expected_hash)) {
        return Err(DagError::Crypto(
            "DoorOpenPayload pin mismatch against door key".to_owned(),
        ));
    }
    let payload = DoorOpenPayload::from_canonical_cbor(cbor)?;
    if !bool::from(payload.door_id.ct_eq(expected_door_id)) {
        return Err(DagError::InvalidInvite(
            "DoorOpenPayload door_id mismatch against door key".to_owned(),
        ));
    }
    payload.verify()?;
    Ok(payload)
}

/// Computes the deterministic, domain-separated 32-byte identifier for a raw canonical-CBOR
/// sealed door drop (`BLAKE3::derive_key("hogman-pobox-door-drop-id-v1", sealed_cbor)`),
/// shared between `hogman-registry` and `hogman-cli` for `POST .../doors/{door_id}/drops/ack`.
pub fn compute_door_drop_id(sealed_cbor: &[u8]) -> [u8; 32] {
    blake3::derive_key(POBOX_DOOR_DROP_ID_CONTEXT, sealed_cbor)
}

/// One-shot knock payload sealed to `DoorOpenPayload.door_ek`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnockPayload {
    pub version: u16,
    pub door_id: [u8; POBOX_ID_LEN],
    pub group_id: GroupId,
    pub opener_pubkey: Ed25519PublicKey,
    pub pk_device: Ed25519PublicKey,
    pub device_key_alg: SigAlg,
    pub ek_device: HybridKemPublicKey,
    pub device_pop: DeviceKeyPop,
    pub handle: String,
    pub device_name: String,
    pub wants_host: bool,
    pub sent_at_unix: i64,
    pub sig: Ed25519Signature,
}

impl KnockPayload {
    fn encode_body_map(&self, include_sig: bool) -> Result<Value> {
        let mut map = CborMapBuilder::new();
        map.insert(1, cbor_u16(self.version))
            .insert(2, cbor_bytes(self.door_id.as_slice()))
            .insert(3, cbor_bytes(self.group_id.as_bytes().as_slice()))
            .insert(4, cbor_bytes(self.opener_pubkey.as_bytes().as_slice()))
            .insert(5, cbor_bytes(self.pk_device.as_bytes().as_slice()))
            .insert(6, cbor_u16(self.device_key_alg.as_u16()))
            .insert(7, self.ek_device.to_cbor_value()?)
            .insert(
                8,
                cbor_bytes(self.device_pop.signature.as_bytes().as_slice()),
            )
            .insert(9, cbor_text(self.handle.clone()))
            .insert(10, cbor_text(self.device_name.clone()))
            .insert(11, Value::Bool(self.wants_host))
            .insert(12, cbor_i64(self.sent_at_unix));
        if include_sig {
            map.insert(13, cbor_bytes(self.sig.as_bytes().as_slice()));
        }
        Ok(map.build())
    }

    /// Canonical CBOR bytes of `self` excluding `sig` (used for signing and full-transcript SAS).
    pub fn canonical_cbor_without_sig(&self) -> Result<Vec<u8>> {
        let mut body_map = self.encode_body_map(false)?;
        let res = encode_canonical_value_int_keys(&body_map);
        zeroize_cbor_value(&mut body_map);
        res
    }

    fn signing_bytes(&self) -> Result<Zeroizing<Vec<u8>>> {
        let mut body_map = self.encode_body_map(false)?;
        let body_res = encode_canonical_value_int_keys(&body_map);
        zeroize_cbor_value(&mut body_map);
        let body = Zeroizing::new(body_res?);
        let mut msg = Zeroizing::new(Vec::with_capacity(POBOX_KNOCK_DOMAIN.len() + body.len()));
        msg.extend_from_slice(POBOX_KNOCK_DOMAIN);
        msg.extend_from_slice(&body);
        Ok(msg)
    }

    /// Validates structural, algorithm-tier, key, timestamp, handle, device-name, and `device_pop` invariants.
    pub fn validate(&self) -> Result<()> {
        if self.version != POBOX_VERSION {
            return Err(DagError::InvalidInvite(format!(
                "unsupported KnockPayload version {}",
                self.version
            )));
        }
        if !self.device_key_alg.is_implemented_v2_0() {
            return Err(DagError::AlgFloorViolation(format!(
                "unimplemented KnockPayload device_key_alg {:?}",
                self.device_key_alg
            )));
        }
        if !self.ek_device.wrap_alg.is_implemented_v2_0() {
            return Err(DagError::AlgFloorViolation(format!(
                "unimplemented KnockPayload ek_device wrap_alg {:?}",
                self.ek_device.wrap_alg
            )));
        }
        if self.sent_at_unix <= 0 {
            return Err(DagError::InvalidInvite(
                "KnockPayload sent_at_unix must be > 0".to_owned(),
            ));
        }
        self.opener_pubkey.validate()?;
        self.pk_device.validate()?;
        self.ek_device.validate()?;
        verify_device_pop(
            &self.pk_device,
            &self.group_id,
            &self.ek_device,
            &self.device_pop,
        )?;
        let norm_handle = normalize_member_handle(&self.handle)?;
        if norm_handle != self.handle {
            return Err(DagError::InvalidInvite(
                "KnockPayload handle must be pre-normalized".to_owned(),
            ));
        }
        let norm_name = normalize_and_validate_device_name(&self.device_name)?;
        if norm_name != self.device_name {
            return Err(DagError::InvalidInvite(
                "KnockPayload device_name must be pre-normalized".to_owned(),
            ));
        }
        Ok(())
    }

    /// Validates `self` and signs it with `device_sk` (must match `pk_device`).
    pub fn sign(&mut self, device_sk: &Ed25519SecretKey) -> Result<()> {
        if device_sk.public_key() != self.pk_device {
            return Err(DagError::Unauthorized(
                "device secret key does not match KnockPayload.pk_device".to_owned(),
            ));
        }
        self.validate()?;
        let msg = self.signing_bytes()?;
        self.sig = device_sk.sign(&msg);
        Ok(())
    }

    /// Validates all fields, `device_pop`, and strict Ed25519 `sig` under `pk_device`.
    pub fn verify(&self) -> Result<()> {
        self.validate()?;
        let msg = self.signing_bytes()?;
        self.pk_device.verify_strict(&msg, &self.sig)
    }

    /// Verifies `self` specifically against the opened `door` (binding, `wants_host`, freshness).
    pub fn verify_for_door(&self, door: &DoorOpenPayload) -> Result<()> {
        self.verify()?;
        if !bool::from(self.door_id.ct_eq(&door.door_id)) {
            return Err(DagError::InvalidInvite(
                "KnockPayload door_id does not match door".to_owned(),
            ));
        }
        if self.group_id != door.group_id {
            return Err(DagError::InvalidInvite(
                "KnockPayload group_id does not match door".to_owned(),
            ));
        }
        if self.opener_pubkey != door.opener_pubkey {
            return Err(DagError::InvalidInvite(
                "KnockPayload opener_pubkey does not match door".to_owned(),
            ));
        }
        if door.door_kind == DoorKind::AddOwnDevice && self.wants_host {
            return Err(DagError::Unauthorized(
                "AddOwnDevice knocks cannot request host/server role".to_owned(),
            ));
        }
        let min_ts = door.opened_at_unix.saturating_sub(POBOX_CLOCK_SKEW_SECS);
        let max_ts = door.expires_at_unix.saturating_add(POBOX_CLOCK_SKEW_SECS);
        if self.sent_at_unix < min_ts || self.sent_at_unix > max_ts {
            return Err(DagError::InvalidInvite(
                "KnockPayload sent_at_unix outside door validity window".to_owned(),
            ));
        }
        Ok(())
    }
}

impl CanonicalCbor for KnockPayload {
    fn to_cbor_value(&self) -> Result<Value> {
        self.validate()?;
        self.encode_body_map(true)
    }

    fn from_cbor_value(value: &Value) -> Result<Self> {
        let mut r = CborMapReader::new(value)?;
        let version = expect_u16(r.take_required(1)?)?;
        let door_id = expect_fixed_bytes::<POBOX_ID_LEN>(r.take_required(2)?)?;
        let group_id = GroupId(expect_fixed_bytes::<GROUP_ID_LEN>(r.take_required(3)?)?);
        let opener_pubkey =
            Ed25519PublicKey(expect_fixed_bytes::<ED25519_PK_LEN>(r.take_required(4)?)?);
        let pk_device =
            Ed25519PublicKey(expect_fixed_bytes::<ED25519_PK_LEN>(r.take_required(5)?)?);
        let device_key_alg = SigAlg::from_u16(expect_u16(r.take_required(6)?)?)?;
        let ek_device = HybridKemPublicKey::from_cbor_value(r.take_required(7)?)?;
        let device_pop = DeviceKeyPop {
            signature: Ed25519Signature(expect_fixed_bytes::<ED25519_SIG_LEN>(
                r.take_required(8)?,
            )?),
        };
        let handle = expect_text(r.take_required(9)?)?.to_owned();
        let device_name = expect_text(r.take_required(10)?)?.to_owned();
        let wants_host = expect_bool(r.take_required(11)?)?;
        let sent_at_unix = expect_i64(r.take_required(12)?)?;
        let sig = Ed25519Signature(expect_fixed_bytes::<ED25519_SIG_LEN>(r.take_required(13)?)?);
        r.finish()?;

        let payload = Self {
            version,
            door_id,
            group_id,
            opener_pubkey,
            pk_device,
            device_key_alg,
            ek_device,
            device_pop,
            handle,
            device_name,
            wants_host,
            sent_at_unix,
            sig,
        };
        payload.validate()?;
        Ok(payload)
    }

    fn to_canonical_cbor(&self) -> Result<Vec<u8>> {
        let value = self.to_cbor_value()?;
        let bytes = encode_canonical_value_int_keys(&value)?;
        ensure_bounded_cbor(&bytes, MAX_DOOR_DROP_BYTES, "KnockPayload")?;
        Ok(bytes)
    }

    fn from_canonical_cbor(bytes: &[u8]) -> Result<Self> {
        ensure_bounded_cbor(bytes, MAX_DOOR_DROP_BYTES, "KnockPayload")?;
        let value = decode_canonical_value_int_keys(bytes)?;
        Self::from_cbor_value(&value)
    }
}

/// Computes the un-grindable full-transcript 6-digit door SAS (`"XXX-XXX"`):
/// `BLAKE3("hogman-door-sas-v1" || BLAKE3(door_open_payload_cbor) || BLAKE3(knock_without_sig_cbor))`.
///
/// Enforces consistency between `door`, `door_open_payload_cbor`, and `knock` before hashing.
pub fn compute_door_sas(
    door: &DoorOpenPayload,
    door_open_payload_cbor: &[u8],
    knock: &KnockPayload,
) -> Result<String> {
    if door_open_payload_cbor.is_empty() {
        return Err(DagError::InvalidInvite(
            "door_open_payload_cbor must not be empty for SAS computation".to_owned(),
        ));
    }
    ensure_bounded_cbor(
        door_open_payload_cbor,
        MAX_DOOR_DROP_BYTES,
        "DoorOpenPayload",
    )?;
    door.validate()?;
    knock.validate()?;
    if !bool::from(knock.door_id.ct_eq(&door.door_id)) {
        return Err(DagError::InvalidInvite(
            "KnockPayload door_id does not match DoorOpenPayload".to_owned(),
        ));
    }
    if knock.group_id != door.group_id {
        return Err(DagError::InvalidInvite(
            "KnockPayload group_id does not match DoorOpenPayload".to_owned(),
        ));
    }
    if knock.opener_pubkey != door.opener_pubkey {
        return Err(DagError::InvalidInvite(
            "KnockPayload opener_pubkey does not match DoorOpenPayload".to_owned(),
        ));
    }
    let canonical_door = door.to_canonical_cbor()?;
    if !bool::from(canonical_door.as_slice().ct_eq(door_open_payload_cbor)) {
        return Err(DagError::InvalidInvite(
            "door_open_payload_cbor does not match canonical DoorOpenPayload".to_owned(),
        ));
    }

    let door_hash = blake3::hash(door_open_payload_cbor);
    let knock_unsigned = Zeroizing::new(knock.canonical_cbor_without_sig()?);
    let knock_hash = blake3::hash(&knock_unsigned);

    let mut hasher = blake3::Hasher::new();
    hasher.update(POBOX_DOOR_SAS_DOMAIN);
    hasher.update(door_hash.as_bytes());
    hasher.update(knock_hash.as_bytes());
    let digest = hasher.finalize();
    let num = u64::from_be_bytes([
        digest.as_bytes()[0],
        digest.as_bytes()[1],
        digest.as_bytes()[2],
        digest.as_bytes()[3],
        digest.as_bytes()[4],
        digest.as_bytes()[5],
        digest.as_bytes()[6],
        digest.as_bytes()[7],
    ]) % 1_000_000;
    Ok(format!("{:03}-{:03}", num / 1000, num % 1000))
}

/// Trimmed owner-lane device-add payload carrying only the signed `KnockPayload`.
///
/// The owner resolves the authoritative handle strictly from
/// `DirectorySnapshot.members[outer.sender_device_pubkey]`, and `wants_host` is
/// always rejected (`is_host: false`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceAddBody {
    pub knock_payload: KnockPayload,
}

impl DeviceAddBody {
    /// Validates the embedded knock and enforces `wants_host == false`.
    pub fn validate(&self) -> Result<()> {
        if self.knock_payload.wants_host {
            return Err(DagError::Unauthorized(
                "DeviceAddBody cannot request host/server role".to_owned(),
            ));
        }
        self.knock_payload.verify()
    }
}

impl CanonicalCbor for DeviceAddBody {
    fn to_cbor_value(&self) -> Result<Value> {
        self.validate()?;
        let mut map = CborMapBuilder::new();
        map.insert(1, self.knock_payload.to_cbor_value()?);
        Ok(map.build())
    }

    fn from_cbor_value(value: &Value) -> Result<Self> {
        let mut r = CborMapReader::new(value)?;
        let knock_payload = KnockPayload::from_cbor_value(r.take_required(1)?)?;
        r.finish()?;
        let body = Self { knock_payload };
        body.validate()?;
        Ok(body)
    }
}

/// Addressing scope for an authenticated `SignedMailPayload`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MailScope {
    Direct {
        recipient_device_pubkey: Ed25519PublicKey,
    },
    Owner {
        owner_epoch: u64,
    },
    Shout {
        gmk_epoch: u64,
        pinned: bool,
    },
}

impl CanonicalCbor for MailScope {
    fn to_cbor_value(&self) -> Result<Value> {
        let mut map = CborMapBuilder::new();
        match self {
            Self::Direct {
                recipient_device_pubkey,
            } => {
                map.insert(0, cbor_u16(1))
                    .insert(1, cbor_bytes(recipient_device_pubkey.as_bytes().as_slice()));
            }
            Self::Owner { owner_epoch } => {
                if *owner_epoch == 0 {
                    return Err(DagError::Crypto(
                        "Owner scope owner_epoch must be >= 1".to_owned(),
                    ));
                }
                map.insert(0, cbor_u16(2)).insert(1, cbor_u64(*owner_epoch));
            }
            Self::Shout { gmk_epoch, pinned } => {
                if *gmk_epoch == 0 {
                    return Err(DagError::Crypto(
                        "Shout scope gmk_epoch must be >= 1".to_owned(),
                    ));
                }
                map.insert(0, cbor_u16(3))
                    .insert(1, cbor_u64(*gmk_epoch))
                    .insert(2, Value::Bool(*pinned));
            }
        }
        Ok(map.build())
    }

    fn from_cbor_value(value: &Value) -> Result<Self> {
        let mut r = CborMapReader::new(value)?;
        let tag = expect_u16(r.take_required(0)?)?;
        let scope = match tag {
            1 => {
                let recipient_device_pubkey =
                    Ed25519PublicKey(expect_fixed_bytes::<ED25519_PK_LEN>(r.take_required(1)?)?);
                Self::Direct {
                    recipient_device_pubkey,
                }
            }
            2 => {
                let owner_epoch = expect_u64(r.take_required(1)?)?;
                if owner_epoch == 0 {
                    return Err(DagError::Crypto(
                        "Owner scope owner_epoch must be >= 1".to_owned(),
                    ));
                }
                Self::Owner { owner_epoch }
            }
            3 => {
                let gmk_epoch = expect_u64(r.take_required(1)?)?;
                if gmk_epoch == 0 {
                    return Err(DagError::Crypto(
                        "Shout scope gmk_epoch must be >= 1".to_owned(),
                    ));
                }
                let pinned = expect_bool(r.take_required(2)?)?;
                Self::Shout { gmk_epoch, pinned }
            }
            other => {
                return Err(DagError::CanonicalCbor(format!(
                    "invalid PO Box MailScope tag {other}"
                )));
            }
        };
        r.finish()?;
        Ok(scope)
    }
}

/// Content variant inside `SignedMailPayload`. Zeroizes text, secret, agent, wake, and async
/// send buffers on drop.
///
/// `Debug` is manually redacted to emit only the variant name and byte length (or `pk_device`
/// for `DeviceAddRequest`).
#[derive(Clone, PartialEq, Eq)]
pub enum MailBody {
    TextMessage(String),
    SecretDrop(Vec<u8>),
    AgentResult(Vec<u8>),
    DeviceAddRequest(Box<DeviceAddBody>),
    WakeConfig(Vec<u8>),
    SendOffer(Vec<u8>),
    SendDecision(Vec<u8>),
}

impl std::fmt::Debug for MailBody {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TextMessage(s) => write!(f, "TextMessage(len={})", s.len()),
            Self::SecretDrop(b) => write!(f, "SecretDrop(len={})", b.len()),
            Self::AgentResult(b) => write!(f, "AgentResult(len={})", b.len()),
            Self::DeviceAddRequest(body) => f
                .debug_struct("DeviceAddRequest")
                .field("pk_device", &body.knock_payload.pk_device)
                .finish_non_exhaustive(),
            Self::WakeConfig(b) => write!(f, "WakeConfig(len={})", b.len()),
            Self::SendOffer(b) => write!(f, "SendOffer(len={})", b.len()),
            Self::SendDecision(b) => write!(f, "SendDecision(len={})", b.len()),
        }
    }
}

impl Zeroize for MailBody {
    fn zeroize(&mut self) {
        match self {
            Self::TextMessage(s) => s.zeroize(),
            Self::SecretDrop(b)
            | Self::AgentResult(b)
            | Self::WakeConfig(b)
            | Self::SendOffer(b)
            | Self::SendDecision(b) => b.zeroize(),
            Self::DeviceAddRequest(_) => {}
        }
    }
}

impl Drop for MailBody {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for MailBody {}

impl MailBody {
    pub fn validate(&self) -> Result<()> {
        match self {
            Self::TextMessage(s) => {
                if s.len() > MAX_TEXT_MESSAGE_BYTES {
                    return Err(DagError::Crypto(format!(
                        "TextMessage length {} exceeds maximum {MAX_TEXT_MESSAGE_BYTES}",
                        s.len()
                    )));
                }
                Ok(())
            }
            Self::SecretDrop(b) => {
                if b.len() > MAX_SECRET_DROP_BYTES {
                    return Err(DagError::Crypto(format!(
                        "SecretDrop length {} exceeds maximum {MAX_SECRET_DROP_BYTES}",
                        b.len()
                    )));
                }
                Ok(())
            }
            Self::AgentResult(b) => {
                if b.len() > MAX_AGENT_RESULT_BYTES {
                    return Err(DagError::Crypto(format!(
                        "AgentResult length {} exceeds maximum {MAX_AGENT_RESULT_BYTES}",
                        b.len()
                    )));
                }
                Ok(())
            }
            Self::DeviceAddRequest(body) => body.validate(),
            Self::WakeConfig(b) => {
                if b.is_empty() || b.len() > MAX_WAKE_CONFIG_BYTES {
                    return Err(DagError::Crypto(format!(
                        "WakeConfig length {} must be in 1..={MAX_WAKE_CONFIG_BYTES}",
                        b.len()
                    )));
                }
                Ok(())
            }
            Self::SendOffer(b) => {
                if b.is_empty() || b.len() > MAX_SEND_OFFER_BYTES {
                    return Err(DagError::Crypto(format!(
                        "SendOffer length {} must be in 1..={MAX_SEND_OFFER_BYTES}",
                        b.len()
                    )));
                }
                Ok(())
            }
            Self::SendDecision(b) => {
                if b.is_empty() || b.len() > MAX_SEND_DECISION_BYTES {
                    return Err(DagError::Crypto(format!(
                        "SendDecision length {} must be in 1..={MAX_SEND_DECISION_BYTES}",
                        b.len()
                    )));
                }
                Ok(())
            }
        }
    }
}

impl CanonicalCbor for MailBody {
    fn to_cbor_value(&self) -> Result<Value> {
        self.validate()?;
        let mut map = CborMapBuilder::new();
        match self {
            Self::TextMessage(s) => {
                map.insert(0, cbor_u16(1)).insert(1, cbor_text(s.clone()));
            }
            Self::SecretDrop(b) => {
                map.insert(0, cbor_u16(2))
                    .insert(1, cbor_bytes(b.as_slice()));
            }
            Self::AgentResult(b) => {
                map.insert(0, cbor_u16(3))
                    .insert(1, cbor_bytes(b.as_slice()));
            }
            Self::DeviceAddRequest(body) => {
                map.insert(0, cbor_u16(4)).insert(1, body.to_cbor_value()?);
            }
            Self::WakeConfig(b) => {
                map.insert(0, cbor_u16(5))
                    .insert(1, cbor_bytes(b.as_slice()));
            }
            Self::SendOffer(b) => {
                map.insert(0, cbor_u16(6))
                    .insert(1, cbor_bytes(b.as_slice()));
            }
            Self::SendDecision(b) => {
                map.insert(0, cbor_u16(7))
                    .insert(1, cbor_bytes(b.as_slice()));
            }
        }
        Ok(map.build())
    }

    fn from_cbor_value(value: &Value) -> Result<Self> {
        let mut r = CborMapReader::new(value)?;
        let tag = expect_u16(r.take_required(0)?)?;
        let body = match tag {
            1 => Self::TextMessage(expect_text(r.take_required(1)?)?.to_owned()),
            2 => Self::SecretDrop(expect_bytes(r.take_required(1)?)?.to_vec()),
            3 => Self::AgentResult(expect_bytes(r.take_required(1)?)?.to_vec()),
            4 => Self::DeviceAddRequest(Box::new(DeviceAddBody::from_cbor_value(
                r.take_required(1)?,
            )?)),
            5 => Self::WakeConfig(expect_bytes(r.take_required(1)?)?.to_vec()),
            6 => Self::SendOffer(expect_bytes(r.take_required(1)?)?.to_vec()),
            7 => Self::SendDecision(expect_bytes(r.take_required(1)?)?.to_vec()),
            other => {
                return Err(DagError::CanonicalCbor(format!(
                    "invalid PO Box MailBody tag {other}"
                )));
            }
        };
        r.finish()?;
        body.validate()?;
        Ok(body)
    }
}

/// Signed authenticated payload shared by Direct, Owner, and Shout lanes.
///
/// All owned signing buffers, CBOR `Value` trees, and re-encode buffers are zeroized on drop,
/// and canonical CBOR serialization pre-allocates with `estimate_cbor_size` to avoid buffer
/// reallocations that could leave partial `SecretDrop` fragments on freed heap slabs.
/// Residual: `ciborium`'s internal streaming decoder scratch buffers are outside Rust ownership
/// and cannot be zeroized by `hogman-dag`, and `estimate_cbor_size`'s `_ => 1` fallback for
/// non-exhaustive `ciborium::Value` variants only under-estimates exotic simple values never
/// constructed by `SignedMailPayload`.
///
/// `Debug` is manually redacted so `body` content is never formatted.
#[derive(Clone, PartialEq, Eq)]
pub struct SignedMailPayload {
    pub version: u16,
    pub group_id: GroupId,
    pub msg_id: [u8; POBOX_ID_LEN],
    pub sent_at_unix: i64,
    pub sender_pubkey: Ed25519PublicKey,
    pub scope: MailScope,
    pub body: MailBody,
    pub sig: Ed25519Signature,
}

impl std::fmt::Debug for SignedMailPayload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignedMailPayload")
            .field("version", &self.version)
            .field("group_id", &self.group_id)
            .field("msg_id", &self.msg_id)
            .field("sent_at_unix", &self.sent_at_unix)
            .field("sender_pubkey", &self.sender_pubkey)
            .field("scope", &self.scope)
            .field("body", &self.body)
            .finish_non_exhaustive()
    }
}

impl Drop for SignedMailPayload {
    fn drop(&mut self) {
        self.body.zeroize();
        self.msg_id.zeroize();
        self.sent_at_unix.zeroize();
        self.sig.0.zeroize();
    }
}

impl ZeroizeOnDrop for SignedMailPayload {}

impl SignedMailPayload {
    fn encode_body_map(&self, include_sig: bool) -> Result<Value> {
        let mut map = CborMapBuilder::new();
        map.insert(1, cbor_u16(self.version))
            .insert(2, cbor_bytes(self.group_id.as_bytes().as_slice()))
            .insert(3, cbor_bytes(self.msg_id.as_slice()))
            .insert(4, cbor_i64(self.sent_at_unix))
            .insert(5, cbor_bytes(self.sender_pubkey.as_bytes().as_slice()))
            .insert(6, self.scope.to_cbor_value()?)
            .insert(7, self.body.to_cbor_value()?);
        if include_sig {
            map.insert(8, cbor_bytes(self.sig.as_bytes().as_slice()));
        }
        Ok(map.build())
    }

    fn signing_bytes(&self) -> Result<Zeroizing<Vec<u8>>> {
        let mut body_map = self.encode_body_map(false)?;
        let body_res = encode_canonical_value_int_keys(&body_map);
        zeroize_cbor_value(&mut body_map);
        let body = Zeroizing::new(body_res?);
        let mut msg = Zeroizing::new(Vec::with_capacity(POBOX_MAIL_DOMAIN.len() + body.len()));
        msg.extend_from_slice(POBOX_MAIL_DOMAIN);
        msg.extend_from_slice(&body);
        Ok(msg)
    }

    /// Validates version, timestamp, sender key, epochs, body caps, and strict scope-vs-body policy.
    pub fn validate(&self) -> Result<()> {
        if self.version != POBOX_VERSION {
            return Err(DagError::Crypto(format!(
                "unsupported SignedMailPayload version {}",
                self.version
            )));
        }
        if self.sent_at_unix <= 0 {
            return Err(DagError::Crypto(
                "SignedMailPayload sent_at_unix must be > 0".to_owned(),
            ));
        }
        self.sender_pubkey.validate()?;
        self.body.validate()?;
        match (&self.scope, &self.body) {
            (
                MailScope::Direct {
                    recipient_device_pubkey,
                },
                MailBody::TextMessage(_),
            )
            | (
                MailScope::Direct {
                    recipient_device_pubkey,
                },
                MailBody::SecretDrop(_),
            )
            | (
                MailScope::Direct {
                    recipient_device_pubkey,
                },
                MailBody::AgentResult(_),
            )
            | (
                MailScope::Direct {
                    recipient_device_pubkey,
                },
                MailBody::WakeConfig(_),
            )
            | (
                MailScope::Direct {
                    recipient_device_pubkey,
                },
                MailBody::SendOffer(_),
            )
            | (
                MailScope::Direct {
                    recipient_device_pubkey,
                },
                MailBody::SendDecision(_),
            ) => {
                recipient_device_pubkey.validate()?;
            }
            (MailScope::Owner { owner_epoch }, MailBody::DeviceAddRequest(_)) => {
                if *owner_epoch == 0 {
                    return Err(DagError::Crypto(
                        "Owner scope owner_epoch must be >= 1".to_owned(),
                    ));
                }
            }
            (MailScope::Owner { .. }, MailBody::WakeConfig(_)) => {
                return Err(DagError::Unauthorized(
                    "WakeConfig is forbidden on the owner lane (Direct only)".to_owned(),
                ));
            }
            (MailScope::Owner { .. }, MailBody::SendOffer(_) | MailBody::SendDecision(_)) => {
                return Err(DagError::Unauthorized(
                    "SendOffer/SendDecision is forbidden on the owner lane (Direct only)"
                        .to_owned(),
                ));
            }
            (MailScope::Shout { gmk_epoch, .. }, MailBody::TextMessage(_)) => {
                if *gmk_epoch == 0 {
                    return Err(DagError::Crypto(
                        "Shout scope gmk_epoch must be >= 1".to_owned(),
                    ));
                }
            }
            (MailScope::Shout { .. }, MailBody::SecretDrop(_)) => {
                return Err(DagError::Unauthorized(
                    "SecretDrop is forbidden in #pen shouts (Direct only)".to_owned(),
                ));
            }
            (MailScope::Shout { .. }, MailBody::AgentResult(_)) => {
                return Err(DagError::Unauthorized(
                    "AgentResult is forbidden in #pen shouts (Direct only)".to_owned(),
                ));
            }
            (MailScope::Shout { .. }, MailBody::WakeConfig(_)) => {
                return Err(DagError::Unauthorized(
                    "WakeConfig is forbidden in #pen shouts (Direct only)".to_owned(),
                ));
            }
            (MailScope::Shout { .. }, MailBody::SendOffer(_) | MailBody::SendDecision(_)) => {
                return Err(DagError::Unauthorized(
                    "SendOffer/SendDecision is forbidden in #pen shouts (Direct only)".to_owned(),
                ));
            }
            (scope, body) => {
                return Err(DagError::Unauthorized(format!(
                    "incompatible PO Box MailBody {:?} for scope {:?}",
                    std::mem::discriminant(body),
                    std::mem::discriminant(scope)
                )));
            }
        }
        Ok(())
    }

    /// Validates `self` and signs it with `sender_sk` (which must match `sender_pubkey`).
    pub fn sign(&mut self, sender_sk: &Ed25519SecretKey) -> Result<()> {
        if sender_sk.public_key() != self.sender_pubkey {
            return Err(DagError::Unauthorized(
                "sender secret key does not match SignedMailPayload.sender_pubkey".to_owned(),
            ));
        }
        self.validate()?;
        let msg = self.signing_bytes()?;
        self.sig = sender_sk.sign(&msg);
        Ok(())
    }

    /// Validates all invariants and strictly verifies `sig` under `sender_pubkey`.
    pub fn verify(&self) -> Result<()> {
        self.validate()?;
        let msg = self.signing_bytes()?;
        self.sender_pubkey.verify_strict(&msg, &self.sig)
    }

    /// Enforces freshness window `[now_unix - (7d + 120s), now_unix + 120s]`.
    pub fn verify_freshness(&self, now_unix: i64) -> Result<()> {
        let min_ts = now_unix.saturating_sub(POBOX_TTL_SECS + POBOX_CLOCK_SKEW_SECS);
        let max_ts = now_unix.saturating_add(POBOX_CLOCK_SKEW_SECS);
        if self.sent_at_unix < min_ts || self.sent_at_unix > max_ts {
            return Err(DagError::Freshness(
                "SignedMailPayload sent_at_unix outside allowed freshness window".to_owned(),
            ));
        }
        Ok(())
    }
}

impl CanonicalCbor for SignedMailPayload {
    fn to_cbor_value(&self) -> Result<Value> {
        self.validate()?;
        self.encode_body_map(true)
    }

    fn from_cbor_value(value: &Value) -> Result<Self> {
        let mut r = CborMapReader::new(value)?;
        let version = expect_u16(r.take_required(1)?)?;
        let group_id = GroupId(expect_fixed_bytes::<GROUP_ID_LEN>(r.take_required(2)?)?);
        let msg_id = expect_fixed_bytes::<POBOX_ID_LEN>(r.take_required(3)?)?;
        let sent_at_unix = expect_i64(r.take_required(4)?)?;
        let sender_pubkey =
            Ed25519PublicKey(expect_fixed_bytes::<ED25519_PK_LEN>(r.take_required(5)?)?);
        let scope = MailScope::from_cbor_value(r.take_required(6)?)?;
        let body = MailBody::from_cbor_value(r.take_required(7)?)?;
        let sig = Ed25519Signature(expect_fixed_bytes::<ED25519_SIG_LEN>(r.take_required(8)?)?);
        r.finish()?;

        let payload = Self {
            version,
            group_id,
            msg_id,
            sent_at_unix,
            sender_pubkey,
            scope,
            body,
            sig,
        };
        payload.validate()?;
        Ok(payload)
    }

    fn to_canonical_cbor(&self) -> Result<Vec<u8>> {
        let mut value = self.to_cbor_value()?;
        let bytes_res = encode_canonical_value_int_keys(&value);
        zeroize_cbor_value(&mut value);
        let bytes = bytes_res?;
        ensure_bounded_cbor(&bytes, MAX_POBOX_ENVELOPE_BYTES, "SignedMailPayload")?;
        Ok(bytes)
    }

    fn from_canonical_cbor(bytes: &[u8]) -> Result<Self> {
        ensure_bounded_cbor(bytes, MAX_POBOX_ENVELOPE_BYTES, "SignedMailPayload")?;
        let mut value = decode_canonical_value_int_keys(bytes)?;
        let payload_res = Self::from_cbor_value(&value);
        zeroize_cbor_value(&mut value);
        payload_res
    }
}

/// Outer wire envelope for `POST /v2/pens/{group_id}/pobox/direct`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectEnvelope {
    pub group_id: GroupId,
    pub msg_id: [u8; POBOX_ID_LEN],
    pub sender_device_pubkey: Ed25519PublicKey,
    pub recipient_device_pubkey: Ed25519PublicKey,
    pub sealed: HybridSealedBox,
}

impl DirectEnvelope {
    /// Validates outer keys, `sealed` algorithm/key invariants, and exact `POBOX_PAD_BUCKETS` length.
    pub fn validate(&self) -> Result<()> {
        self.sender_device_pubkey.validate()?;
        self.recipient_device_pubkey.validate()?;
        self.sealed.validate()?;
        check_pobox_ciphertext_bucket(self.sealed.ciphertext.len(), "DirectEnvelope")
    }
}

impl CanonicalCbor for DirectEnvelope {
    fn to_cbor_value(&self) -> Result<Value> {
        self.validate()?;
        let mut map = CborMapBuilder::new();
        map.insert(1, cbor_bytes(self.group_id.as_bytes().as_slice()))
            .insert(2, cbor_bytes(self.msg_id.as_slice()))
            .insert(
                3,
                cbor_bytes(self.sender_device_pubkey.as_bytes().as_slice()),
            )
            .insert(
                4,
                cbor_bytes(self.recipient_device_pubkey.as_bytes().as_slice()),
            )
            .insert(5, self.sealed.to_cbor_value()?);
        Ok(map.build())
    }

    fn from_cbor_value(value: &Value) -> Result<Self> {
        let mut r = CborMapReader::new(value)?;
        let group_id = GroupId(expect_fixed_bytes::<GROUP_ID_LEN>(r.take_required(1)?)?);
        let msg_id = expect_fixed_bytes::<POBOX_ID_LEN>(r.take_required(2)?)?;
        let sender_device_pubkey =
            Ed25519PublicKey(expect_fixed_bytes::<ED25519_PK_LEN>(r.take_required(3)?)?);
        let recipient_device_pubkey =
            Ed25519PublicKey(expect_fixed_bytes::<ED25519_PK_LEN>(r.take_required(4)?)?);
        let sealed = HybridSealedBox::from_cbor_value(r.take_required(5)?)?;
        r.finish()?;
        let env = Self {
            group_id,
            msg_id,
            sender_device_pubkey,
            recipient_device_pubkey,
            sealed,
        };
        env.validate()?;
        Ok(env)
    }

    fn to_canonical_cbor(&self) -> Result<Vec<u8>> {
        let value = self.to_cbor_value()?;
        let bytes = encode_canonical_value_int_keys(&value)?;
        ensure_bounded_cbor(&bytes, MAX_POBOX_ENVELOPE_BYTES, "DirectEnvelope")?;
        Ok(bytes)
    }

    fn from_canonical_cbor(bytes: &[u8]) -> Result<Self> {
        ensure_bounded_cbor(bytes, MAX_POBOX_ENVELOPE_BYTES, "DirectEnvelope")?;
        let value = decode_canonical_value_int_keys(bytes)?;
        Self::from_cbor_value(&value)
    }
}

/// Outer wire envelope for `POST /v2/pens/{group_id}/pobox/owner`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnerEnvelope {
    pub group_id: GroupId,
    pub owner_epoch: u64,
    pub msg_id: [u8; POBOX_ID_LEN],
    pub sender_device_pubkey: Ed25519PublicKey,
    pub sealed: HybridSealedBox,
}

impl OwnerEnvelope {
    /// Validates `owner_epoch >= 1`, outer sender key, `sealed`, and exact `POBOX_PAD_BUCKETS` length.
    pub fn validate(&self) -> Result<()> {
        if self.owner_epoch == 0 {
            return Err(DagError::Crypto(
                "OwnerEnvelope owner_epoch must be >= 1".to_owned(),
            ));
        }
        self.sender_device_pubkey.validate()?;
        self.sealed.validate()?;
        check_pobox_ciphertext_bucket(self.sealed.ciphertext.len(), "OwnerEnvelope")
    }
}

impl CanonicalCbor for OwnerEnvelope {
    fn to_cbor_value(&self) -> Result<Value> {
        self.validate()?;
        let mut map = CborMapBuilder::new();
        map.insert(1, cbor_bytes(self.group_id.as_bytes().as_slice()))
            .insert(2, cbor_u64(self.owner_epoch))
            .insert(3, cbor_bytes(self.msg_id.as_slice()))
            .insert(
                4,
                cbor_bytes(self.sender_device_pubkey.as_bytes().as_slice()),
            )
            .insert(5, self.sealed.to_cbor_value()?);
        Ok(map.build())
    }

    fn from_cbor_value(value: &Value) -> Result<Self> {
        let mut r = CborMapReader::new(value)?;
        let group_id = GroupId(expect_fixed_bytes::<GROUP_ID_LEN>(r.take_required(1)?)?);
        let owner_epoch = expect_u64(r.take_required(2)?)?;
        let msg_id = expect_fixed_bytes::<POBOX_ID_LEN>(r.take_required(3)?)?;
        let sender_device_pubkey =
            Ed25519PublicKey(expect_fixed_bytes::<ED25519_PK_LEN>(r.take_required(4)?)?);
        let sealed = HybridSealedBox::from_cbor_value(r.take_required(5)?)?;
        r.finish()?;
        let env = Self {
            group_id,
            owner_epoch,
            msg_id,
            sender_device_pubkey,
            sealed,
        };
        env.validate()?;
        Ok(env)
    }

    fn to_canonical_cbor(&self) -> Result<Vec<u8>> {
        let value = self.to_cbor_value()?;
        let bytes = encode_canonical_value_int_keys(&value)?;
        ensure_bounded_cbor(&bytes, MAX_POBOX_ENVELOPE_BYTES, "OwnerEnvelope")?;
        Ok(bytes)
    }

    fn from_canonical_cbor(bytes: &[u8]) -> Result<Self> {
        ensure_bounded_cbor(bytes, MAX_POBOX_ENVELOPE_BYTES, "OwnerEnvelope")?;
        let value = decode_canonical_value_int_keys(bytes)?;
        Self::from_cbor_value(&value)
    }
}

/// Outer wire envelope for `POST /v2/pens/{group_id}/pobox/shouts`.
#[derive(Clone, PartialEq, Eq)]
pub struct ShoutEnvelope {
    pub group_id: GroupId,
    pub gmk_epoch: u64,
    pub pinned: bool,
    pub msg_id: [u8; POBOX_ID_LEN],
    pub sender_pubkey: Ed25519PublicKey,
    pub nonce: [u8; XCHACHA20_NONCE_LEN],
    pub ciphertext: Vec<u8>,
}

impl ShoutEnvelope {
    /// Validates `gmk_epoch >= 1`, outer sender key, and exact `POBOX_SHOUT_PAD_BUCKETS` length.
    pub fn validate(&self) -> Result<()> {
        if self.gmk_epoch == 0 {
            return Err(DagError::Crypto(
                "ShoutEnvelope gmk_epoch must be >= 1".to_owned(),
            ));
        }
        self.sender_pubkey.validate()?;
        check_shout_ciphertext_bucket(self.ciphertext.len(), "ShoutEnvelope")
    }
}

impl std::fmt::Debug for ShoutEnvelope {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShoutEnvelope")
            .field("group_id", &self.group_id)
            .field("gmk_epoch", &self.gmk_epoch)
            .field("pinned", &self.pinned)
            .field("sender_pubkey", &self.sender_pubkey)
            .field("ciphertext_len", &self.ciphertext.len())
            .finish_non_exhaustive()
    }
}

impl CanonicalCbor for ShoutEnvelope {
    fn to_cbor_value(&self) -> Result<Value> {
        self.validate()?;
        let mut map = CborMapBuilder::new();
        map.insert(1, cbor_bytes(self.group_id.as_bytes().as_slice()))
            .insert(2, cbor_u64(self.gmk_epoch))
            .insert(3, Value::Bool(self.pinned))
            .insert(4, cbor_bytes(self.msg_id.as_slice()))
            .insert(5, cbor_bytes(self.sender_pubkey.as_bytes().as_slice()))
            .insert(6, cbor_bytes(self.nonce.as_slice()))
            .insert(7, cbor_bytes(self.ciphertext.as_slice()));
        Ok(map.build())
    }

    fn from_cbor_value(value: &Value) -> Result<Self> {
        let mut r = CborMapReader::new(value)?;
        let group_id = GroupId(expect_fixed_bytes::<GROUP_ID_LEN>(r.take_required(1)?)?);
        let gmk_epoch = expect_u64(r.take_required(2)?)?;
        let pinned = expect_bool(r.take_required(3)?)?;
        let msg_id = expect_fixed_bytes::<POBOX_ID_LEN>(r.take_required(4)?)?;
        let sender_pubkey =
            Ed25519PublicKey(expect_fixed_bytes::<ED25519_PK_LEN>(r.take_required(5)?)?);
        let nonce = expect_fixed_bytes::<XCHACHA20_NONCE_LEN>(r.take_required(6)?)?;
        let ciphertext = expect_bytes(r.take_required(7)?)?.to_vec();
        r.finish()?;
        let env = Self {
            group_id,
            gmk_epoch,
            pinned,
            msg_id,
            sender_pubkey,
            nonce,
            ciphertext,
        };
        env.validate()?;
        Ok(env)
    }

    fn to_canonical_cbor(&self) -> Result<Vec<u8>> {
        let value = self.to_cbor_value()?;
        let bytes = encode_canonical_value_int_keys(&value)?;
        ensure_bounded_cbor(&bytes, MAX_POBOX_ENVELOPE_BYTES, "ShoutEnvelope")?;
        Ok(bytes)
    }

    fn from_canonical_cbor(bytes: &[u8]) -> Result<Self> {
        ensure_bounded_cbor(bytes, MAX_POBOX_ENVELOPE_BYTES, "ShoutEnvelope")?;
        let value = decode_canonical_value_int_keys(bytes)?;
        Self::from_cbor_value(&value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_send_sync_clone_zeroize_on_drop<T: Send + Sync + Clone + ZeroizeOnDrop>() {}

    #[test]
    fn cc12_mail_body_and_signed_mail_payload_traits_and_zeroize_on_drop() {
        assert_send_sync_clone_zeroize_on_drop::<MailBody>();
        assert_send_sync_clone_zeroize_on_drop::<SignedMailPayload>();

        let mut body = MailBody::SecretDrop(b"top-secret-plaintext-bytes".to_vec());
        body.zeroize();
        assert!(matches!(&body, MailBody::SecretDrop(b) if b.is_empty()));

        let mut wake_body = MailBody::WakeConfig(b"wake-config-cbor-bytes".to_vec());
        assert_eq!(format!("{wake_body:?}"), "WakeConfig(len=22)");
        wake_body.zeroize();
        assert!(matches!(&wake_body, MailBody::WakeConfig(b) if b.is_empty()));

        let mut offer_body = MailBody::SendOffer(b"send-offer-secret-cbor".to_vec());
        assert_eq!(format!("{offer_body:?}"), "SendOffer(len=22)");
        assert!(!format!("{offer_body:?}").contains("send-offer-secret-cbor"));
        offer_body.zeroize();
        assert!(matches!(&offer_body, MailBody::SendOffer(b) if b.is_empty()));

        let mut decision_body = MailBody::SendDecision(b"send-decision-cbor".to_vec());
        assert_eq!(format!("{decision_body:?}"), "SendDecision(len=18)");
        assert!(!format!("{decision_body:?}").contains("send-decision-cbor"));
        decision_body.zeroize();
        assert!(matches!(&decision_body, MailBody::SendDecision(b) if b.is_empty()));

        let sk = Ed25519SecretKey::generate().unwrap();
        let payload = SignedMailPayload {
            version: POBOX_VERSION,
            group_id: GroupId::generate().unwrap(),
            msg_id: [0x55; POBOX_ID_LEN],
            sent_at_unix: 1_750_000_000,
            sender_pubkey: sk.public_key(),
            scope: MailScope::Direct {
                recipient_device_pubkey: sk.public_key(),
            },
            body: MailBody::SecretDrop(b"drop-zeroize-secret-material".to_vec()),
            sig: Ed25519Signature([0xAA; 64]),
        };
        let cloned = payload.clone();
        assert_eq!(cloned.msg_id, [0x55; POBOX_ID_LEN]);
        drop(payload);
        drop(cloned);

        let wake_payload = SignedMailPayload {
            version: POBOX_VERSION,
            group_id: GroupId::generate().unwrap(),
            msg_id: [0x66; POBOX_ID_LEN],
            sent_at_unix: 1_750_000_000,
            sender_pubkey: sk.public_key(),
            scope: MailScope::Direct {
                recipient_device_pubkey: sk.public_key(),
            },
            body: MailBody::WakeConfig(b"wake-payload-zeroize-canary".to_vec()),
            sig: Ed25519Signature([0xBB; 64]),
        };
        let wake_dbg = format!("{wake_payload:?}");
        assert!(wake_dbg.contains("WakeConfig(len=27)"));
        assert!(!wake_dbg.contains("wake-payload-zeroize-canary"));
        drop(wake_payload);
    }
}
