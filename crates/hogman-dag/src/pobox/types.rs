//! Wire types, canonical CBOR encodings, validation rules, door key formatting,
//! and full-transcript SAS derivation for the Unified PO Box (Draft v5).

use std::collections::BTreeSet;

use ciborium::Value;
use data_encoding::BASE64URL_NOPAD;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::cbor::{
    CanonicalCbor, CborField, CborMapBuilder, CborMapReader, cbor_u16, expect_u16,
};
use crate::crypto::{
    AEAD_TAG_LEN, DeviceKeyPop, Ed25519PublicKey, Ed25519SecretKey, Ed25519Signature, EntryHash,
    GroupId, HybridKemPublicKey, HybridSealedBox, SigAlg, define_secret_bytes,
    normalize_and_validate_device_name, validate_relay_url, verify_device_pop,
};
use crate::names::{normalize_member_handle, validate_pen_apex, validate_pen_slug};
use crate::{DagError, Result, XCHACHA20_NONCE_LEN};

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

fn prefixed_signing_bytes(domain: &[u8], unsigned_cbor: Vec<u8>) -> Zeroizing<Vec<u8>> {
    let body = Zeroizing::new(unsigned_cbor);
    let mut msg = Zeroizing::new(Vec::with_capacity(domain.len() + body.len()));
    msg.extend_from_slice(domain);
    msg.extend_from_slice(&body);
    msg
}

define_secret_bytes!(
    /// 16-byte registry-invisible secret bound into door-drop AAD, zeroized automatically on drop.
    DoorSecret,
    POBOX_ID_LEN
);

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

impl CborField for DoorKind {
    #[inline]
    fn to_cbor_field(&self) -> Result<Value> {
        Ok(cbor_u16(self.as_u16()))
    }

    #[inline]
    fn from_cbor_field(value: &Value) -> Result<Self> {
        Self::from_u16(expect_u16(value)?)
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
    fn signing_bytes(&self) -> Result<Zeroizing<Vec<u8>>> {
        Ok(prefixed_signing_bytes(
            POBOX_DOOR_OPEN_DOMAIN,
            self.encode_unsigned_cbor()?,
        ))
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

crate::cbor_map!(
    DoorOpenPayload,
    validate = Self::validate,
    max_bytes = MAX_DOOR_DROP_BYTES,
    unsigned_sig_key = 18 => sig {
        1 => version,
        2 => door_id,
        3 => group_id,
        4 => genesis_hash,
        5 => owner_epoch,
        6 => pk_owner,
        7 => opt genesis_pk_owner,
        8 => opt owner_ek_hash,
        9 => pen_slug,
        10 => pen_apex,
        11 => vec(max = POBOX_MAX_RELAY_URLS) relay_urls,
        12 => door_kind,
        13 => opener_pubkey,
        14 => door_ek,
        15 => opened_at_unix,
        16 => expires_at_unix,
        17 => max_drops,
    }
);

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
    /// Canonical CBOR bytes of `self` excluding `sig` (used for signing and full-transcript SAS).
    pub fn canonical_cbor_without_sig(&self) -> Result<Vec<u8>> {
        self.encode_unsigned_cbor()
    }

    fn signing_bytes(&self) -> Result<Zeroizing<Vec<u8>>> {
        Ok(prefixed_signing_bytes(
            POBOX_KNOCK_DOMAIN,
            self.encode_unsigned_cbor()?,
        ))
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

crate::cbor_map!(
    KnockPayload,
    validate = Self::validate,
    max_bytes = MAX_DOOR_DROP_BYTES,
    unsigned_sig_key = 13 => sig {
        1 => version,
        2 => door_id,
        3 => group_id,
        4 => opener_pubkey,
        5 => pk_device,
        6 => device_key_alg,
        7 => ek_device,
        8 => device_pop,
        9 => handle,
        10 => device_name,
        11 => wants_host,
        12 => sent_at_unix,
    }
);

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

crate::cbor_map!(DeviceAddBody, validate = Self::validate {
    1 => knock_payload,
});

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
                    .insert_field(1, recipient_device_pubkey)?;
            }
            Self::Owner { owner_epoch } => {
                if *owner_epoch == 0 {
                    return Err(DagError::Crypto(
                        "Owner scope owner_epoch must be >= 1".to_owned(),
                    ));
                }
                map.insert(0, cbor_u16(2)).insert_field(1, owner_epoch)?;
            }
            Self::Shout { gmk_epoch, pinned } => {
                if *gmk_epoch == 0 {
                    return Err(DagError::Crypto(
                        "Shout scope gmk_epoch must be >= 1".to_owned(),
                    ));
                }
                map.insert(0, cbor_u16(3))
                    .insert_field(1, gmk_epoch)?
                    .insert_field(2, pinned)?;
            }
        }
        Ok(map.build())
    }

    fn from_cbor_value(value: &Value) -> Result<Self> {
        let mut r = CborMapReader::new(value)?;
        let scope = match expect_u16(r.take_required(0)?)? {
            1 => Self::Direct {
                recipient_device_pubkey: r.take_field(1)?,
            },
            2 => {
                let owner_epoch: u64 = r.take_field(1)?;
                if owner_epoch == 0 {
                    return Err(DagError::Crypto(
                        "Owner scope owner_epoch must be >= 1".to_owned(),
                    ));
                }
                Self::Owner { owner_epoch }
            }
            3 => {
                let gmk_epoch: u64 = r.take_field(1)?;
                if gmk_epoch == 0 {
                    return Err(DagError::Crypto(
                        "Shout scope gmk_epoch must be >= 1".to_owned(),
                    ));
                }
                Self::Shout {
                    gmk_epoch,
                    pinned: r.take_field(2)?,
                }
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

/// Content variant inside `SignedMailPayload`. Zeroizes text, secret, agent, and async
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
                map.insert(0, cbor_u16(1)).insert_field(1, s)?;
            }
            Self::SecretDrop(b) => {
                map.insert(0, cbor_u16(2)).insert_field(1, b)?;
            }
            Self::AgentResult(b) => {
                map.insert(0, cbor_u16(3)).insert_field(1, b)?;
            }
            Self::DeviceAddRequest(body) => {
                map.insert(0, cbor_u16(4)).insert_field(1, body.as_ref())?;
            }
            // Tag 5 (`MailBody::WakeConfig`) is retired and permanently reserved fail-closed.
            Self::SendOffer(b) => {
                map.insert(0, cbor_u16(6)).insert_field(1, b)?;
            }
            Self::SendDecision(b) => {
                map.insert(0, cbor_u16(7)).insert_field(1, b)?;
            }
        }
        Ok(map.build())
    }

    fn from_cbor_value(value: &Value) -> Result<Self> {
        let mut r = CborMapReader::new(value)?;
        let body = match expect_u16(r.take_required(0)?)? {
            1 => Self::TextMessage(r.take_field(1)?),
            2 => Self::SecretDrop(r.take_field(1)?),
            3 => Self::AgentResult(r.take_field(1)?),
            4 => Self::DeviceAddRequest(Box::new(r.take_field(1)?)),
            // Tag 5 was formerly `MailBody::WakeConfig`; retired and permanently reserved fail-closed.
            6 => Self::SendOffer(r.take_field(1)?),
            7 => Self::SendDecision(r.take_field(1)?),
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
    fn signing_bytes(&self) -> Result<Zeroizing<Vec<u8>>> {
        Ok(prefixed_signing_bytes(
            POBOX_MAIL_DOMAIN,
            self.encode_unsigned_cbor()?,
        ))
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

crate::cbor_map!(
    SignedMailPayload,
    validate = Self::validate,
    max_bytes = MAX_POBOX_ENVELOPE_BYTES,
    unsigned_sig_key = 8 => sig {
        1 => version,
        2 => group_id,
        3 => msg_id,
        4 => sent_at_unix,
        5 => sender_pubkey,
        6 => scope,
        7 => body,
    }
);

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

crate::cbor_map!(
    DirectEnvelope,
    validate = Self::validate,
    max_bytes = MAX_POBOX_ENVELOPE_BYTES {
        1 => group_id,
        2 => msg_id,
        3 => sender_device_pubkey,
        4 => recipient_device_pubkey,
        5 => sealed,
    }
);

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

crate::cbor_map!(
    OwnerEnvelope,
    validate = Self::validate,
    max_bytes = MAX_POBOX_ENVELOPE_BYTES {
        1 => group_id,
        2 => owner_epoch,
        3 => msg_id,
        4 => sender_device_pubkey,
        5 => sealed,
    }
);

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

crate::cbor_map!(
    ShoutEnvelope,
    validate = Self::validate,
    max_bytes = MAX_POBOX_ENVELOPE_BYTES {
        1 => group_id,
        2 => gmk_epoch,
        3 => pinned,
        4 => msg_id,
        5 => sender_pubkey,
        6 => nonce,
        7 => ciphertext,
    }
);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cbor::cbor_bytes;

    fn assert_send_sync_clone_zeroize_on_drop<T: Send + Sync + Clone + ZeroizeOnDrop>() {}

    #[test]
    fn cc12_mail_body_and_signed_mail_payload_traits_and_zeroize_on_drop() {
        assert_send_sync_clone_zeroize_on_drop::<MailBody>();
        assert_send_sync_clone_zeroize_on_drop::<SignedMailPayload>();

        let mut body = MailBody::SecretDrop(b"top-secret-plaintext-bytes".to_vec());
        body.zeroize();
        assert!(matches!(&body, MailBody::SecretDrop(b) if b.is_empty()));

        // Retired wire tag 5 (former WakeConfig) must remain reserved fail-closed.
        let mut retired_tag5 = CborMapBuilder::new();
        retired_tag5
            .insert(0, cbor_u16(5))
            .insert(1, cbor_bytes(b"retired-tag5-payload"));
        let err = MailBody::from_cbor_value(&retired_tag5.build())
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("invalid PO Box MailBody tag 5"),
            "retired tag 5 must fail closed, got: {err}"
        );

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
    }
}
