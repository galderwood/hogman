//! Timed Door (`hogman open` -> `hogman join <code>`) protocol primitives (`D-98`, `#4782`, `#4795`).
//!
//! Covers:
//! - Ephemeral 8-character CSPRNG join codes (routing only — never authentication)
//! - Strict `--for <dur>` parsing (`^[1-9][0-9]*[smhd]$`, max 7 days, never clamps)
//! - Signed foreground lease payloads (`OpenDoorPayload`, `DoorHeartbeatPayload`, `CloseDoorPayload`)
//! - Hybrid `X25519 + ML-KEM-768` + `XChaCha20-Poly1305` sealed joiner metadata (`{handle, device_name}`)
//! - Commit-then-reveal 6-digit SAS derivation binding the full transcript (prevents offline grinding)

use std::fmt;

use aws_lc_rs::agreement::{self, EphemeralPrivateKey, UnparsedPublicKey, X25519};
use aws_lc_rs::kem::{EncapsulationKey, ML_KEM_768};
use aws_lc_rs::rand::SystemRandom;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ciborium::Value;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::cbor::{
    CanonicalCbor, CborMapBuilder, CborMapReader, cbor_bytes, cbor_i64, cbor_text, cbor_u16,
    cbor_u64, expect_bytes, expect_fixed_bytes, expect_i64, expect_text, expect_u16, expect_u64,
};
use crate::crypto::{
    Ed25519PublicKey, Ed25519SecretKey, Ed25519Signature, EntryHash, GroupId, HybridKemKeyPair,
    HybridKemPublicKey, MlKem768EncapsulationKey, WrapAlg, X25519PublicKey,
    normalize_and_validate_device_name, random_bytes,
};
use crate::invite::normalize_member_handle;
use crate::names::{FREE_BASE32_ALPHABET, FREE_RANDOM_PEN_LEN};
use crate::{
    DagError, ED25519_PK_LEN, GROUP_ID_LEN, ML_KEM_768_CT_LEN, Result, X25519_KEY_LEN,
    XCHACHA20_NONCE_LEN,
};

/// Exact length of an ephemeral Timed Door join code (`~40` bits over [`DOOR_CODE_ALPHABET`]).
pub const DOOR_CODE_LEN: usize = FREE_RANDOM_PEN_LEN;

/// Unambiguous lowercase base32 alphabet used for ephemeral Timed Door join codes.
pub const DOOR_CODE_ALPHABET: &[u8] = FREE_BASE32_ALPHABET;

/// Default foreground door duration (`5` minutes).
pub const DOOR_DEFAULT_TTL_SECS: u64 = 5 * 60;

/// Maximum explicit `--for <dur>` duration enforced identically by CLI and registry (`7` days).
pub const DOOR_MAX_TTL_SECS: u64 = 7 * 24 * 3600;

/// Maximum rolling heartbeat lease allowed by the registry (`60` seconds).
pub const DOOR_HEARTBEAT_LEASE_SECS: u64 = 60;

/// Recommended client heartbeat refresh interval (`20` seconds, 3x inside lease).
pub const DOOR_HEARTBEAT_INTERVAL_SECS: u64 = 20;

/// Maximum lifetime total knocks per door (approved, rejected, or expired).
pub const DOOR_MAX_LIFETIME_KNOCKS: u32 = 10;

/// Maximum lifetime of an individual knock pending challenge/reveal/approval (`120` seconds).
pub const DOOR_KNOCK_TTL_SECS: u64 = 120;

/// Maximum sealed knock metadata ciphertext length in bytes (including Poly1305 tag).
pub const MAX_DOOR_META_CT_LEN: usize = 1024;

/// Maximum canonical CBOR size of `DoorKnockMeta` plaintext after padding.
pub const DOOR_META_PAD_LEN: usize = 512;

/// Domain separator for signed `OpenDoorPayload`.
pub const DOOR_OPEN_SIG_DOMAIN: &[u8] = b"hogman-door-open/v1";

/// Domain separator for signed monotonic `DoorHeartbeatPayload`.
pub const DOOR_HEARTBEAT_SIG_DOMAIN: &[u8] = b"hogman-door-hb/v1";

/// Domain separator for signed `CloseDoorPayload`.
pub const DOOR_CLOSE_SIG_DOMAIN: &[u8] = b"hogman-door-close/v1";

/// Domain separator for joiner commit-then-reveal commitment hash.
pub const DOOR_KNOCK_COMMIT_DOMAIN: &[u8] = b"hogman-door-knock-commit/v1";

/// Domain separator for hashing canonical joiner metadata (`DoorKnockMeta`) into the SAS transcript.
pub const DOOR_KNOCK_META_HASH_DOMAIN: &[u8] = b"hogman-door-knock-meta/v1";

/// Domain separator for joiner Proof-of-Possession signature over `(window_id, knock_id, commitment)`.
pub const DOOR_KNOCK_POP_DOMAIN: &[u8] = b"hogman-door-knock-pop/v1";

/// Domain separator for commit-then-reveal 6-digit SAS transcript hash.
pub const DOOR_SAS_DOMAIN: &[u8] = b"hogman-door-sas/v1";

/// Domain separator for sealed knock metadata hybrid KEM combiner.
pub const DOOR_META_KEM_DOMAIN: &[u8] = b"hogman-door-meta-kem/v1";

/// Domain separator for sealed knock metadata AEAD AAD.
pub const DOOR_META_AAD_DOMAIN: &[u8] = b"hogman-door-meta-aad/v1";

/// Returns `true` iff `s` is an exact 8-character lowercase unambiguous base32 door code.
pub fn is_valid_door_code(s: &str) -> bool {
    let bytes = s.as_bytes();
    bytes.len() == DOOR_CODE_LEN && bytes.iter().all(|b| DOOR_CODE_ALPHABET.contains(b))
}

/// Strictly parses a `--for <dur>` duration matching `^[1-9][0-9]*[smhd]$`.
///
/// Rejects malformed inputs (leading zero, whitespace, floats, negative, missing/bad unit)
/// and strictly rejects values exceeding [`DOOR_MAX_TTL_SECS`] (`7d`). Never clamps.
pub fn parse_door_duration(s: &str) -> Result<u64> {
    if s.is_empty() || !s.is_ascii() {
        return Err(DagError::InvalidInvite(format!(
            "invalid duration {s:?}: expected positive integer followed by s, m, h, or d (e.g. 5m, 2h, 1d)"
        )));
    }
    let bytes = s.as_bytes();
    let unit = bytes[bytes.len() - 1];
    let mult: u64 = match unit {
        b's' => 1,
        b'm' => 60,
        b'h' => 3600,
        b'd' => 86_400,
        _ => {
            return Err(DagError::InvalidInvite(format!(
                "invalid duration {s:?}: unit must be s, m, h, or d (e.g. 5m, 2h, 1d)"
            )));
        }
    };
    let digits = &s[..s.len() - 1];
    if digits.is_empty() || digits.starts_with('0') || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(DagError::InvalidInvite(format!(
            "invalid duration {s:?}: expected ^[1-9][0-9]*[smhd]$"
        )));
    }
    let value: u64 = digits.parse().map_err(|_| {
        DagError::InvalidInvite(format!(
            "invalid duration {s:?}: value exceeds maximum {DOOR_MAX_TTL_SECS}s (7d)"
        ))
    })?;
    let secs = value.checked_mul(mult).ok_or_else(|| {
        DagError::InvalidInvite(format!(
            "invalid duration {s:?}: value exceeds maximum {DOOR_MAX_TTL_SECS}s (7d)"
        ))
    })?;
    if secs > DOOR_MAX_TTL_SECS {
        return Err(DagError::InvalidInvite(format!(
            "duration {s:?} ({secs}s) exceeds maximum allowed door duration of 7d ({DOOR_MAX_TTL_SECS}s)"
        )));
    }
    Ok(secs)
}

/// Identifies whether a Timed Door was opened by the Pen Owner or by an active Member device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum DoorOpenerKind {
    Owner = 1,
    Member = 2,
}

impl DoorOpenerKind {
    pub fn as_u8(self) -> u8 {
        self as u8
    }

    pub fn from_u64(v: u64) -> Result<Self> {
        match v {
            1 => Ok(Self::Owner),
            2 => Ok(Self::Member),
            _ => Err(DagError::CanonicalCbor(format!(
                "unknown DoorOpenerKind value {v}"
            ))),
        }
    }
}

/// Signed payload posted to `POST /v2/pens/{group_id}/doors` to open a foreground Timed Door.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenDoorPayload {
    pub group_id: GroupId,
    pub owner_epoch: u64,
    pub window_id: [u8; 16],
    pub opener_kind: DoorOpenerKind,
    /// `pk_owner` when `opener_kind == Owner`, or `opener_device_pubkey` when `opener_kind == Member`.
    pub opener_pubkey: Ed25519PublicKey,
    /// Active Layer-0 device key running `hogman open` (bound into the SAS transcript).
    pub opener_device_pubkey: Ed25519PublicKey,
    /// Ephemeral hybrid KEM public key used to seal joiner metadata (`{handle, device_name}`).
    pub door_kem_pk: HybridKemPublicKey,
    pub opened_at_unix: i64,
    /// `None` means `--no-timeout` (lives until Ctrl-C, lease expiry, revocation, or epoch change).
    pub max_duration_secs: Option<u64>,
    pub nonce: [u8; 16],
    /// Layer-0 Genesis entry hash bound into the joiner's pin and SAS transcript.
    pub genesis_hash: EntryHash,
    /// Active Layer-0 Owner Ed25519 public key bound into the SAS transcript.
    pub pk_owner: Ed25519PublicKey,
    /// Layer-0-committed `owner_ek_hash` (or zero bytes if uncommitted) bound into the SAS transcript.
    pub owner_ek_hash: [u8; 32],
    /// Optional epoch-1 Genesis owner Ed25519 public key (CBOR key `13`).
    ///
    /// MUST be `None` (omitted on the wire) at `owner_epoch == 1` so canonical CBOR encoding is
    /// unique and byte-for-byte identical to v0.2.3. Left `None` for owner-opened doors at
    /// `owner_epoch > 1` as well, and populated as `Some(genesis_pk_owner)` only for
    /// member-opened doors when `owner_epoch > 1` so joiners can pin the immutable epoch-1
    /// `genesis_pk_owner` before owner approval.
    pub genesis_pk_owner: Option<Ed25519PublicKey>,
}

impl OpenDoorPayload {
    /// Returns the effective epoch-1 Genesis owner Ed25519 public key carried by this payload.
    ///
    /// Returns `self.genesis_pk_owner` when explicitly present, or `Some(self.pk_owner)` when
    /// `self.owner_epoch == 1`, or `None` for legacy v0.2.3 payloads with `owner_epoch > 1`.
    pub fn effective_genesis_pk_owner(&self) -> Option<Ed25519PublicKey> {
        self.genesis_pk_owner
            .or_else(|| (self.owner_epoch == 1).then_some(self.pk_owner))
    }

    pub fn validate(&self) -> Result<()> {
        if self.owner_epoch < 1 {
            return Err(DagError::InvalidInvite(
                "OpenDoorPayload owner_epoch must be >= 1".to_owned(),
            ));
        }
        if self.opened_at_unix <= 0 {
            return Err(DagError::InvalidInvite(
                "OpenDoorPayload opened_at_unix must be > 0".to_owned(),
            ));
        }
        self.opener_pubkey.validate()?;
        self.opener_device_pubkey.validate()?;
        self.pk_owner.validate()?;
        if let Some(g) = self.genesis_pk_owner {
            if self.owner_epoch == 1 {
                return Err(DagError::InvalidInvite(
                    "OpenDoorPayload genesis_pk_owner must be omitted (None) at owner_epoch 1"
                        .to_owned(),
                ));
            }
            g.validate()?;
        }
        if self.opener_kind == DoorOpenerKind::Owner && self.opener_pubkey != self.pk_owner {
            return Err(DagError::Unauthorized(
                "owner OpenDoorPayload opener_pubkey must equal pk_owner".to_owned(),
            ));
        }
        if self.opener_kind == DoorOpenerKind::Member
            && self.opener_pubkey != self.opener_device_pubkey
        {
            return Err(DagError::Unauthorized(
                "member OpenDoorPayload opener_pubkey must equal opener_device_pubkey".to_owned(),
            ));
        }
        if let Some(d) = self.max_duration_secs
            && (d == 0 || d > DOOR_MAX_TTL_SECS)
        {
            return Err(DagError::InvalidInvite(format!(
                "OpenDoorPayload max_duration_secs {d} must be in 1..={DOOR_MAX_TTL_SECS}"
            )));
        }
        if !self.door_kem_pk.wrap_alg.is_implemented_v2_0() {
            return Err(DagError::Crypto(format!(
                "unsupported door_kem_pk wrap_alg {:?}",
                self.door_kem_pk.wrap_alg
            )));
        }
        let _ = self.door_kem_pk.to_canonical_cbor()?;
        Ok(())
    }

    pub fn signing_bytes(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let body = self.to_canonical_cbor()?;
        let mut msg = Vec::with_capacity(DOOR_OPEN_SIG_DOMAIN.len() + body.len());
        msg.extend_from_slice(DOOR_OPEN_SIG_DOMAIN);
        msg.extend_from_slice(&body);
        Ok(msg)
    }
}

impl CanonicalCbor for OpenDoorPayload {
    fn to_cbor_value(&self) -> Result<Value> {
        self.validate()?;
        let kem_cbor = self.door_kem_pk.to_canonical_cbor()?;
        let mut map = CborMapBuilder::new();
        map.insert(0, cbor_bytes(self.group_id.as_bytes().as_slice()))
            .insert(1, cbor_u64(self.owner_epoch))
            .insert(2, cbor_bytes(self.window_id.as_slice()))
            .insert(3, cbor_u64(u64::from(self.opener_kind.as_u8())))
            .insert(4, cbor_bytes(self.opener_pubkey.as_bytes().as_slice()))
            .insert(
                5,
                cbor_bytes(self.opener_device_pubkey.as_bytes().as_slice()),
            )
            .insert(6, cbor_bytes(kem_cbor.as_slice()))
            .insert(7, cbor_i64(self.opened_at_unix))
            .insert_opt(8, self.max_duration_secs.map(cbor_u64))
            .insert(9, cbor_bytes(self.nonce.as_slice()))
            .insert(10, cbor_bytes(self.genesis_hash.as_bytes().as_slice()))
            .insert(11, cbor_bytes(self.pk_owner.as_bytes().as_slice()))
            .insert(12, cbor_bytes(self.owner_ek_hash.as_slice()))
            .insert_opt(
                13,
                self.genesis_pk_owner
                    .map(|g| cbor_bytes(g.as_bytes().as_slice())),
            );
        Ok(map.build())
    }

    fn from_cbor_value(value: &Value) -> Result<Self> {
        let mut r = CborMapReader::new(value)?;
        let group_id = GroupId(expect_fixed_bytes::<GROUP_ID_LEN>(r.take_required(0)?)?);
        let owner_epoch = expect_u64(r.take_required(1)?)?;
        let window_id = expect_fixed_bytes::<16>(r.take_required(2)?)?;
        let opener_kind = DoorOpenerKind::from_u64(expect_u64(r.take_required(3)?)?)?;
        let opener_pubkey =
            Ed25519PublicKey(expect_fixed_bytes::<ED25519_PK_LEN>(r.take_required(4)?)?);
        let opener_device_pubkey =
            Ed25519PublicKey(expect_fixed_bytes::<ED25519_PK_LEN>(r.take_required(5)?)?);
        let door_kem_pk =
            HybridKemPublicKey::from_canonical_cbor(expect_bytes(r.take_required(6)?)?)?;
        let opened_at_unix = expect_i64(r.take_required(7)?)?;
        let max_duration_secs = match r.take_optional(8) {
            Some(v) => Some(expect_u64(v)?),
            None => None,
        };
        let nonce = expect_fixed_bytes::<16>(r.take_required(9)?)?;
        let genesis_hash = EntryHash(expect_fixed_bytes::<32>(r.take_required(10)?)?);
        let pk_owner =
            Ed25519PublicKey(expect_fixed_bytes::<ED25519_PK_LEN>(r.take_required(11)?)?);
        let owner_ek_hash = expect_fixed_bytes::<32>(r.take_required(12)?)?;
        let genesis_pk_owner = match r.take_optional(13) {
            Some(v) => Some(Ed25519PublicKey(expect_fixed_bytes::<ED25519_PK_LEN>(v)?)),
            None => None,
        };
        r.finish()?;
        let out = Self {
            group_id,
            owner_epoch,
            window_id,
            opener_kind,
            opener_pubkey,
            opener_device_pubkey,
            door_kem_pk,
            opened_at_unix,
            max_duration_secs,
            nonce,
            genesis_hash,
            pk_owner,
            owner_ek_hash,
            genesis_pk_owner,
        };
        out.validate()?;
        Ok(out)
    }
}

pub fn sign_open_door(
    payload: &OpenDoorPayload,
    sk: &Ed25519SecretKey,
) -> Result<Ed25519Signature> {
    if sk.public_key() != payload.opener_pubkey {
        return Err(DagError::Unauthorized(
            "signing key does not match OpenDoorPayload opener_pubkey".to_owned(),
        ));
    }
    let msg = payload.signing_bytes()?;
    Ok(sk.sign(&msg))
}

pub fn verify_open_door(payload: &OpenDoorPayload, sig: &Ed25519Signature) -> Result<()> {
    let msg = payload.signing_bytes()?;
    payload
        .opener_pubkey
        .verify_strict(&msg, sig)
        .map_err(|_| DagError::Unauthorized("invalid OpenDoorPayload signature".to_owned()))
}

/// Signed monotonic heartbeat payload extending a Timed Door's rolling lease (`<= 60s`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoorHeartbeatPayload {
    pub group_id: GroupId,
    pub window_id: [u8; 16],
    pub seq: u64,
    pub timestamp_unix: i64,
}

impl DoorHeartbeatPayload {
    pub fn validate(&self) -> Result<()> {
        if self.seq < 1 {
            return Err(DagError::InvalidInvite(
                "DoorHeartbeatPayload seq must be >= 1".to_owned(),
            ));
        }
        if self.timestamp_unix <= 0 {
            return Err(DagError::InvalidInvite(
                "DoorHeartbeatPayload timestamp_unix must be > 0".to_owned(),
            ));
        }
        Ok(())
    }

    pub fn signing_bytes(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let body = self.to_canonical_cbor()?;
        let mut msg = Vec::with_capacity(DOOR_HEARTBEAT_SIG_DOMAIN.len() + body.len());
        msg.extend_from_slice(DOOR_HEARTBEAT_SIG_DOMAIN);
        msg.extend_from_slice(&body);
        Ok(msg)
    }
}

impl CanonicalCbor for DoorHeartbeatPayload {
    fn to_cbor_value(&self) -> Result<Value> {
        self.validate()?;
        let mut map = CborMapBuilder::new();
        map.insert(0, cbor_bytes(self.group_id.as_bytes().as_slice()))
            .insert(1, cbor_bytes(self.window_id.as_slice()))
            .insert(2, cbor_u64(self.seq))
            .insert(3, cbor_i64(self.timestamp_unix));
        Ok(map.build())
    }

    fn from_cbor_value(value: &Value) -> Result<Self> {
        let mut r = CborMapReader::new(value)?;
        let group_id = GroupId(expect_fixed_bytes::<GROUP_ID_LEN>(r.take_required(0)?)?);
        let window_id = expect_fixed_bytes::<16>(r.take_required(1)?)?;
        let seq = expect_u64(r.take_required(2)?)?;
        let timestamp_unix = expect_i64(r.take_required(3)?)?;
        r.finish()?;
        let out = Self {
            group_id,
            window_id,
            seq,
            timestamp_unix,
        };
        out.validate()?;
        Ok(out)
    }
}

pub fn sign_door_heartbeat(
    payload: &DoorHeartbeatPayload,
    sk: &Ed25519SecretKey,
) -> Result<Ed25519Signature> {
    let msg = payload.signing_bytes()?;
    Ok(sk.sign(&msg))
}

pub fn verify_door_heartbeat(
    payload: &DoorHeartbeatPayload,
    opener_pubkey: &Ed25519PublicKey,
    sig: &Ed25519Signature,
) -> Result<()> {
    let msg = payload.signing_bytes()?;
    opener_pubkey
        .verify_strict(&msg, sig)
        .map_err(|_| DagError::Unauthorized("invalid DoorHeartbeatPayload signature".to_owned()))
}

/// Signed explicit close payload sent on Ctrl-C, timeout, or terminal exit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CloseDoorPayload {
    pub group_id: GroupId,
    pub window_id: [u8; 16],
    pub timestamp_unix: i64,
}

impl CloseDoorPayload {
    pub fn validate(&self) -> Result<()> {
        if self.timestamp_unix <= 0 {
            return Err(DagError::InvalidInvite(
                "CloseDoorPayload timestamp_unix must be > 0".to_owned(),
            ));
        }
        Ok(())
    }

    pub fn signing_bytes(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let body = self.to_canonical_cbor()?;
        let mut msg = Vec::with_capacity(DOOR_CLOSE_SIG_DOMAIN.len() + body.len());
        msg.extend_from_slice(DOOR_CLOSE_SIG_DOMAIN);
        msg.extend_from_slice(&body);
        Ok(msg)
    }
}

impl CanonicalCbor for CloseDoorPayload {
    fn to_cbor_value(&self) -> Result<Value> {
        self.validate()?;
        let mut map = CborMapBuilder::new();
        map.insert(0, cbor_bytes(self.group_id.as_bytes().as_slice()))
            .insert(1, cbor_bytes(self.window_id.as_slice()))
            .insert(2, cbor_i64(self.timestamp_unix));
        Ok(map.build())
    }

    fn from_cbor_value(value: &Value) -> Result<Self> {
        let mut r = CborMapReader::new(value)?;
        let group_id = GroupId(expect_fixed_bytes::<GROUP_ID_LEN>(r.take_required(0)?)?);
        let window_id = expect_fixed_bytes::<16>(r.take_required(1)?)?;
        let timestamp_unix = expect_i64(r.take_required(2)?)?;
        r.finish()?;
        let out = Self {
            group_id,
            window_id,
            timestamp_unix,
        };
        out.validate()?;
        Ok(out)
    }
}

pub fn sign_close_door(
    payload: &CloseDoorPayload,
    sk: &Ed25519SecretKey,
) -> Result<Ed25519Signature> {
    let msg = payload.signing_bytes()?;
    Ok(sk.sign(&msg))
}

pub fn verify_close_door(
    payload: &CloseDoorPayload,
    opener_pubkey: &Ed25519PublicKey,
    sig: &Ed25519Signature,
) -> Result<()> {
    let msg = payload.signing_bytes()?;
    opener_pubkey
        .verify_strict(&msg, sig)
        .map_err(|_| DagError::Unauthorized("invalid CloseDoorPayload signature".to_owned()))
}

/// Joiner metadata sealed end-to-end to the opener's ephemeral `door_kem_pk` (registry-blind).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoorKnockMeta {
    pub handle: String,
    pub device_name: String,
}

impl DoorKnockMeta {
    pub fn validated(handle: &str, device_name: &str) -> Result<Self> {
        let h = normalize_member_handle(handle)?;
        let d = normalize_and_validate_device_name(device_name)?;
        Ok(Self {
            handle: h,
            device_name: d,
        })
    }
}

impl CanonicalCbor for DoorKnockMeta {
    fn to_cbor_value(&self) -> Result<Value> {
        let mut map = CborMapBuilder::new();
        map.insert(0, cbor_text(self.handle.as_str()))
            .insert(1, cbor_text(self.device_name.as_str()));
        Ok(map.build())
    }

    fn from_cbor_value(value: &Value) -> Result<Self> {
        let mut r = CborMapReader::new(value)?;
        let handle = expect_text(r.take_required(0)?)?;
        let device_name = expect_text(r.take_required(1)?)?;
        r.finish()?;
        Self::validated(handle, device_name)
    }
}

/// Hybrid `X25519 + ML-KEM-768` + `XChaCha20-Poly1305` sealed knock metadata envelope.
#[derive(Clone, PartialEq, Eq)]
pub struct SealedDoorKnockMeta {
    pub wrap_alg: WrapAlg,
    pub ct_mlkem: [u8; ML_KEM_768_CT_LEN],
    pub eph_x25519_pk: X25519PublicKey,
    pub nonce: [u8; XCHACHA20_NONCE_LEN],
    pub ciphertext: Vec<u8>,
}

impl fmt::Debug for SealedDoorKnockMeta {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SealedDoorKnockMeta")
            .field("wrap_alg", &self.wrap_alg)
            .field("ct_len", &self.ciphertext.len())
            .finish_non_exhaustive()
    }
}

impl CanonicalCbor for SealedDoorKnockMeta {
    fn to_cbor_value(&self) -> Result<Value> {
        if self.ciphertext.len() <= 16 || self.ciphertext.len() > MAX_DOOR_META_CT_LEN {
            return Err(DagError::InvalidInvite(
                "SealedDoorKnockMeta ciphertext length out of bounds".to_owned(),
            ));
        }
        let mut map = CborMapBuilder::new();
        map.insert(0, cbor_u16(self.wrap_alg.as_u16()))
            .insert(1, cbor_bytes(self.ct_mlkem.as_slice()))
            .insert(2, cbor_bytes(self.eph_x25519_pk.as_bytes().as_slice()))
            .insert(3, cbor_bytes(self.nonce.as_slice()))
            .insert(4, cbor_bytes(self.ciphertext.as_slice()));
        Ok(map.build())
    }

    fn from_cbor_value(value: &Value) -> Result<Self> {
        let mut r = CborMapReader::new(value)?;
        let wrap_alg = WrapAlg::from_u16(expect_u16(r.take_required(0)?)?)?;
        if !wrap_alg.is_implemented_v2_0() {
            return Err(DagError::Crypto(format!(
                "unsupported SealedDoorKnockMeta wrap_alg {wrap_alg:?}"
            )));
        }
        let ct_mlkem = expect_fixed_bytes::<ML_KEM_768_CT_LEN>(r.take_required(1)?)?;
        let eph_x25519_pk =
            X25519PublicKey(expect_fixed_bytes::<X25519_KEY_LEN>(r.take_required(2)?)?);
        eph_x25519_pk.validate()?;
        let nonce = expect_fixed_bytes::<XCHACHA20_NONCE_LEN>(r.take_required(3)?)?;
        let ciphertext = expect_bytes(r.take_required(4)?)?.to_vec();
        r.finish()?;
        if ciphertext.len() <= 16 || ciphertext.len() > MAX_DOOR_META_CT_LEN {
            return Err(DagError::InvalidInvite(
                "SealedDoorKnockMeta ciphertext length out of bounds".to_owned(),
            ));
        }
        Ok(Self {
            wrap_alg,
            ct_mlkem,
            eph_x25519_pk,
            nonce,
            ciphertext,
        })
    }
}

#[allow(clippy::too_many_arguments)]
fn combine_door_meta_kem(
    ss_mlkem: &[u8; 32],
    ss_x25519: &[u8; 32],
    ct_mlkem: &[u8; ML_KEM_768_CT_LEN],
    ek_mlkem: &MlKem768EncapsulationKey,
    eph_x25519_pk: &X25519PublicKey,
    ek_x25519: &X25519PublicKey,
    group_id: &GroupId,
    window_id: &[u8; 16],
    knock_id: &[u8; 16],
    wrap_alg: WrapAlg,
) -> Zeroizing<[u8; 32]> {
    let mut h = blake3::Hasher::new();
    h.update(DOOR_META_KEM_DOMAIN);
    h.update(ss_mlkem);
    h.update(ss_x25519);
    h.update(ct_mlkem);
    h.update(ek_mlkem.as_bytes());
    h.update(eph_x25519_pk.as_bytes());
    h.update(ek_x25519.as_bytes());
    h.update(group_id.as_bytes());
    h.update(window_id);
    h.update(knock_id);
    h.update(&wrap_alg.as_u16().to_be_bytes());
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(h.finalize().as_bytes());
    out
}

fn door_meta_aad(group_id: &GroupId, window_id: &[u8; 16], knock_id: &[u8; 16]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(DOOR_META_AAD_DOMAIN.len() + GROUP_ID_LEN + 32);
    aad.extend_from_slice(DOOR_META_AAD_DOMAIN);
    aad.extend_from_slice(group_id.as_bytes());
    aad.extend_from_slice(window_id);
    aad.extend_from_slice(knock_id);
    aad
}

/// Seals `{handle, device_name}` (fixed-size padded to [`DOOR_META_PAD_LEN`] bytes) to `door_kem_pk`.
pub fn seal_door_knock_meta(
    meta: &DoorKnockMeta,
    door_kem_pk: &HybridKemPublicKey,
    group_id: &GroupId,
    window_id: &[u8; 16],
    knock_id: &[u8; 16],
) -> Result<SealedDoorKnockMeta> {
    let validated = DoorKnockMeta::validated(&meta.handle, &meta.device_name)?;
    let raw = validated.to_canonical_cbor()?;
    if raw.len() + 2 > DOOR_META_PAD_LEN {
        return Err(DagError::InvalidInvite(
            "DoorKnockMeta exceeds maximum padded size".to_owned(),
        ));
    }
    if !door_kem_pk.wrap_alg.is_implemented_v2_0() {
        return Err(DagError::Crypto(format!(
            "unsupported door_kem_pk wrap_alg {:?}",
            door_kem_pk.wrap_alg
        )));
    }
    let mut padded = Zeroizing::new(vec![0u8; DOOR_META_PAD_LEN]);
    let len_u16 = u16::try_from(raw.len())
        .map_err(|_| DagError::InvalidInvite("DoorKnockMeta too large".to_owned()))?;
    padded[0..2].copy_from_slice(&len_u16.to_be_bytes());
    padded[2..2 + raw.len()].copy_from_slice(&raw);

    let mlkem_ek =
        EncapsulationKey::new(&ML_KEM_768, door_kem_pk.ek_mlkem.as_bytes()).map_err(|_| {
            DagError::InvalidKey("invalid door ML-KEM-768 encapsulation key".to_owned())
        })?;
    let (ct_raw, ss_mlkem_raw) = mlkem_ek
        .encapsulate()
        .map_err(|_| DagError::Crypto("door ML-KEM-768 encapsulation failed".to_owned()))?;
    let ct_mlkem: [u8; ML_KEM_768_CT_LEN] = ct_raw
        .as_ref()
        .try_into()
        .map_err(|_| DagError::Crypto("unexpected ML-KEM-768 ciphertext length".to_owned()))?;
    let mut ss_mlkem = Zeroizing::new([0u8; 32]);
    ss_mlkem.copy_from_slice(ss_mlkem_raw.as_ref());

    let rng = SystemRandom::new();
    let eph_priv = EphemeralPrivateKey::generate(&X25519, &rng)
        .map_err(|_| DagError::Crypto("ephemeral X25519 keygen failed".to_owned()))?;
    let eph_pub_raw = eph_priv
        .compute_public_key()
        .map_err(|_| DagError::Crypto("ephemeral X25519 pubkey failed".to_owned()))?;
    let eph_x25519_pk = X25519PublicKey::from_slice(eph_pub_raw.as_ref())?;
    let ss_x25519: Zeroizing<[u8; 32]> = agreement::agree_ephemeral(
        eph_priv,
        UnparsedPublicKey::new(&X25519, door_kem_pk.ek_x25519.as_bytes()),
        DagError::Crypto("ephemeral X25519 agreement failed".to_owned()),
        |secret| {
            let mut out = Zeroizing::new([0u8; 32]);
            out.copy_from_slice(secret);
            if bool::from(out.ct_eq(&[0u8; 32])) {
                return Err(DagError::InvalidKey(
                    "all-zero X25519 shared secret rejected".to_owned(),
                ));
            }
            Ok(out)
        },
    )?;

    let kek = combine_door_meta_kem(
        &ss_mlkem,
        &ss_x25519,
        &ct_mlkem,
        &door_kem_pk.ek_mlkem,
        &eph_x25519_pk,
        &door_kem_pk.ek_x25519,
        group_id,
        window_id,
        knock_id,
        door_kem_pk.wrap_alg,
    );
    let nonce: [u8; XCHACHA20_NONCE_LEN] = random_bytes()?;
    let aad = door_meta_aad(group_id, window_id, knock_id);
    let cipher = XChaCha20Poly1305::new_from_slice(kek.as_ref())
        .map_err(|_| DagError::Crypto("XChaCha20-Poly1305 key init failed".to_owned()))?;
    let ciphertext = cipher
        .encrypt(
            &XNonce::from(nonce),
            Payload {
                msg: padded.as_slice(),
                aad: &aad,
            },
        )
        .map_err(|_| DagError::Crypto("SealedDoorKnockMeta AEAD encryption failed".to_owned()))?;

    Ok(SealedDoorKnockMeta {
        wrap_alg: door_kem_pk.wrap_alg,
        ct_mlkem,
        eph_x25519_pk,
        nonce,
        ciphertext,
    })
}

/// Decapsulates and decrypts [`SealedDoorKnockMeta`] with the opener's ephemeral `door_kem_kp`.
pub fn open_door_knock_meta(
    sealed: &SealedDoorKnockMeta,
    door_kem_kp: &HybridKemKeyPair,
    group_id: &GroupId,
    window_id: &[u8; 16],
    knock_id: &[u8; 16],
) -> Result<DoorKnockMeta> {
    if sealed.wrap_alg != door_kem_kp.wrap_alg() {
        return Err(DagError::Crypto(
            "SealedDoorKnockMeta wrap_alg mismatch".to_owned(),
        ));
    }
    sealed.eph_x25519_pk.validate()?;
    let door_ek = door_kem_kp.public_key()?;
    let ss_mlkem = door_kem_kp.mlkem().decapsulate(&sealed.ct_mlkem)?;
    let ss_x25519 = door_kem_kp.x25519_secret().agree(&sealed.eph_x25519_pk)?;
    let kek = combine_door_meta_kem(
        &ss_mlkem,
        &ss_x25519,
        &sealed.ct_mlkem,
        &door_ek.ek_mlkem,
        &sealed.eph_x25519_pk,
        &door_ek.ek_x25519,
        group_id,
        window_id,
        knock_id,
        sealed.wrap_alg,
    );
    let aad = door_meta_aad(group_id, window_id, knock_id);
    let cipher = XChaCha20Poly1305::new_from_slice(kek.as_ref())
        .map_err(|_| DagError::Crypto("XChaCha20-Poly1305 key init failed".to_owned()))?;
    let pt = Zeroizing::new(
        cipher
            .decrypt(
                &XNonce::from(sealed.nonce),
                Payload {
                    msg: sealed.ciphertext.as_slice(),
                    aad: &aad,
                },
            )
            .map_err(|_| {
                DagError::Crypto("SealedDoorKnockMeta AEAD decryption failed".to_owned())
            })?,
    );
    if pt.len() != DOOR_META_PAD_LEN {
        return Err(DagError::InvalidInvite(
            "SealedDoorKnockMeta invalid plaintext length".to_owned(),
        ));
    }
    let inner_len = u16::from_be_bytes([pt[0], pt[1]]) as usize;
    if inner_len == 0 || 2 + inner_len > pt.len() {
        return Err(DagError::InvalidInvite(
            "SealedDoorKnockMeta invalid padding prefix".to_owned(),
        ));
    }
    if pt[2 + inner_len..].iter().any(|&b| b != 0) {
        return Err(DagError::InvalidInvite(
            "SealedDoorKnockMeta non-zero padding bytes".to_owned(),
        ));
    }
    DoorKnockMeta::from_canonical_cbor(&pt[2..2 + inner_len])
}

/// Computes the domain-separated BLAKE3 hash of canonicalized [`DoorKnockMeta`] for SAS binding:
/// `meta_hash = BLAKE3("hogman-door-knock-meta/v1" || meta_cbor)`.
pub fn compute_door_knock_meta_hash(meta: &DoorKnockMeta) -> Result<[u8; 32]> {
    let validated = DoorKnockMeta::validated(&meta.handle, &meta.device_name)?;
    let meta_cbor = validated.to_canonical_cbor()?;
    let mut h = blake3::Hasher::new();
    h.update(DOOR_KNOCK_META_HASH_DOMAIN);
    h.update(&meta_cbor);
    Ok(*h.finalize().as_bytes())
}

/// Computes the joiner's commit-then-reveal commitment binding the sealed metadata envelope:
/// `C = BLAKE3("hogman-door-knock-commit/v1" || pk_joiner || len_u32_be(kem_cbor) || kem_cbor || n_j || len_u32_be(sealed_meta_cbor) || sealed_meta_cbor)`.
pub fn compute_door_knock_commitment(
    pk_joiner: &Ed25519PublicKey,
    joiner_kem_pub: &HybridKemPublicKey,
    n_j: &[u8; 32],
    sealed_meta_cbor: &[u8],
) -> Result<[u8; 32]> {
    pk_joiner.validate()?;
    if sealed_meta_cbor.is_empty() {
        return Err(DagError::InvalidInvite(
            "sealed_meta_cbor must not be empty".to_owned(),
        ));
    }
    let kem_cbor = joiner_kem_pub.to_canonical_cbor()?;
    let kem_len = u32::try_from(kem_cbor.len())
        .map_err(|_| DagError::InvalidKey("joiner_kem_pub too large".to_owned()))?;
    let meta_len = u32::try_from(sealed_meta_cbor.len())
        .map_err(|_| DagError::InvalidInvite("sealed_meta_cbor too large".to_owned()))?;
    let mut h = blake3::Hasher::new();
    h.update(DOOR_KNOCK_COMMIT_DOMAIN);
    h.update(pk_joiner.as_bytes());
    h.update(&kem_len.to_be_bytes());
    h.update(&kem_cbor);
    h.update(n_j);
    h.update(&meta_len.to_be_bytes());
    h.update(sealed_meta_cbor);
    Ok(*h.finalize().as_bytes())
}

fn door_knock_pop_input(
    window_id: &[u8; 16],
    knock_id: &[u8; 16],
    commitment: &[u8; 32],
) -> Vec<u8> {
    let mut msg = Vec::with_capacity(DOOR_KNOCK_POP_DOMAIN.len() + 16 + 16 + 32);
    msg.extend_from_slice(DOOR_KNOCK_POP_DOMAIN);
    msg.extend_from_slice(window_id);
    msg.extend_from_slice(knock_id);
    msg.extend_from_slice(commitment);
    msg
}

/// Signs Proof-of-Possession binding `pk_joiner` to `(window_id, knock_id, commitment)`.
pub fn sign_door_knock_pop(
    sk_joiner: &Ed25519SecretKey,
    window_id: &[u8; 16],
    knock_id: &[u8; 16],
    commitment: &[u8; 32],
) -> Ed25519Signature {
    let msg = door_knock_pop_input(window_id, knock_id, commitment);
    sk_joiner.sign(&msg)
}

/// Verifies joiner Proof-of-Possession over `(window_id, knock_id, commitment)`.
pub fn verify_door_knock_pop(
    pk_joiner: &Ed25519PublicKey,
    window_id: &[u8; 16],
    knock_id: &[u8; 16],
    commitment: &[u8; 32],
    sig: &Ed25519Signature,
) -> Result<()> {
    pk_joiner.validate()?;
    let msg = door_knock_pop_input(window_id, knock_id, commitment);
    pk_joiner
        .verify_strict(&msg, sig)
        .map_err(|_| DagError::Unauthorized("invalid door knock PoP signature".to_owned()))
}

/// Full transcript input for the commit-then-reveal 6-digit SAS (`#4782` §2a, `#4795` §3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoorSasInput {
    pub genesis_hash: EntryHash,
    pub pk_owner: Ed25519PublicKey,
    pub owner_epoch: u64,
    pub owner_ek_hash: [u8; 32],
    pub window_id: [u8; 16],
    pub pk_opener_device: Ed25519PublicKey,
    pub pk_joiner: Ed25519PublicKey,
    pub joiner_kem_pub: HybridKemPublicKey,
    pub n_opener: [u8; 32],
    pub n_j: [u8; 32],
    /// Domain-separated hash of canonical [`DoorKnockMeta`] from [`compute_door_knock_meta_hash`].
    pub meta_hash: [u8; 32],
}

/// Computes `(transcript_hash, sas_code_0_to_999999)` from the full commit-then-reveal transcript
/// (including `meta_hash` bound via [`compute_door_knock_meta_hash`]).
pub fn compute_door_sas(input: &DoorSasInput) -> Result<([u8; 32], u32)> {
    input.pk_owner.validate()?;
    input.pk_opener_device.validate()?;
    input.pk_joiner.validate()?;
    let kem_cbor = input.joiner_kem_pub.to_canonical_cbor()?;
    let kem_len = u32::try_from(kem_cbor.len())
        .map_err(|_| DagError::InvalidKey("joiner_kem_pub too large".to_owned()))?;
    let mut h = blake3::Hasher::new();
    h.update(DOOR_SAS_DOMAIN);
    h.update(input.genesis_hash.as_bytes());
    h.update(input.pk_owner.as_bytes());
    h.update(&input.owner_epoch.to_be_bytes());
    h.update(&input.owner_ek_hash);
    h.update(&input.window_id);
    h.update(input.pk_opener_device.as_bytes());
    h.update(input.pk_joiner.as_bytes());
    h.update(&kem_len.to_be_bytes());
    h.update(&kem_cbor);
    h.update(&input.n_opener);
    h.update(&input.n_j);
    h.update(&input.meta_hash);
    let transcript = *h.finalize().as_bytes();
    let raw = u64::from_be_bytes([
        transcript[0],
        transcript[1],
        transcript[2],
        transcript[3],
        transcript[4],
        transcript[5],
        transcript[6],
        transcript[7],
    ]);
    let code = (raw % 1_000_000) as u32;
    Ok((transcript, code))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn door_code_validation() {
        assert!(is_valid_door_code("r8t3v6n2"));
        assert!(is_valid_door_code("abcdefgh"));
        assert!(!is_valid_door_code("r8t3v6n")); // too short
        assert!(!is_valid_door_code("r8t3v6n2a")); // too long
        assert!(!is_valid_door_code("r8t3v6n0")); // ambiguous 0
        assert!(!is_valid_door_code("r8t3v6no")); // ambiguous o
        assert!(!is_valid_door_code("r8t3v6n1")); // ambiguous 1
        assert!(!is_valid_door_code("r8t3v6nl")); // ambiguous l
        assert!(!is_valid_door_code("r8t3v6ni")); // ambiguous i
        assert!(!is_valid_door_code("R8T3V6N2")); // uppercase
        assert!(!is_valid_door_code("r8t3-6n2")); // hyphen
    }

    #[test]
    fn parse_duration_strict_and_never_clamps() {
        assert_eq!(parse_door_duration("30s").unwrap(), 30);
        assert_eq!(parse_door_duration("5m").unwrap(), 300);
        assert_eq!(parse_door_duration("2h").unwrap(), 7200);
        assert_eq!(parse_door_duration("7d").unwrap(), DOOR_MAX_TTL_SECS);
        for bad in [
            "",
            "0m",
            "05m",
            "-5m",
            "5",
            "5M",
            "5ms",
            "5.5m",
            " 5m",
            "5m ",
            "8d",
            "169h",
            "99999999999999999999d",
        ] {
            assert!(
                parse_door_duration(bad).is_err(),
                "expected error for duration {bad:?}"
            );
        }
    }

    #[test]
    fn open_heartbeat_close_roundtrip_and_tamper() {
        let sk_owner = Ed25519SecretKey::generate().unwrap();
        let sk_dev = Ed25519SecretKey::generate().unwrap();
        let door_kp = HybridKemKeyPair::generate().unwrap();
        let payload = OpenDoorPayload {
            group_id: GroupId([0x11; 32]),
            owner_epoch: 1,
            window_id: [0x22; 16],
            opener_kind: DoorOpenerKind::Owner,
            opener_pubkey: sk_owner.public_key(),
            opener_device_pubkey: sk_dev.public_key(),
            door_kem_pk: door_kp.public_key().unwrap(),
            opened_at_unix: 1_700_000_000,
            max_duration_secs: Some(300),
            nonce: [0x33; 16],
            genesis_hash: EntryHash([0x44; 32]),
            pk_owner: sk_owner.public_key(),
            owner_ek_hash: [0x55; 32],
            genesis_pk_owner: None,
        };
        let sig = sign_open_door(&payload, &sk_owner).unwrap();
        let decoded =
            OpenDoorPayload::from_canonical_cbor(&payload.to_canonical_cbor().unwrap()).unwrap();
        assert_eq!(decoded, payload);
        verify_open_door(&decoded, &sig).unwrap();

        let mut bad = payload.clone();
        bad.max_duration_secs = Some(301);
        assert!(verify_open_door(&bad, &sig).is_err());

        // Member must have opener_pubkey == opener_device_pubkey
        let mut bad_member = payload.clone();
        bad_member.opener_kind = DoorOpenerKind::Member;
        assert!(bad_member.validate().is_err());

        let hb = DoorHeartbeatPayload {
            group_id: GroupId([0x11; 32]),
            window_id: [0x22; 16],
            seq: 1,
            timestamp_unix: 1_700_000_020,
        };
        let hb_sig = sign_door_heartbeat(&hb, &sk_owner).unwrap();
        verify_door_heartbeat(&hb, &sk_owner.public_key(), &hb_sig).unwrap();
        assert!(verify_door_heartbeat(&hb, &sk_dev.public_key(), &hb_sig).is_err());

        let close = CloseDoorPayload {
            group_id: GroupId([0x11; 32]),
            window_id: [0x22; 16],
            timestamp_unix: 1_700_000_040,
        };
        let close_sig = sign_close_door(&close, &sk_owner).unwrap();
        verify_close_door(&close, &sk_owner.public_key(), &close_sig).unwrap();
        assert!(verify_close_door(&close, &sk_dev.public_key(), &close_sig).is_err());
    }

    #[test]
    fn sealed_knock_meta_roundtrip_and_aad_binding() {
        let kp = HybridKemKeyPair::generate().unwrap();
        let other = HybridKemKeyPair::generate().unwrap();
        let gid = GroupId([0xAA; 32]);
        let wid = [0xBB; 16];
        let kid = [0xCC; 16];
        let meta = DoorKnockMeta::validated("alice", "Alice-Laptop").unwrap();
        let sealed =
            seal_door_knock_meta(&meta, &kp.public_key().unwrap(), &gid, &wid, &kid).unwrap();
        let cbor = sealed.to_canonical_cbor().unwrap();
        let decoded = SealedDoorKnockMeta::from_canonical_cbor(&cbor).unwrap();
        let opened = open_door_knock_meta(&decoded, &kp, &gid, &wid, &kid).unwrap();
        assert_eq!(opened, meta);
        assert!(open_door_knock_meta(&decoded, &other, &gid, &wid, &kid).is_err());
        assert!(open_door_knock_meta(&decoded, &kp, &gid, &[0xDD; 16], &kid).is_err());
        assert!(open_door_knock_meta(&decoded, &kp, &gid, &wid, &[0xEE; 16]).is_err());
    }

    #[test]
    fn commit_reveal_and_sas_field_sensitivity() {
        let sk_owner = Ed25519SecretKey::generate().unwrap();
        let sk_opener = Ed25519SecretKey::generate().unwrap();
        let sk_joiner = Ed25519SecretKey::generate().unwrap();
        let joiner_kp = HybridKemKeyPair::generate().unwrap();
        let joiner_kem_pub = joiner_kp.public_key().unwrap();
        let n_j = [0x44u8; 32];
        let n_o = [0x55u8; 32];
        let wid = [0x66u8; 16];
        let kid = [0x77u8; 16];

        let door_kp = HybridKemKeyPair::generate().unwrap();
        let meta = DoorKnockMeta::validated("alice", "Alice-Laptop").unwrap();
        let meta_hash = compute_door_knock_meta_hash(&meta).unwrap();
        let sealed_meta_cbor = seal_door_knock_meta(
            &meta,
            &door_kp.public_key().unwrap(),
            &GroupId([0xAA; 32]),
            &wid,
            &kid,
        )
        .unwrap()
        .to_canonical_cbor()
        .unwrap();

        assert!(
            compute_door_knock_commitment(&sk_joiner.public_key(), &joiner_kem_pub, &n_j, &[])
                .is_err()
        );

        let c = compute_door_knock_commitment(
            &sk_joiner.public_key(),
            &joiner_kem_pub,
            &n_j,
            &sealed_meta_cbor,
        )
        .unwrap();
        let pop = sign_door_knock_pop(&sk_joiner, &wid, &kid, &c);
        verify_door_knock_pop(&sk_joiner.public_key(), &wid, &kid, &c, &pop).unwrap();
        assert!(verify_door_knock_pop(&sk_opener.public_key(), &wid, &kid, &c, &pop).is_err());
        let mut bad_nj = n_j;
        bad_nj[0] ^= 1;
        assert_ne!(
            c,
            compute_door_knock_commitment(
                &sk_joiner.public_key(),
                &joiner_kem_pub,
                &bad_nj,
                &sealed_meta_cbor,
            )
            .unwrap()
        );
        let mut bad_meta_cbor = sealed_meta_cbor.clone();
        bad_meta_cbor[0] ^= 1;
        assert_ne!(
            c,
            compute_door_knock_commitment(
                &sk_joiner.public_key(),
                &joiner_kem_pub,
                &n_j,
                &bad_meta_cbor,
            )
            .unwrap()
        );
        let mut bad_meta_tail = sealed_meta_cbor;
        let last = bad_meta_tail.len() - 1;
        bad_meta_tail[last] ^= 1;
        assert_ne!(
            c,
            compute_door_knock_commitment(
                &sk_joiner.public_key(),
                &joiner_kem_pub,
                &n_j,
                &bad_meta_tail,
            )
            .unwrap()
        );

        let base = DoorSasInput {
            genesis_hash: EntryHash([0x01; 32]),
            pk_owner: sk_owner.public_key(),
            owner_epoch: 1,
            owner_ek_hash: [0x02; 32],
            window_id: wid,
            pk_opener_device: sk_opener.public_key(),
            pk_joiner: sk_joiner.public_key(),
            joiner_kem_pub,
            n_opener: n_o,
            n_j,
            meta_hash,
        };
        let (h0, code0) = compute_door_sas(&base).unwrap();
        assert!(code0 < 1_000_000);

        let mut x = base.clone();
        x.genesis_hash = EntryHash([0x99; 32]);
        assert_ne!(compute_door_sas(&x).unwrap().0, h0);

        let mut x = base.clone();
        x.pk_owner = Ed25519SecretKey::generate().unwrap().public_key();
        assert_ne!(compute_door_sas(&x).unwrap().0, h0);

        let mut x = base.clone();
        x.owner_epoch = 2;
        assert_ne!(compute_door_sas(&x).unwrap().0, h0);

        let mut x = base.clone();
        x.owner_ek_hash[0] ^= 1;
        assert_ne!(compute_door_sas(&x).unwrap().0, h0);

        let mut x = base.clone();
        x.window_id[0] ^= 1;
        assert_ne!(compute_door_sas(&x).unwrap().0, h0);

        let mut x = base.clone();
        x.pk_opener_device = Ed25519SecretKey::generate().unwrap().public_key();
        assert_ne!(compute_door_sas(&x).unwrap().0, h0);

        let mut x = base.clone();
        x.pk_joiner = Ed25519SecretKey::generate().unwrap().public_key();
        assert_ne!(compute_door_sas(&x).unwrap().0, h0);

        let mut x = base.clone();
        x.joiner_kem_pub = HybridKemKeyPair::generate().unwrap().public_key().unwrap();
        assert_ne!(compute_door_sas(&x).unwrap().0, h0);

        let mut x = base.clone();
        x.n_opener[0] ^= 1;
        assert_ne!(compute_door_sas(&x).unwrap().0, h0);

        let mut x = base.clone();
        x.n_j[0] ^= 1;
        assert_ne!(compute_door_sas(&x).unwrap().0, h0);

        let mut x = base.clone();
        x.meta_hash =
            compute_door_knock_meta_hash(&DoorKnockMeta::validated("bob", "Alice-Laptop").unwrap())
                .unwrap();
        assert_ne!(x.meta_hash, meta_hash);
        assert_ne!(compute_door_sas(&x).unwrap().0, h0);

        let mut x = base;
        x.meta_hash =
            compute_door_knock_meta_hash(&DoorKnockMeta::validated("alice", "Other-Box").unwrap())
                .unwrap();
        assert_ne!(x.meta_hash, meta_hash);
        assert_ne!(compute_door_sas(&x).unwrap().0, h0);
    }

    #[test]
    fn open_door_payload_genesis_pk_owner_key_13() {
        let genesis_owner = Ed25519SecretKey::generate().unwrap();
        let rotated_owner = Ed25519SecretKey::generate().unwrap();
        let door_kp = HybridKemKeyPair::generate().unwrap();
        let base_ep1 = OpenDoorPayload {
            group_id: GroupId([0x11; 32]),
            owner_epoch: 1,
            window_id: [0x22; 16],
            opener_kind: DoorOpenerKind::Owner,
            opener_pubkey: genesis_owner.public_key(),
            opener_device_pubkey: genesis_owner.public_key(),
            door_kem_pk: door_kp.public_key().unwrap(),
            opened_at_unix: 1_700_000_000,
            max_duration_secs: Some(300),
            nonce: [0x33; 16],
            genesis_hash: EntryHash([0x44; 32]),
            pk_owner: genesis_owner.public_key(),
            owner_ek_hash: [0x55; 32],
            genesis_pk_owner: None,
        };

        // Epoch 1 with genesis_pk_owner: None omits CBOR key 13 completely.
        let cbor_ep1 = base_ep1.to_canonical_cbor().unwrap();
        let val_ep1: Value = ciborium::de::from_reader(cbor_ep1.as_slice()).unwrap();
        let map_ep1 = val_ep1.as_map().expect("OpenDoorPayload encodes as map");
        assert!(
            !map_ep1.iter().any(|(k, _)| k
                .as_integer()
                .and_then(|i| i128::from(i).try_into().ok())
                == Some(13u64)),
            "epoch-1 OpenDoorPayload with None must omit CBOR key 13"
        );
        assert_eq!(
            base_ep1.effective_genesis_pk_owner(),
            Some(genesis_owner.public_key())
        );

        // Epoch 1 with Some(pk_owner) is rejected on validate and decode (single canonical encoding).
        let mut ep1_with_key13 = base_ep1.clone();
        ep1_with_key13.genesis_pk_owner = Some(genesis_owner.public_key());
        assert!(ep1_with_key13.validate().is_err());

        // Raw CBOR map carrying key 13 at owner_epoch 1 must also be rejected on decode.
        let mut raw_map = map_ep1.clone();
        raw_map.push((
            Value::Integer(13.into()),
            Value::Bytes(genesis_owner.public_key().as_bytes().to_vec()),
        ));
        let mut raw_cbor = Vec::new();
        ciborium::ser::into_writer(&Value::Map(raw_map), &mut raw_cbor).unwrap();
        assert!(OpenDoorPayload::from_canonical_cbor(&raw_cbor).is_err());

        // Epoch 1 with mismatched Some(other_pk) is rejected on validate and decode.
        let mut ep1_mismatch = base_ep1.clone();
        ep1_mismatch.genesis_pk_owner = Some(rotated_owner.public_key());
        assert!(ep1_mismatch.validate().is_err());

        // Epoch 2 with Some(genesis_pk_owner) round-trips cleanly.
        let ep2_with_genesis = OpenDoorPayload {
            owner_epoch: 2,
            opener_pubkey: rotated_owner.public_key(),
            opener_device_pubkey: rotated_owner.public_key(),
            pk_owner: rotated_owner.public_key(),
            genesis_pk_owner: Some(genesis_owner.public_key()),
            ..base_ep1.clone()
        };
        let sig_ep2 = sign_open_door(&ep2_with_genesis, &rotated_owner).unwrap();
        let cbor_ep2 = ep2_with_genesis.to_canonical_cbor().unwrap();
        let val_ep2: Value = ciborium::de::from_reader(cbor_ep2.as_slice()).unwrap();
        let map_ep2 = val_ep2.as_map().unwrap();
        assert!(
            map_ep2.iter().any(
                |(k, _)| k.as_integer().and_then(|i| i128::from(i).try_into().ok()) == Some(13u64)
            ),
            "epoch-2 OpenDoorPayload with Some(genesis_pk_owner) must include CBOR key 13"
        );
        let decoded_ep2 = OpenDoorPayload::from_canonical_cbor(&cbor_ep2).unwrap();
        assert_eq!(decoded_ep2, ep2_with_genesis);
        assert_eq!(
            decoded_ep2.effective_genesis_pk_owner(),
            Some(genesis_owner.public_key())
        );
        verify_open_door(&decoded_ep2, &sig_ep2).unwrap();

        // Tampering with genesis_pk_owner invalidates signature.
        let mut tampered = decoded_ep2.clone();
        tampered.genesis_pk_owner = Some(rotated_owner.public_key());
        assert!(verify_open_door(&tampered, &sig_ep2).is_err());

        // Epoch 2 with None decodes cleanly (backward compat with v0.2.3) and returns None.
        let ep2_legacy = OpenDoorPayload {
            owner_epoch: 2,
            opener_pubkey: rotated_owner.public_key(),
            opener_device_pubkey: rotated_owner.public_key(),
            pk_owner: rotated_owner.public_key(),
            genesis_pk_owner: None,
            ..base_ep1
        };
        let decoded_legacy =
            OpenDoorPayload::from_canonical_cbor(&ep2_legacy.to_canonical_cbor().unwrap()).unwrap();
        assert_eq!(decoded_legacy.genesis_pk_owner, None);
        assert_eq!(decoded_legacy.effective_genesis_pk_owner(), None);
    }

    #[test]
    fn open_door_knock_meta_rejects_zero_width_device_name_at_reveal() {
        let kp = HybridKemKeyPair::generate().unwrap();
        let gid = GroupId([0xAA; 32]);
        let wid = [0xBB; 16];
        let kid = [0xCC; 16];

        // Construct raw DoorKnockMeta CBOR with zero-width U+200B bypassing DoorKnockMeta::validated.
        let mut m = CborMapBuilder::new();
        m.insert(0, cbor_text("alice"))
            .insert(1, cbor_text("laptop\u{200b}"));
        let mut raw = Vec::new();
        ciborium::ser::into_writer(&m.build(), &mut raw).unwrap();
        let mut padded = vec![0u8; DOOR_META_PAD_LEN];
        let len_u16 = u16::try_from(raw.len()).unwrap();
        padded[0..2].copy_from_slice(&len_u16.to_be_bytes());
        padded[2..2 + raw.len()].copy_from_slice(&raw);

        let door_ek = kp.public_key().unwrap();
        let mlkem_ek = EncapsulationKey::new(&ML_KEM_768, door_ek.ek_mlkem.as_bytes()).unwrap();
        let (ct_raw, ss_mlkem_raw) = mlkem_ek.encapsulate().unwrap();
        let ct_mlkem: [u8; ML_KEM_768_CT_LEN] = ct_raw.as_ref().try_into().unwrap();
        let mut ss_mlkem = Zeroizing::new([0u8; 32]);
        ss_mlkem.copy_from_slice(ss_mlkem_raw.as_ref());

        let rng = SystemRandom::new();
        let eph_priv = EphemeralPrivateKey::generate(&X25519, &rng).unwrap();
        let eph_x25519_pk =
            X25519PublicKey::from_slice(eph_priv.compute_public_key().unwrap().as_ref()).unwrap();
        let ss_x25519: Zeroizing<[u8; 32]> = agreement::agree_ephemeral(
            eph_priv,
            UnparsedPublicKey::new(&X25519, door_ek.ek_x25519.as_bytes()),
            DagError::Crypto("x25519 failed".to_owned()),
            |secret| {
                let mut out = Zeroizing::new([0u8; 32]);
                out.copy_from_slice(secret);
                Ok(out)
            },
        )
        .unwrap();
        let kek = combine_door_meta_kem(
            &ss_mlkem,
            &ss_x25519,
            &ct_mlkem,
            &door_ek.ek_mlkem,
            &eph_x25519_pk,
            &door_ek.ek_x25519,
            &gid,
            &wid,
            &kid,
            door_ek.wrap_alg,
        );
        let nonce: [u8; XCHACHA20_NONCE_LEN] = random_bytes().unwrap();
        let aad = door_meta_aad(&gid, &wid, &kid);
        let ciphertext = XChaCha20Poly1305::new_from_slice(kek.as_ref())
            .unwrap()
            .encrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: padded.as_slice(),
                    aad: &aad,
                },
            )
            .unwrap();
        let sealed = SealedDoorKnockMeta {
            wrap_alg: door_ek.wrap_alg,
            ct_mlkem,
            eph_x25519_pk,
            nonce,
            ciphertext,
        };
        let err = open_door_knock_meta(&sealed, &kp, &gid, &wid, &kid).unwrap_err();
        assert!(
            err.to_string().contains("U+200B") || err.to_string().contains("zero-width"),
            "unexpected error: {err}"
        );
    }
}
