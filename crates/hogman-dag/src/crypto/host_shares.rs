//! GMK-encrypted, host-signed per-host share catalog (`SignedHostShares`, `#4393`, `#4395`,
//! `#4417`, `#4420`).
//!
//! Keeps `hogman-hostd` 100% GMK-free: the short-lived `hogman share` CLI encrypts and signs
//! a host's published share catalog under a domain-separated key derived from the pen's `GMK`
//! and the host's Ed25519 key, uploads the opaque `<= 32 KiB` blob to `hogman-registry`, and
//! `hogman-registry` verifies only the Ed25519 envelope signature while remaining completely
//! GMK-blind.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ciborium::Value;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::directory::validate_directory_display_str;
use super::keys::Ed25519SecretKey;
use super::padding::{pad_to_buckets, unpad_from_buckets};
use super::types::{Ed25519PublicKey, Ed25519Signature, GroupId};
use super::wrap::Gmk;
use super::{deserialize_fixed_bytes, random_bytes, serialize_fixed_bytes};
use crate::cbor::{
    CanonicalCbor, CborMapBuilder, CborMapReader, cbor_bytes, cbor_text, cbor_u16, cbor_u64,
    decode_canonical_value_int_keys, encode_canonical_value_int_keys, expect_array, expect_bool,
    expect_bytes, expect_fixed_bytes, expect_text, expect_u16, expect_u64,
};
use crate::names::validate_share_slug;
use crate::{DagError, ED25519_PK_LEN, ED25519_SIG_LEN, GROUP_ID_LEN, Result, XCHACHA20_NONCE_LEN};

/// Wire format version byte for [`SignedHostShares`].
pub const HOST_SHARES_VERSION_V1: u8 = 0x01;

/// Maximum canonical CBOR byte size of a [`SignedHostShares`] envelope (`32 KiB`).
pub const HOST_SHARES_MAX_BYTES: usize = 32 * 1024;

/// Maximum number of [`HostShareEntry`] items permitted inside a single [`HostSharesPayload`].
pub const HOST_SHARES_MAX_ENTRIES: usize = 256;

/// Minimum allowed `default_port` for `HostShareKind::Game` and `HostShareKind::Stream` entries
/// (`#4420`: unprivileged ports only).
pub const HOST_SHARES_MIN_GAME_PORT: u16 = 1024;

/// Domain-separated signing context prefixed to [`SignedHostShares`] Ed25519 signatures.
pub const HOST_SHARES_SIGNING_CONTEXT: &[u8] = b"hogman v2 2026 host shares";

/// Domain separator prefixed to [`SignedHostShares`] AEAD Associated Data (AAD).
pub const HOST_SHARES_AAD_DOMAIN: &[u8] = b"hogman-v2-host-shares";

/// `blake3::derive_key` context deriving the per-pen `SignedHostShares` AEAD key from `GMK`.
pub const HOST_SHARES_AEAD_KEY_CONTEXT: &str = "hogman v2 2026 host shares aead";

/// Fixed plaintext padding buckets (bytes) applied to [`HostSharesPayload`] before AEAD sealing.
/// Even the largest bucket (`31744` B + 16 B tag + canonical CBOR envelope) stays strictly
/// within [`HOST_SHARES_MAX_BYTES`] (`32 KiB`).
pub const HOST_SHARES_PAD_BUCKETS: &[usize] = &[512, 1024, 2048, 4096, 8192, 16384, 31744];

/// Share kind published in a host's encrypted [`HostSharesPayload`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum HostShareKind {
    Web = 1,
    Folder = 2,
    Game = 3,
    Stream = 4,
}

impl HostShareKind {
    /// Canonical numeric CBOR tag (`1` = Web, `2` = Folder, `3` = Game, `4` = Stream).
    #[inline]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Parses from canonical numeric tag, failing closed on unknown values.
    pub fn from_u8(v: u8) -> Result<Self> {
        match v {
            1 => Ok(Self::Web),
            2 => Ok(Self::Folder),
            3 => Ok(Self::Game),
            4 => Ok(Self::Stream),
            other => Err(DagError::CanonicalCbor(format!(
                "unknown HostShareKind tag {other}"
            ))),
        }
    }

    /// Canonical lowercase string representation.
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Web => "web",
            Self::Folder => "folder",
            Self::Game => "game",
            Self::Stream => "stream",
        }
    }

    /// Strictly parses lowercase share kind (`"web"`, `"folder"`, `"game"`, or `"stream"`).
    pub fn parse_strict(raw: &str) -> Result<Self> {
        match raw {
            "web" => Ok(Self::Web),
            "folder" => Ok(Self::Folder),
            "game" => Ok(Self::Game),
            "stream" => Ok(Self::Stream),
            other => Err(DagError::CanonicalCbor(format!(
                "unknown HostShareKind {other:?} (expected web, folder, game, or stream)"
            ))),
        }
    }

    /// Returns `true` iff shares of this kind require a Layer-0 ACME `CertGrant` and WebPKI TLS.
    #[inline]
    pub const fn requires_cert_grant(self) -> bool {
        match self {
            Self::Web | Self::Folder => true,
            Self::Game | Self::Stream => false,
        }
    }

    /// Returns `true` iff shares of this kind have a browser-accessible `https://<slug>--<pen>.../` URL.
    #[inline]
    pub const fn has_https_url(self) -> bool {
        match self {
            Self::Web | Self::Folder => true,
            Self::Game | Self::Stream => false,
        }
    }
}

/// Transport protocol for a [`HostShareKind::Game`] share entry (never coerced on unknown values).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum GameProtocol {
    Tcp = 1,
    Udp = 2,
    TcpUdp = 3,
}

impl GameProtocol {
    /// Canonical numeric CBOR tag (`1` = Tcp, `2` = Udp, `3` = TcpUdp).
    #[inline]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Parses from canonical numeric tag, failing closed on unknown values.
    pub fn from_u8(v: u8) -> Result<Self> {
        match v {
            1 => Ok(Self::Tcp),
            2 => Ok(Self::Udp),
            3 => Ok(Self::TcpUdp),
            other => Err(DagError::CanonicalCbor(format!(
                "unknown GameProtocol tag {other}"
            ))),
        }
    }

    /// Canonical lowercase string representation.
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
            Self::TcpUdp => "tcp_udp",
        }
    }

    /// Strictly parses lowercase game protocol (`"tcp"`, `"udp"`, or `"tcp_udp"`).
    pub fn parse_strict(raw: &str) -> Result<Self> {
        match raw {
            "tcp" => Ok(Self::Tcp),
            "udp" => Ok(Self::Udp),
            "tcp_udp" => Ok(Self::TcpUdp),
            other => Err(DagError::CanonicalCbor(format!(
                "unknown GameProtocol {other:?} (expected tcp, udp, or tcp_udp)"
            ))),
        }
    }
}

fn is_false(v: &bool) -> bool {
    !*v
}

/// Single published share metadata entry inside a host's encrypted [`HostSharesPayload`].
///
/// Intentionally omits all local backend target URLs, filesystem paths, peer allowlists, and
/// rate limits so peers receive only share / stream service discovery metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostShareEntry {
    pub slug: String,
    pub kind: HostShareKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub game_proto: Option<GameProtocol>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_port: Option<u16>,
    /// Display-only hint for [`HostShareKind::Stream`]: whether listener uses `--http-identity`.
    /// Omitted on the wire when `false` (CBOR key `6`; explicit `false` rejected fail-closed).
    #[serde(default, skip_serializing_if = "is_false")]
    pub stream_http_identity: bool,
    /// Display-only hint for [`HostShareKind::Stream`]: whether listener permits `--allow-relay`.
    /// Omitted on the wire when `false` (CBOR key `7`; explicit `false` rejected fail-closed).
    #[serde(default, skip_serializing_if = "is_false")]
    pub stream_allow_relay: bool,
}

impl HostShareEntry {
    /// Strictly validates slug grammar, display string safety, and kind-specific field invariants.
    pub fn validate(&self) -> Result<()> {
        validate_share_slug(&self.slug)?;
        if let Some(ref dn) = self.display_name {
            validate_directory_display_str("host_share.display_name", dn)?;
        }
        match self.kind {
            HostShareKind::Game => {
                if self.game_proto.is_none() {
                    return Err(DagError::CanonicalCbor(
                        "HostShareEntry kind=game requires game_proto".to_owned(),
                    ));
                }
                if let Some(port) = self.default_port
                    && port < HOST_SHARES_MIN_GAME_PORT
                {
                    return Err(DagError::CanonicalCbor(format!(
                        "HostShareEntry default_port {port} must be >= {HOST_SHARES_MIN_GAME_PORT}"
                    )));
                }
                if self.stream_http_identity {
                    return Err(DagError::CanonicalCbor(
                        "HostShareEntry stream_http_identity is forbidden for kind=game".to_owned(),
                    ));
                }
                if self.stream_allow_relay {
                    return Err(DagError::CanonicalCbor(
                        "HostShareEntry stream_allow_relay is forbidden for kind=game".to_owned(),
                    ));
                }
            }
            HostShareKind::Web | HostShareKind::Folder => {
                if self.game_proto.is_some() {
                    return Err(DagError::CanonicalCbor(format!(
                        "HostShareEntry game_proto is forbidden for kind={}",
                        self.kind.as_str()
                    )));
                }
                if self.default_port.is_some() {
                    return Err(DagError::CanonicalCbor(format!(
                        "HostShareEntry default_port is forbidden for kind={}",
                        self.kind.as_str()
                    )));
                }
                if self.stream_http_identity {
                    return Err(DagError::CanonicalCbor(format!(
                        "HostShareEntry stream_http_identity is forbidden for kind={}",
                        self.kind.as_str()
                    )));
                }
                if self.stream_allow_relay {
                    return Err(DagError::CanonicalCbor(format!(
                        "HostShareEntry stream_allow_relay is forbidden for kind={}",
                        self.kind.as_str()
                    )));
                }
            }
            HostShareKind::Stream => {
                if self.game_proto.is_some() {
                    return Err(DagError::CanonicalCbor(
                        "HostShareEntry game_proto is forbidden for kind=stream".to_owned(),
                    ));
                }
                if let Some(port) = self.default_port
                    && port < HOST_SHARES_MIN_GAME_PORT
                {
                    return Err(DagError::CanonicalCbor(format!(
                        "HostShareEntry default_port {port} must be >= {HOST_SHARES_MIN_GAME_PORT}"
                    )));
                }
            }
        }
        Ok(())
    }
}

impl CanonicalCbor for HostShareEntry {
    fn to_cbor_value(&self) -> Result<Value> {
        self.validate()?;
        let mut map = CborMapBuilder::new();
        map.insert(0, cbor_text(&self.slug))
            .insert(2, cbor_u64(u64::from(self.kind.as_u8())))
            .insert_opt(3, self.display_name.as_deref().map(cbor_text))
            .insert_opt(4, self.game_proto.map(|p| cbor_u64(u64::from(p.as_u8()))))
            .insert_opt(5, self.default_port.map(cbor_u16))
            .insert_opt(
                6,
                (self.kind == HostShareKind::Stream && self.stream_http_identity)
                    .then_some(Value::Bool(true)),
            )
            .insert_opt(
                7,
                (self.kind == HostShareKind::Stream && self.stream_allow_relay)
                    .then_some(Value::Bool(true)),
            );
        Ok(map.build())
    }

    fn from_cbor_value(value: &Value) -> Result<Self> {
        let mut r = CborMapReader::new(value)?;
        let slug = expect_text(r.take_required(0)?)?.to_owned();
        let kind_u64 = expect_u64(r.take_required(2)?)?;
        let kind_u8 = u8::try_from(kind_u64).map_err(|_| {
            DagError::CanonicalCbor(format!("HostShareKind tag {kind_u64} out of u8 range"))
        })?;
        let kind = HostShareKind::from_u8(kind_u8)?;
        let display_name = match r.take_optional(3) {
            Some(v) => Some(expect_text(v)?.to_owned()),
            None => None,
        };
        let game_proto = match r.take_optional(4) {
            Some(v) => {
                let p_u64 = expect_u64(v)?;
                let p_u8 = u8::try_from(p_u64).map_err(|_| {
                    DagError::CanonicalCbor(format!("GameProtocol tag {p_u64} out of u8 range"))
                })?;
                Some(GameProtocol::from_u8(p_u8)?)
            }
            None => None,
        };
        let default_port = match r.take_optional(5) {
            Some(v) => Some(expect_u16(v)?),
            None => None,
        };
        let stream_http_identity = match r.take_optional(6) {
            Some(v) => {
                if !expect_bool(v)? {
                    return Err(DagError::CanonicalCbor(
                        "HostShareEntry key 6 (stream_http_identity) must be omitted when false"
                            .to_owned(),
                    ));
                }
                true
            }
            None => false,
        };
        let stream_allow_relay = match r.take_optional(7) {
            Some(v) => {
                if !expect_bool(v)? {
                    return Err(DagError::CanonicalCbor(
                        "HostShareEntry key 7 (stream_allow_relay) must be omitted when false"
                            .to_owned(),
                    ));
                }
                true
            }
            None => false,
        };
        r.finish()?;

        let entry = Self {
            slug,
            kind,
            display_name,
            game_proto,
            default_port,
            stream_http_identity,
            stream_allow_relay,
        };
        entry.validate()?;
        Ok(entry)
    }
}

/// Plaintext per-host share catalog encrypted inside [`SignedHostShares`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostSharesPayload {
    pub group_id: GroupId,
    pub host_pubkey: Ed25519PublicKey,
    pub gmk_epoch: u64,
    pub shares_seq: u64,
    pub shares: Vec<HostShareEntry>,
}

impl HostSharesPayload {
    /// Strictly validates header invariants, entry count (`<= 256`), per-entry schema rules,
    /// and strict ascending uniqueness of `slug`.
    pub fn validate(&self) -> Result<()> {
        self.host_pubkey.validate()?;
        if self.gmk_epoch == 0 {
            return Err(DagError::InvalidLog(
                "HostSharesPayload gmk_epoch must be >= 1".to_owned(),
            ));
        }
        if self.shares_seq == 0 {
            return Err(DagError::InvalidLog(
                "HostSharesPayload shares_seq must be >= 1".to_owned(),
            ));
        }
        if self.shares.len() > HOST_SHARES_MAX_ENTRIES {
            return Err(DagError::CanonicalCbor(format!(
                "HostSharesPayload exceeds maximum {HOST_SHARES_MAX_ENTRIES} shares (got {})",
                self.shares.len()
            )));
        }

        let mut prev_key: Option<&str> = None;
        for entry in &self.shares {
            entry.validate()?;
            let key = entry.slug.as_str();
            if let Some(prev) = prev_key
                && key <= prev
            {
                return Err(DagError::CanonicalCbor(
                    "HostSharesPayload shares must be strictly sorted and unique by slug"
                        .to_owned(),
                ));
            }
            prev_key = Some(key);
        }
        Ok(())
    }
}

impl CanonicalCbor for HostSharesPayload {
    fn to_cbor_value(&self) -> Result<Value> {
        self.validate()?;
        let mut shares_arr = Vec::with_capacity(self.shares.len());
        for entry in &self.shares {
            shares_arr.push(entry.to_cbor_value()?);
        }
        let mut map = CborMapBuilder::new();
        map.insert(0, cbor_bytes(self.group_id.as_bytes().as_slice()))
            .insert(1, cbor_bytes(self.host_pubkey.as_bytes().as_slice()))
            .insert(2, cbor_u64(self.gmk_epoch))
            .insert(3, cbor_u64(self.shares_seq))
            .insert(4, Value::Array(shares_arr));
        Ok(map.build())
    }

    fn from_cbor_value(value: &Value) -> Result<Self> {
        let mut r = CborMapReader::new(value)?;
        let group_id = GroupId(expect_fixed_bytes::<GROUP_ID_LEN>(r.take_required(0)?)?);
        let host_pubkey =
            Ed25519PublicKey(expect_fixed_bytes::<ED25519_PK_LEN>(r.take_required(1)?)?);
        let gmk_epoch = expect_u64(r.take_required(2)?)?;
        let shares_seq = expect_u64(r.take_required(3)?)?;
        let raw_shares = expect_array(r.take_required(4)?)?;
        if raw_shares.len() > HOST_SHARES_MAX_ENTRIES {
            return Err(DagError::CanonicalCbor(format!(
                "HostSharesPayload exceeds maximum {HOST_SHARES_MAX_ENTRIES} shares (got {})",
                raw_shares.len()
            )));
        }
        let mut shares = Vec::with_capacity(raw_shares.len());
        for item in raw_shares {
            shares.push(HostShareEntry::from_cbor_value(item)?);
        }
        r.finish()?;

        let payload = Self {
            group_id,
            host_pubkey,
            gmk_epoch,
            shares_seq,
            shares,
        };
        payload.validate()?;
        Ok(payload)
    }
}

/// Host-signed, GMK-encrypted per-host share catalog stored on `hogman-registry`
/// (strictly bounded to [`HOST_SHARES_MAX_BYTES`] = 32 KiB).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedHostShares {
    pub version: u8,
    pub group_id: GroupId,
    pub host_pubkey: Ed25519PublicKey,
    pub gmk_epoch: u64,
    pub shares_seq: u64,
    #[serde(
        serialize_with = "serialize_fixed_bytes",
        deserialize_with = "deserialize_fixed_bytes"
    )]
    pub nonce: [u8; XCHACHA20_NONCE_LEN],
    #[serde(with = "serde_bytes")]
    pub ciphertext: Vec<u8>,
    pub signature: Ed25519Signature,
}

impl SignedHostShares {
    fn validate_envelope(&self) -> Result<()> {
        if self.version != HOST_SHARES_VERSION_V1 {
            return Err(DagError::InvalidLog(format!(
                "unsupported SignedHostShares version 0x{:02x}",
                self.version
            )));
        }
        self.host_pubkey.validate()?;
        if self.gmk_epoch == 0 {
            return Err(DagError::InvalidLog(
                "SignedHostShares gmk_epoch must be >= 1".to_owned(),
            ));
        }
        if self.shares_seq == 0 {
            return Err(DagError::InvalidLog(
                "SignedHostShares shares_seq must be >= 1".to_owned(),
            ));
        }
        if self.ciphertext.len() < 16 {
            return Err(DagError::Crypto(
                "SignedHostShares ciphertext shorter than Poly1305 tag".to_owned(),
            ));
        }
        Ok(())
    }

    /// Registry-side (GMK-blind) verification of envelope invariants, size bound
    /// (`<= HOST_SHARES_MAX_BYTES`), canonical key validity, and strict Ed25519 signature by
    /// `self.host_pubkey`.
    pub fn verify_signature_only(&self) -> Result<()> {
        self.validate_envelope()?;
        let _ = self.to_canonical_cbor()?;
        let signing_input = host_shares_signing_input(
            self.version,
            &self.group_id,
            &self.host_pubkey,
            self.gmk_epoch,
            self.shares_seq,
            &self.nonce,
            &self.ciphertext,
        );
        self.host_pubkey
            .verify_strict(&signing_input, &self.signature)
    }
}

impl CanonicalCbor for SignedHostShares {
    fn to_cbor_value(&self) -> Result<Value> {
        self.validate_envelope()?;
        let mut map = CborMapBuilder::new();
        map.insert(0, cbor_u64(u64::from(self.version)))
            .insert(1, cbor_bytes(self.group_id.as_bytes().as_slice()))
            .insert(2, cbor_bytes(self.host_pubkey.as_bytes().as_slice()))
            .insert(3, cbor_u64(self.gmk_epoch))
            .insert(4, cbor_u64(self.shares_seq))
            .insert(5, cbor_bytes(self.nonce.as_slice()))
            .insert(6, cbor_bytes(self.ciphertext.as_slice()))
            .insert(7, cbor_bytes(self.signature.as_bytes().as_slice()));
        Ok(map.build())
    }

    fn from_cbor_value(value: &Value) -> Result<Self> {
        let mut r = CborMapReader::new(value)?;
        let version_u64 = expect_u64(r.take_required(0)?)?;
        let version = u8::try_from(version_u64).map_err(|_| {
            DagError::CanonicalCbor(format!(
                "SignedHostShares version {version_u64} out of u8 range"
            ))
        })?;
        let group_id = GroupId(expect_fixed_bytes::<GROUP_ID_LEN>(r.take_required(1)?)?);
        let host_pubkey =
            Ed25519PublicKey(expect_fixed_bytes::<ED25519_PK_LEN>(r.take_required(2)?)?);
        let gmk_epoch = expect_u64(r.take_required(3)?)?;
        let shares_seq = expect_u64(r.take_required(4)?)?;
        let nonce = expect_fixed_bytes::<XCHACHA20_NONCE_LEN>(r.take_required(5)?)?;
        let ciphertext = expect_bytes(r.take_required(6)?)?.to_vec();
        let signature =
            Ed25519Signature(expect_fixed_bytes::<ED25519_SIG_LEN>(r.take_required(7)?)?);
        r.finish()?;

        let signed = Self {
            version,
            group_id,
            host_pubkey,
            gmk_epoch,
            shares_seq,
            nonce,
            ciphertext,
            signature,
        };
        signed.validate_envelope()?;
        let encoded = encode_canonical_value_int_keys(&signed.to_cbor_value()?)?;
        if encoded.len() > HOST_SHARES_MAX_BYTES {
            return Err(DagError::CanonicalCbor(format!(
                "SignedHostShares exceeds maximum size of {HOST_SHARES_MAX_BYTES} bytes (got {})",
                encoded.len()
            )));
        }
        Ok(signed)
    }

    fn to_canonical_cbor(&self) -> Result<Vec<u8>> {
        let value = self.to_cbor_value()?;
        let encoded = encode_canonical_value_int_keys(&value)?;
        if encoded.len() > HOST_SHARES_MAX_BYTES {
            return Err(DagError::CanonicalCbor(format!(
                "SignedHostShares exceeds maximum size of {HOST_SHARES_MAX_BYTES} bytes (got {})",
                encoded.len()
            )));
        }
        Ok(encoded)
    }

    fn from_canonical_cbor(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > HOST_SHARES_MAX_BYTES {
            return Err(DagError::CanonicalCbor(format!(
                "SignedHostShares exceeds maximum size of {HOST_SHARES_MAX_BYTES} bytes (got {})",
                bytes.len()
            )));
        }
        let value = decode_canonical_value_int_keys(bytes)?;
        Self::from_cbor_value(&value)
    }
}

/// Derives the domain-separated 32-byte `XChaCha20-Poly1305` key for [`SignedHostShares`]:
/// `blake3::derive_key("hogman v2 2026 host shares aead", gmk || group_id)`.
pub fn derive_host_shares_key(gmk: &Gmk, group_id: &GroupId) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_derive_key(HOST_SHARES_AEAD_KEY_CONTEXT);
    hasher.update(gmk.as_bytes());
    hasher.update(group_id.as_bytes());
    *hasher.finalize().as_bytes()
}

fn host_shares_aad(
    group_id: &GroupId,
    host_pubkey: &Ed25519PublicKey,
    gmk_epoch: u64,
    shares_seq: u64,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(
        HOST_SHARES_AAD_DOMAIN.len() + 1 + GROUP_ID_LEN + ED25519_PK_LEN + 8 + 8,
    );
    aad.extend_from_slice(HOST_SHARES_AAD_DOMAIN);
    aad.push(HOST_SHARES_VERSION_V1);
    aad.extend_from_slice(group_id.as_bytes());
    aad.extend_from_slice(host_pubkey.as_bytes());
    aad.extend_from_slice(&gmk_epoch.to_be_bytes());
    aad.extend_from_slice(&shares_seq.to_be_bytes());
    aad
}

fn host_shares_signing_input(
    version: u8,
    group_id: &GroupId,
    host_pubkey: &Ed25519PublicKey,
    gmk_epoch: u64,
    shares_seq: u64,
    nonce: &[u8; XCHACHA20_NONCE_LEN],
    ciphertext: &[u8],
) -> Vec<u8> {
    let mut msg = Vec::with_capacity(
        HOST_SHARES_SIGNING_CONTEXT.len()
            + 1
            + GROUP_ID_LEN
            + ED25519_PK_LEN
            + 8
            + 8
            + XCHACHA20_NONCE_LEN
            + 8
            + ciphertext.len(),
    );
    msg.extend_from_slice(HOST_SHARES_SIGNING_CONTEXT);
    msg.push(version);
    msg.extend_from_slice(group_id.as_bytes());
    msg.extend_from_slice(host_pubkey.as_bytes());
    msg.extend_from_slice(&gmk_epoch.to_be_bytes());
    msg.extend_from_slice(&shares_seq.to_be_bytes());
    msg.extend_from_slice(nonce);
    msg.extend_from_slice(&(ciphertext.len() as u64).to_be_bytes());
    msg.extend_from_slice(ciphertext);
    msg
}

/// Validates, bucket-pads, encrypts under `derive_host_shares_key(gmk, &payload.group_id)`,
/// and signs a [`HostSharesPayload`] with `host_sk`, producing a [`SignedHostShares`] strictly
/// bounded to [`HOST_SHARES_MAX_BYTES`] (`32 KiB`).
pub fn encrypt_and_sign_host_shares(
    gmk: &Gmk,
    host_sk: &Ed25519SecretKey,
    payload: &HostSharesPayload,
) -> Result<SignedHostShares> {
    payload.validate()?;
    let signer_pk = host_sk.public_key();
    if signer_pk != payload.host_pubkey {
        return Err(DagError::Unauthorized(
            "host_sk public key does not match HostSharesPayload host_pubkey".to_owned(),
        ));
    }

    let raw_cbor = Zeroizing::new(payload.to_canonical_cbor()?);
    let padded = Zeroizing::new(pad_to_buckets(
        raw_cbor.as_slice(),
        HOST_SHARES_PAD_BUCKETS,
    )?);
    let key = Zeroizing::new(derive_host_shares_key(gmk, &payload.group_id));
    let nonce: [u8; XCHACHA20_NONCE_LEN] = random_bytes()?;
    let aad = host_shares_aad(
        &payload.group_id,
        &payload.host_pubkey,
        payload.gmk_epoch,
        payload.shares_seq,
    );

    let cipher = XChaCha20Poly1305::new_from_slice(&*key)
        .map_err(|_| DagError::Crypto("XChaCha20-Poly1305 key init failed".to_owned()))?;
    let ciphertext = cipher
        .encrypt(
            &XNonce::from(nonce),
            Payload {
                msg: padded.as_slice(),
                aad: &aad,
            },
        )
        .map_err(|_| DagError::Crypto("HostSharesPayload AEAD encryption failed".to_owned()))?;

    let signing_input = host_shares_signing_input(
        HOST_SHARES_VERSION_V1,
        &payload.group_id,
        &payload.host_pubkey,
        payload.gmk_epoch,
        payload.shares_seq,
        &nonce,
        &ciphertext,
    );
    let signature = host_sk.sign(&signing_input);

    let signed = SignedHostShares {
        version: HOST_SHARES_VERSION_V1,
        group_id: payload.group_id,
        host_pubkey: payload.host_pubkey,
        gmk_epoch: payload.gmk_epoch,
        shares_seq: payload.shares_seq,
        nonce,
        ciphertext,
        signature,
    };
    let encoded_len = signed.to_canonical_cbor()?.len();
    debug_assert!(encoded_len <= HOST_SHARES_MAX_BYTES);
    Ok(signed)
}

/// Strictly verifies a [`SignedHostShares`] envelope, checks expected `(group_id, host_pubkey)`,
/// decrypts and unpads the AEAD ciphertext under `derive_host_shares_key(gmk, &signed.group_id)`,
/// decodes canonical CBOR [`HostSharesPayload`], and asserts inner payload headers strictly match
/// outer envelope headers.
pub fn verify_and_decrypt_host_shares(
    gmk: &Gmk,
    expected_group_id: &GroupId,
    expected_host_pubkey: &Ed25519PublicKey,
    signed: &SignedHostShares,
) -> Result<HostSharesPayload> {
    signed.verify_signature_only()?;
    if signed.group_id != *expected_group_id {
        return Err(DagError::InvalidLog(
            "SignedHostShares group_id mismatch".to_owned(),
        ));
    }
    if signed.host_pubkey != *expected_host_pubkey {
        return Err(DagError::Unauthorized(
            "SignedHostShares host_pubkey mismatch".to_owned(),
        ));
    }

    let key = Zeroizing::new(derive_host_shares_key(gmk, &signed.group_id));
    let aad = host_shares_aad(
        &signed.group_id,
        &signed.host_pubkey,
        signed.gmk_epoch,
        signed.shares_seq,
    );
    let cipher = XChaCha20Poly1305::new_from_slice(&*key)
        .map_err(|_| DagError::Crypto("XChaCha20-Poly1305 key init failed".to_owned()))?;
    let padded = Zeroizing::new(
        cipher
            .decrypt(
                &XNonce::from(signed.nonce),
                Payload {
                    msg: signed.ciphertext.as_slice(),
                    aad: &aad,
                },
            )
            .map_err(|_| DagError::Crypto("HostSharesPayload AEAD decryption failed".to_owned()))?,
    );
    let unpadded = Zeroizing::new(unpad_from_buckets(
        padded.as_slice(),
        HOST_SHARES_PAD_BUCKETS,
    )?);

    let payload = HostSharesPayload::from_canonical_cbor(unpadded.as_slice())?;
    if payload.group_id != signed.group_id
        || payload.host_pubkey != signed.host_pubkey
        || payload.gmk_epoch != signed.gmk_epoch
        || payload.shares_seq != signed.shares_seq
    {
        return Err(DagError::InvalidLog(
            "HostSharesPayload inner header fields do not match SignedHostShares envelope"
                .to_owned(),
        ));
    }
    Ok(payload)
}
