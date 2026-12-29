use std::collections::{BTreeMap, BTreeSet};

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ciborium::Value;
use serde::ser::SerializeMap;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::hybrid_kem::{HybridKemPublicKey, validate_mlkem_ek, validate_x25519_public_key};
use super::hybrid_seal::AEAD_TAG_LEN;
use super::types::{Ed25519PublicKey, GrantId, GroupId, SigAlg};
use super::wrap::Gmk;
use super::{
    deserialize_fixed_bytes, deserialize_opt_fixed_bytes, random_bytes, serialize_fixed_bytes,
    serialize_opt_fixed_bytes,
};
use crate::acme_proof::PenSlugBinding;
use crate::cbor::{
    CanonicalCbor, CborMapBuilder, CborMapReader, cbor_bytes, cbor_i64, cbor_text, expect_bool,
    expect_bytes, expect_fixed_bytes, expect_i64, expect_text,
};
use crate::names::{
    MAX_DNS_LABEL_LEN, MAX_FQDN_LEN, is_rfc1123_lower_label, normalize_member_handle,
    validate_pen_slug,
};
use crate::{
    DIRECTORY_AAD_DOMAIN, DagError, ED25519_PK_LEN, ED25519_SIG_LEN, GRANT_ID_LEN, GROUP_ID_LEN,
    Result, XCHACHA20_NONCE_LEN,
};

/// Domain separator for out-of-log owner-signed [`SignedDirectorySnapshot`] payloads.
pub const DIRECTORY_SNAPSHOT_SIGNING_CONTEXT: &[u8] = b"hogman-v2-directory-snapshot";

/// Maximum length (in Unicode scalar values) of a human-readable directory display string.
pub const MAX_DIRECTORY_DISPLAY_LEN: usize = 64;

/// Maximum length (in ASCII bytes) of a strict normalized device name (`^[a-z0-9][a-z0-9-]{0,31}$`).
pub const MAX_DEVICE_NAME_LEN: usize = 32;

/// Maximum number of owner-signed relay URLs permitted in a [`DirectorySnapshot`] (`L4`).
pub const MAX_DIRECTORY_RELAY_URLS: usize = 8;

/// Maximum UTF-8 byte length of a single owner-signed relay URL in a [`DirectorySnapshot`] (`L4`).
pub const MAX_DIRECTORY_RELAY_URL_BYTES: usize = 256;

/// Maximum permitted ciphertext length (in bytes, including the 16-byte Poly1305 tag)
/// for an [`EncryptedDirectory`] carried inline in Layer-0 ops or out-of-log
/// [`SignedDirectorySnapshot`] payloads (`256 KiB`, matching the registry directory
/// body cap while blocking multi-megabyte blob smuggling in Layer-0 entries).
pub const MAX_DIRECTORY_CIPHERTEXT_BYTES: usize = 256 * 1024;

/// Exact byte length of a Layer-1 immutable pen-scoped `member_id` (128 bits, non-zero).
pub const MEMBER_ID_LEN: usize = 16;

/// Maximum number of permanently retired handle entries (`handle -> member_id`) stored in
/// [`DirectorySnapshot::retired_handles`] (`~28 KiB` worst case inside the `256 KiB` AEAD cap).
pub const MAX_RETIRED_HANDLES: usize = 512;

fn serialize_retired_handles<S: Serializer>(
    map: &BTreeMap<String, [u8; MEMBER_ID_LEN]>,
    serializer: S,
) -> std::result::Result<S::Ok, S::Error> {
    let human = serializer.is_human_readable();
    let mut ser_map = serializer.serialize_map(Some(map.len()))?;
    if human {
        for (handle, member_id) in map {
            ser_map.serialize_entry(handle, &hex::encode(member_id))?;
        }
    } else {
        for (handle, member_id) in map {
            ser_map.serialize_entry(handle, serde_bytes::Bytes::new(member_id.as_slice()))?;
        }
    }
    ser_map.end()
}

fn deserialize_retired_handles<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<BTreeMap<String, [u8; MEMBER_ID_LEN]>, D::Error> {
    if deserializer.is_human_readable() {
        let raw_map: BTreeMap<String, String> = BTreeMap::deserialize(deserializer)?;
        let mut out = BTreeMap::new();
        for (handle, hex_id) in raw_map {
            let raw = hex::decode(&hex_id).map_err(serde::de::Error::custom)?;
            let arr: [u8; MEMBER_ID_LEN] = raw.try_into().map_err(|v: Vec<u8>| {
                serde::de::Error::invalid_length(v.len(), &"16")
            })?;
            out.insert(handle, arr);
        }
        Ok(out)
    } else {
        let raw_map: BTreeMap<String, serde_bytes::ByteBuf> = BTreeMap::deserialize(deserializer)?;
        let mut out = BTreeMap::new();
        for (handle, buf) in raw_map {
            let arr: [u8; MEMBER_ID_LEN] = buf.into_vec().try_into().map_err(|v: Vec<u8>| {
                serde::de::Error::invalid_length(v.len(), &"16")
            })?;
            out.insert(handle, arr);
        }
        Ok(out)
    }
}

/// Strictly validates a single owner-signed relay URL (`L4`):
/// - non-empty and `<= 256` bytes, printable ASCII without whitespace or control characters
/// - strictly `https://` scheme
/// - zero userinfo (`@`), query (`?`), fragment (`#`), or backslash (`\`)
/// - valid lowercase RFC 1123 multi-label DNS hostname (`>= 2` labels, no trailing dot,
///   zero raw IPv4/IPv6 literals or numeric-only final label)
/// - optional canonical port (`1..=65535`)
/// - optional clean URL path (no `..` traversal or empty `//` segments).
pub fn validate_relay_url(raw: &str) -> Result<()> {
    if raw.is_empty() || raw.len() > MAX_DIRECTORY_RELAY_URL_BYTES {
        return Err(DagError::InvalidName(format!(
            "allowed_relay_url must be 1..={MAX_DIRECTORY_RELAY_URL_BYTES} bytes, got {}",
            raw.len()
        )));
    }
    if raw
        .bytes()
        .any(|b| !b.is_ascii() || b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(DagError::InvalidName(
            "allowed_relay_url contains forbidden whitespace, control, or non-ASCII characters"
                .to_owned(),
        ));
    }
    let Some(rest) = raw.strip_prefix("https://") else {
        return Err(DagError::InvalidName(format!(
            "allowed_relay_url {raw:?} must use the https:// scheme"
        )));
    };
    if rest.is_empty()
        || rest.contains('@')
        || rest.contains('?')
        || rest.contains('#')
        || rest.contains('\\')
    {
        return Err(DagError::InvalidName(format!(
            "allowed_relay_url {raw:?} must not contain userinfo, query, fragment, or backslashes"
        )));
    }

    let (authority, path_opt) = match rest.split_once('/') {
        Some((auth, path_tail)) => (auth, Some(path_tail)),
        None => (rest, None),
    };
    if authority.is_empty() || authority.contains('[') || authority.contains(']') {
        return Err(DagError::InvalidName(format!(
            "allowed_relay_url {raw:?} must specify a DNS hostname (raw IP literals forbidden)"
        )));
    }

    let (host, port_opt) = match authority.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (authority, None),
    };
    if let Some(port_str) = port_opt {
        if port_str.is_empty()
            || !port_str.bytes().all(|b| b.is_ascii_digit())
            || port_str.starts_with('0')
        {
            return Err(DagError::InvalidName(format!(
                "allowed_relay_url {raw:?} has invalid port {port_str:?}"
            )));
        }
        let port: u16 = port_str.parse().map_err(|_| {
            DagError::InvalidName(format!(
                "allowed_relay_url {raw:?} port {port_str:?} out of range 1..=65535"
            ))
        })?;
        if port == 0 {
            return Err(DagError::InvalidName(format!(
                "allowed_relay_url {raw:?} port must be >= 1"
            )));
        }
    }

    if host.is_empty()
        || host.len() > MAX_FQDN_LEN
        || host.starts_with('.')
        || host.ends_with('.')
        || host.parse::<std::net::IpAddr>().is_ok()
    {
        return Err(DagError::InvalidName(format!(
            "allowed_relay_url {raw:?} must specify a valid canonical DNS hostname"
        )));
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() < 2 {
        return Err(DagError::InvalidName(format!(
            "allowed_relay_url {raw:?} hostname must contain at least two DNS labels"
        )));
    }
    for label in &labels {
        if label.is_empty() || label.len() > MAX_DNS_LABEL_LEN || !is_rfc1123_lower_label(label) {
            return Err(DagError::InvalidName(format!(
                "allowed_relay_url {raw:?} has invalid DNS hostname label {label:?}"
            )));
        }
    }
    if let Some(tld) = labels.last()
        && (tld.bytes().all(|b| b.is_ascii_digit()) || tld.starts_with("0x"))
    {
        return Err(DagError::InvalidName(format!(
            "allowed_relay_url {raw:?} must not use a numeric or IP-like hostname"
        )));
    }

    if let Some(path_tail) = path_opt
        && !path_tail.is_empty()
    {
        let trimmed = path_tail.strip_suffix('/').unwrap_or(path_tail);
        for seg in trimmed.split('/') {
            if seg.is_empty() || seg == "." || seg == ".." {
                return Err(DagError::InvalidName(format!(
                    "allowed_relay_url {raw:?} contains invalid path segment"
                )));
            }
        }
    }

    Ok(())
}

/// Returns `true` for ASCII control characters (`< 0x20`, `0x7F`), C1 controls
/// (`U+0080..=U+009F`), Unicode BiDi/line/paragraph controls, zero-width / invisible
/// format characters (`U+00AD`, `U+034F`, `U+180E`, `U+200B..=U+200D`, `U+2060..=U+2064`,
/// `U+FEFF`, variation selectors, Unicode tag characters), and any other Unicode control char.
pub fn is_forbidden_display_char(ch: char) -> bool {
    let cp = ch as u32;
    cp < 0x20
        || cp == 0x7F
        || (0x80..=0x9F).contains(&cp)
        || matches!(
            cp,
            0x00AD
                | 0x034F
                | 0x061C
                | 0x180E
                | 0x200B..=0x200F
                | 0x2028..=0x202E
                | 0x2060..=0x2069
                | 0xFE00..=0xFE0F
                | 0xFEFF
                | 0xE0000..=0xE007F
                | 0xE0100..=0xE01EF
        )
        || ch.is_control()
}

/// Strips 7-bit (`ESC [`, `ESC ]`, 2-byte `ESC <final>`) and 8-bit C1 (`U+009B`, `U+009D`)
/// ANSI terminal escape sequences from untrusted text.
fn strip_ansi_sequences(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '\x1b' => match chars.peek().copied() {
                Some('[') => {
                    chars.next();
                    for c in chars.by_ref() {
                        let cp = c as u32;
                        if (0x40..=0x7E).contains(&cp) || !(0x20..=0x3F).contains(&cp) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    chars.next();
                    while let Some(c) = chars.next() {
                        if c == '\x07' || c == '\u{009C}' {
                            break;
                        }
                        if c == '\x1b' && chars.peek() == Some(&'\\') {
                            chars.next();
                            break;
                        }
                    }
                }
                Some(next) if (0x40..=0x7E).contains(&(next as u32)) => {
                    chars.next();
                }
                _ => {}
            },
            '\u{009B}' => {
                for c in chars.by_ref() {
                    let cp = c as u32;
                    if (0x40..=0x7E).contains(&cp) || !(0x20..=0x3F).contains(&cp) {
                        break;
                    }
                }
            }
            '\u{009D}' => {
                while let Some(c) = chars.next() {
                    if c == '\x07' || c == '\u{009C}' {
                        break;
                    }
                    if c == '\x1b' && chars.peek() == Some(&'\\') {
                        chars.next();
                        break;
                    }
                }
            }
            other => out.push(other),
        }
    }
    out
}

/// Validates a human-readable Layer-1 directory display string (`pen_name`, `handle`,
/// `device_name`, `share.display_name`): `<= 64` chars, printable, rejecting
/// all ASCII control chars (`< 0x20`, `0x7F`), C1 controls (`U+0080..=U+009F`), Unicode
/// BiDi/line/zero-width/tag controls, and any other Unicode control characters.
pub fn validate_directory_display_str(field: &str, s: &str) -> Result<()> {
    if s.chars().count() > MAX_DIRECTORY_DISPLAY_LEN {
        return Err(DagError::InvalidName(format!(
            "{field} exceeds maximum length of {MAX_DIRECTORY_DISPLAY_LEN} characters"
        )));
    }
    for ch in s.chars() {
        if is_forbidden_display_char(ch) {
            let cp = ch as u32;
            return Err(DagError::InvalidName(format!(
                "{field} contains forbidden control, bidirectional, or zero-width character U+{cp:04X}"
            )));
        }
    }
    Ok(())
}

/// Strictly normalizes and validates a new device name (`#4675`):
/// - Rejects any leading/trailing/internal whitespace, control, ANSI, BiDi, zero-width,
///   or non-ASCII characters
/// - Lowercases ASCII letters
/// - Enforces `^[a-z0-9][a-z0-9-]{0,31}$` (1..=32 ASCII bytes)
/// - Never silently truncates over-long inputs (fails closed with [`DagError::InvalidName`]).
pub fn normalize_and_validate_device_name(raw: &str) -> Result<String> {
    if raw.is_empty() {
        return Err(DagError::InvalidName(
            "device name must not be empty".to_owned(),
        ));
    }
    for ch in raw.chars() {
        if is_forbidden_display_char(ch) {
            let cp = ch as u32;
            return Err(DagError::InvalidName(format!(
                "device name contains forbidden control, bidirectional, or zero-width character U+{cp:04X}"
            )));
        }
        if !ch.is_ascii() || !(ch.is_ascii_alphanumeric() || ch == '-') {
            return Err(DagError::InvalidName(format!(
                "device name {raw:?} may contain only ASCII letters, digits, and '-' (no spaces, dots, or symbols)"
            )));
        }
    }
    if raw.len() > MAX_DEVICE_NAME_LEN {
        return Err(DagError::InvalidName(format!(
            "device name exceeds maximum length of {MAX_DEVICE_NAME_LEN} characters (got {})",
            raw.len()
        )));
    }
    let normalized = raw.to_ascii_lowercase();
    let first = normalized.as_bytes()[0];
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return Err(DagError::InvalidName(format!(
            "device name {normalized:?} must start with a lowercase letter or digit"
        )));
    }
    Ok(normalized)
}

/// Result of deriving a default device name proposal from an OS hostname without
/// silent truncation (`D-56`, `#4675`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DefaultDeviceNameProposal {
    /// Cleaned ASCII slug is strictly valid (`1..=32` chars, `^[a-z0-9][a-z0-9-]{0,31}$`).
    Valid(String),
    /// Cleaned ASCII slug exceeds [`MAX_DEVICE_NAME_LEN`] (32 chars); carries the full
    /// un-truncated slug so interactive prompts can display it and ask the user to shorten
    /// it while non-interactive callers fail closed.
    TooLong(String),
    /// Hostname contained no usable ASCII alphanumeric characters.
    Empty,
}

/// Derives a default device name proposal from an arbitrary OS hostname
/// (e.g. `Workstation-Pro.local`) without ever silently truncating (`D-56`, `#4675`):
/// - Strips ANSI escape sequences and forbidden display characters
/// - Strips a trailing `.` and case-insensitive `.local` suffix (UTF-8-safe)
/// - Lowercases ASCII, replaces runs of non-`[a-z0-9]` characters with a single `-`
/// - Trims leading/trailing `-`
/// - Returns [`DefaultDeviceNameProposal::Valid`] when `1..=32` chars,
///   [`DefaultDeviceNameProposal::TooLong`] with the full un-truncated slug when `> 32` chars,
///   or [`DefaultDeviceNameProposal::Empty`] when empty.
pub fn propose_default_device_name_from_hostname(raw: &str) -> DefaultDeviceNameProposal {
    let cleaned = strip_ansi_sequences(raw);
    let filtered: String = cleaned
        .chars()
        .filter(|&ch| !is_forbidden_display_char(ch))
        .collect();
    let trimmed = filtered.trim().trim_end_matches('.');
    let lower = trimmed.to_ascii_lowercase();
    let without_local = lower.strip_suffix(".local").unwrap_or(&lower);

    let mut out = String::with_capacity(without_local.len());
    let mut prev_dash = false;
    for ch in without_local.chars() {
        if ch.is_ascii_lowercase() || ch.is_ascii_digit() {
            out.push(ch);
            prev_dash = false;
        } else if !out.is_empty() && !prev_dash {
            out.push('-');
            prev_dash = true;
        }
    }

    let slug = out.trim_matches('-');
    if slug.is_empty() {
        DefaultDeviceNameProposal::Empty
    } else if slug.len() > MAX_DEVICE_NAME_LEN {
        DefaultDeviceNameProposal::TooLong(slug.to_owned())
    } else {
        DefaultDeviceNameProposal::Valid(slug.to_owned())
    }
}

/// Strictly converts an OS hostname into a valid default device name
/// (`^[a-z0-9][a-z0-9-]{0,31}$`), failing closed with [`DagError::InvalidName`] when the
/// cleaned slug exceeds [`MAX_DEVICE_NAME_LEN`] (NEVER silently truncates, `D-56`) or is empty.
pub fn sanitize_default_device_name_from_hostname(raw: &str) -> Result<String> {
    match propose_default_device_name_from_hostname(raw) {
        DefaultDeviceNameProposal::Valid(slug) => Ok(slug),
        DefaultDeviceNameProposal::TooLong(full_slug) => Err(DagError::InvalidName(format!(
            "derived default device name {full_slug:?} exceeds maximum length of {MAX_DEVICE_NAME_LEN} characters (got {})",
            full_slug.len()
        ))),
        DefaultDeviceNameProposal::Empty => Err(DagError::InvalidName(
            "hostname contains no valid ASCII alphanumeric characters for a device name".to_owned(),
        )),
    }
}

/// Returns `true` iff `s` is strictly printable ASCII (`0x20..=0x7E`), contains zero
/// forbidden control/ANSI/BiDi/zero-width/non-ASCII characters, and is at most
/// [`MAX_DIRECTORY_DISPLAY_LEN`] bytes.
pub fn is_safe_device_name_display(s: &str) -> bool {
    s.len() <= MAX_DIRECTORY_DISPLAY_LEN
        && s.chars()
            .all(|ch| ch.is_ascii() && !is_forbidden_display_char(ch))
}

/// Render-time defense against legacy or hostile directory strings without silent
/// truncation (`D-56`):
/// - If `raw` satisfies [`is_safe_device_name_display`], returns `raw.to_owned()` verbatim.
/// - Otherwise, NEVER silently truncates; escapes every non-ASCII or forbidden control /
///   ANSI / BiDi / zero-width character as `\u{XXXX}` so output is strictly printable ASCII.
pub fn sanitize_device_name_for_render(raw: &str) -> String {
    if is_safe_device_name_display(raw) {
        return raw.to_owned();
    }
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii() && !is_forbidden_display_char(ch) {
            out.push(ch);
        } else {
            use std::fmt::Write as _;
            let _ = write!(&mut out, "\\u{{{:04X}}}", ch as u32);
        }
    }
    out
}

/// Formats a device display name for terminal/UI rendering without silent truncation (`D-56`):
/// - If `raw` satisfies [`is_safe_device_name_display`], returns `raw.to_owned()` verbatim.
/// - Otherwise (non-ASCII, control/ANSI/BiDi/zero-width, or overlong legacy names), returns
///   a safe marker bound to the device's short public-key fingerprint
///   `"[non-standard-name:<12-hex-chars>]"`.
pub fn format_device_name_for_render(raw: &str, pk: &Ed25519PublicKey) -> String {
    if is_safe_device_name_display(raw) {
        raw.to_owned()
    } else {
        let short_fp = hex::encode(&pk.as_bytes()[..6]);
        format!("[non-standard-name:{short_fp}]")
    }
}

/// Layer-1 human-readable member/device metadata (encrypted under `GMK`, never in Layer-0).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberProfile {
    pub handle: String,
    pub device_name: String,
    /// Optional immutable 128-bit pen-scoped person identifier (CBOR key `2`, omitted when `None`,
    /// must be non-zero when present). Phase A keeps emission `None` on all writes while decoding
    /// key `2` fail-closed for forward compatibility with Phase B.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_opt_fixed_bytes",
        deserialize_with = "deserialize_opt_fixed_bytes"
    )]
    pub member_id: Option<[u8; MEMBER_ID_LEN]>,
}

impl CanonicalCbor for MemberProfile {
    fn to_cbor_value(&self) -> Result<Value> {
        let member_id_val = match self.member_id {
            Some(id) => {
                if id == [0u8; MEMBER_ID_LEN] {
                    return Err(DagError::CanonicalCbor(
                        "MemberProfile.member_id must not be all-zero".to_owned(),
                    ));
                }
                Some(cbor_bytes(id.as_slice()))
            }
            None => None,
        };
        let mut map = CborMapBuilder::new();
        map.insert(0, cbor_text(&self.handle))
            .insert(1, cbor_text(&self.device_name))
            .insert_opt(2, member_id_val);
        Ok(map.build())
    }

    fn from_cbor_value(value: &Value) -> Result<Self> {
        let mut r = CborMapReader::new(value)?;
        let handle = expect_text(r.take_required(0)?)?.to_owned();
        let device_name = expect_text(r.take_required(1)?)?.to_owned();
        let member_id = match r.take_optional(2) {
            Some(v) => {
                let id = expect_fixed_bytes::<MEMBER_ID_LEN>(v)?;
                if id == [0u8; MEMBER_ID_LEN] {
                    return Err(DagError::CanonicalCbor(
                        "MemberProfile.member_id must not be all-zero".to_owned(),
                    ));
                }
                Some(id)
            }
            None => None,
        };
        r.finish()?;
        Ok(Self {
            handle,
            device_name,
            member_id,
        })
    }
}

/// Layer-1 share definition (encrypted under `GMK`, never in Layer-0).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShareDefinition {
    pub share_slug: String,
    pub display_name: String,
    pub host_pubkey: Ed25519PublicKey,
    pub grant_id: Option<GrantId>,
}

impl CanonicalCbor for ShareDefinition {
    fn to_cbor_value(&self) -> Result<Value> {
        let mut map = CborMapBuilder::new();
        map.insert(0, cbor_text(&self.share_slug))
            .insert(1, cbor_text(&self.display_name))
            .insert(3, cbor_bytes(self.host_pubkey.as_bytes().as_slice()))
            .insert_opt(
                4,
                self.grant_id.map(|id| cbor_bytes(id.as_bytes().as_slice())),
            );
        Ok(map.build())
    }

    fn from_cbor_value(value: &Value) -> Result<Self> {
        let mut r = CborMapReader::new(value)?;
        let share_slug = expect_text(r.take_required(0)?)?.to_owned();
        let display_name = expect_text(r.take_required(1)?)?.to_owned();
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
            host_pubkey,
            grant_id,
        })
    }
}

fn default_true() -> bool {
    true
}

fn is_true(v: &bool) -> bool {
    *v
}

/// Complete Layer-1 pen directory snapshot encrypted under `GMK`.
///
/// Contains ALL human-readable names (pen name, member handles, device display
/// names, and share definitions) plus optional owner-signed `pen_slug_binding`
/// (`R3-ops-2`) and `allowed_relay_urls` (`L4`) so `hogman-registry` remains
/// provably payload-blind.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectorySnapshot {
    pub pen_name: String,
    pub pen_slug: String,
    pub members: BTreeMap<Ed25519PublicKey, MemberProfile>,
    pub shares: BTreeMap<String, ShareDefinition>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pen_slug_binding: Option<PenSlugBinding>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_relay_urls: Vec<String>,
    /// Optional Owner hybrid KEM encapsulation key (`X25519 + ML-KEM-768`, CBOR key 7,
    /// omitted when `None`) verified against Layer-0 `owner_ek_hash` before sealing
    /// member-initiated `device add` envelopes (`#4664`, `#4665`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_ek: Option<HybridKemPublicKey>,
    /// Permanently retired normalized handles mapped to the `member_id` that owned them
    /// (`handle -> member_id`, CBOR key `8`, omitted when empty, cap [`MAX_RETIRED_HANDLES`]).
    #[serde(
        default,
        skip_serializing_if = "BTreeMap::is_empty",
        serialize_with = "serialize_retired_handles",
        deserialize_with = "deserialize_retired_handles"
    )]
    pub retired_handles: BTreeMap<String, [u8; MEMBER_ID_LEN]>,
    /// Positive Unix timestamp (`> 0`) recording when `retired_handles` reached
    /// [`MAX_RETIRED_HANDLES`] during a revocation (CBOR key `9`, omitted when `None`).
    /// While `Some(_)`, new-handle creation fails closed until explicitly resolved by the owner.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handles_exhausted_at_unix: Option<i64>,
    /// Pen-level default hosting policy for non-owner desktop devices (CBOR key `10`).
    /// Defaults to `true` and MUST be omitted on the wire when `true`; explicit `10: true` is
    /// rejected fail-closed by canonical CBOR decoding. Encoded as `10: false` only when disabled.
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub members_can_host: bool,
}

impl Default for DirectorySnapshot {
    fn default() -> Self {
        Self {
            pen_name: String::new(),
            pen_slug: String::new(),
            members: BTreeMap::new(),
            shares: BTreeMap::new(),
            pen_slug_binding: None,
            allowed_relay_urls: Vec::new(),
            owner_ek: None,
            retired_handles: BTreeMap::new(),
            handles_exhausted_at_unix: None,
            members_can_host: true,
        }
    }
}

impl DirectorySnapshot {
    /// Returns `true` when the retired-handle exhaustion latch is active
    /// (`handles_exhausted_at_unix.is_some()`).
    #[inline]
    pub fn handles_exhausted(&self) -> bool {
        self.handles_exhausted_at_unix.is_some()
    }

    /// Returns `true` when Phase-B identity format is active on this snapshot
    /// (`!members.is_empty()` and every active member carries a `member_id`).
    #[inline]
    pub fn is_phase_b_identity_active(&self) -> bool {
        !self.members.is_empty() && self.members.values().all(|m| m.member_id.is_some())
    }

    /// Returns `true` when this snapshot carries any Phase-B identity metadata
    /// (`is_phase_b_identity_active()`, non-empty `retired_handles`, or
    /// `handles_exhausted_at_unix.is_some()`).
    #[inline]
    pub fn uses_phase_b_identity(&self) -> bool {
        self.is_phase_b_identity_active()
            || !self.retired_handles.is_empty()
            || self.handles_exhausted_at_unix.is_some()
    }

    /// Removes every public key in `revoked_pks` from `self.members`, and — ONLY when
    /// [`Self::uses_phase_b_identity`] is `true` — permanently retires
    /// `(norm_handle -> member_id)` into `self.retired_handles` for every removed device whose
    /// normalized handle has zero remaining active devices in `self.members`.
    ///
    /// When `self.retired_handles` is already at [`MAX_RETIRED_HANDLES`] (`512`), retains all
    /// existing 512 entries and sets `self.handles_exhausted_at_unix = Some(now_unix.max(1))` if
    /// unset. Never returns an error so revocation always succeeds.
    ///
    /// On Phase-A snapshots (`!self.uses_phase_b_identity()`), removes from `self.members` only
    /// and leaves `retired_handles` and `handles_exhausted_at_unix` untouched.
    pub fn remove_devices_and_retire_phase_b_handles(
        &mut self,
        revoked_pks: &[Ed25519PublicKey],
        now_unix: i64,
    ) {
        let phase_b = self.uses_phase_b_identity();
        let mut removed_handles: BTreeMap<String, [u8; MEMBER_ID_LEN]> = BTreeMap::new();
        for pk in revoked_pks {
            if let Some(profile) = self.members.remove(pk)
                && phase_b
                && let Some(member_id) = profile.member_id
                && member_id != [0u8; MEMBER_ID_LEN]
                && let Ok(norm_handle) = normalize_member_handle(&profile.handle)
            {
                removed_handles.entry(norm_handle).or_insert(member_id);
            }
        }
        if !phase_b || removed_handles.is_empty() {
            return;
        }
        let remaining_handles: BTreeSet<String> = self
            .members
            .values()
            .filter_map(|p| normalize_member_handle(&p.handle).ok())
            .collect();
        for (norm_handle, member_id) in removed_handles {
            if remaining_handles.contains(&norm_handle)
                || self.retired_handles.contains_key(&norm_handle)
            {
                continue;
            }
            if self.retired_handles.len() < MAX_RETIRED_HANDLES {
                self.retired_handles.insert(norm_handle, member_id);
            } else if self.handles_exhausted_at_unix.is_none() {
                self.handles_exhausted_at_unix = Some(now_unix.max(1));
            }
        }
    }

    /// Validates all Phase-B identity invariants across `members`, `retired_handles`, and
    /// `handles_exhausted_at_unix` (fail-closed on both encode and decode):
    /// 1. Every present `member_id` (active or retired) is non-zero (`!= [0u8; 16]`).
    /// 2. `retired_handles.len() <= MAX_RETIRED_HANDLES` (`512`) and every key is canonically
    ///    normalized (`normalize_member_handle(h) == Ok(h)`).
    /// 3. `handles_exhausted_at_unix`, when present, is strictly positive (`> 0`).
    /// 4. No mixed `Some`/`None` `member_id` states across `members`; when `retired_handles` is
    ///    non-empty or `handles_exhausted_at_unix.is_some()`, `is_phase_b_identity_active()` MUST
    ///    be `true`.
    /// 5. Within active `members` under Phase-B, all devices sharing a normalized handle carry the
    ///    exact same `member_id`, and distinct normalized handles carry distinct `member_id`s.
    /// 6. No handle key in `retired_handles` overlaps any active member's normalized handle.
    ///    (A retired handle's `member_id` value MAY match an active member's `member_id`, which
    ///    occurs after `hogman member rename`.)
    pub fn validate_identity_invariants(&self) -> Result<()> {
        if let Some(ts) = self.handles_exhausted_at_unix
            && ts <= 0
        {
            return Err(DagError::CanonicalCbor(format!(
                "DirectorySnapshot.handles_exhausted_at_unix must be > 0, got {ts}"
            )));
        }

        if self.retired_handles.len() > MAX_RETIRED_HANDLES {
            return Err(DagError::CanonicalCbor(format!(
                "DirectorySnapshot.retired_handles exceeds maximum of {MAX_RETIRED_HANDLES} entries (got {})",
                self.retired_handles.len()
            )));
        }
        for (handle, member_id) in &self.retired_handles {
            let norm = normalize_member_handle(handle)?;
            if norm != *handle {
                return Err(DagError::CanonicalCbor(format!(
                    "DirectorySnapshot.retired_handles handle {handle:?} is not canonically normalized"
                )));
            }
            if *member_id == [0u8; MEMBER_ID_LEN] {
                return Err(DagError::CanonicalCbor(format!(
                    "DirectorySnapshot.retired_handles[{handle:?}] member_id must not be all-zero"
                )));
            }
        }

        let mut some_count = 0usize;
        let mut none_count = 0usize;
        for profile in self.members.values() {
            match profile.member_id {
                Some(id) => {
                    if id == [0u8; MEMBER_ID_LEN] {
                        return Err(DagError::CanonicalCbor(
                            "MemberProfile.member_id must not be all-zero".to_owned(),
                        ));
                    }
                    some_count += 1;
                }
                None => {
                    none_count += 1;
                }
            }
        }

        if some_count > 0 && none_count > 0 {
            return Err(DagError::CanonicalCbor(
                "DirectorySnapshot.members cannot mix Some and None member_id values".to_owned(),
            ));
        }

        if (!self.retired_handles.is_empty() || self.handles_exhausted_at_unix.is_some())
            && !self.is_phase_b_identity_active()
        {
            return Err(DagError::CanonicalCbor(
                "DirectorySnapshot cannot carry retired_handles or handles_exhausted_at_unix without active Phase-B member_ids"
                    .to_owned(),
            ));
        }

        if some_count > 0 {
            let mut handle_to_mid: BTreeMap<String, [u8; MEMBER_ID_LEN]> = BTreeMap::new();
            let mut mid_to_handle: BTreeMap<[u8; MEMBER_ID_LEN], String> = BTreeMap::new();
            for profile in self.members.values() {
                let norm_handle = normalize_member_handle(&profile.handle)?;
                let mid = profile.member_id.expect("all members have Some(member_id)");
                if let Some(&prev_mid) = handle_to_mid.get(&norm_handle) {
                    if prev_mid != mid {
                        return Err(DagError::CanonicalCbor(format!(
                            "DirectorySnapshot active members with handle {norm_handle:?} have conflicting member_id values"
                        )));
                    }
                } else {
                    handle_to_mid.insert(norm_handle.clone(), mid);
                }
                if let Some(prev_handle) = mid_to_handle.get(&mid) {
                    if *prev_handle != norm_handle {
                        return Err(DagError::CanonicalCbor(format!(
                            "DirectorySnapshot active members with distinct handles {prev_handle:?} and {norm_handle:?} share the same member_id"
                        )));
                    }
                } else {
                    mid_to_handle.insert(mid, norm_handle);
                }
            }

            for retired_handle in self.retired_handles.keys() {
                if handle_to_mid.contains_key(retired_handle) {
                    return Err(DagError::CanonicalCbor(format!(
                        "DirectorySnapshot handle {retired_handle:?} cannot appear in both active members and retired_handles"
                    )));
                }
            }
        }

        Ok(())
    }

    /// Validates all human-readable display fields, optional `pen_slug_binding`,
    /// `allowed_relay_urls`, `owner_ek`, and Layer-1 identity invariants in this snapshot.
    pub fn validate_display_fields(&self) -> Result<()> {
        validate_directory_display_str("pen_name", &self.pen_name)?;
        validate_directory_display_str("pen_slug", &self.pen_slug)?;
        for profile in self.members.values() {
            validate_directory_display_str("member.handle", &profile.handle)?;
            validate_directory_display_str("member.device_name", &profile.device_name)?;
        }
        for (key, share) in &self.shares {
            validate_directory_display_str("share.key", key)?;
            validate_directory_display_str("share.share_slug", &share.share_slug)?;
            validate_directory_display_str("share.display_name", &share.display_name)?;
        }
        self.validate_pen_slug_binding_shape()?;
        self.validate_allowed_relay_urls()?;
        if let Some(ref ek) = self.owner_ek {
            validate_x25519_public_key(&ek.ek_x25519)?;
            validate_mlkem_ek(&ek.ek_mlkem)?;
        }
        self.validate_identity_invariants()?;
        Ok(())
    }

    /// Validates structural well-formedness of `pen_slug_binding` when present
    /// (slug grammar, positive `owner_epoch`, supported `sig_alg`, 64-byte signature,
    /// and equality with `self.pen_slug` whenever `self.pen_slug` is non-empty).
    pub fn validate_pen_slug_binding_shape(&self) -> Result<()> {
        if let Some(ref binding) = self.pen_slug_binding {
            validate_pen_slug(&binding.pen_slug)?;
            if !self.pen_slug.is_empty() && binding.pen_slug != self.pen_slug {
                return Err(DagError::InvalidName(format!(
                    "pen_slug_binding.pen_slug {:?} does not match directory pen_slug {:?}",
                    binding.pen_slug, self.pen_slug
                )));
            }
            if binding.owner_epoch < 1 {
                return Err(DagError::InvalidLog(
                    "pen_slug_binding owner_epoch must be >= 1".to_owned(),
                ));
            }
            if binding.sig_alg != SigAlg::Ed25519 {
                return Err(DagError::Crypto(format!(
                    "unsupported pen_slug_binding sig_alg {:?}",
                    binding.sig_alg
                )));
            }
            if binding.signature.len() != ED25519_SIG_LEN {
                return Err(DagError::InvalidKey(format!(
                    "pen_slug_binding signature must be {ED25519_SIG_LEN} bytes, got {}",
                    binding.signature.len()
                )));
            }
        }
        Ok(())
    }

    /// Validates `allowed_relay_urls` (`<= 8` unique strictly `https://` DNS relay URLs, `L4`).
    pub fn validate_allowed_relay_urls(&self) -> Result<()> {
        if self.allowed_relay_urls.len() > MAX_DIRECTORY_RELAY_URLS {
            return Err(DagError::InvalidName(format!(
                "allowed_relay_urls exceeds maximum of {MAX_DIRECTORY_RELAY_URLS} URLs (got {})",
                self.allowed_relay_urls.len()
            )));
        }
        let mut seen = BTreeSet::new();
        for url in &self.allowed_relay_urls {
            validate_relay_url(url)?;
            let normalized = url.trim_end_matches('/');
            if !seen.insert(normalized) {
                return Err(DagError::InvalidName(format!(
                    "duplicate relay URL {url:?} in DirectorySnapshot.allowed_relay_urls"
                )));
            }
        }
        Ok(())
    }
}

impl CanonicalCbor for DirectorySnapshot {
    fn to_cbor_value(&self) -> Result<Value> {
        self.validate_identity_invariants()?;

        let mut members_arr = Vec::with_capacity(self.members.len());
        for (pk, profile) in &self.members {
            let mut item = CborMapBuilder::new();
            item.insert(0, cbor_bytes(pk.as_bytes().as_slice()))
                .insert(1, profile.to_cbor_value()?);
            members_arr.push(item.build());
        }

        let mut shares_arr = Vec::with_capacity(self.shares.len());
        for (key, share) in &self.shares {
            let mut item = CborMapBuilder::new();
            item.insert(0, cbor_text(key))
                .insert(1, share.to_cbor_value()?);
            shares_arr.push(item.build());
        }

        let binding_val = match &self.pen_slug_binding {
            Some(b) => Some(b.to_cbor_value()?),
            None => None,
        };
        let relays_val = if self.allowed_relay_urls.is_empty() {
            None
        } else {
            Some(Value::Array(
                self.allowed_relay_urls.iter().map(cbor_text).collect(),
            ))
        };
        let owner_ek_val = match &self.owner_ek {
            Some(ek) => {
                validate_x25519_public_key(&ek.ek_x25519)?;
                validate_mlkem_ek(&ek.ek_mlkem)?;
                Some(ek.to_cbor_value()?)
            }
            None => None,
        };
        let retired_val = if self.retired_handles.is_empty() {
            None
        } else {
            let mut arr = Vec::with_capacity(self.retired_handles.len());
            for (handle, member_id) in &self.retired_handles {
                let mut item = CborMapBuilder::new();
                item.insert(0, cbor_text(handle))
                    .insert(1, cbor_bytes(member_id.as_slice()));
                arr.push(item.build());
            }
            Some(Value::Array(arr))
        };
        let exhausted_val = self.handles_exhausted_at_unix.map(cbor_i64);

        let mut map = CborMapBuilder::new();
        map.insert(0, cbor_text(&self.pen_name))
            .insert(1, cbor_text(&self.pen_slug))
            .insert(2, Value::Array(members_arr))
            .insert(4, Value::Array(shares_arr))
            .insert_opt(5, binding_val)
            .insert_opt(6, relays_val)
            .insert_opt(7, owner_ek_val)
            .insert_opt(8, retired_val)
            .insert_opt(9, exhausted_val)
            .insert_opt(10, (!self.members_can_host).then_some(Value::Bool(false)));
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

        let pen_slug_binding = match r.take_optional(5) {
            Some(v) => Some(PenSlugBinding::from_cbor_value(v)?),
            None => None,
        };

        let mut allowed_relay_urls = Vec::new();
        if let Some(relays_val) = r.take_optional(6) {
            for item in crate::cbor::expect_array(relays_val)? {
                allowed_relay_urls.push(expect_text(item)?.to_owned());
            }
        }

        let owner_ek = match r.take_optional(7) {
            Some(v) => {
                let ek = HybridKemPublicKey::from_cbor_value(v)?;
                validate_x25519_public_key(&ek.ek_x25519)?;
                validate_mlkem_ek(&ek.ek_mlkem)?;
                Some(ek)
            }
            None => None,
        };

        let mut retired_handles = BTreeMap::new();
        if let Some(retired_val) = r.take_optional(8) {
            let items = crate::cbor::expect_array(retired_val)?;
            if items.is_empty() {
                return Err(DagError::CanonicalCbor(
                    "DirectorySnapshot.retired_handles must be omitted when empty".to_owned(),
                ));
            }
            if items.len() > MAX_RETIRED_HANDLES {
                return Err(DagError::CanonicalCbor(format!(
                    "DirectorySnapshot.retired_handles exceeds maximum of {MAX_RETIRED_HANDLES} entries (got {})",
                    items.len()
                )));
            }
            let mut prev_retired: Option<String> = None;
            for item in items {
                let mut ir = CborMapReader::new(item)?;
                let handle = expect_text(ir.take_required(0)?)?.to_owned();
                let member_id = expect_fixed_bytes::<MEMBER_ID_LEN>(ir.take_required(1)?)?;
                ir.finish()?;
                if let Some(ref prev) = prev_retired
                    && handle.as_str() <= prev.as_str()
                {
                    return Err(DagError::CanonicalCbor(
                        "DirectorySnapshot.retired_handles must be strictly sorted and unique"
                            .to_owned(),
                    ));
                }
                prev_retired = Some(handle.clone());
                retired_handles.insert(handle, member_id);
            }
        }

        let handles_exhausted_at_unix = match r.take_optional(9) {
            Some(v) => {
                let ts = expect_i64(v)?;
                if ts <= 0 {
                    return Err(DagError::CanonicalCbor(format!(
                        "DirectorySnapshot.handles_exhausted_at_unix must be > 0, got {ts}"
                    )));
                }
                Some(ts)
            }
            None => None,
        };

        let members_can_host = match r.take_optional(10) {
            Some(v) => {
                if expect_bool(v)? {
                    return Err(DagError::CanonicalCbor(
                        "DirectorySnapshot key 10 (members_can_host) must be omitted when true"
                            .to_owned(),
                    ));
                }
                false
            }
            None => true,
        };

        r.finish()?;
        let snapshot = Self {
            pen_name,
            pen_slug,
            members,
            shares,
            pen_slug_binding,
            allowed_relay_urls,
            owner_ek,
            retired_handles,
            handles_exhausted_at_unix,
            members_can_host,
        };
        snapshot.validate_identity_invariants()?;
        Ok(snapshot)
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

impl EncryptedDirectory {
    /// Strictly validates ciphertext bounds (`AEAD_TAG_LEN..=MAX_DIRECTORY_CIPHERTEXT_BYTES`),
    /// failing closed without truncation on undersized or oversized payloads.
    pub fn validate(&self) -> Result<()> {
        validate_directory_ciphertext_len(self.ciphertext.len())
    }
}

fn validate_directory_ciphertext_len(len: usize) -> Result<()> {
    if len < AEAD_TAG_LEN {
        return Err(DagError::Crypto(
            "EncryptedDirectory ciphertext shorter than Poly1305 tag".to_owned(),
        ));
    }
    if len > MAX_DIRECTORY_CIPHERTEXT_BYTES {
        return Err(DagError::Crypto(format!(
            "EncryptedDirectory ciphertext length {len} exceeds maximum {MAX_DIRECTORY_CIPHERTEXT_BYTES} bytes"
        )));
    }
    Ok(())
}

impl CanonicalCbor for EncryptedDirectory {
    fn to_cbor_value(&self) -> Result<Value> {
        self.validate()?;
        let mut map = CborMapBuilder::new();
        map.insert(0, cbor_bytes(self.nonce.as_slice()))
            .insert(1, cbor_bytes(self.ciphertext.as_slice()));
        Ok(map.build())
    }

    fn from_cbor_value(value: &Value) -> Result<Self> {
        let mut r = CborMapReader::new(value)?;
        let nonce = expect_fixed_bytes::<XCHACHA20_NONCE_LEN>(r.take_required(0)?)?;
        let ct = expect_bytes(r.take_required(1)?)?;
        r.finish()?;
        validate_directory_ciphertext_len(ct.len())?;
        Ok(Self {
            nonce,
            ciphertext: ct.to_vec(),
        })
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
    let ciphertext_len = plaintext
        .len()
        .checked_add(AEAD_TAG_LEN)
        .ok_or_else(|| DagError::Crypto("directory plaintext length overflow".to_owned()))?;
    validate_directory_ciphertext_len(ciphertext_len)?;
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
    encrypted.validate()?;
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
