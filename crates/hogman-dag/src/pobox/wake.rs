//! Bot-authenticated, content-blind PO Box wake configuration wire types,
//! strict secret-free URL/header/body validators, canonical int-keyed CBOR codec,
//! and domain-separated path fingerprinting (Design v2.1).
//!
//! Security invariants:
//! - Every secret-bearing type (`WakeUpsertConfig`, `WakeAction`, `SignedWakeConfig`,
//!   `ParsedWakeUrl`) implements `Zeroize` + `Drop` + `ZeroizeOnDrop` and manually
//!   redacts `Debug` so raw URLs, paths/queries, `Authorization`/`Accept` headers, and
//!   `static_body` bytes are never formatted.
//! - Every validator and decoder returns strictly secret-free `DagError` messages:
//!   raw `target_url`, `authorization`, `accept`, and `static_body` are NEVER
//!   interpolated into error strings.
//! - `SignedWakeConfig` binds `group_id`, `bot_device_pubkey`, and `waker_device_pubkey`
//!   under `POBOX_WAKE_CONFIG_DOMAIN` and travels strictly inside per-waker hybrid-KEM
//!   `MailScope::Direct` envelopes (`MailBody::WakeConfig = 5`, NEVER `GMK`).

use std::fmt;

use ciborium::Value;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use super::types::{
    MailBody, MailScope, POBOX_CLOCK_SKEW_SECS, SignedMailPayload, ensure_bounded_cbor,
};
use crate::cbor::{
    CanonicalCbor, CborMapBuilder, CborMapReader, cbor_bytes, cbor_i64, cbor_text, cbor_u16,
    cbor_u32, cbor_u64, decode_canonical_value_int_keys, encode_canonical_value_int_keys_owned,
    expect_bytes, expect_fixed_bytes, expect_i64, expect_text, expect_u16, expect_u32, expect_u64,
    zeroize_cbor_value,
};
use crate::crypto::{Ed25519PublicKey, Ed25519SecretKey, Ed25519Signature, GroupId};
use crate::names::{MAX_DNS_LABEL_LEN, MAX_FQDN_LEN, is_rfc1123_lower_label};
use crate::{DagError, ED25519_PK_LEN, ED25519_SIG_LEN, GROUP_ID_LEN, Result};

/// Signature domain separator for `SignedWakeConfig`.
pub const POBOX_WAKE_CONFIG_DOMAIN: &[u8] = b"hogman-pobox-wake-config-v1";

/// BLAKE3 `derive_key` context for non-reversible 8-hex wake URL path/query fingerprints.
pub const WAKE_PATH_FP_CONTEXT: &str = "hogman-wake-path-fp-v1";

/// Wire schema version for `SignedWakeConfig`.
pub const WAKE_CONFIG_VERSION: u16 = 1;

/// Hard canonical CBOR byte ceiling for `SignedWakeConfig` (fits in the smallest 4 KiB bucket).
pub const MAX_WAKE_CONFIG_BYTES: usize = 4096;

/// Maximum expiry horizon for `SignedWakeConfig.expires_at_unix` (365 days).
pub const MAX_WAKE_CONFIG_TTL_SECS: i64 = 365 * 86_400;

/// Maximum UTF-8 / ASCII byte length for `WakeUpsertConfig.target_url`.
pub const MAX_WAKE_TARGET_URL_BYTES: usize = 1024;

/// Maximum ASCII byte length for `WakeUpsertConfig.authorization`.
pub const MAX_WAKE_AUTHORIZATION_BYTES: usize = 512;

/// Maximum ASCII byte length for `WakeUpsertConfig.accept`.
pub const MAX_WAKE_ACCEPT_BYTES: usize = 128;

/// Minimum byte length for `WakeUpsertConfig.static_body` (`"{}"`).
pub const MIN_WAKE_STATIC_BODY_BYTES: usize = 2;

/// Maximum byte length for `WakeUpsertConfig.static_body`.
pub const MAX_WAKE_STATIC_BODY_BYTES: usize = 512;

/// Maximum JSON container nesting depth (`{...}` / `[...]`) permitted in `static_body`.
pub const MAX_WAKE_STATIC_BODY_JSON_DEPTH: usize = 16;

/// Minimum advisory cooldown interval between wake POSTs (seconds).
pub const WAKE_MIN_INTERVAL_MIN_SECS: u32 = 30;

/// Maximum advisory cooldown interval between wake POSTs (seconds).
pub const WAKE_MIN_INTERVAL_MAX_SECS: u32 = 86_400;

/// Default advisory cooldown interval between wake POSTs (seconds).
pub const WAKE_DEFAULT_MIN_INTERVAL_SECS: u32 = 60;

/// Minimum advisory daily wake ceiling.
pub const WAKE_MAX_PER_DAY_MIN: u32 = 1;

/// Maximum advisory daily wake ceiling.
pub const WAKE_MAX_PER_DAY_MAX: u32 = 500;

/// Default advisory daily wake ceiling.
pub const WAKE_DEFAULT_MAX_PER_DAY: u32 = 100;

const WAKE_ACTION_UPSERT_TAG: u16 = 1;
const WAKE_ACTION_CLEAR_TAG: u16 = 2;

/// Parsed, normalized components of a validated wake webhook URL.
///
/// `Debug` redacts `normalized_path_and_query` because webhook providers often embed
/// live bearer credentials inside URL paths or query parameters.
#[derive(Clone, PartialEq, Eq)]
pub struct ParsedWakeUrl {
    /// Lowercase ASCII LDH / punycode hostname (single trailing DNS dot stripped).
    pub url_host: String,
    /// Normalized path and optional `?query` (at least `"/"`).
    pub normalized_path_and_query: String,
}

impl fmt::Debug for ParsedWakeUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ParsedWakeUrl")
            .field("url_host", &self.url_host)
            .field(
                "normalized_path_and_query_len",
                &self.normalized_path_and_query.len(),
            )
            .finish_non_exhaustive()
    }
}

impl Zeroize for ParsedWakeUrl {
    fn zeroize(&mut self) {
        self.url_host.zeroize();
        self.normalized_path_and_query.zeroize();
    }
}

impl Drop for ParsedWakeUrl {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for ParsedWakeUrl {}

/// Bot-supplied wake hook configuration carried by `WakeAction::Upsert`.
///
/// `Debug` is manually redacted so raw `target_url`, `authorization`, `accept`, and
/// `static_body` are never formatted.
#[derive(Clone, PartialEq, Eq)]
pub struct WakeUpsertConfig {
    pub target_url: String,
    pub authorization: Option<String>,
    pub accept: Option<String>,
    pub static_body: Vec<u8>,
    pub min_interval_secs: u32,
    pub max_per_day: u32,
    pub expires_at_unix: Option<i64>,
}

impl fmt::Debug for WakeUpsertConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WakeUpsertConfig")
            .field("target_url_len", &self.target_url.len())
            .field("has_authorization", &self.authorization.is_some())
            .field("has_accept", &self.accept.is_some())
            .field("static_body_len", &self.static_body.len())
            .field("min_interval_secs", &self.min_interval_secs)
            .field("max_per_day", &self.max_per_day)
            .field("expires_at_unix", &self.expires_at_unix)
            .finish_non_exhaustive()
    }
}

impl Zeroize for WakeUpsertConfig {
    fn zeroize(&mut self) {
        self.target_url.zeroize();
        if let Some(ref mut auth) = self.authorization {
            auth.zeroize();
        }
        self.authorization = None;
        if let Some(ref mut acc) = self.accept {
            acc.zeroize();
        }
        self.accept = None;
        self.static_body.zeroize();
        self.min_interval_secs.zeroize();
        self.max_per_day.zeroize();
        if let Some(ref mut exp) = self.expires_at_unix {
            exp.zeroize();
        }
        self.expires_at_unix = None;
    }
}

impl Drop for WakeUpsertConfig {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for WakeUpsertConfig {}

/// Action encoded inside a [`SignedWakeConfig`] (wire tag `1` = `Upsert`, `2` = `Clear`).
#[derive(Clone, PartialEq, Eq)]
pub enum WakeAction {
    Upsert(WakeUpsertConfig),
    Clear,
}

impl fmt::Debug for WakeAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Upsert(cfg) => f.debug_tuple("Upsert").field(cfg).finish(),
            Self::Clear => f.write_str("Clear"),
        }
    }
}

impl Zeroize for WakeAction {
    fn zeroize(&mut self) {
        match self {
            Self::Upsert(cfg) => cfg.zeroize(),
            Self::Clear => {}
        }
    }
}

impl Drop for WakeAction {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for WakeAction {}

/// Bot-signed wake configuration wire payload carried inside `MailBody::WakeConfig(Vec<u8>)`.
///
/// Bound to `(group_id, bot_device_pubkey, waker_device_pubkey, config_seq)` under
/// [`POBOX_WAKE_CONFIG_DOMAIN`] so a compromised waker cannot forward a decrypted hook to
/// another waker and claim bot authorization.
#[derive(Clone, PartialEq, Eq)]
pub struct SignedWakeConfig {
    pub version: u16,
    pub group_id: GroupId,
    pub bot_device_pubkey: Ed25519PublicKey,
    pub waker_device_pubkey: Ed25519PublicKey,
    pub config_seq: u64,
    pub action: WakeAction,
    pub sig: Ed25519Signature,
}

impl fmt::Debug for SignedWakeConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignedWakeConfig")
            .field("version", &self.version)
            .field("group_id", &self.group_id)
            .field("bot_device_pubkey", &self.bot_device_pubkey)
            .field("waker_device_pubkey", &self.waker_device_pubkey)
            .field("config_seq", &self.config_seq)
            .field("action", &self.action)
            .finish_non_exhaustive()
    }
}

impl Zeroize for SignedWakeConfig {
    fn zeroize(&mut self) {
        self.action.zeroize();
        self.config_seq.zeroize();
        self.sig.0.zeroize();
    }
}

impl Drop for SignedWakeConfig {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for SignedWakeConfig {}

fn is_blocked_wake_host(host: &str) -> bool {
    host == "localhost"
        || host == "home.arpa"
        || host.ends_with(".localhost")
        || host.ends_with(".local")
        || host.ends_with(".internal")
        || host.ends_with(".home.arpa")
        || matches!(
            host,
            "metadata"
                | "metadata.google.internal"
                | "metadata.goog"
                | "metadata.azure.com"
                | "instance-data"
                | "instance-data.ec2.internal"
                | "metadata.tencentyun.com"
                | "metadata.packet.net"
        )
        || host.ends_with(".metadata.google.internal")
        || host.ends_with(".metadata.goog")
}

fn is_dot_path_segment(seg: &str) -> bool {
    seg == "."
        || seg == ".."
        || seg.eq_ignore_ascii_case("%2e")
        || seg.eq_ignore_ascii_case(".%2e")
        || seg.eq_ignore_ascii_case("%2e.")
        || seg.eq_ignore_ascii_case("%2e%2e")
}

/// Strictly validates a wake webhook `target_url` without interpolating any raw URL content
/// into returned errors.
///
/// Enforces:
/// - `1..=1024` bytes, every byte printable non-space ASCII `0x21..=0x7E` (no Unicode/IDN,
///   whitespace, control chars, NUL, or BiDi controls)
/// - No `#` fragment and no `\` backslash
/// - Exact lowercase `https://` scheme prefix
/// - Non-empty authority with no `@` userinfo (`@` is allowed in path/query) and no `[`/`]`
/// - Port omitted or strictly `:443` (no multiple `:`, no leading zeros)
/// - Lowercase ASCII LDH / punycode hostname (`xn--...` preserved verbatim), at most one
///   trailing `.` stripped, `1..=253` bytes, `>= 2` labels of `1..=63` bytes matching
///   `is_rfc1123_lower_label`, non-numeric/non-`0x` TLD, not parseable as `IpAddr`
/// - Rejects `localhost`, `*.localhost`, `*.local`, `*.internal`, `*.home.arpa`, `home.arpa`,
///   and cloud metadata hostnames
/// - Rejects `.`/`..` (and `%2e` dot-segment encodings) and WHATWG-mutated path characters
///   (`"`, `<`, `>`, `` ` ``, `{`, `}`)
pub fn validate_wake_target_url(raw: &str) -> Result<ParsedWakeUrl> {
    if raw.is_empty() {
        return Err(DagError::InvalidConfig(
            "wake target URL must not be empty".to_owned(),
        ));
    }
    if raw.len() > MAX_WAKE_TARGET_URL_BYTES {
        return Err(DagError::InvalidConfig(format!(
            "wake target URL length {} exceeds maximum {MAX_WAKE_TARGET_URL_BYTES}",
            raw.len()
        )));
    }
    if !raw.bytes().all(|b| (0x21..=0x7E).contains(&b)) {
        return Err(DagError::InvalidConfig(
            "wake target URL must contain only printable non-space ASCII characters".to_owned(),
        ));
    }
    if raw.contains('#') || raw.contains('\\') {
        return Err(DagError::InvalidConfig(
            "wake target URL must not contain '#' fragments or '\\' backslashes".to_owned(),
        ));
    }
    let Some(rest) = raw.strip_prefix("https://") else {
        return Err(DagError::InvalidConfig(
            "wake target URL must start with lowercase https://".to_owned(),
        ));
    };

    let auth_end = rest.find(['/', '?']).unwrap_or(rest.len());
    let authority = &rest[..auth_end];
    let remainder = &rest[auth_end..];

    if authority.is_empty() {
        return Err(DagError::InvalidConfig(
            "wake target URL must specify a non-empty authority".to_owned(),
        ));
    }
    if authority.contains('@') {
        return Err(DagError::InvalidConfig(
            "wake target URL authority must not contain userinfo".to_owned(),
        ));
    }
    if authority.contains('[') || authority.contains(']') {
        return Err(DagError::InvalidConfig(
            "wake target URL authority must not contain IPv6 bracket literals".to_owned(),
        ));
    }

    let (host_raw, port_opt) = match authority.split_once(':') {
        Some((h, p)) => {
            if p.contains(':') {
                return Err(DagError::InvalidConfig(
                    "wake target URL authority must not contain multiple ':' characters".to_owned(),
                ));
            }
            (h, Some(p))
        }
        None => (authority, None),
    };
    if let Some(port) = port_opt
        && port != "443"
    {
        return Err(DagError::InvalidConfig(
            "wake target URL port must be omitted or strictly 443".to_owned(),
        ));
    }

    let host_lower = Zeroizing::new(host_raw.to_ascii_lowercase());
    let host = host_lower.strip_suffix('.').unwrap_or(host_lower.as_str());
    if host.is_empty() || host.len() > MAX_FQDN_LEN {
        return Err(DagError::InvalidConfig(format!(
            "wake target URL hostname must be 1..={MAX_FQDN_LEN} bytes"
        )));
    }
    if host.parse::<std::net::IpAddr>().is_ok() {
        return Err(DagError::InvalidConfig(
            "wake target URL hostname must not be an IP address literal".to_owned(),
        ));
    }

    let mut label_count = 0usize;
    let mut last_label = "";
    for label in host.split('.') {
        if label.is_empty() || label.len() > MAX_DNS_LABEL_LEN || !is_rfc1123_lower_label(label) {
            return Err(DagError::InvalidConfig(
                "wake target URL hostname contains an invalid ASCII LDH label".to_owned(),
            ));
        }
        label_count += 1;
        last_label = label;
    }
    if label_count < 2 {
        return Err(DagError::InvalidConfig(
            "wake target URL hostname must contain at least two DNS labels".to_owned(),
        ));
    }
    if last_label.bytes().all(|b| b.is_ascii_digit()) || last_label.starts_with("0x") {
        return Err(DagError::InvalidConfig(
            "wake target URL hostname must not use a numeric or hex TLD".to_owned(),
        ));
    }
    if is_blocked_wake_host(host) {
        return Err(DagError::InvalidConfig(
            "wake target URL hostname is a blocked local, internal, or metadata domain".to_owned(),
        ));
    }

    let (path, query_opt) = if remainder.is_empty() {
        ("/", None)
    } else if let Some(q) = remainder.strip_prefix('?') {
        ("/", Some(q))
    } else {
        debug_assert!(remainder.starts_with('/'));
        match remainder.split_once('?') {
            Some((p, q)) => (p, Some(q)),
            None => (remainder, None),
        }
    };

    if path
        .bytes()
        .any(|b| matches!(b, b'"' | b'<' | b'>' | b'`' | b'{' | b'}'))
    {
        return Err(DagError::InvalidConfig(
            "wake target URL path contains forbidden character".to_owned(),
        ));
    }
    for seg in path[1..].split('/') {
        if is_dot_path_segment(seg) {
            return Err(DagError::InvalidConfig(
                "wake target URL path must not contain '.' or '..' segments".to_owned(),
            ));
        }
    }

    let normalized_path_and_query = match query_opt {
        Some(q) => format!("{path}?{q}"),
        None => path.to_owned(),
    };

    Ok(ParsedWakeUrl {
        url_host: host.to_owned(),
        normalized_path_and_query,
    })
}

fn validate_wake_header_value(raw: &str, max_bytes: usize, label: &str) -> Result<()> {
    if raw.is_empty() || raw.len() > max_bytes {
        return Err(DagError::InvalidConfig(format!(
            "wake {label} header length {} must be in 1..={max_bytes}",
            raw.len()
        )));
    }
    if !raw.bytes().all(|b| (0x20..=0x7E).contains(&b)) {
        return Err(DagError::InvalidConfig(format!(
            "wake {label} header must contain only printable ASCII characters"
        )));
    }
    if raw.starts_with(' ') || raw.ends_with(' ') {
        return Err(DagError::InvalidConfig(format!(
            "wake {label} header must not have leading or trailing spaces"
        )));
    }
    Ok(())
}

/// Strictly validates `WakeUpsertConfig.authorization` (`1..=512` printable ASCII bytes,
/// no leading/trailing space, zero CR/LF/NUL/controls, secret-free errors).
pub fn validate_wake_authorization(raw: &str) -> Result<()> {
    validate_wake_header_value(raw, MAX_WAKE_AUTHORIZATION_BYTES, "authorization")
}

/// Strictly validates `WakeUpsertConfig.accept` (`1..=128` printable ASCII bytes,
/// no leading/trailing space, zero CR/LF/NUL/controls, secret-free errors).
pub fn validate_wake_accept(raw: &str) -> Result<()> {
    validate_wake_header_value(raw, MAX_WAKE_ACCEPT_BYTES, "accept")
}

/// Iteratively verifies that UTF-8 JSON `bytes` do not nest `{...}` / `[...]` containers
/// deeper than `max_depth` without any recursion (defeating stack-overflow poison pills).
///
/// Ignores brackets/braces inside quoted JSON string literals and backslash escapes, and
/// returns strictly secret-free errors.
pub fn validate_json_nesting_depth(bytes: &[u8], max_depth: usize) -> Result<()> {
    if std::str::from_utf8(bytes).is_err() {
        return Err(DagError::InvalidConfig(
            "JSON payload is not valid UTF-8".to_owned(),
        ));
    }
    let mut stack: Vec<u8> = Vec::with_capacity(max_depth.min(64));
    let mut in_string = false;
    let mut escaped = false;

    for &b in bytes {
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'{' => {
                if stack.len() >= max_depth {
                    return Err(DagError::InvalidConfig(format!(
                        "JSON nesting depth exceeds maximum {max_depth}"
                    )));
                }
                stack.push(b'}');
            }
            b'[' => {
                if stack.len() >= max_depth {
                    return Err(DagError::InvalidConfig(format!(
                        "JSON nesting depth exceeds maximum {max_depth}"
                    )));
                }
                stack.push(b']');
            }
            b'}' | b']' if stack.pop() != Some(b) => {
                return Err(DagError::InvalidConfig(
                    "mismatched or unexpected closing JSON delimiter".to_owned(),
                ));
            }
            _ => {}
        }
    }
    if in_string || !stack.is_empty() {
        return Err(DagError::InvalidConfig(
            "unterminated JSON container or string".to_owned(),
        ));
    }
    Ok(())
}

fn zeroize_json_value(v: serde_json::Value) {
    match v {
        serde_json::Value::String(mut s) => s.zeroize(),
        serde_json::Value::Array(items) => {
            for item in items {
                zeroize_json_value(item);
            }
        }
        serde_json::Value::Object(map) => {
            for (mut key, val) in map {
                key.zeroize();
                zeroize_json_value(val);
            }
        }
        serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::Number(_) => {}
    }
}

/// Strictly validates `WakeUpsertConfig.static_body`:
/// - `2..=512` bytes, valid UTF-8
/// - JSON container nesting depth `<= 16`
/// - Valid JSON object (`{...}`)
/// - Consumes and recursively zeroizes the parsed `serde_json::Value` (including owned
///   object keys and string values) before returning
/// - Never interpolates raw body content into error strings
pub fn validate_wake_static_body(bytes: &[u8]) -> Result<()> {
    if bytes.len() < MIN_WAKE_STATIC_BODY_BYTES || bytes.len() > MAX_WAKE_STATIC_BODY_BYTES {
        return Err(DagError::InvalidConfig(format!(
            "wake static_body length {} must be in {MIN_WAKE_STATIC_BODY_BYTES}..={MAX_WAKE_STATIC_BODY_BYTES}",
            bytes.len()
        )));
    }
    if std::str::from_utf8(bytes).is_err() {
        return Err(DagError::InvalidConfig(
            "wake static_body must be valid UTF-8".to_owned(),
        ));
    }
    validate_json_nesting_depth(bytes, MAX_WAKE_STATIC_BODY_JSON_DEPTH)?;
    let parsed: serde_json::Value = serde_json::from_slice(bytes)
        .map_err(|_| DagError::InvalidConfig("wake static_body is not valid JSON".to_owned()))?;
    let is_object = parsed.is_object();
    zeroize_json_value(parsed);
    if !is_object {
        return Err(DagError::InvalidConfig(
            "wake static_body must be a JSON object".to_owned(),
        ));
    }
    Ok(())
}

/// Computes the domain-separated 8-hex non-reversible wake URL path/query fingerprint:
/// `hex(BLAKE3::derive_key("hogman-wake-path-fp-v1", group_id || bot_device_pubkey || normalized_path_and_query)[..4])`.
pub fn compute_wake_path_fp(
    group_id: &GroupId,
    bot_device_pubkey: &Ed25519PublicKey,
    normalized_path_and_query: &str,
) -> String {
    let mut input = Zeroizing::new(Vec::with_capacity(
        GROUP_ID_LEN + ED25519_PK_LEN + normalized_path_and_query.len(),
    ));
    input.extend_from_slice(group_id.as_bytes());
    input.extend_from_slice(bot_device_pubkey.as_bytes());
    input.extend_from_slice(normalized_path_and_query.as_bytes());
    let derived = Zeroizing::new(blake3::derive_key(WAKE_PATH_FP_CONTEXT, &input));
    hex::encode(&derived[..4])
}

impl SignedWakeConfig {
    fn encode_body_map(&self, include_sig: bool) -> Result<Value> {
        let mut map = CborMapBuilder::new();
        map.insert(1, cbor_u16(self.version))
            .insert(2, cbor_bytes(self.group_id.as_bytes().as_slice()))
            .insert(3, cbor_bytes(self.bot_device_pubkey.as_bytes().as_slice()))
            .insert(
                4,
                cbor_bytes(self.waker_device_pubkey.as_bytes().as_slice()),
            )
            .insert(5, cbor_u64(self.config_seq));
        match &self.action {
            WakeAction::Upsert(cfg) => {
                map.insert(6, cbor_u16(WAKE_ACTION_UPSERT_TAG))
                    .insert(7, cbor_text(cfg.target_url.clone()))
                    .insert_opt(8, cfg.authorization.as_ref().cloned().map(cbor_text))
                    .insert_opt(9, cfg.accept.as_ref().cloned().map(cbor_text))
                    .insert(10, cbor_bytes(cfg.static_body.as_slice()))
                    .insert(11, cbor_u32(cfg.min_interval_secs))
                    .insert(12, cbor_u32(cfg.max_per_day))
                    .insert_opt(13, cfg.expires_at_unix.map(cbor_i64));
            }
            WakeAction::Clear => {
                map.insert(6, cbor_u16(WAKE_ACTION_CLEAR_TAG));
            }
        }
        if include_sig {
            map.insert(14, cbor_bytes(self.sig.as_bytes().as_slice()));
        }
        Ok(map.build())
    }

    fn signing_bytes(&self) -> Result<Zeroizing<Vec<u8>>> {
        let body_map = self.encode_body_map(false)?;
        let body = Zeroizing::new(encode_canonical_value_int_keys_owned(body_map)?);
        let mut msg = Zeroizing::new(Vec::with_capacity(
            POBOX_WAKE_CONFIG_DOMAIN.len() + body.len(),
        ));
        msg.extend_from_slice(POBOX_WAKE_CONFIG_DOMAIN);
        msg.extend_from_slice(&body);
        Ok(msg)
    }

    /// Validates version, sequence floor, pubkeys, and all `Upsert` URL/header/body/rate-limit
    /// invariants (without verifying `sig` or wall-clock expiry).
    pub fn validate(&self) -> Result<()> {
        if self.version != WAKE_CONFIG_VERSION {
            return Err(DagError::InvalidConfig(format!(
                "unsupported SignedWakeConfig version {}",
                self.version
            )));
        }
        if self.config_seq == 0 {
            return Err(DagError::InvalidConfig(
                "SignedWakeConfig config_seq must be >= 1".to_owned(),
            ));
        }
        self.bot_device_pubkey.validate()?;
        self.waker_device_pubkey.validate()?;

        if let WakeAction::Upsert(ref cfg) = self.action {
            let _parsed = validate_wake_target_url(&cfg.target_url)?;
            if let Some(ref auth) = cfg.authorization {
                validate_wake_authorization(auth)?;
            }
            if let Some(ref acc) = cfg.accept {
                validate_wake_accept(acc)?;
            }
            validate_wake_static_body(&cfg.static_body)?;
            if !(WAKE_MIN_INTERVAL_MIN_SECS..=WAKE_MIN_INTERVAL_MAX_SECS)
                .contains(&cfg.min_interval_secs)
            {
                return Err(DagError::InvalidConfig(format!(
                    "SignedWakeConfig min_interval_secs {} must be in {WAKE_MIN_INTERVAL_MIN_SECS}..={WAKE_MIN_INTERVAL_MAX_SECS}",
                    cfg.min_interval_secs
                )));
            }
            if !(WAKE_MAX_PER_DAY_MIN..=WAKE_MAX_PER_DAY_MAX).contains(&cfg.max_per_day) {
                return Err(DagError::InvalidConfig(format!(
                    "SignedWakeConfig max_per_day {} must be in {WAKE_MAX_PER_DAY_MIN}..={WAKE_MAX_PER_DAY_MAX}",
                    cfg.max_per_day
                )));
            }
            if let Some(exp) = cfg.expires_at_unix
                && exp <= 0
            {
                return Err(DagError::InvalidConfig(
                    "SignedWakeConfig expires_at_unix must be > 0".to_owned(),
                ));
            }
        }
        Ok(())
    }

    /// Enforces publish-time `expires_at_unix` bounds:
    /// `now_unix < expires_at_unix <= now_unix + MAX_WAKE_CONFIG_TTL_SECS`.
    pub fn validate_expiry_for_publish(&self, now_unix: i64) -> Result<()> {
        if let WakeAction::Upsert(WakeUpsertConfig {
            expires_at_unix: Some(exp),
            ..
        }) = self.action
        {
            if exp <= now_unix {
                return Err(DagError::Freshness(
                    "SignedWakeConfig expires_at_unix must be in the future".to_owned(),
                ));
            }
            let max_exp = now_unix.saturating_add(MAX_WAKE_CONFIG_TTL_SECS);
            if exp > max_exp {
                return Err(DagError::Freshness(format!(
                    "SignedWakeConfig expires_at_unix exceeds maximum TTL of {MAX_WAKE_CONFIG_TTL_SECS}s"
                )));
            }
        }
        Ok(())
    }

    /// Enforces receipt-time `expires_at_unix` bounds:
    /// `now_unix < expires_at_unix <= now_unix + MAX_WAKE_CONFIG_TTL_SECS + POBOX_CLOCK_SKEW_SECS`.
    pub fn validate_expiry_for_receipt(&self, now_unix: i64) -> Result<()> {
        if let WakeAction::Upsert(WakeUpsertConfig {
            expires_at_unix: Some(exp),
            ..
        }) = self.action
        {
            if exp <= now_unix {
                return Err(DagError::Freshness(
                    "SignedWakeConfig expires_at_unix is expired".to_owned(),
                ));
            }
            let max_horizon = MAX_WAKE_CONFIG_TTL_SECS + POBOX_CLOCK_SKEW_SECS;
            let max_exp = now_unix.saturating_add(max_horizon);
            if exp > max_exp {
                return Err(DagError::Freshness(format!(
                    "SignedWakeConfig expires_at_unix exceeds maximum receipt horizon of {max_horizon}s"
                )));
            }
        }
        Ok(())
    }

    /// Validates `self` and signs it with `bot_sk` (which must match `bot_device_pubkey`).
    pub fn sign(&mut self, bot_sk: &Ed25519SecretKey) -> Result<()> {
        if bot_sk.public_key() != self.bot_device_pubkey {
            return Err(DagError::Unauthorized(
                "bot secret key does not match SignedWakeConfig.bot_device_pubkey".to_owned(),
            ));
        }
        self.validate()?;
        let msg = self.signing_bytes()?;
        self.sig = bot_sk.sign(&msg);
        Ok(())
    }

    /// Validates all invariants and strictly verifies `sig` under `bot_device_pubkey`.
    pub fn verify(&self) -> Result<()> {
        self.validate()?;
        let msg = self.signing_bytes()?;
        self.bot_device_pubkey.verify_strict(&msg, &self.sig)
    }

    /// Verifies triple-layer binding against the outer decrypted [`SignedMailPayload`],
    /// `expected_recipient_pubkey`, `sig`, and receipt-time `expires_at_unix` bounds.
    pub fn verify_for_direct_mail(
        &self,
        payload: &SignedMailPayload,
        expected_recipient_pubkey: &Ed25519PublicKey,
        now_unix: i64,
    ) -> Result<()> {
        let MailScope::Direct {
            recipient_device_pubkey,
        } = payload.scope
        else {
            return Err(DagError::Unauthorized(
                "SignedWakeConfig requires MailScope::Direct".to_owned(),
            ));
        };
        if recipient_device_pubkey != *expected_recipient_pubkey {
            return Err(DagError::Unauthorized(
                "direct mail recipient_device_pubkey does not match expected waker".to_owned(),
            ));
        }
        if self.group_id != payload.group_id {
            return Err(DagError::Unauthorized(
                "SignedWakeConfig group_id does not match outer SignedMailPayload".to_owned(),
            ));
        }
        if self.bot_device_pubkey != payload.sender_pubkey {
            return Err(DagError::Unauthorized(
                "SignedWakeConfig bot_device_pubkey does not match outer sender_pubkey".to_owned(),
            ));
        }
        if self.waker_device_pubkey != *expected_recipient_pubkey {
            return Err(DagError::Unauthorized(
                "SignedWakeConfig waker_device_pubkey does not match expected waker".to_owned(),
            ));
        }
        self.verify()?;
        self.validate_expiry_for_receipt(now_unix)?;
        Ok(())
    }

    /// Decodes a [`SignedWakeConfig`] from a verified direct [`SignedMailPayload`] carrying
    /// `MailBody::WakeConfig` and enforces all outer/inner bindings, signature, and expiry.
    pub fn open_from_direct_mail(
        payload: &SignedMailPayload,
        expected_recipient_pubkey: &Ed25519PublicKey,
        now_unix: i64,
    ) -> Result<Self> {
        let MailScope::Direct { .. } = payload.scope else {
            return Err(DagError::Unauthorized(
                "SignedWakeConfig requires MailScope::Direct".to_owned(),
            ));
        };
        let MailBody::WakeConfig(ref raw) = payload.body else {
            return Err(DagError::Unauthorized(
                "SignedMailPayload body is not MailBody::WakeConfig".to_owned(),
            ));
        };
        let cfg = Self::from_canonical_cbor(raw)?;
        cfg.verify_for_direct_mail(payload, expected_recipient_pubkey, now_unix)?;
        Ok(cfg)
    }

    /// Returns `Ok(None)` for `WakeAction::Clear`, or `Ok(Some(path_fp))` for
    /// `WakeAction::Upsert` using the normalized path and query of `target_url`.
    pub fn path_fp(&self) -> Result<Option<String>> {
        match &self.action {
            WakeAction::Clear => Ok(None),
            WakeAction::Upsert(cfg) => {
                let parsed = validate_wake_target_url(&cfg.target_url)?;
                Ok(Some(compute_wake_path_fp(
                    &self.group_id,
                    &self.bot_device_pubkey,
                    &parsed.normalized_path_and_query,
                )))
            }
        }
    }
}

impl CanonicalCbor for SignedWakeConfig {
    fn to_cbor_value(&self) -> Result<Value> {
        self.validate()?;
        self.encode_body_map(true)
    }

    fn from_cbor_value(value: &Value) -> Result<Self> {
        let mut r = CborMapReader::new(value)?;
        let version = expect_u16(r.take_required(1)?)?;
        let group_id = GroupId(expect_fixed_bytes::<GROUP_ID_LEN>(r.take_required(2)?)?);
        let bot_device_pubkey =
            Ed25519PublicKey(expect_fixed_bytes::<ED25519_PK_LEN>(r.take_required(3)?)?);
        let waker_device_pubkey =
            Ed25519PublicKey(expect_fixed_bytes::<ED25519_PK_LEN>(r.take_required(4)?)?);
        let config_seq = expect_u64(r.take_required(5)?)?;
        let action_tag = expect_u16(r.take_required(6)?)?;
        let action = match action_tag {
            WAKE_ACTION_UPSERT_TAG => {
                let target_url = expect_text(r.take_required(7)?)?.to_owned();
                let authorization = match r.take_optional(8) {
                    Some(v) => Some(expect_text(v)?.to_owned()),
                    None => None,
                };
                let accept = match r.take_optional(9) {
                    Some(v) => Some(expect_text(v)?.to_owned()),
                    None => None,
                };
                let static_body = expect_bytes(r.take_required(10)?)?.to_vec();
                let min_interval_secs = expect_u32(r.take_required(11)?)?;
                let max_per_day = expect_u32(r.take_required(12)?)?;
                let expires_at_unix = match r.take_optional(13) {
                    Some(v) => Some(expect_i64(v)?),
                    None => None,
                };
                WakeAction::Upsert(WakeUpsertConfig {
                    target_url,
                    authorization,
                    accept,
                    static_body,
                    min_interval_secs,
                    max_per_day,
                    expires_at_unix,
                })
            }
            WAKE_ACTION_CLEAR_TAG => WakeAction::Clear,
            other => {
                return Err(DagError::CanonicalCbor(format!(
                    "invalid SignedWakeConfig action tag {other}"
                )));
            }
        };
        let sig = Ed25519Signature(expect_fixed_bytes::<ED25519_SIG_LEN>(r.take_required(14)?)?);
        r.finish()?;

        let cfg = Self {
            version,
            group_id,
            bot_device_pubkey,
            waker_device_pubkey,
            config_seq,
            action,
            sig,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    fn to_canonical_cbor(&self) -> Result<Vec<u8>> {
        let value = self.to_cbor_value()?;
        let mut bytes = Zeroizing::new(encode_canonical_value_int_keys_owned(value)?);
        ensure_bounded_cbor(&bytes, MAX_WAKE_CONFIG_BYTES, "SignedWakeConfig")?;
        Ok(std::mem::take(&mut *bytes))
    }

    fn from_canonical_cbor(bytes: &[u8]) -> Result<Self> {
        ensure_bounded_cbor(bytes, MAX_WAKE_CONFIG_BYTES, "SignedWakeConfig")?;
        let mut value = decode_canonical_value_int_keys(bytes)?;
        let cfg_res = Self::from_cbor_value(&value);
        zeroize_cbor_value(&mut value);
        cfg_res
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{HybridKemKeyPair, open_hybrid_raw, unpad_from_buckets};
    use crate::pobox::crypto::{direct_mail_aad, seal_direct_mail};
    use crate::pobox::types::{POBOX_ID_LEN, POBOX_PAD_BUCKETS, POBOX_VERSION};

    fn assert_all_cbor_buffers_empty(v: &Value) {
        match v {
            Value::Bytes(b) => assert!(b.is_empty(), "CBOR Bytes buffer was not zeroized/cleared"),
            Value::Text(s) => assert!(s.is_empty(), "CBOR Text buffer was not zeroized/cleared"),
            Value::Array(items) => {
                for item in items {
                    assert_all_cbor_buffers_empty(item);
                }
            }
            Value::Map(entries) => {
                for (k, val) in entries {
                    assert_all_cbor_buffers_empty(k);
                    assert_all_cbor_buffers_empty(val);
                }
            }
            Value::Tag(_, inner) => assert_all_cbor_buffers_empty(inner),
            Value::Integer(_) | Value::Bool(_) | Value::Null | Value::Float(_) | _ => {}
        }
    }

    /// Simulates the exact v0.2.12 `open_direct_mail` decrypt + unpad + tag `1..=4`-only
    /// decode + unconditional `zeroize_cbor_value` path against a real `seal_direct_mail`
    /// tag-5 `WakeConfig` envelope using crate-internal `open_hybrid_raw`.
    #[test]
    fn legacy_v0212_open_hybrid_raw_tag5_zero_leak_and_post_error_zeroize() {
        let now_unix = 1_760_000_000i64;
        let group_id = GroupId([0x44; 32]);
        let bot_sk = Ed25519SecretKey::generate().unwrap();
        let waker_sk = Ed25519SecretKey::generate().unwrap();
        let waker_kp = HybridKemKeyPair::generate().unwrap();
        let waker_ek = waker_kp.public_key().unwrap();

        let url_canary =
            "https://hooks.legacy-unit.example/v1/hook/legacy-path-canary-01?sig=legacy-q-02";
        let auth_canary = "Bearer wake-test-canary-token-01";
        let accept_canary = "application/vnd.legacy-accept-canary+json";
        let body_canary = r#"{"trigger":"legacy-body-canary-03"}"#;

        let mut wake_cfg = SignedWakeConfig {
            version: WAKE_CONFIG_VERSION,
            group_id,
            bot_device_pubkey: bot_sk.public_key(),
            waker_device_pubkey: waker_sk.public_key(),
            config_seq: 1,
            action: WakeAction::Upsert(WakeUpsertConfig {
                target_url: url_canary.to_owned(),
                authorization: Some(auth_canary.to_owned()),
                accept: Some(accept_canary.to_owned()),
                static_body: body_canary.as_bytes().to_vec(),
                min_interval_secs: WAKE_DEFAULT_MIN_INTERVAL_SECS,
                max_per_day: WAKE_DEFAULT_MAX_PER_DAY,
                expires_at_unix: Some(now_unix + 86_400),
            }),
            sig: Ed25519Signature([0u8; 64]),
        };
        wake_cfg.sign(&bot_sk).unwrap();
        let wake_bytes = Zeroizing::new(wake_cfg.to_canonical_cbor().unwrap());

        let mut payload = SignedMailPayload {
            version: POBOX_VERSION,
            group_id,
            msg_id: [0x5A; POBOX_ID_LEN],
            sent_at_unix: now_unix,
            sender_pubkey: bot_sk.public_key(),
            scope: MailScope::Direct {
                recipient_device_pubkey: waker_sk.public_key(),
            },
            body: MailBody::WakeConfig(wake_bytes.to_vec()),
            sig: Ed25519Signature([0u8; 64]),
        };
        payload.sign(&bot_sk).unwrap();

        let env = seal_direct_mail(&waker_ek, &payload).unwrap();
        let aad = direct_mail_aad(
            &env.group_id,
            env.sealed.wrap_alg,
            &env.msg_id,
            &env.sender_device_pubkey,
            &env.recipient_device_pubkey,
        );
        let padded = open_hybrid_raw(&waker_kp, &env.group_id, &aad, &env.sealed).unwrap();
        let raw = Zeroizing::new(unpad_from_buckets(&padded, POBOX_PAD_BUCKETS).unwrap());
        let mut value = decode_canonical_value_int_keys(&raw).unwrap();

        // Exact v0.2.12 MailBody::from_cbor_value behavior (tags 1..=4 only).
        let legacy_err = (|| -> Result<()> {
            let mut r = CborMapReader::new(&value)?;
            let body_val = r.take_required(7)?;
            let mut br = CborMapReader::new(body_val)?;
            let tag = expect_u16(br.take_required(0)?)?;
            match tag {
                1..=4 => Ok(()),
                other => Err(DagError::CanonicalCbor(format!(
                    "invalid PO Box MailBody tag {other}"
                ))),
            }
        })()
        .unwrap_err();

        // Unconditional post-error zeroization (matching SignedMailPayload::from_canonical_cbor).
        zeroize_cbor_value(&mut value);
        assert_all_cbor_buffers_empty(&value);

        let err_msg = legacy_err.to_string();
        assert!(
            err_msg.contains("invalid PO Box MailBody tag 5"),
            "unexpected legacy error: {err_msg}"
        );
        for canary in [
            url_canary,
            "legacy-unit.example",
            "legacy-path-canary-01",
            "legacy-q-02",
            auth_canary,
            "wake-test-canary-token-01",
            accept_canary,
            body_canary,
            "legacy-body-canary-03",
        ] {
            assert!(
                !err_msg.contains(canary),
                "legacy tag-5 error leaked canary {canary:?}: {err_msg}"
            );
        }
    }

    #[test]
    fn fric032_wake_validation_errors_classify_as_invalid_config_not_crypto() {
        let assert_invalid_config = |label: &str, err: DagError| {
            assert!(
                matches!(err, DagError::InvalidConfig(_)),
                "{label}: expected DagError::InvalidConfig, got {err:?}"
            );
            assert!(
                !matches!(err, DagError::Crypto(_)),
                "{label}: must NOT classify as DagError::Crypto"
            );
            let display = err.to_string();
            assert!(
                display.starts_with("invalid configuration: "),
                "{label}: expected 'invalid configuration: ' prefix, got {display:?}"
            );
            assert!(
                !display.contains("cryptographic operation failed"),
                "{label}: display must not claim cryptographic failure: {display:?}"
            );
        };

        // IP-literal URL (IPv4 and IPv6)
        assert_invalid_config(
            "ipv4-literal",
            validate_wake_target_url("https://198.51.100.10/hook").unwrap_err(),
        );
        assert_invalid_config(
            "ipv6-literal",
            validate_wake_target_url("https://[::1]/hook").unwrap_err(),
        );

        // Single-label hostname
        assert_invalid_config(
            "single-label",
            validate_wake_target_url("https://intranet/hook").unwrap_err(),
        );

        // Invalid authorization / accept headers
        assert_invalid_config(
            "auth-crlf",
            validate_wake_authorization("Bearer tok\r\nX-Evil: 1").unwrap_err(),
        );
        assert_invalid_config(
            "accept-leading-space",
            validate_wake_accept(" application/json").unwrap_err(),
        );

        // Excessive JSON nesting depth
        let deep_json = format!(
            "{}{}",
            "{\"a\":".repeat(MAX_WAKE_STATIC_BODY_JSON_DEPTH + 1),
            "1".to_owned() + &"}".repeat(MAX_WAKE_STATIC_BODY_JSON_DEPTH + 1)
        );
        assert_invalid_config(
            "json-nesting-depth",
            validate_json_nesting_depth(deep_json.as_bytes(), MAX_WAKE_STATIC_BODY_JSON_DEPTH)
                .unwrap_err(),
        );
        assert_invalid_config(
            "static-body-nesting",
            validate_wake_static_body(deep_json.as_bytes()).unwrap_err(),
        );

        // Invalid cadence, version, sequence, and non-positive expiry in SignedWakeConfig::validate
        let bot_sk = Ed25519SecretKey::generate().unwrap();
        let waker_sk = Ed25519SecretKey::generate().unwrap();
        let base_cfg = || SignedWakeConfig {
            version: WAKE_CONFIG_VERSION,
            group_id: GroupId([0x11; 32]),
            bot_device_pubkey: bot_sk.public_key(),
            waker_device_pubkey: waker_sk.public_key(),
            config_seq: 1,
            action: WakeAction::Upsert(WakeUpsertConfig {
                target_url: "https://hooks.example.com/v1/wake".to_owned(),
                authorization: None,
                accept: None,
                static_body: b"{}".to_vec(),
                min_interval_secs: WAKE_DEFAULT_MIN_INTERVAL_SECS,
                max_per_day: WAKE_DEFAULT_MAX_PER_DAY,
                expires_at_unix: Some(1_760_086_400),
            }),
            sig: Ed25519Signature([0u8; 64]),
        };

        let mut bad_interval = base_cfg();
        if let WakeAction::Upsert(ref mut u) = bad_interval.action {
            u.min_interval_secs = WAKE_MIN_INTERVAL_MIN_SECS - 1;
        }
        assert_invalid_config("min-interval", bad_interval.validate().unwrap_err());

        let mut bad_daily = base_cfg();
        if let WakeAction::Upsert(ref mut u) = bad_daily.action {
            u.max_per_day = WAKE_MAX_PER_DAY_MAX + 1;
        }
        assert_invalid_config("max-per-day", bad_daily.validate().unwrap_err());

        let mut bad_expiry = base_cfg();
        if let WakeAction::Upsert(ref mut u) = bad_expiry.action {
            u.expires_at_unix = Some(0);
        }
        assert_invalid_config("non-positive-expiry", bad_expiry.validate().unwrap_err());

        let mut bad_version = base_cfg();
        bad_version.version = 99;
        assert_invalid_config("bad-version", bad_version.validate().unwrap_err());

        let mut bad_seq = base_cfg();
        bad_seq.config_seq = 0;
        assert_invalid_config("zero-config-seq", bad_seq.validate().unwrap_err());

        // Genuine cryptographic signature verification failure MUST remain DagError::Crypto.
        let mut forged = base_cfg();
        forged.sign(&bot_sk).unwrap();
        forged.sig.0[0] ^= 0xFF;
        assert!(
            matches!(forged.verify(), Err(DagError::Crypto(_))),
            "forged Ed25519 signature must still classify as DagError::Crypto"
        );
    }
}
