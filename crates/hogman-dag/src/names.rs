//! Strict Hogman V2 readable URL grammar validator.
//!
//! Grammar rules (identical to `hogman-acme` and Go `ns1`):
//! - Share label: `<share>--<pen>`
//! - Every slug matches `^[a-z0-9]([a-z0-9-]*[a-z0-9])?$` with NO `--` inside any slug
//! - `3 <= len(share) <= 20`
//! - `3 <= len(pen) <= 20`
//! - Total single label `<= 63` octets and total FQDN `<= 253` octets
//! - Reserved share slugs blocked: `home`, `admin`, `console`, `ns*`, `_psl`, `_dmarc`
//!
//! Because `len(share) >= 3` and `share` contains no `--`, byte indices 2..4
//! (1-based positions 3–4) can never be `--`, mathematically eliminating RFC 5890/5891
//! `R-LDH` / `xn--` Punycode collisions.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::{DagError, Result};

/// Production Hogman V2 dedicated pen apex domain (`NS p.hogpen.network -> ns1.hogman.network`).
pub const DEFAULT_PEN_APEX: &str = "p.hogpen.network";

/// Minimum length of a share slug (guarantees positions 3–4 are never `--`).
pub const MIN_SHARE_LEN: usize = 3;
/// Maximum length of a share slug.
pub const MAX_SHARE_LEN: usize = 20;
/// Minimum length of a pen slug.
pub const MIN_PEN_LEN: usize = 3;
/// Maximum length of a pen slug.
pub const MAX_PEN_LEN: usize = 20;
/// Maximum single DNS label length per RFC 1035.
pub const MAX_DNS_LABEL_LEN: usize = 63;
/// Maximum FQDN length (without trailing dot) per RFC 1035.
pub const MAX_FQDN_LEN: usize = 253;

/// Exact reserved share slugs blocked on all pens.
pub const RESERVED_EXACT_SHARE_SLUGS: &[&str] = &["home", "admin", "console", "_psl", "_dmarc"];

/// Canonical reserved infrastructure and brand pen slugs shared across
/// `hogman-registry` and `hogman-challenge-dns` (plus additive public-only
/// slugs in `hogman-signup`).
pub const RESERVED_PEN_SLUGS: &[&str] = &[
    "home",
    "ns",
    "control",
    "derp",
    "api",
    "gate",
    "www",
    "my",
    "nodes",
    "registrar",
    "search",
    "join",
    "admin",
    "_acme-challenge",
    "hogman",
    "hog",
    "pen",
];

/// Unambiguous lowercase base32 alphabet (31 symbols, excluding `0`, `o`, `1`, `l`, `i`)
/// used for auto-generated Free pen slugs and ephemeral Timed Door join codes.
pub const FREE_BASE32_ALPHABET: &[u8] = b"abcdefghjkmnpqrstuvwxyz23456789";

/// Exact character length of auto-generated Free pen slugs (`~40` bits of entropy).
pub const FREE_RANDOM_PEN_LEN: usize = 8;

/// Length of the legacy Free pen random suffix (`<base>-<4chars>`).
pub const FREE_LEGACY_SUFFIX_LEN: usize = 4;

/// Maximum base length of a legacy Free pen slug (`<base(3..=15)>-<4chars>`).
pub const FREE_LEGACY_MAX_BASE_LEN: usize = 15;

/// Returns `true` if `slug` is an 8-character lowercase unambiguous base32 Free pen slug.
pub fn is_v2_free_random_pen_slug(slug: &str) -> bool {
    let bytes = slug.as_bytes();
    bytes.len() == FREE_RANDOM_PEN_LEN && bytes.iter().all(|b| FREE_BASE32_ALPHABET.contains(b))
}

/// Returns `true` if `slug` matches the legacy `<base(3..=15)>-<4char base32 or hex>` Free pen
/// format preserved for existing live pens.
pub fn is_v2_free_suffixed_pen_slug(slug: &str) -> bool {
    if validate_pen_slug(slug).is_err() {
        return false;
    }
    let Some((base, suffix)) = slug.rsplit_once('-') else {
        return false;
    };
    if base.len() < MIN_PEN_LEN || base.len() > FREE_LEGACY_MAX_BASE_LEN {
        return false;
    }
    if !is_rfc1123_lower_label(base) || base.contains("--") {
        return false;
    }
    let sb = suffix.as_bytes();
    if sb.len() != FREE_LEGACY_SUFFIX_LEN {
        return false;
    }
    let is_base32 = sb.iter().all(|b| FREE_BASE32_ALPHABET.contains(b));
    let is_hex = sb
        .iter()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b));
    is_base32 || is_hex
}

/// Returns `true` if `slug` is a reserved share slug (`home`, `admin`, `console`,
/// `ns*`, `_psl`, `_dmarc`).
pub fn is_reserved_share_slug(slug: &str) -> bool {
    RESERVED_EXACT_SHARE_SLUGS.contains(&slug) || slug.starts_with("ns")
}

/// Returns `true` if `slug` is a reserved infrastructure or brand pen slug
/// (exact match against [`RESERVED_PEN_SLUGS`], `admin-*` prefix, or `ns[0-9]*`).
pub fn is_reserved_pen_slug(slug: &str) -> bool {
    if RESERVED_PEN_SLUGS.contains(&slug) || slug.starts_with("admin-") {
        return true;
    }
    if let Some(rest) = slug.strip_prefix("ns")
        && rest.bytes().all(|b| b.is_ascii_digit())
    {
        return true;
    }
    false
}

/// Validates a share slug (`3..=20` bytes, lowercase RFC 1123, no `--`, not reserved).
pub fn validate_share_slug(slug: &str) -> Result<()> {
    if is_reserved_share_slug(slug) {
        return Err(DagError::InvalidName(format!(
            "share slug {slug:?} is reserved"
        )));
    }
    validate_slug_common("share", slug, MIN_SHARE_LEN, MAX_SHARE_LEN)
}

/// Validates a pen slug (`3..=20` bytes, lowercase RFC 1123, no `--`).
pub fn validate_pen_slug(slug: &str) -> Result<()> {
    validate_slug_common("pen", slug, MIN_PEN_LEN, MAX_PEN_LEN)
}

/// Validates a canonical lowercase V2 pen slug against tier rules shared across
/// `hogman-registry`, `hogman-challenge-dns`, and `hogman-signup`:
/// - Enforces strict pen slug grammar (`3..=20` bytes, lowercase RFC 1123, no `--`)
/// - Rejects reserved infrastructure/brand slugs via [`is_reserved_pen_slug`]
/// - For `"free"`, requires either an 8-character base32 random slug
///   ([`is_v2_free_random_pen_slug`]) or a legacy `<base>-<4char>` slug
///   ([`is_v2_free_suffixed_pen_slug`]) whose base prefix is also non-reserved
/// - Accepts `"paid"`, `"personal"`, and `"work"` for non-reserved vanity slugs
/// - Fails closed on any unknown tier string.
pub fn validate_v2_pen_slug_for_tier(slug: &str, tier: &str) -> Result<()> {
    validate_pen_slug(slug)?;
    if is_reserved_pen_slug(slug) {
        return Err(DagError::InvalidName(format!(
            "pen slug {slug:?} is reserved"
        )));
    }
    match tier {
        "free" => {
            let is_free_random = is_v2_free_random_pen_slug(slug);
            let is_free_suffixed = is_v2_free_suffixed_pen_slug(slug)
                && slug
                    .rsplit_once('-')
                    .is_some_and(|(base, _)| !is_reserved_pen_slug(base));
            if !is_free_random && !is_free_suffixed {
                return Err(DagError::InvalidName(
                    "free pens require an 8-char random slug or legacy <name>-<4char> slug"
                        .to_owned(),
                ));
            }
            Ok(())
        }
        "paid" | "personal" | "work" => Ok(()),
        other => Err(DagError::InvalidName(format!(
            "unsupported pen tier {other:?} (expected free, paid, personal, or work)"
        ))),
    }
}

fn validate_slug_common(
    kind: &'static str,
    slug: &str,
    min_len: usize,
    max_len: usize,
) -> Result<()> {
    if slug.len() < min_len || slug.len() > max_len {
        return Err(DagError::InvalidName(format!(
            "{kind} name {slug:?} must be {min_len}-{max_len} characters (got {})",
            slug.len()
        )));
    }
    if slug.contains("--") {
        return Err(DagError::InvalidName(format!(
            "{kind} name {slug:?} cannot contain double hyphens ('--')"
        )));
    }
    if !is_rfc1123_lower_label(slug) {
        return Err(DagError::InvalidName(format!(
            "{kind} name {slug:?} must be {min_len}-{max_len} lowercase letters, digits, or single hyphens, starting and ending with a letter or digit"
        )));
    }
    Ok(())
}

/// Returns `true` iff `label` matches `^[a-z0-9]([a-z0-9-]*[a-z0-9])?$`.
pub fn is_rfc1123_lower_label(label: &str) -> bool {
    let bytes = label.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    let first = bytes[0];
    let last = bytes[bytes.len() - 1];
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return false;
    }
    if !(last.is_ascii_lowercase() || last.is_ascii_digit()) {
        return false;
    }
    bytes
        .iter()
        .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Validates a canonical lowercase multi-label pen apex domain (e.g. `p.hogpen.network`).
pub fn validate_pen_apex(pen_apex: &str) -> Result<()> {
    if pen_apex.is_empty()
        || pen_apex.len() > MAX_FQDN_LEN
        || pen_apex.starts_with('.')
        || pen_apex.ends_with('.')
    {
        return Err(DagError::InvalidName(format!(
            "invalid pen apex {pen_apex:?}: must be non-empty, <= {MAX_FQDN_LEN} bytes, no leading/trailing dot"
        )));
    }
    let labels: Vec<&str> = pen_apex.split('.').collect();
    if labels.len() < 2 {
        return Err(DagError::InvalidName(format!(
            "invalid pen apex {pen_apex:?}: must contain at least two DNS labels"
        )));
    }
    for label in labels {
        if label.is_empty() || label.len() > MAX_DNS_LABEL_LEN || !is_rfc1123_lower_label(label) {
            return Err(DagError::InvalidName(format!(
                "invalid pen apex {pen_apex:?}: invalid label {label:?}"
            )));
        }
    }
    Ok(())
}

/// Validated Hogman V2 single-label share name (`<share>--<pen>`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ShareLabel {
    share: String,
    pen: String,
}

impl ShareLabel {
    /// Constructs and validates a [`ShareLabel`] from component slugs.
    pub fn new(share: &str, pen: &str) -> Result<Self> {
        validate_share_slug(share)?;
        validate_pen_slug(pen)?;

        let label = Self {
            share: share.to_owned(),
            pen: pen.to_owned(),
        };
        let rendered = label.as_label();
        if rendered.len() > MAX_DNS_LABEL_LEN {
            return Err(DagError::InvalidName(format!(
                "share label {rendered:?} exceeds {MAX_DNS_LABEL_LEN} bytes"
            )));
        }
        debug_assert!(
            rendered.as_bytes().get(2..4) != Some(b"--"),
            "V2 share grammar forbids R-LDH `--` at positions 3-4"
        );
        Ok(label)
    }

    /// Parses and strictly validates `<share>--<pen>`.
    pub fn parse(label: &str) -> Result<Self> {
        if label.is_empty() || label.len() > MAX_DNS_LABEL_LEN {
            return Err(DagError::InvalidName(format!(
                "share label {label:?} must be 1..={MAX_DNS_LABEL_LEN} bytes"
            )));
        }
        if label.contains('*') {
            return Err(DagError::InvalidName(format!(
                "wildcard forbidden in share label {label:?}"
            )));
        }
        if label.contains('.') {
            return Err(DagError::InvalidName(format!(
                "share label {label:?} must be a single DNS label (dots forbidden)"
            )));
        }
        if label
            .bytes()
            .any(|b| b.is_ascii_uppercase() || b.is_ascii_whitespace())
        {
            return Err(DagError::InvalidName(format!(
                "share label {label:?} must be lowercase ASCII without whitespace"
            )));
        }

        let parts: Vec<&str> = label.split("--").collect();
        match parts.as_slice() {
            [share, pen] => Self::new(share, pen),
            _ => Err(DagError::InvalidName(format!(
                "share label {label:?} must have 2 (<share>--<pen>) parts"
            ))),
        }
    }

    /// Parses and validates a complete single-label share FQDN under `pen_apex`.
    pub fn parse_fqdn(fqdn: &str, pen_apex: &str) -> Result<Self> {
        validate_pen_apex(pen_apex)?;
        if fqdn.contains('*') {
            return Err(DagError::InvalidName(format!(
                "wildcard FQDN is forbidden: {fqdn:?}"
            )));
        }
        if fqdn.is_empty()
            || fqdn.len() > MAX_FQDN_LEN
            || fqdn.starts_with('.')
            || fqdn.ends_with('.')
            || fqdn
                .bytes()
                .any(|b| b.is_ascii_uppercase() || b.is_ascii_whitespace())
        {
            return Err(DagError::InvalidName(format!(
                "non-canonical FQDN {fqdn:?}"
            )));
        }

        let suffix = format!(".{pen_apex}");
        let Some(label) = fqdn.strip_suffix(&suffix) else {
            return Err(DagError::InvalidName(format!(
                "FQDN {fqdn:?} does not end with \".{pen_apex}\""
            )));
        };
        Self::parse(label)
    }

    /// Returns the share slug.
    #[inline]
    pub fn share(&self) -> &str {
        &self.share
    }

    /// Returns the pen slug.
    #[inline]
    pub fn pen(&self) -> &str {
        &self.pen
    }

    /// Formats the single DNS label (`<share>--<pen>`).
    pub fn as_label(&self) -> String {
        format!("{}--{}", self.share, self.pen)
    }

    /// Formats the full FQDN under `pen_apex`, validating `pen_apex` and total FQDN length.
    pub fn to_fqdn(&self, pen_apex: &str) -> Result<String> {
        validate_pen_apex(pen_apex)?;
        let fqdn = format!("{}.{pen_apex}", self.as_label());
        if fqdn.len() > MAX_FQDN_LEN {
            return Err(DagError::InvalidName(format!(
                "FQDN {fqdn:?} exceeds {MAX_FQDN_LEN} bytes"
            )));
        }
        Ok(fqdn)
    }
}

/// Maximum normalized member handle length in ASCII bytes.
pub const MAX_MEMBER_HANDLE_LEN: usize = 32;

/// Reserved handle used as a deterministic wire placeholder in `KnockPayload.handle` for
/// `DoorKind::AddOwnDevice` doors so `<= v0.2.13` verifiers remain wire-compatible without
/// leaking a member's real handle on the unauthenticated public door slot.
///
/// Rejected on all new-handle writes via [`normalize_member_handle_for_write`], while
/// [`normalize_member_handle`] remains read-compatible for pre-existing stored directories.
pub const RESERVED_OWN_DEVICE_HANDLE: &str = "own-device";

/// Normalizes and validates a pen member handle (read-compatible):
/// - Trims leading/trailing ASCII whitespace (`' '`, `'\t'`, `'\n'`, `'\x0C'`, `'\r'`)
/// - Lowercases ASCII letters
/// - Requires `1..=32` characters strictly in `[a-z0-9_-]` starting with `[a-z0-9]`
/// - Rejects control chars, Unicode BiDi/line controls, internal spaces, and non-ASCII characters
pub fn normalize_member_handle(raw: &str) -> Result<String> {
    let norm = raw.trim_ascii().to_ascii_lowercase();
    if norm.is_empty() || norm.len() > MAX_MEMBER_HANDLE_LEN {
        return Err(DagError::InvalidName(format!(
            "member handle must be 1..={MAX_MEMBER_HANDLE_LEN} ASCII characters, got {}",
            norm.len()
        )));
    }
    let bytes = norm.as_bytes();
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return Err(DagError::InvalidName(format!(
            "member handle {norm:?} must start with a lowercase letter or digit"
        )));
    }
    if !bytes
        .iter()
        .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
    {
        return Err(DagError::InvalidName(format!(
            "member handle {norm:?} may contain only lowercase letters, digits, underscores ('_'), and hyphens ('-')"
        )));
    }
    Ok(norm)
}

/// Normalizes and validates a member handle for new-handle write entrypoints (`init`, `JoinPen`
/// `knock`/`approve`, `member rename` target), rejecting reserved [`RESERVED_OWN_DEVICE_HANDLE`]
/// (`"own-device"`) fail-closed.
pub fn normalize_member_handle_for_write(raw: &str) -> Result<String> {
    let norm = normalize_member_handle(raw)?;
    if norm == RESERVED_OWN_DEVICE_HANDLE {
        return Err(DagError::InvalidName(format!(
            "handle '{RESERVED_OWN_DEVICE_HANDLE}' is reserved"
        )));
    }
    Ok(norm)
}

impl fmt::Display for ShareLabel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.as_label())
    }
}
