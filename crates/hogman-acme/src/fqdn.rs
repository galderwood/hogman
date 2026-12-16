//! V2 single-label readable FQDN validation and single-SAN enforcement.
//!
//! Hogman V2 share hostnames use flattened single-label FQDNs under a dedicated
//! `<pen-apex>` domain:
//!
//! - Root pen share: `<share>--<pen>.<pen-apex>`
//! - Sub-pen share:  `<share>--<subpen>--<pen>.<pen-apex>`
//!
//! Grammar constraints:
//! - Every slug matches `^[a-z0-9]([a-z0-9-]*[a-z0-9])?$` with NO `--` inside any slug.
//! - `3 <= share.len() <= 20`
//! - `1 <= subpen.len() <= 19` (when present)
//! - `3 <= pen.len() <= 20`
//! - Total leftmost DNS label `<= 63` octets and total FQDN `<= 253` octets.
//! - Reserved share slugs (`home`, `admin`, `console`, `ns*`, `_psl`, `_dmarc`) are rejected.
//! - Dots inside the share label and wildcard prefixes (`*.`) are rejected.
//!
//! Because `share.len() >= 3` and `share` contains no `--`, label byte positions
//! 2..4 (1-based positions 3–4) can never be `--`, mathematically eliminating
//! RFC 5890/5891 R-LDH (`xn--`) collisions.

use std::fmt;

use thiserror::Error;

/// Production Hogman V2 dedicated pen apex domain (`p.hogpen.network`).
pub use hogman_dag::DEFAULT_PEN_APEX;

/// Minimum length of a share slug (guarantees positions 3–4 are never `--`).
pub const MIN_SHARE_LEN: usize = 3;
/// Maximum length of a share slug.
pub const MAX_SHARE_LEN: usize = 20;
/// Minimum length of a sub-pen slug.
pub const MIN_SUBPEN_LEN: usize = 1;
/// Maximum length of a sub-pen slug.
pub const MAX_SUBPEN_LEN: usize = 19;
/// Minimum length of a pen slug.
pub const MIN_PEN_LEN: usize = 3;
/// Maximum length of a pen slug.
pub const MAX_PEN_LEN: usize = 20;
/// Maximum DNS label length per RFC 1035.
pub const MAX_DNS_LABEL_LEN: usize = 63;
/// Maximum FQDN length (without trailing dot) per RFC 1035.
pub const MAX_FQDN_LEN: usize = 253;

/// Exact reserved share slugs that must never be issued as user shares.
const RESERVED_EXACT_SHARE_SLUGS: &[&str] = &["home", "admin", "console", "_psl", "_dmarc"];

/// Validation errors for V2 share FQDNs, pen apexes, and SAN checks.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum FqdnError {
    #[error("invalid pen apex {0:?}: {1}")]
    InvalidPenApex(String, &'static str),

    #[error("wildcard hostname is forbidden: {0:?}")]
    WildcardForbidden(String),

    #[error("hostname {0:?} is not lowercase ASCII or contains forbidden whitespace/trailing dot")]
    NonCanonical(String),

    #[error("hostname {0:?} does not end with pen apex \".{1}\"")]
    ApexMismatch(String, String),

    #[error("share label {0:?} must be a single DNS label (dots forbidden)")]
    MultiLabelForbidden(String),

    #[error("DNS label {0:?} exceeds 63 bytes or is empty")]
    InvalidLabelLength(String),

    #[error("FQDN {0:?} exceeds 253 bytes")]
    FqdnTooLong(String),

    #[error("share label {0:?} must have 2 (<share>--<pen>) or 3 (<share>--<subpen>--<pen>) parts")]
    InvalidPartCount(String),

    #[error("share slug {0:?} is reserved")]
    ReservedShareSlug(String),

    #[error("invalid {kind} slug {slug:?}: {reason}")]
    InvalidSlug {
        kind: &'static str,
        slug: String,
        reason: &'static str,
    },

    #[error("single-SAN policy violated for {expected:?}: {reason}")]
    SingleSanViolation { expected: String, reason: String },
}

/// Validated Hogman V2 single-label share FQDN.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ShareFqdn {
    fqdn: String,
    label: String,
    share: String,
    subpen: Option<String>,
    pen: String,
    pen_apex: String,
}

impl ShareFqdn {
    /// Parses and strictly validates `<share>--<pen>.<pen-apex>` or
    /// `<share>--<subpen>--<pen>.<pen-apex>`.
    pub fn parse(fqdn: &str, pen_apex: &str) -> Result<Self, FqdnError> {
        validate_pen_apex(pen_apex)?;

        if fqdn.contains('*') {
            return Err(FqdnError::WildcardForbidden(fqdn.to_owned()));
        }
        if fqdn.is_empty()
            || fqdn.ends_with('.')
            || fqdn.starts_with('.')
            || fqdn.bytes().any(|b| b.is_ascii_uppercase() || b.is_ascii_whitespace())
        {
            return Err(FqdnError::NonCanonical(fqdn.to_owned()));
        }
        if fqdn.len() > MAX_FQDN_LEN {
            return Err(FqdnError::FqdnTooLong(fqdn.to_owned()));
        }

        let suffix = format!(".{pen_apex}");
        let Some(label) = fqdn.strip_suffix(&suffix) else {
            return Err(FqdnError::ApexMismatch(
                fqdn.to_owned(),
                pen_apex.to_owned(),
            ));
        };

        if label.is_empty() {
            return Err(FqdnError::InvalidLabelLength(label.to_owned()));
        }
        if label.contains('.') {
            return Err(FqdnError::MultiLabelForbidden(label.to_owned()));
        }
        if label.len() > MAX_DNS_LABEL_LEN {
            return Err(FqdnError::InvalidLabelLength(label.to_owned()));
        }

        let parts: Vec<&str> = label.split("--").collect();
        let (share, subpen, pen) = match parts.as_slice() {
            [share, pen] => (*share, None, *pen),
            [share, subpen, pen] => (*share, Some(*subpen), *pen),
            _ => return Err(FqdnError::InvalidPartCount(label.to_owned())),
        };

        validate_share_slug(share)?;
        if let Some(sp) = subpen {
            validate_subpen_slug(sp)?;
        }
        validate_pen_slug(pen)?;

        debug_assert!(
            label.as_bytes().get(2..4) != Some(b"--"),
            "V2 share grammar mathematically forbids R-LDH `--` at positions 3-4"
        );

        Ok(Self {
            fqdn: fqdn.to_owned(),
            label: label.to_owned(),
            share: share.to_owned(),
            subpen: subpen.map(str::to_owned),
            pen: pen.to_owned(),
            pen_apex: pen_apex.to_owned(),
        })
    }

    /// Constructs and validates a `ShareFqdn` from individual slug components.
    pub fn from_parts(
        share: &str,
        subpen: Option<&str>,
        pen: &str,
        pen_apex: &str,
    ) -> Result<Self, FqdnError> {
        validate_pen_apex(pen_apex)?;
        validate_share_slug(share)?;
        if let Some(sp) = subpen {
            validate_subpen_slug(sp)?;
        }
        validate_pen_slug(pen)?;

        let label = match subpen {
            Some(sp) => format!("{share}--{sp}--{pen}"),
            None => format!("{share}--{pen}"),
        };
        if label.len() > MAX_DNS_LABEL_LEN {
            return Err(FqdnError::InvalidLabelLength(label));
        }
        let fqdn = format!("{label}.{pen_apex}");
        if fqdn.len() > MAX_FQDN_LEN {
            return Err(FqdnError::FqdnTooLong(fqdn));
        }

        Self::parse(&fqdn, pen_apex)
    }

    /// Parses an ACME DNS-01 challenge name `_acme-challenge.<share-fqdn>`
    /// and returns the validated underlying `ShareFqdn`.
    pub fn parse_challenge_fqdn(challenge_fqdn: &str, pen_apex: &str) -> Result<Self, FqdnError> {
        let Some(rest) = challenge_fqdn.strip_prefix("_acme-challenge.") else {
            return Err(FqdnError::NonCanonical(challenge_fqdn.to_owned()));
        };
        Self::parse(rest, pen_apex)
    }

    /// Returns the full canonical FQDN (no trailing dot).
    pub fn as_str(&self) -> &str {
        &self.fqdn
    }

    /// Returns the leftmost single DNS label (`<share>--<pen>` or `<share>--<subpen>--<pen>`).
    pub fn label(&self) -> &str {
        &self.label
    }

    /// Returns the share slug.
    pub fn share(&self) -> &str {
        &self.share
    }

    /// Returns the optional sub-pen slug.
    pub fn subpen(&self) -> Option<&str> {
        self.subpen.as_deref()
    }

    /// Returns the pen slug.
    pub fn pen(&self) -> &str {
        &self.pen
    }

    /// Returns the validated pen apex domain.
    pub fn pen_apex(&self) -> &str {
        &self.pen_apex
    }

    /// Returns the DNS-01 challenge record name `_acme-challenge.<fqdn>`.
    pub fn challenge_fqdn(&self) -> String {
        format!("_acme-challenge.{}", self.fqdn)
    }
}

impl fmt::Display for ShareFqdn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.fqdn)
    }
}

/// Validates that `pen_apex` is a canonical lowercase multi-label DNS zone
/// (at least 2 valid RFC 1123 labels, no leading/trailing dot, <= 253 bytes).
pub fn validate_pen_apex(pen_apex: &str) -> Result<(), FqdnError> {
    if pen_apex.is_empty()
        || pen_apex.len() > MAX_FQDN_LEN
        || pen_apex.starts_with('.')
        || pen_apex.ends_with('.')
    {
        return Err(FqdnError::InvalidPenApex(
            pen_apex.to_owned(),
            "must be non-empty, <= 253 bytes, with no leading/trailing dot",
        ));
    }

    let labels: Vec<&str> = pen_apex.split('.').collect();
    if labels.len() < 2 {
        return Err(FqdnError::InvalidPenApex(
            pen_apex.to_owned(),
            "must contain at least two DNS labels",
        ));
    }

    for label in labels {
        if label.is_empty() || label.len() > MAX_DNS_LABEL_LEN {
            return Err(FqdnError::InvalidPenApex(
                pen_apex.to_owned(),
                "each label must be 1..=63 bytes",
            ));
        }
        if !is_rfc1123_lower_label(label) {
            return Err(FqdnError::InvalidPenApex(
                pen_apex.to_owned(),
                "each label must match ^[a-z0-9]([a-z0-9-]*[a-z0-9])?$",
            ));
        }
    }

    Ok(())
}

/// Returns `true` if `slug` is a reserved share slug (`home`, `admin`, `console`,
/// `ns*`, `_psl`, `_dmarc`).
pub fn is_reserved_share_slug(slug: &str) -> bool {
    RESERVED_EXACT_SHARE_SLUGS.contains(&slug) || slug.starts_with("ns")
}

/// Validates a share slug.
pub fn validate_share_slug(slug: &str) -> Result<(), FqdnError> {
    if is_reserved_share_slug(slug) {
        return Err(FqdnError::ReservedShareSlug(slug.to_owned()));
    }
    validate_slug_common("share", slug, MIN_SHARE_LEN, MAX_SHARE_LEN)
}

/// Validates a sub-pen slug.
pub fn validate_subpen_slug(slug: &str) -> Result<(), FqdnError> {
    validate_slug_common("subpen", slug, MIN_SUBPEN_LEN, MAX_SUBPEN_LEN)
}

/// Validates a pen slug.
pub fn validate_pen_slug(slug: &str) -> Result<(), FqdnError> {
    validate_slug_common("pen", slug, MIN_PEN_LEN, MAX_PEN_LEN)
}

fn validate_slug_common(
    kind: &'static str,
    slug: &str,
    min_len: usize,
    max_len: usize,
) -> Result<(), FqdnError> {
    if slug.len() < min_len {
        return Err(FqdnError::InvalidSlug {
            kind,
            slug: slug.to_owned(),
            reason: "slug is shorter than minimum length",
        });
    }
    if slug.len() > max_len {
        return Err(FqdnError::InvalidSlug {
            kind,
            slug: slug.to_owned(),
            reason: "slug exceeds maximum length",
        });
    }
    if slug.contains("--") {
        return Err(FqdnError::InvalidSlug {
            kind,
            slug: slug.to_owned(),
            reason: "slug must not contain `--`",
        });
    }
    if !is_rfc1123_lower_label(slug) {
        return Err(FqdnError::InvalidSlug {
            kind,
            slug: slug.to_owned(),
            reason: "slug must match ^[a-z0-9]([a-z0-9-]*[a-z0-9])?$",
        });
    }
    Ok(())
}

fn is_rfc1123_lower_label(label: &str) -> bool {
    let bytes = label.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    let is_alnum = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    if !is_alnum(bytes[0]) || !is_alnum(bytes[bytes.len() - 1]) {
        return false;
    }
    bytes.iter().all(|&b| is_alnum(b) || b == b'-')
}

/// Enforces the Hogman V2 single-SAN policy on extracted DNS SANs from a CSR
/// or issued leaf certificate:
/// - Zero non-DNS SAN entries (IP, URI, email, etc.).
/// - Strictly one DNS SAN entry.
/// - Zero wildcard SANs (`*`).
/// - Exact lowercase match with `expected.as_str()`.
pub fn validate_single_san(
    expected: &ShareFqdn,
    dns_sans: &[String],
    has_non_dns_san: bool,
) -> Result<(), FqdnError> {
    if has_non_dns_san {
        return Err(FqdnError::SingleSanViolation {
            expected: expected.as_str().to_owned(),
            reason: "non-DNS SubjectAltName entries are forbidden".to_owned(),
        });
    }
    if dns_sans.len() != 1 {
        return Err(FqdnError::SingleSanViolation {
            expected: expected.as_str().to_owned(),
            reason: format!("expected exactly 1 DNS SAN, found {}", dns_sans.len()),
        });
    }
    let san = &dns_sans[0];
    if san.contains('*') {
        return Err(FqdnError::SingleSanViolation {
            expected: expected.as_str().to_owned(),
            reason: format!("wildcard SAN {san:?} is forbidden"),
        });
    }
    if san != expected.as_str() {
        return Err(FqdnError::SingleSanViolation {
            expected: expected.as_str().to_owned(),
            reason: format!("SAN {san:?} does not match expected FQDN"),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const APEX: &str = "hogmanpens.example";

    #[test]
    fn valid_two_part_and_three_part_fqdns() {
        let two = ShareFqdn::parse("photos--my-pen.hogmanpens.example", APEX).unwrap();
        assert_eq!(two.share(), "photos");
        assert_eq!(two.subpen(), None);
        assert_eq!(two.pen(), "my-pen");
        assert_eq!(two.label(), "photos--my-pen");
        assert_eq!(
            two.challenge_fqdn(),
            "_acme-challenge.photos--my-pen.hogmanpens.example"
        );

        let three = ShareFqdn::parse("plex--media--family-pen.hogmanpens.example", APEX).unwrap();
        assert_eq!(three.share(), "plex");
        assert_eq!(three.subpen(), Some("media"));
        assert_eq!(three.pen(), "family-pen");
        assert_eq!(three.label(), "plex--media--family-pen");

        // Minimum lengths: share=3, subpen=1, pen=3
        let min = ShareFqdn::parse("app--a--pen.hogmanpens.example", APEX).unwrap();
        assert_eq!(min.share(), "app");
        assert_eq!(min.subpen(), Some("a"));
        assert_eq!(min.pen(), "pen");
        assert_ne!(&min.label().as_bytes()[2..4], b"--");

        // Maximum lengths: share=20, subpen=19, pen=20 => 20 + 2 + 19 + 2 + 20 = 63
        let s20 = "a".repeat(20);
        let sp19 = "b".repeat(19);
        let p20 = "c".repeat(20);
        let max = ShareFqdn::from_parts(&s20, Some(&sp19), &p20, APEX).unwrap();
        assert_eq!(max.label().len(), 63);
        assert_ne!(&max.label().as_bytes()[2..4], b"--");
    }

    #[test]
    fn rejects_short_share_and_pen_slugs() {
        // 2-char share would put `--` at positions 3-4 (RFC 5890/5891 R-LDH / xn-- collision!)
        assert!(matches!(
            ShareFqdn::parse("xn--pen.hogmanpens.example", APEX),
            Err(FqdnError::InvalidSlug { kind: "share", .. })
        ));
        assert!(matches!(
            ShareFqdn::parse("ab--pen.hogmanpens.example", APEX),
            Err(FqdnError::InvalidSlug { kind: "share", .. })
        ));
        // 2-char pen rejected
        assert!(matches!(
            ShareFqdn::parse("app--pe.hogmanpens.example", APEX),
            Err(FqdnError::InvalidSlug { kind: "pen", .. })
        ));
    }

    #[test]
    fn rejects_double_hyphen_inside_slugs_and_extra_parts() {
        // Double hyphen inside share or pen creates >3 parts or leading/trailing hyphens
        assert!(matches!(
            ShareFqdn::from_parts("my--app", None, "pen", APEX),
            Err(FqdnError::InvalidSlug { kind: "share", .. })
        ));
        assert!(matches!(
            ShareFqdn::from_parts("app", Some("sub--1"), "pen", APEX),
            Err(FqdnError::InvalidSlug { kind: "subpen", .. })
        ));
        assert!(matches!(
            ShareFqdn::from_parts("app", None, "my--pen", APEX),
            Err(FqdnError::InvalidSlug { kind: "pen", .. })
        ));
        // 4 parts in parsed FQDN
        assert!(matches!(
            ShareFqdn::parse("app--sub--extra--pen.hogmanpens.example", APEX),
            Err(FqdnError::InvalidPartCount(_))
        ));
        // Triple hyphen -> leading hyphen in next part
        assert!(ShareFqdn::parse("app---pen.hogmanpens.example", APEX).is_err());
        // Leading/trailing hyphen inside slug
        assert!(ShareFqdn::parse("-app--pen.hogmanpens.example", APEX).is_err());
        assert!(ShareFqdn::parse("app--pen-.hogmanpens.example", APEX).is_err());
    }

    #[test]
    fn rejects_overlength_labels_and_slugs() {
        let s21 = "a".repeat(21);
        assert!(matches!(
            ShareFqdn::from_parts(&s21, None, "pen", APEX),
            Err(FqdnError::InvalidSlug { kind: "share", .. })
        ));
        let sp20 = "b".repeat(20);
        assert!(matches!(
            ShareFqdn::from_parts("app", Some(&sp20), "pen", APEX),
            Err(FqdnError::InvalidSlug { kind: "subpen", .. })
        ));
        let p21 = "c".repeat(21);
        assert!(matches!(
            ShareFqdn::from_parts("app", None, &p21, APEX),
            Err(FqdnError::InvalidSlug { kind: "pen", .. })
        ));

        let label64 = format!("{}--{}--{}.{}", "a".repeat(20), "b".repeat(20), "c".repeat(20), APEX);
        assert!(matches!(
            ShareFqdn::parse(&label64, APEX),
            Err(FqdnError::InvalidLabelLength(_))
        ));
    }

    #[test]
    fn rejects_reserved_share_slugs() {
        for reserved in ["home", "admin", "console", "ns1", "ns2", "nsfoo", "_psl", "_dmarc"] {
            let fqdn = format!("{reserved}--mypen.{APEX}");
            assert!(
                matches!(
                    ShareFqdn::parse(&fqdn, APEX),
                    Err(FqdnError::ReservedShareSlug(_))
                ),
                "expected reserved rejection for {reserved}"
            );
        }
    }

    #[test]
    fn rejects_wildcards_multi_label_and_non_canonical() {
        assert!(matches!(
            ShareFqdn::parse("*.app--pen.hogmanpens.example", APEX),
            Err(FqdnError::WildcardForbidden(_))
        ));
        assert!(matches!(
            ShareFqdn::parse("*--pen.hogmanpens.example", APEX),
            Err(FqdnError::WildcardForbidden(_))
        ));
        assert!(matches!(
            ShareFqdn::parse("sub.app--pen.hogmanpens.example", APEX),
            Err(FqdnError::MultiLabelForbidden(_))
        ));
        assert!(matches!(
            ShareFqdn::parse("App--pen.hogmanpens.example", APEX),
            Err(FqdnError::NonCanonical(_))
        ));
        assert!(matches!(
            ShareFqdn::parse("app--pen.hogmanpens.example.", APEX),
            Err(FqdnError::NonCanonical(_))
        ));
        assert!(matches!(
            ShareFqdn::parse("app--pen.other.example", APEX),
            Err(FqdnError::ApexMismatch(_, _))
        ));
    }

    #[test]
    fn single_san_validation_enforces_exact_match() {
        let expected = ShareFqdn::parse("app--pen.hogmanpens.example", APEX).unwrap();
        assert!(validate_single_san(&expected, &["app--pen.hogmanpens.example".into()], false).is_ok());

        // Multi-SAN rejected
        assert!(validate_single_san(
            &expected,
            &[
                "app--pen.hogmanpens.example".into(),
                "other--pen.hogmanpens.example".into()
            ],
            false
        )
        .is_err());

        // Wildcard SAN rejected
        assert!(validate_single_san(&expected, &["*.hogmanpens.example".into()], false).is_err());

        // Non-DNS SAN rejected
        assert!(validate_single_san(&expected, &["app--pen.hogmanpens.example".into()], true).is_err());

        // Empty SAN rejected
        assert!(validate_single_san(&expected, &[], false).is_err());
    }

    #[test]
    fn production_multi_label_pen_apex_validates_and_rejects_multilabel_prefix() {
        assert_eq!(DEFAULT_PEN_APEX, "p.hogpen.network");
        validate_pen_apex(DEFAULT_PEN_APEX).unwrap();

        let root = ShareFqdn::parse("share--pen.p.hogpen.network", DEFAULT_PEN_APEX).unwrap();
        assert_eq!(root.share(), "share");
        assert_eq!(root.subpen(), None);
        assert_eq!(root.pen(), "pen");
        assert_eq!(root.pen_apex(), "p.hogpen.network");
        assert_eq!(
            root.challenge_fqdn(),
            "_acme-challenge.share--pen.p.hogpen.network"
        );

        let sub =
            ShareFqdn::parse("share--subpen--pen.p.hogpen.network", DEFAULT_PEN_APEX).unwrap();
        assert_eq!(sub.share(), "share");
        assert_eq!(sub.subpen(), Some("subpen"));
        assert_eq!(sub.pen(), "pen");
        assert_eq!(
            ShareFqdn::parse_challenge_fqdn(
                "_acme-challenge.share--subpen--pen.p.hogpen.network",
                DEFAULT_PEN_APEX
            )
            .unwrap(),
            sub
        );

        let rebuilt =
            ShareFqdn::from_parts("share", Some("subpen"), "pen", DEFAULT_PEN_APEX).unwrap();
        assert_eq!(rebuilt.as_str(), "share--subpen--pen.p.hogpen.network");
        assert!(validate_single_san(&rebuilt, &[rebuilt.as_str().into()], false).is_ok());

        // Reject any `.` before `.p.hogpen.network` and reject parent/sibling domains.
        assert!(matches!(
            ShareFqdn::parse("a.share--pen.p.hogpen.network", DEFAULT_PEN_APEX),
            Err(FqdnError::MultiLabelForbidden(_))
        ));
        assert!(matches!(
            ShareFqdn::parse("share--pen.sub.p.hogpen.network", DEFAULT_PEN_APEX),
            Err(FqdnError::MultiLabelForbidden(_))
        ));
        assert!(matches!(
            ShareFqdn::parse("share--pen.hogpen.network", DEFAULT_PEN_APEX),
            Err(FqdnError::ApexMismatch(_, _))
        ));
        assert!(matches!(
            ShareFqdn::parse("share--pen.otherp.hogpen.network", DEFAULT_PEN_APEX),
            Err(FqdnError::ApexMismatch(_, _))
        ));
    }
}
