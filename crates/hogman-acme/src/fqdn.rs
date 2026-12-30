//! V2 single-label readable FQDN validation and single-SAN enforcement.
//!
//! Hogman V2 share hostnames use flattened single-label FQDNs under a dedicated
//! `<pen-apex>` domain:
//!
//! - Pen share: `<share>--<pen>.<pen-apex>`
//!
//! Grammar constraints:
//! - Every slug matches `^[a-z0-9]([a-z0-9-]*[a-z0-9])?$` with NO `--` inside any slug.
//! - `3 <= share.len() <= 20`
//! - `3 <= pen.len() <= 20`
//! - Total leftmost DNS label `<= 63` octets and total FQDN `<= 253` octets.
//! - Reserved share slugs (`home`, `admin`, `console`, `ns*`, `_psl`, `_dmarc`) are rejected.
//! - Dots inside the share label and wildcard prefixes (`*.`) are rejected.
//!
//! Because `share.len() >= 3` and `share` contains no `--`, label byte positions
//! 2..4 (1-based positions 3–4) can never be `--`, mathematically eliminating
//! RFC 5890/5891 R-LDH (`xn--`) collisions.

use std::fmt;

use hogman_dag::names::ShareLabel;
use thiserror::Error;

/// Canonical Hogman V2 naming constants & slug predicates shared with `hogman-dag`.
pub use hogman_dag::names::{
    DEFAULT_PEN_APEX, MAX_DNS_LABEL_LEN, MAX_FQDN_LEN, MAX_PEN_LEN, MAX_SHARE_LEN, MIN_PEN_LEN,
    MIN_SHARE_LEN, is_reserved_share_slug,
};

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

    #[error("share label {0:?} must have 2 (<share>--<pen>) parts")]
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
    parsed: ShareLabel,
    pen_apex: String,
}

impl ShareFqdn {
    /// Parses and strictly validates `<share>--<pen>.<pen-apex>`.
    pub fn parse(fqdn: &str, pen_apex: &str) -> Result<Self, FqdnError> {
        validate_pen_apex(pen_apex)?;

        if fqdn.contains('*') {
            return Err(FqdnError::WildcardForbidden(fqdn.to_owned()));
        }
        if fqdn.is_empty()
            || fqdn.ends_with('.')
            || fqdn.starts_with('.')
            || fqdn
                .bytes()
                .any(|b| b.is_ascii_uppercase() || b.is_ascii_whitespace())
        {
            return Err(FqdnError::NonCanonical(fqdn.to_owned()));
        }
        if fqdn.len() > MAX_FQDN_LEN {
            return Err(FqdnError::FqdnTooLong(fqdn.to_owned()));
        }

        let Some(label) = fqdn
            .strip_suffix(pen_apex)
            .and_then(|s| s.strip_suffix('.'))
        else {
            return Err(FqdnError::ApexMismatch(
                fqdn.to_owned(),
                pen_apex.to_owned(),
            ));
        };
        if label.is_empty() || label.len() > MAX_DNS_LABEL_LEN {
            return Err(FqdnError::InvalidLabelLength(label.to_owned()));
        }
        if label.contains('.') {
            return Err(FqdnError::MultiLabelForbidden(label.to_owned()));
        }

        let mut parts = label.split("--");
        let (Some(share), Some(pen), None) = (parts.next(), parts.next(), parts.next()) else {
            return Err(FqdnError::InvalidPartCount(label.to_owned()));
        };
        validate_share_slug(share)?;
        validate_pen_slug(pen)?;
        let parsed = ShareLabel::new(share, pen)
            .map_err(|_| FqdnError::InvalidLabelLength(label.to_owned()))?;

        Ok(Self {
            fqdn: fqdn.to_owned(),
            label: label.to_owned(),
            parsed,
            pen_apex: pen_apex.to_owned(),
        })
    }

    /// Constructs and validates a `ShareFqdn` from individual slug components.
    pub fn from_parts(share: &str, pen: &str, pen_apex: &str) -> Result<Self, FqdnError> {
        validate_pen_apex(pen_apex)?;
        validate_share_slug(share)?;
        validate_pen_slug(pen)?;

        let parsed = ShareLabel::new(share, pen)
            .map_err(|_| FqdnError::InvalidLabelLength(format!("{share}--{pen}")))?;
        let fqdn = parsed
            .to_fqdn(pen_apex)
            .map_err(|_| FqdnError::FqdnTooLong(format!("{parsed}.{pen_apex}")))?;
        Ok(Self {
            label: parsed.as_label(),
            fqdn,
            parsed,
            pen_apex: pen_apex.to_owned(),
        })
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

    /// Returns the leftmost single DNS label (`<share>--<pen>`).
    pub fn label(&self) -> &str {
        &self.label
    }

    /// Returns the share slug.
    pub fn share(&self) -> &str {
        self.parsed.share()
    }

    /// Returns the pen slug.
    pub fn pen(&self) -> &str {
        self.parsed.pen()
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
    hogman_dag::names::validate_pen_apex(pen_apex).map_err(|_| {
        FqdnError::InvalidPenApex(
            pen_apex.to_owned(),
            "must be a canonical lowercase multi-label DNS zone (<= 253 bytes)",
        )
    })
}

/// Validates a share slug.
pub fn validate_share_slug(slug: &str) -> Result<(), FqdnError> {
    if is_reserved_share_slug(slug) {
        return Err(FqdnError::ReservedShareSlug(slug.to_owned()));
    }
    hogman_dag::names::validate_share_slug(slug).map_err(|_| FqdnError::InvalidSlug {
        kind: "share",
        slug: slug.to_owned(),
        reason: "must be 3-20 lowercase RFC 1123 characters with no `--`",
    })
}

/// Validates a pen slug.
pub fn validate_pen_slug(slug: &str) -> Result<(), FqdnError> {
    hogman_dag::names::validate_pen_slug(slug).map_err(|_| FqdnError::InvalidSlug {
        kind: "pen",
        slug: slug.to_owned(),
        reason: "must be 3-20 lowercase RFC 1123 characters with no `--`",
    })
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
    let violation = |reason: String| FqdnError::SingleSanViolation {
        expected: expected.as_str().to_owned(),
        reason,
    };
    if has_non_dns_san {
        return Err(violation(
            "non-DNS SubjectAltName entries are forbidden".to_owned(),
        ));
    }
    let [san] = dns_sans else {
        return Err(violation(format!(
            "expected exactly 1 DNS SAN, found {}",
            dns_sans.len()
        )));
    };
    if san.contains('*') {
        return Err(violation(format!("wildcard SAN {san:?} is forbidden")));
    }
    if san != expected.as_str() {
        return Err(violation(format!(
            "SAN {san:?} does not match expected FQDN"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const APEX: &str = "hogmanpens.example";

    #[test]
    fn valid_two_part_fqdns() {
        let two = ShareFqdn::parse("photos--my-pen.hogmanpens.example", APEX).unwrap();
        assert_eq!(two.share(), "photos");
        assert_eq!(two.pen(), "my-pen");
        assert_eq!(two.label(), "photos--my-pen");
        assert_eq!(
            two.challenge_fqdn(),
            "_acme-challenge.photos--my-pen.hogmanpens.example"
        );

        // Minimum lengths: share=3, pen=3
        let min = ShareFqdn::parse("app--pen.hogmanpens.example", APEX).unwrap();
        assert_eq!(min.share(), "app");
        assert_eq!(min.pen(), "pen");
        assert_ne!(&min.label().as_bytes()[2..4], b"--");

        // Maximum lengths: share=20, pen=20 => 20 + 2 + 20 = 42
        let s20 = "a".repeat(20);
        let p20 = "c".repeat(20);
        let max = ShareFqdn::from_parts(&s20, &p20, APEX).unwrap();
        assert_eq!(max.label().len(), 42);
        assert_ne!(&max.label().as_bytes()[2..4], b"--");

        // Legacy 3-part FQDN rejected
        assert!(matches!(
            ShareFqdn::parse("plex--media--family-pen.hogmanpens.example", APEX),
            Err(FqdnError::InvalidPartCount(_))
        ));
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
        // Double hyphen inside share or pen creates >2 parts or leading/trailing hyphens
        assert!(matches!(
            ShareFqdn::from_parts("my--app", "pen", APEX),
            Err(FqdnError::InvalidSlug { kind: "share", .. })
        ));
        assert!(matches!(
            ShareFqdn::from_parts("app", "my--pen", APEX),
            Err(FqdnError::InvalidSlug { kind: "pen", .. })
        ));
        // 3 and 4 parts in parsed FQDN
        assert!(matches!(
            ShareFqdn::parse("app--extra--pen.hogmanpens.example", APEX),
            Err(FqdnError::InvalidPartCount(_))
        ));
        assert!(matches!(
            ShareFqdn::parse("app--a--extra--pen.hogmanpens.example", APEX),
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
            ShareFqdn::from_parts(&s21, "pen", APEX),
            Err(FqdnError::InvalidSlug { kind: "share", .. })
        ));
        let p21 = "c".repeat(21);
        assert!(matches!(
            ShareFqdn::from_parts("app", &p21, APEX),
            Err(FqdnError::InvalidSlug { kind: "pen", .. })
        ));

        let label64 = format!(
            "{}--{}--{}.{}",
            "a".repeat(20),
            "b".repeat(20),
            "c".repeat(20),
            APEX
        );
        assert!(matches!(
            ShareFqdn::parse(&label64, APEX),
            Err(FqdnError::InvalidLabelLength(_))
        ));
    }

    #[test]
    fn rejects_reserved_share_slugs() {
        for reserved in [
            "home", "admin", "console", "ns1", "ns2", "nsfoo", "_psl", "_dmarc",
        ] {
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
        assert!(
            validate_single_san(&expected, &["app--pen.hogmanpens.example".into()], false).is_ok()
        );

        // Multi-SAN rejected
        assert!(
            validate_single_san(
                &expected,
                &[
                    "app--pen.hogmanpens.example".into(),
                    "other--pen.hogmanpens.example".into()
                ],
                false
            )
            .is_err()
        );

        // Wildcard SAN rejected
        assert!(validate_single_san(&expected, &["*.hogmanpens.example".into()], false).is_err());

        // Non-DNS SAN rejected
        assert!(
            validate_single_san(&expected, &["app--pen.hogmanpens.example".into()], true).is_err()
        );

        // Empty SAN rejected
        assert!(validate_single_san(&expected, &[], false).is_err());
    }

    #[test]
    fn production_multi_label_pen_apex_validates_and_rejects_multilabel_prefix() {
        assert_eq!(DEFAULT_PEN_APEX, "p.hogpen.network");
        validate_pen_apex(DEFAULT_PEN_APEX).unwrap();

        let root = ShareFqdn::parse("share--pen.p.hogpen.network", DEFAULT_PEN_APEX).unwrap();
        assert_eq!(root.share(), "share");
        assert_eq!(root.pen(), "pen");
        assert_eq!(root.pen_apex(), "p.hogpen.network");
        assert_eq!(
            root.challenge_fqdn(),
            "_acme-challenge.share--pen.p.hogpen.network"
        );
        assert_eq!(
            ShareFqdn::parse_challenge_fqdn(
                "_acme-challenge.share--pen.p.hogpen.network",
                DEFAULT_PEN_APEX
            )
            .unwrap(),
            root
        );

        let rebuilt = ShareFqdn::from_parts("share", "pen", DEFAULT_PEN_APEX).unwrap();
        assert_eq!(rebuilt.as_str(), "share--pen.p.hogpen.network");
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
