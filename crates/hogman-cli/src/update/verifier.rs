//! Strict-AND dual `Ed25519` (domain-separated) + FIPS 204 `ML-DSA-87` release manifest
//! and promotion-statement verifier and anti-rollback header parser (`M3`, `#4330`, `C1`).
//!
//! ## Manifest Freeze-Attack Deviation Note
//!
//! Static signed GitHub Releases (`hogman-SHA256SUMS` + `hogman-PROMOTION`) do not carry
//! short-lived online timestamp/expiry headers (unlike TUF timestamp metadata), so an active
//! network adversary or compromised GitHub mirror can withhold newer releases (freeze attack).
//! Rollback, version downgrade, and unpromoted-prerelease substitution are prevented fail-closed
//! by strict monotonic `# hogman-release-serial:` watermarks (`0600` `<state_dir>/update_serial`),
//! strict SemVer 2.0 anti-downgrade comparison, and dual-signed `hogman-PROMOTION` attestations
//! domain-separated under `hogman-client-promote-v2`.

use std::collections::BTreeMap;
use std::fmt;

use anyhow::{Context, bail};
use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::signature::{ED25519, ML_DSA_87, ParsedPublicKey, PqdsaVerifier, UnparsedPublicKey};
use data_encoding::BASE64;
use subtle::ConstantTimeEq;

/// Domain-separation context for Hogman V2 client release manifests (`#4330 M3`).
///
/// - `ML-DSA-87` uses this exact string as the FIPS 204 `ctx` parameter.
/// - `Ed25519` signs `b"hogman-client-release-v2\n" || manifest_bytes` so V1 raw-manifest
///   signatures can never verify under V2 (and vice versa).
pub const RELEASE_SIG_CONTEXT: &str = "hogman-client-release-v2";

/// Exact prefix prepended to `manifest_bytes` before V2 `Ed25519` signing/verification.
pub const RELEASE_ED25519_PREFIX: &[u8] = b"hogman-client-release-v2\n";

/// Domain-separation context for Hogman V2 signed promotion statements (`C1`).
///
/// - `ML-DSA-87` uses this exact string as the FIPS 204 `ctx` parameter.
/// - `Ed25519` signs `b"hogman-client-promote-v2\n" || promo_bytes` so a release-manifest
///   signature (`hogman-client-release-v2`) can NEVER replay as a promotion attestation.
pub const PROMOTE_SIG_CONTEXT: &str = "hogman-client-promote-v2";

/// Exact prefix prepended to `promo_bytes` before V2 `Ed25519` promotion signing/verification.
pub const PROMOTE_ED25519_PREFIX: &[u8] = b"hogman-client-promote-v2\n";

/// Maximum permitted byte size of `hogman-PROMOTION` (`16 KiB`).
pub const MAX_PROMOTION_BYTES: usize = 16 * 1024;

/// Expected raw byte length of an Ed25519 signature.
pub const ED25519_SIG_LEN: usize = 64;

/// Expected raw byte length of an Ed25519 public key.
pub const ED25519_PUBLIC_KEY_LEN: usize = 32;

/// Expected RFC 8410 DER SubjectPublicKeyInfo length for Ed25519 (`12-byte header + 32-byte key`).
const ED25519_SPKI_DER_LEN: usize = 44;

/// Fixed 12-byte RFC 8410 SubjectPublicKeyInfo prefix for Ed25519 (`OID 1.3.101.112`).
const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/// Expected raw byte length of a FIPS 204 ML-DSA-87 public key.
pub const ML_DSA_87_PUBLIC_KEY_LEN: usize = 2592;

/// Expected raw byte length of a FIPS 204 ML-DSA-87 signature.
pub const ML_DSA_87_SIG_LEN: usize = 4627;

/// Maximum permitted byte size of `hogman-SHA256SUMS` (`256 KiB`).
pub const MAX_MANIFEST_BYTES: usize = 256 * 1024;

/// Maximum permitted byte size of a detached signature file (`16 KiB`).
pub const MAX_SIG_BYTES: usize = 16 * 1024;

/// Maximum permitted byte size of a downloaded release binary (`128 MiB`).
pub const MAX_BINARY_BYTES: u64 = 128 * 1024 * 1024;

/// Pinned production Ed25519 release signing public keys (RFC 8410 SPKI DER, standard base64),
/// matching `pinnedEdPEM` in `.github/workflows/release.yml` byte-for-byte.
pub const PINNED_ED25519_SPKI_B64: &[&str] =
    &["MCowBQYDK2VwAyEAr8KUkcvnezl/nkTO/zIih1byfLYN62hNhtI0lQzUN3g="];

/// Pinned production FIPS 204 ML-DSA-87 release signing public keys (raw 2592-byte keys,
/// standard base64), matching `pinnedPQPEM` in `.github/workflows/release.yml` byte-for-byte.
pub const PINNED_MLDSA87_PUB_B64: &[&str] = &[concat!(
    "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",
)];

/// Pinned production Ed25519 promotion-statement signing public keys (`R2-C1`, RFC 8410 SPKI DER,
/// standard base64), matching `pinnedPromoteEdPEM` in `.github/workflows/promote.yml` byte-for-byte.
///
/// Dedicated to the main-only `promote` GitHub Environment (`PROMOTE_SIGNING_KEY`), strictly
/// separate from the prerelease `release.yml` signing keyring ([`PINNED_ED25519_SPKI_B64`]).
pub const PINNED_PROMOTION_ED25519_SPKI_B64: &[&str] =
    &["MCowBQYDK2VwAyEA6+VEVk2P1lbb5HmcLgP561jHhy7EfnVNdAKri0hrw58="];

/// Pinned production FIPS 204 ML-DSA-87 promotion-statement signing public keys (`R2-C1`, raw
/// 2592-byte keys, standard base64), matching `pinnedPromotePQPEM` in `.github/workflows/promote.yml`
/// byte-for-byte.
///
/// Dedicated to the main-only `promote` GitHub Environment (`PROMOTE_MLDSA87_KEY`), strictly
/// separate from the prerelease `release.yml` signing keyring ([`PINNED_MLDSA87_PUB_B64`]).
pub const PINNED_PROMOTION_MLDSA87_PUB_B64: &[&str] = &[concat!(
    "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",
)];

/// Parsed, dual-signature-verified Hogman V2 release manifest (`hogman-SHA256SUMS`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedReleaseManifest {
    pub version: String,
    pub serial: u64,
    pub checksums: BTreeMap<String, [u8; 32]>,
}

/// Parsed, dual-signature-verified Hogman V2 promotion statement (`hogman-PROMOTION`, `C1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedPromotionStatement {
    pub version: String,
    pub serial: u64,
    pub sha256sums_sha256: String,
    pub decision_ref: String,
    pub staging_signoff_ref: String,
    pub cutover_decision_ref: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PreReleaseIdent {
    Numeric(String),
    AlphaNum(String),
}

impl Ord for PreReleaseIdent {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        use std::cmp::Ordering;
        match (self, other) {
            (Self::Numeric(a), Self::Numeric(b)) => a.len().cmp(&b.len()).then_with(|| a.cmp(b)),
            (Self::Numeric(_), Self::AlphaNum(_)) => Ordering::Less,
            (Self::AlphaNum(_), Self::Numeric(_)) => Ordering::Greater,
            (Self::AlphaNum(a), Self::AlphaNum(b)) => a.cmp(b),
        }
    }
}

impl PartialOrd for PreReleaseIdent {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// Strict SemVer 2.0.0 representation (optional leading `v`, `MAJOR.MINOR.PATCH`, optional
/// `-pre` precedence identifiers; `+build` metadata validated and ignored for precedence).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct SemVer {
    major: u64,
    minor: u64,
    patch: u64,
    pre: Vec<PreReleaseIdent>,
}

impl Ord for SemVer {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        use std::cmp::Ordering;
        self.major
            .cmp(&other.major)
            .then_with(|| self.minor.cmp(&other.minor))
            .then_with(|| self.patch.cmp(&other.patch))
            .then_with(|| match (self.pre.is_empty(), other.pre.is_empty()) {
                (true, true) => Ordering::Equal,
                (true, false) => Ordering::Greater,
                (false, true) => Ordering::Less,
                (false, false) => {
                    for (a, b) in self.pre.iter().zip(other.pre.iter()) {
                        let ord = a.cmp(b);
                        if ord != Ordering::Equal {
                            return ord;
                        }
                    }
                    self.pre.len().cmp(&other.pre.len())
                }
            })
    }
}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

fn parse_semver_core_num(s: &str) -> anyhow::Result<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        bail!("invalid numeric SemVer component {s:?}");
    }
    if s.len() > 1 && s.starts_with('0') {
        bail!("leading zero forbidden in SemVer component {s:?}");
    }
    s.parse::<u64>()
        .with_context(|| format!("SemVer numeric component {s:?} out of range"))
}

/// Parses a strict SemVer 2.0.0 string (accepting an optional leading `v`), failing closed on
/// any malformed version instead of silently skipping downgrade checks.
pub(super) fn parse_semver(raw: &str) -> anyhow::Result<SemVer> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        bail!("invalid SemVer string {raw:?}");
    }
    let without_v = trimmed.strip_prefix('v').unwrap_or(trimmed);
    let core_and_pre = if let Some((head, build)) = without_v.split_once('+') {
        if build.is_empty() {
            bail!("empty SemVer build metadata in {raw:?}");
        }
        for ident in build.split('.') {
            if ident.is_empty()
                || !ident
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            {
                bail!("invalid SemVer build identifier {ident:?} in {raw:?}");
            }
        }
        head
    } else {
        without_v
    };
    let (core, pre_opt) = match core_and_pre.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (core_and_pre, None),
    };
    let mut core_parts = core.split('.');
    let major = parse_semver_core_num(
        core_parts
            .next()
            .ok_or_else(|| anyhow::anyhow!("missing major version in {raw:?}"))?,
    )?;
    let minor = parse_semver_core_num(
        core_parts
            .next()
            .ok_or_else(|| anyhow::anyhow!("missing minor version in {raw:?}"))?,
    )?;
    let patch = parse_semver_core_num(
        core_parts
            .next()
            .ok_or_else(|| anyhow::anyhow!("missing patch version in {raw:?}"))?,
    )?;
    if core_parts.next().is_some() {
        bail!("too many dot-separated components in SemVer {raw:?}");
    }
    let mut pre = Vec::new();
    if let Some(pre_str) = pre_opt {
        if pre_str.is_empty() {
            bail!("empty SemVer prerelease suffix in {raw:?}");
        }
        for ident in pre_str.split('.') {
            if ident.is_empty()
                || !ident
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            {
                bail!("invalid SemVer prerelease identifier {ident:?} in {raw:?}");
            }
            if ident.bytes().all(|b| b.is_ascii_digit()) {
                if ident.len() > 1 && ident.starts_with('0') {
                    bail!("leading zero forbidden in numeric SemVer prerelease {ident:?}");
                }
                pre.push(PreReleaseIdent::Numeric(ident.to_owned()));
            } else {
                pre.push(PreReleaseIdent::AlphaNum(ident.to_owned()));
            }
        }
    }
    Ok(SemVer {
        major,
        minor,
        patch,
        pre,
    })
}

/// Dedicated pinned production (or test) dual-signature keyring for verifying
/// `hogman-PROMOTION` promotion attestations (`R2-C1`, `C1`).
///
/// Dedicated `promote`-environment keypair separation is active: production pins ONLY the
/// main-only `promote` environment public keys ([`PINNED_PROMOTION_ED25519_SPKI_B64`] /
/// [`PINNED_PROMOTION_MLDSA87_PUB_B64`]), strictly disjoint from the prerelease `release.yml`
/// signing keyring ([`ReleaseKeyring`]).
pub struct PromotionKeyring {
    ed25519_keys: Vec<[u8; ED25519_PUBLIC_KEY_LEN]>,
    mldsa87_verifiers: Vec<PqdsaVerifier>,
}

impl fmt::Debug for PromotionKeyring {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PromotionKeyring")
            .field("ed25519_keys_count", &self.ed25519_keys.len())
            .field("mldsa87_verifiers_count", &self.mldsa87_verifiers.len())
            .finish()
    }
}

impl PromotionKeyring {
    /// Constructs the pinned production Hogman V2 promotion keyring (`R2-C1`).
    pub fn production() -> anyhow::Result<Self> {
        let mut ed25519_keys = Vec::with_capacity(PINNED_PROMOTION_ED25519_SPKI_B64.len());
        for spki_b64 in PINNED_PROMOTION_ED25519_SPKI_B64 {
            ed25519_keys.push(parse_ed25519_spki_b64(spki_b64)?);
        }
        let mut mldsa87_verifiers = Vec::with_capacity(PINNED_PROMOTION_MLDSA87_PUB_B64.len());
        for pq_b64 in PINNED_PROMOTION_MLDSA87_PUB_B64 {
            mldsa87_verifiers.push(parse_mldsa87_pub_b64(pq_b64)?);
        }
        if ed25519_keys.is_empty() || mldsa87_verifiers.is_empty() {
            bail!(
                "pinned promotion keyring must contain at least one Ed25519 and one ML-DSA-87 key"
            );
        }
        Ok(Self {
            ed25519_keys,
            mldsa87_verifiers,
        })
    }

    #[cfg(test)]
    pub(super) fn ed25519_raw_keys(&self) -> &[[u8; ED25519_PUBLIC_KEY_LEN]] {
        &self.ed25519_keys
    }

    /// Constructs a promotion keyring from raw Ed25519 (32-byte) and ML-DSA-87 (2592-byte) keys.
    pub fn from_raw_keys(
        ed25519_raw: &[[u8; ED25519_PUBLIC_KEY_LEN]],
        mldsa87_raw: &[&[u8]],
    ) -> anyhow::Result<Self> {
        if ed25519_raw.is_empty() || mldsa87_raw.is_empty() {
            bail!("promotion keyring requires at least one Ed25519 key and one ML-DSA-87 key");
        }
        let mut ed25519_keys = Vec::with_capacity(ed25519_raw.len());
        for raw in ed25519_raw {
            validate_ed25519_raw_pubkey(raw)?;
            ed25519_keys.push(*raw);
        }
        let mut mldsa87_verifiers = Vec::with_capacity(mldsa87_raw.len());
        for raw in mldsa87_raw {
            mldsa87_verifiers.push(parse_mldsa87_raw_pubkey(raw)?);
        }
        Ok(Self {
            ed25519_keys,
            mldsa87_verifiers,
        })
    }

    /// Verifies BOTH the domain-separated V2 promotion Ed25519 signature
    /// (`b"hogman-client-promote-v2\n" || promo_bytes`) AND the FIPS 204 ML-DSA-87 signature
    /// (`ctx = "hogman-client-promote-v2"`) in strict AND mode, then strictly parses and binds
    /// `hogman-PROMOTION` to `(expected_manifest_bytes, expected_version, expected_serial)`.
    pub fn verify_promotion_statement(
        &self,
        promo_bytes: &[u8],
        ed_sig: &[u8],
        mldsa_sig: &[u8],
        expected_manifest_bytes: &[u8],
        expected_version: &str,
        expected_serial: u64,
    ) -> anyhow::Result<VerifiedPromotionStatement> {
        verify_promotion_statement_inner(
            &self.ed25519_keys,
            &self.mldsa87_verifiers,
            promo_bytes,
            ed_sig,
            mldsa_sig,
            expected_manifest_bytes,
            expected_version,
            expected_serial,
        )
    }
}

#[allow(clippy::too_many_arguments)]
fn verify_promotion_statement_inner(
    ed25519_keys: &[[u8; ED25519_PUBLIC_KEY_LEN]],
    mldsa87_verifiers: &[PqdsaVerifier],
    promo_bytes: &[u8],
    ed_sig: &[u8],
    mldsa_sig: &[u8],
    expected_manifest_bytes: &[u8],
    expected_version: &str,
    expected_serial: u64,
) -> anyhow::Result<VerifiedPromotionStatement> {
    if promo_bytes.is_empty() {
        bail!("promotion statement is empty");
    }
    if promo_bytes.len() > MAX_PROMOTION_BYTES {
        bail!(
            "promotion statement exceeds maximum size of {MAX_PROMOTION_BYTES} bytes (got {})",
            promo_bytes.len()
        );
    }
    if ed_sig.len() != ED25519_SIG_LEN {
        bail!(
            "invalid Ed25519 promotion signature length {} (expected {ED25519_SIG_LEN})",
            ed_sig.len()
        );
    }
    if mldsa_sig.len() > MAX_SIG_BYTES {
        bail!(
            "ML-DSA-87 promotion signature envelope exceeds maximum size of {MAX_SIG_BYTES} bytes (got {})",
            mldsa_sig.len()
        );
    }

    // 1. Ed25519 domain-separated verification (`b"hogman-client-promote-v2\n" || promo_bytes`).
    let ed_msg = build_v2_promote_ed25519_message(promo_bytes);
    let mut ed_ok = false;
    for raw_pk in ed25519_keys {
        let pk = UnparsedPublicKey::new(&ED25519, raw_pk);
        if pk.verify(&ed_msg, ed_sig).is_ok() {
            ed_ok = true;
            break;
        }
    }
    if !ed_ok {
        bail!(
            "Ed25519 V2 promotion signature verification failed against pinned promotion keyring"
        );
    }

    // 2. ML-DSA-87 FIPS 204 verification (`ctx = "hogman-client-promote-v2"`).
    let pq_sig = parse_mldsa87_sig_envelope_with_context(mldsa_sig, PROMOTE_SIG_CONTEXT)?;
    let mut pq_ok = false;
    for verifier in mldsa87_verifiers {
        if verifier
            .verify_with_context(promo_bytes, PROMOTE_SIG_CONTEXT.as_bytes(), &pq_sig)
            .is_ok()
        {
            pq_ok = true;
            break;
        }
    }
    if !pq_ok {
        bail!(
            "ML-DSA-87 V2 promotion signature verification failed against pinned promotion keyring"
        );
    }

    // 3. Parse and strictly bind every canonical LF line.
    parse_and_validate_promotion_statement(
        promo_bytes,
        expected_manifest_bytes,
        expected_version,
        expected_serial,
    )
}

/// Pinned production (or test) dual-signature release verification keyring.
pub struct ReleaseKeyring {
    ed25519_keys: Vec<[u8; ED25519_PUBLIC_KEY_LEN]>,
    mldsa87_verifiers: Vec<PqdsaVerifier>,
}

impl fmt::Debug for ReleaseKeyring {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReleaseKeyring")
            .field("ed25519_keys_count", &self.ed25519_keys.len())
            .field("mldsa87_verifiers_count", &self.mldsa87_verifiers.len())
            .finish()
    }
}

impl ReleaseKeyring {
    /// Constructs the pinned production Hogman V2 release keyring matching `.github/workflows/release.yml`.
    pub fn production() -> anyhow::Result<Self> {
        let mut ed25519_keys = Vec::with_capacity(PINNED_ED25519_SPKI_B64.len());
        for spki_b64 in PINNED_ED25519_SPKI_B64 {
            ed25519_keys.push(parse_ed25519_spki_b64(spki_b64)?);
        }
        let mut mldsa87_verifiers = Vec::with_capacity(PINNED_MLDSA87_PUB_B64.len());
        for pq_b64 in PINNED_MLDSA87_PUB_B64 {
            mldsa87_verifiers.push(parse_mldsa87_pub_b64(pq_b64)?);
        }
        if ed25519_keys.is_empty() || mldsa87_verifiers.is_empty() {
            bail!("pinned release keyring must contain at least one Ed25519 and one ML-DSA-87 key");
        }
        Ok(Self {
            ed25519_keys,
            mldsa87_verifiers,
        })
    }

    #[cfg(test)]
    pub(super) fn ed25519_raw_keys(&self) -> &[[u8; ED25519_PUBLIC_KEY_LEN]] {
        &self.ed25519_keys
    }

    /// Constructs a keyring from raw Ed25519 (32-byte) and ML-DSA-87 (2592-byte) public keys.
    pub fn from_raw_keys(
        ed25519_raw: &[[u8; ED25519_PUBLIC_KEY_LEN]],
        mldsa87_raw: &[&[u8]],
    ) -> anyhow::Result<Self> {
        if ed25519_raw.is_empty() || mldsa87_raw.is_empty() {
            bail!("release keyring requires at least one Ed25519 key and one ML-DSA-87 key");
        }
        let mut ed25519_keys = Vec::with_capacity(ed25519_raw.len());
        for raw in ed25519_raw {
            validate_ed25519_raw_pubkey(raw)?;
            ed25519_keys.push(*raw);
        }
        let mut mldsa87_verifiers = Vec::with_capacity(mldsa87_raw.len());
        for raw in mldsa87_raw {
            mldsa87_verifiers.push(parse_mldsa87_raw_pubkey(raw)?);
        }
        Ok(Self {
            ed25519_keys,
            mldsa87_verifiers,
        })
    }

    /// Verifies BOTH the domain-separated V2 Ed25519 signature (`b"hogman-client-release-v2\n" || manifest`)
    /// AND the FIPS 204 ML-DSA-87 signature (`ctx = "hogman-client-release-v2"`) in strict AND mode,
    /// then parses and validates `# hogman-release-version:`, `# hogman-release-serial:`, and all SHA-256 lines.
    pub fn verify_manifest(
        &self,
        manifest_bytes: &[u8],
        ed_sig: &[u8],
        pq_env: &[u8],
        expected_version: Option<&str>,
    ) -> anyhow::Result<VerifiedReleaseManifest> {
        if manifest_bytes.is_empty() {
            bail!("release manifest is empty");
        }
        if manifest_bytes.len() > MAX_MANIFEST_BYTES {
            bail!(
                "release manifest exceeds maximum size of {MAX_MANIFEST_BYTES} bytes (got {})",
                manifest_bytes.len()
            );
        }
        if ed_sig.len() != ED25519_SIG_LEN {
            bail!(
                "invalid Ed25519 release signature length {} (expected {ED25519_SIG_LEN})",
                ed_sig.len()
            );
        }
        if pq_env.len() > MAX_SIG_BYTES {
            bail!(
                "ML-DSA-87 signature envelope exceeds maximum size of {MAX_SIG_BYTES} bytes (got {})",
                pq_env.len()
            );
        }

        // 1. Ed25519 domain-separated verification (`b"hogman-client-release-v2\n" || manifest`).
        let ed_msg = build_v2_ed25519_message(manifest_bytes);
        let mut ed_ok = false;
        for raw_pk in &self.ed25519_keys {
            let pk = UnparsedPublicKey::new(&ED25519, raw_pk);
            if pk.verify(&ed_msg, ed_sig).is_ok() {
                ed_ok = true;
                break;
            }
        }
        if !ed_ok {
            bail!("Ed25519 V2 release signature verification failed against pinned keyring");
        }

        // 2. ML-DSA-87 FIPS 204 verification (`ctx = "hogman-client-release-v2"`).
        let pq_sig = parse_mldsa87_sig_envelope(pq_env)?;
        let mut pq_ok = false;
        for verifier in &self.mldsa87_verifiers {
            if verifier
                .verify_with_context(manifest_bytes, RELEASE_SIG_CONTEXT.as_bytes(), &pq_sig)
                .is_ok()
            {
                pq_ok = true;
                break;
            }
        }
        if !pq_ok {
            bail!("ML-DSA-87 V2 release signature verification failed against pinned keyring");
        }

        // 3. Parse verified manifest headers and checksums strictly.
        let parsed = parse_signed_manifest(manifest_bytes)?;
        if let Some(want_ver) = expected_version {
            let normalized_want = want_ver.strip_prefix('v').unwrap_or(want_ver);
            if parsed.version != normalized_want {
                bail!(
                    "signed release manifest version '{}' does not match expected '{}'",
                    parsed.version,
                    normalized_want
                );
            }
        }
        Ok(parsed)
    }
}

/// Builds the domain-separated V2 Ed25519 message `b"hogman-client-release-v2\n" || manifest`.
pub fn build_v2_ed25519_message(manifest_bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(RELEASE_ED25519_PREFIX.len() + manifest_bytes.len());
    out.extend_from_slice(RELEASE_ED25519_PREFIX);
    out.extend_from_slice(manifest_bytes);
    out
}

/// Builds the domain-separated V2 promotion Ed25519 message
/// `b"hogman-client-promote-v2\n" || promo_bytes` (`C1`).
pub fn build_v2_promote_ed25519_message(promo_bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(PROMOTE_ED25519_PREFIX.len() + promo_bytes.len());
    out.extend_from_slice(PROMOTE_ED25519_PREFIX);
    out.extend_from_slice(promo_bytes);
    out
}

/// Verifies a signed `hogman-PROMOTION` statement against `keyring` and binds it strictly to
/// `(expected_manifest_bytes, expected_version, expected_serial)` (`C1`, `R2-C1`).
pub fn verify_promotion_statement(
    promo_bytes: &[u8],
    ed_sig: &[u8],
    mldsa_sig: &[u8],
    expected_manifest_bytes: &[u8],
    expected_version: &str,
    expected_serial: u64,
    keyring: &PromotionKeyring,
) -> anyhow::Result<VerifiedPromotionStatement> {
    keyring.verify_promotion_statement(
        promo_bytes,
        ed_sig,
        mldsa_sig,
        expected_manifest_bytes,
        expected_version,
        expected_serial,
    )
}

fn is_valid_decision_ref(s: &str) -> bool {
    let Some(num) = s.strip_prefix("D-") else {
        return false;
    };
    !num.is_empty() && !num.starts_with('0') && num.bytes().all(|b| b.is_ascii_digit())
}

fn is_valid_staging_signoff_ref(s: &str) -> bool {
    let Some(num) = s.strip_prefix('#') else {
        return false;
    };
    !num.is_empty() && !num.starts_with('0') && num.bytes().all(|b| b.is_ascii_digit())
}

fn parse_and_validate_promotion_statement(
    promo_bytes: &[u8],
    expected_manifest_bytes: &[u8],
    expected_version: &str,
    expected_serial: u64,
) -> anyhow::Result<VerifiedPromotionStatement> {
    if !promo_bytes.ends_with(b"\n") {
        bail!("promotion statement must be LF-terminated");
    }
    if promo_bytes.contains(&b'\r') {
        bail!("promotion statement must use strict LF line endings (CR forbidden)");
    }
    if promo_bytes
        .iter()
        .any(|&b| (b < 0x20 && b != b'\n') || b == 0x7f)
    {
        bail!("promotion statement contains forbidden control characters");
    }
    let text =
        std::str::from_utf8(promo_bytes).context("promotion statement is not valid UTF-8")?;
    let body = &text[..text.len() - 1];
    let lines: Vec<&str> = body.split('\n').collect();
    if lines.len() != 7 {
        bail!(
            "malformed promotion statement: expected 7 lines, got {}",
            lines.len()
        );
    }
    if lines[0] != PROMOTE_SIG_CONTEXT {
        bail!(
            "promotion statement header {:?} != expected {:?}",
            lines[0],
            PROMOTE_SIG_CONTEXT
        );
    }

    let mut version: Option<String> = None;
    let mut serial: Option<u64> = None;
    let mut sha256sums_sha256: Option<String> = None;
    let mut decision_ref: Option<String> = None;
    let mut staging_signoff_ref: Option<String> = None;
    let mut cutover_decision_ref: Option<String> = None;

    for line in &lines[1..] {
        if line.bytes().any(|b| b.is_ascii_whitespace()) {
            bail!("promotion statement line contains forbidden whitespace: {line:?}");
        }
        let Some((k, v)) = line.split_once('=') else {
            bail!("malformed key=value line in promotion statement: {line:?}");
        };
        if v.is_empty() {
            bail!("empty value for '{k}' in promotion statement");
        }
        match k {
            "version" => {
                let Some(ver_no_v) = v.strip_prefix('v') else {
                    bail!("promotion statement version {v:?} must start with 'v'");
                };
                validate_release_version(ver_no_v)?;
                if version.replace(v.to_owned()).is_some() {
                    bail!("duplicate 'version' field in promotion statement");
                }
            }
            "serial" => {
                if v.starts_with('0') || !v.bytes().all(|b| b.is_ascii_digit()) {
                    bail!("invalid 'serial' field {v:?} in promotion statement");
                }
                let parsed = v
                    .parse::<u64>()
                    .with_context(|| format!("invalid u64 serial {v:?} in promotion statement"))?;
                if parsed == 0 {
                    bail!("promotion statement serial must be > 0");
                }
                if serial.replace(parsed).is_some() {
                    bail!("duplicate 'serial' field in promotion statement");
                }
            }
            "sha256sums_sha256" => {
                if v.len() != 64 || !v.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
                    bail!(
                        "invalid 'sha256sums_sha256' in promotion statement (must be 64 lowercase hex chars)"
                    );
                }
                if sha256sums_sha256.replace(v.to_owned()).is_some() {
                    bail!("duplicate 'sha256sums_sha256' field in promotion statement");
                }
            }
            "decision_ref" => {
                if !is_valid_decision_ref(v) {
                    bail!(
                        "invalid 'decision_ref' {v:?} in promotion statement (expected ^D-[1-9][0-9]*$)"
                    );
                }
                if decision_ref.replace(v.to_owned()).is_some() {
                    bail!("duplicate 'decision_ref' field in promotion statement");
                }
            }
            "staging_signoff_ref" => {
                if !is_valid_staging_signoff_ref(v) {
                    bail!(
                        "invalid 'staging_signoff_ref' {v:?} in promotion statement (expected ^#[1-9][0-9]*$)"
                    );
                }
                if staging_signoff_ref.replace(v.to_owned()).is_some() {
                    bail!("duplicate 'staging_signoff_ref' field in promotion statement");
                }
            }
            "cutover_decision_ref" => {
                if !is_valid_decision_ref(v) {
                    bail!(
                        "invalid 'cutover_decision_ref' {v:?} in promotion statement (expected ^D-[1-9][0-9]*$)"
                    );
                }
                if cutover_decision_ref.replace(v.to_owned()).is_some() {
                    bail!("duplicate 'cutover_decision_ref' field in promotion statement");
                }
            }
            other => bail!("unexpected field '{other}' in promotion statement"),
        }
    }

    let version =
        version.ok_or_else(|| anyhow::anyhow!("promotion statement missing 'version'"))?;
    let serial = serial.ok_or_else(|| anyhow::anyhow!("promotion statement missing 'serial'"))?;
    let sha256sums_sha256 = sha256sums_sha256
        .ok_or_else(|| anyhow::anyhow!("promotion statement missing 'sha256sums_sha256'"))?;
    let decision_ref = decision_ref
        .ok_or_else(|| anyhow::anyhow!("promotion statement missing 'decision_ref'"))?;
    let staging_signoff_ref = staging_signoff_ref
        .ok_or_else(|| anyhow::anyhow!("promotion statement missing 'staging_signoff_ref'"))?;
    let cutover_decision_ref = cutover_decision_ref
        .ok_or_else(|| anyhow::anyhow!("promotion statement missing 'cutover_decision_ref'"))?;

    if decision_ref == cutover_decision_ref {
        bail!(
            "promotion statement cutover_decision_ref ({cutover_decision_ref}) must differ from decision_ref ({decision_ref})"
        );
    }

    let expected_tag = if expected_version.starts_with('v') {
        expected_version.to_owned()
    } else {
        format!("v{expected_version}")
    };
    if version != expected_tag {
        bail!("promotion statement version '{version}' does not match expected '{expected_tag}'");
    }
    if serial != expected_serial {
        bail!(
            "promotion statement serial {serial} does not match expected manifest serial {expected_serial}"
        );
    }

    let actual_manifest_sha = hex::encode(digest(&SHA256, expected_manifest_bytes).as_ref());
    if !bool::from(
        sha256sums_sha256
            .as_bytes()
            .ct_eq(actual_manifest_sha.as_bytes()),
    ) {
        bail!(
            "promotion statement sha256sums_sha256 mismatch (promotion={sha256sums_sha256}, manifest={actual_manifest_sha})"
        );
    }

    Ok(VerifiedPromotionStatement {
        version,
        serial,
        sha256sums_sha256,
        decision_ref,
        staging_signoff_ref,
        cutover_decision_ref,
    })
}

/// Validates a 32-byte raw Ed25519 public key (rejecting small-order / invalid curve points).
fn validate_ed25519_raw_pubkey(raw: &[u8; ED25519_PUBLIC_KEY_LEN]) -> anyhow::Result<()> {
    let pk = hogman_dag::Ed25519PublicKey(*raw);
    pk.validate()
        .context("pinned Ed25519 release public key failed small-order/curve validation")?;
    Ok(())
}

/// Decodes a standard-base64 RFC 8410 Ed25519 SubjectPublicKeyInfo DER block into its raw
/// 32-byte public key, rejecting malformed DER or small-order Ed25519 points.
pub fn parse_ed25519_spki_b64(b64: &str) -> anyhow::Result<[u8; ED25519_PUBLIC_KEY_LEN]> {
    let compact: String = b64.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    let der = BASE64
        .decode(compact.as_bytes())
        .context("invalid base64 in pinned Ed25519 SPKI key")?;
    if der.len() != ED25519_SPKI_DER_LEN || der[..ED25519_SPKI_PREFIX.len()] != ED25519_SPKI_PREFIX
    {
        bail!(
            "invalid Ed25519 SPKI DER encoding (len={}, expected {ED25519_SPKI_DER_LEN})",
            der.len()
        );
    }
    let mut raw = [0u8; ED25519_PUBLIC_KEY_LEN];
    raw.copy_from_slice(&der[ED25519_SPKI_PREFIX.len()..]);
    validate_ed25519_raw_pubkey(&raw)?;
    Ok(raw)
}

/// Decodes a standard-base64 raw 2592-byte ML-DSA-87 public key into a [`PqdsaVerifier`].
pub fn parse_mldsa87_pub_b64(b64: &str) -> anyhow::Result<PqdsaVerifier> {
    let compact: String = b64.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    let raw = BASE64
        .decode(compact.as_bytes())
        .context("invalid base64 in pinned ML-DSA-87 public key")?;
    parse_mldsa87_raw_pubkey(&raw)
}

/// Parses a raw 2592-byte FIPS 204 ML-DSA-87 public key into a [`PqdsaVerifier`].
pub fn parse_mldsa87_raw_pubkey(raw: &[u8]) -> anyhow::Result<PqdsaVerifier> {
    if raw.len() != ML_DSA_87_PUBLIC_KEY_LEN {
        bail!(
            "invalid ML-DSA-87 public key length {} (expected {ML_DSA_87_PUBLIC_KEY_LEN})",
            raw.len()
        );
    }
    let parsed = ParsedPublicKey::new(&ML_DSA_87, raw)
        .map_err(|_| anyhow::anyhow!("aws-lc-rs rejected ML-DSA-87 public key"))?;
    PqdsaVerifier::new(&parsed)
        .map_err(|_| anyhow::anyhow!("aws-lc-rs failed constructing ML-DSA-87 PqdsaVerifier"))
}

/// Parses the strict 3-line ML-DSA-87 detached signature envelope for `RELEASE_SIG_CONTEXT`.
pub fn parse_mldsa87_sig_envelope(raw: &[u8]) -> anyhow::Result<Vec<u8>> {
    parse_mldsa87_sig_envelope_with_context(raw, RELEASE_SIG_CONTEXT)
}

/// Parses a strict 3-line ML-DSA-87 detached signature envelope (`alg=ml-dsa-87`,
/// `context=<expected_context>`, `sig=<std-base64>`).
pub fn parse_mldsa87_sig_envelope_with_context(
    raw: &[u8],
    expected_context: &str,
) -> anyhow::Result<Vec<u8>> {
    if raw.len() > MAX_SIG_BYTES {
        bail!(
            "ML-DSA-87 signature envelope exceeds maximum size of {MAX_SIG_BYTES} bytes (got {})",
            raw.len()
        );
    }
    let text =
        std::str::from_utf8(raw).context("ML-DSA-87 signature envelope is not valid UTF-8")?;
    let trimmed = text.trim_end_matches(['\r', '\n']);
    let lines: Vec<&str> = trimmed.split('\n').collect();
    if lines.len() != 3 {
        bail!(
            "malformed ML-DSA-87 signature envelope (expected 3 lines, got {})",
            lines.len()
        );
    }
    let mut alg: Option<&str> = None;
    let mut ctx: Option<&str> = None;
    let mut sig_b64: Option<&str> = None;

    for raw_line in lines {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let Some((k, v)) = line.split_once('=') else {
            bail!("malformed line in ML-DSA-87 signature envelope");
        };
        match k {
            "alg" => {
                if alg.replace(v).is_some() {
                    bail!("duplicate 'alg' field in ML-DSA-87 signature envelope");
                }
            }
            "context" => {
                if ctx.replace(v).is_some() {
                    bail!("duplicate 'context' field in ML-DSA-87 signature envelope");
                }
            }
            "sig" => {
                if sig_b64.replace(v).is_some() {
                    bail!("duplicate 'sig' field in ML-DSA-87 signature envelope");
                }
            }
            other => bail!("unexpected field '{other}' in ML-DSA-87 signature envelope"),
        }
    }

    if alg != Some("ml-dsa-87") {
        bail!("unexpected ML-DSA-87 envelope alg={alg:?} (expected \"ml-dsa-87\")");
    }
    if ctx != Some(expected_context) {
        bail!("unexpected ML-DSA-87 envelope context={ctx:?} (expected \"{expected_context}\")");
    }
    let sig_str =
        sig_b64.ok_or_else(|| anyhow::anyhow!("missing 'sig' field in ML-DSA-87 envelope"))?;
    let sig = BASE64
        .decode(sig_str.as_bytes())
        .context("invalid base64 in ML-DSA-87 signature")?;
    if sig.len() != ML_DSA_87_SIG_LEN {
        bail!(
            "invalid ML-DSA-87 signature length {} (expected {ML_DSA_87_SIG_LEN})",
            sig.len()
        );
    }
    Ok(sig)
}

/// Validates a strict Hogman V2 SemVer 2.0 string (without leading `v` or `+build`),
/// e.g. `2.0.0` or `2.0.0-alpha.0`, delegating to [`parse_semver`].
pub fn validate_release_version(ver: &str) -> anyhow::Result<()> {
    if ver.is_empty()
        || ver.len() > 64
        || ver.starts_with('v')
        || ver.contains('+')
        || ver.contains("..")
        || ver
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        bail!("invalid release version {ver:?}");
    }
    parse_semver(ver)?;
    Ok(())
}

/// Strictly parses `# hogman-release-version:`, `# hogman-release-serial:`, and `<64-hex>  <filename>`
/// lines from an already dual-signature-verified manifest.
pub fn parse_signed_manifest(raw: &[u8]) -> anyhow::Result<VerifiedReleaseManifest> {
    if raw.is_empty() || raw.len() > MAX_MANIFEST_BYTES {
        bail!(
            "release manifest size {} out of allowed bounds 1..={MAX_MANIFEST_BYTES}",
            raw.len()
        );
    }
    let text = std::str::from_utf8(raw).context("release manifest is not valid UTF-8")?;
    let mut version: Option<String> = None;
    let mut serial: Option<u64> = None;
    let mut checksums: BTreeMap<String, [u8; 32]> = BTreeMap::new();

    for raw_line in text.lines() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.is_empty() {
            continue;
        }
        if let Some(v) = line.strip_prefix("# hogman-release-version: ") {
            if version.is_some() {
                bail!("duplicate '# hogman-release-version:' header in manifest");
            }
            validate_release_version(v)?;
            version = Some(v.to_owned());
        } else if let Some(s) = line.strip_prefix("# hogman-release-serial: ") {
            if serial.is_some() {
                bail!("duplicate '# hogman-release-serial:' header in manifest");
            }
            if s.is_empty() || s.starts_with('0') || !s.bytes().all(|b| b.is_ascii_digit()) {
                bail!("invalid '# hogman-release-serial:' header value {s:?}");
            }
            let parsed_serial = s
                .parse::<u64>()
                .with_context(|| format!("invalid u64 release serial {s:?}"))?;
            if parsed_serial == 0 {
                bail!("release serial must be > 0");
            }
            serial = Some(parsed_serial);
        } else if line.starts_with('#') {
            bail!("unrecognized comment/header line in signed release manifest: {line:?}");
        } else {
            let (hex_digest, filename) = if let Some((h, f)) = line.split_once("  ") {
                (h, f)
            } else if let Some((h, f)) = line.split_once(" *") {
                (h, f)
            } else {
                bail!("malformed checksum line in release manifest: {line:?}");
            };
            if hex_digest.len() != 64 {
                bail!(
                    "invalid SHA-256 hex length {} in release manifest",
                    hex_digest.len()
                );
            }
            let digest_bytes = hex::decode(hex_digest)
                .with_context(|| format!("invalid SHA-256 hex {hex_digest:?} in manifest"))?;
            let digest_arr: [u8; 32] = digest_bytes
                .try_into()
                .map_err(|_| anyhow::anyhow!("SHA-256 digest must be 32 bytes"))?;
            validate_manifest_asset_filename(filename)?;
            if checksums.insert(filename.to_owned(), digest_arr).is_some() {
                bail!("duplicate asset filename {filename:?} in release manifest");
            }
        }
    }

    let version = version.ok_or_else(|| {
        anyhow::anyhow!("release manifest missing required '# hogman-release-version:' header")
    })?;
    let serial = serial.ok_or_else(|| {
        anyhow::anyhow!("release manifest missing required '# hogman-release-serial:' header")
    })?;
    if checksums.is_empty() {
        bail!("release manifest contains zero asset checksum entries");
    }
    Ok(VerifiedReleaseManifest {
        version,
        serial,
        checksums,
    })
}

fn validate_manifest_asset_filename(name: &str) -> anyhow::Result<()> {
    if name.is_empty()
        || name.len() > 128
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.contains("..")
        || name
            .bytes()
            .any(|b| !b.is_ascii_graphic() || b.is_ascii_control() || b.is_ascii_whitespace())
    {
        bail!("invalid or unsafe asset filename {name:?} in release manifest");
    }
    Ok(())
}

/// Verifies `bytes` matches `expected_sha256` in constant time using `aws-lc-rs` SHA-256.
pub fn verify_sha256_bytes(bytes: &[u8], expected_sha256: &[u8; 32]) -> anyhow::Result<()> {
    let actual = digest(&SHA256, bytes);
    if !bool::from(actual.as_ref().ct_eq(expected_sha256.as_slice())) {
        bail!(
            "SHA-256 checksum mismatch (expected {}, got {})",
            hex::encode(expected_sha256),
            hex::encode(actual.as_ref())
        );
    }
    Ok(())
}

/// Convenience wrapper verifying a manifest against [`ReleaseKeyring::production()`].
pub fn verify_release_manifest_dual_sig(
    manifest_bytes: &[u8],
    ed_sig: &[u8],
    pq_env: &[u8],
    expected_version: Option<&str>,
) -> anyhow::Result<VerifiedReleaseManifest> {
    let keyring = ReleaseKeyring::production()?;
    keyring.verify_manifest(manifest_bytes, ed_sig, pq_env, expected_version)
}
