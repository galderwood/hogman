//! Strict-AND dual `Ed25519` (domain-separated) + FIPS 204 `ML-DSA-87` release manifest
//! verifier and anti-rollback header parser (`M3`, `#4330`).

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
pub const PINNED_ED25519_SPKI_B64: &[&str] = &[
    "MCowBQYDK2VwAyEAr8KUkcvnezl/nkTO/zIih1byfLYN62hNhtI0lQzUN3g=",
];

/// Pinned production FIPS 204 ML-DSA-87 release signing public keys (raw 2592-byte keys,
/// standard base64), matching `pinnedPQPEM` in `.github/workflows/release.yml` byte-for-byte.
pub const PINNED_MLDSA87_PUB_B64: &[&str] = &[concat!(
    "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",
)];

/// Parsed, dual-signature-verified Hogman V2 release manifest (`hogman-SHA256SUMS`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedReleaseManifest {
    pub version: String,
    pub serial: u64,
    pub checksums: BTreeMap<String, [u8; 32]>,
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

/// Parses the strict 3-line ML-DSA-87 detached signature envelope produced by `release.yml`:
/// ```text
/// alg=ml-dsa-87
/// context=hogman-client-release-v2
/// sig=<std-base64>
/// ```
pub fn parse_mldsa87_sig_envelope(raw: &[u8]) -> anyhow::Result<Vec<u8>> {
    if raw.len() > MAX_SIG_BYTES {
        bail!(
            "ML-DSA-87 signature envelope exceeds maximum size of {MAX_SIG_BYTES} bytes (got {})",
            raw.len()
        );
    }
    let text = std::str::from_utf8(raw).context("ML-DSA-87 signature envelope is not valid UTF-8")?;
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
    if ctx != Some(RELEASE_SIG_CONTEXT) {
        bail!(
            "unexpected ML-DSA-87 envelope context={ctx:?} (expected \"{RELEASE_SIG_CONTEXT}\")"
        );
    }
    let sig_str = sig_b64.ok_or_else(|| anyhow::anyhow!("missing 'sig' field in ML-DSA-87 envelope"))?;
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

/// Validates a strict Hogman V2 semver string (without leading `v`), e.g. `2.0.0` or `2.0.0-alpha.0`.
pub fn validate_release_version(ver: &str) -> anyhow::Result<()> {
    if ver.is_empty() || ver.len() > 64 || ver.contains("..") {
        bail!("invalid release version {ver:?}");
    }
    let (core, pre) = match ver.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (ver, None),
    };
    let parts: Vec<&str> = core.split('.').collect();
    if parts.len() != 3 {
        bail!("invalid release version {ver:?} (expected X.Y.Z)");
    }
    for part in parts {
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            bail!("invalid numeric component {part:?} in release version {ver:?}");
        }
    }
    if let Some(pre_str) = pre
        && (pre_str.is_empty()
            || pre_str.starts_with('.')
            || pre_str.ends_with('.')
            || !pre_str
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-'))
    {
        bail!("invalid prerelease suffix {pre_str:?} in release version {ver:?}");
    }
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
