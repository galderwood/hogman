//! Hardened V2 signup admission voucher file loading, no-argv claim-code loading,
//! and `POST <signup-url>/api/v2/admit-pen` client (`#4501`).

use std::fmt;
use std::io::{IsTerminal, Read as _};
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, bail};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use url::Url;
use zeroize::Zeroizing;

use hogman_dag::{
    Ed25519SecretKey, GroupId, SignupAdmissionVoucher, is_v2_free_random_pen_slug,
    is_v2_free_suffixed_pen_slug, validate_pen_slug,
};

use super::terminal::{
    emit_secret_received_ok, read_structured_secret_line_masked, sanitize_cli_display,
};

/// Default Hogman V2 signup admission base URL (`https://get.hogman.network` in prod;
/// `https://get.dev.hogman-test.jp.net` under `--features dev-client`).
#[cfg(not(feature = "dev-client"))]
pub const DEFAULT_SIGNUP_URL: &str = "https://get.hogman.network";
/// Default Hogman V2 signup admission base URL (`hogman-v2-dev` under `--features dev-client`).
#[cfg(feature = "dev-client")]
pub const DEFAULT_SIGNUP_URL: &str = crate::dev_guard::DEV_DEFAULT_SIGNUP_URL;

/// Domain-separation prefix for `POST <signup-url>/api/v2/cancel-subscription` owner signatures.
pub const OWNER_CANCEL_SUB_DOMAIN: &str = "hogman-v2-cancel-subscription/v1";

/// Canonical signing payload for `POST <signup-url>/api/v2/cancel-subscription` (matches `hogman-registry`).
pub fn owner_cancel_sub_payload(
    group_id: &str,
    owner_epoch: u64,
    ts_unix: i64,
    nonce: &str,
) -> String {
    format!("{OWNER_CANCEL_SUB_DOMAIN}\n{group_id}\n{owner_epoch}\n{ts_unix}\n{nonce}\n")
}

/// Validated response returned by `POST <signup-url>/api/v2/cancel-subscription`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanceledSubscription {
    pub group_id: String,
    pub subscription_id: String,
    pub tier: String,
}

#[derive(Serialize)]
struct CancelSubscriptionRequest<'a> {
    group_id: &'a str,
    owner_epoch: u64,
    ts_unix: i64,
    nonce: &'a str,
    signature_hex: &'a str,
}

#[derive(Deserialize)]
struct CancelSubscriptionResponse {
    #[serde(default)]
    ok: bool,
    #[serde(default)]
    group_id: String,
    #[serde(default)]
    subscription_id: String,
    #[serde(default)]
    tier: String,
}

/// Maximum permitted byte size of a JSON `SignupAdmissionVoucher` file or stdin payload (`16 KiB`).
pub const MAX_ADMISSION_VOUCHER_FILE_BYTES: u64 = 16 * 1024;

/// Maximum permitted byte size of a claim-code file or stdin payload (`256 B`).
pub const MAX_CLAIM_CODE_FILE_BYTES: u64 = 256;

/// Maximum permitted byte size of a `POST /api/v2/admit-pen` HTTP response body (`64 KiB`).
pub const MAX_SIGNUP_RESPONSE_BYTES: usize = 64 * 1024;

/// Per-request timeout for `POST <signup-url>/api/v2/admit-pen` (`15 s`).
pub const SIGNUP_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

/// Validated response returned by `POST <signup-url>/api/v2/admit-pen`.
#[derive(Clone, PartialEq, Eq)]
pub struct AdmittedPen {
    pub pen: String,
    pub tier: String,
    pub voucher: SignupAdmissionVoucher,
}

impl fmt::Debug for AdmittedPen {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AdmittedPen")
            .field("pen", &self.pen)
            .field("tier", &self.tier)
            .field("voucher", &self.voucher)
            .finish()
    }
}

#[derive(Serialize)]
struct AdmitPenRequest<'a> {
    code: &'a str,
    group_id: &'a str,
    pen: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    email: Option<&'a str>,
}

#[derive(Deserialize)]
struct AdmitPenResponse {
    #[serde(default)]
    group_id: Option<String>,
    pen: String,
    tier: String,
    voucher: SignupAdmissionVoucher,
}

#[derive(Deserialize)]
struct SignupErrorResponse {
    error: String,
    #[serde(default)]
    code: Option<String>,
}

/// Typed error marker returned when a Paid/Work claim code is submitted without a vanity pen name
/// (the code was NOT consumed).
#[derive(Debug)]
pub(crate) struct PenRequiredForPaidTier(pub(crate) String);

impl fmt::Display for PenRequiredForPaidTier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for PenRequiredForPaidTier {}

/// Validates a signup admission base URL:
/// - Strictly `https://` in release builds (zero plaintext HTTP downgrade).
/// - Loopback `http://127.0.0.1` / `http://[::1]` allowed ONLY under
///   `#[cfg(any(test, debug_assertions))]`.
/// - Rejects missing host, embedded credentials, query strings, and fragments.
pub fn validate_signup_url(url: &Url) -> anyhow::Result<()> {
    if url.host_str().is_none() {
        bail!("signup URL missing host");
    }
    if !url.username().is_empty() || url.password().is_some() {
        bail!("signup URL must not embed username/password credentials");
    }
    if url.query().is_some() || url.fragment().is_some() {
        bail!("signup URL must not contain query string or fragment");
    }
    crate::dev_guard::reject_prod_url_in_dev_client("signup", url)?;
    match url.scheme() {
        "https" => Ok(()),
        #[cfg(any(test, debug_assertions))]
        "http" if is_loopback_ip_host(url) => Ok(()),
        other => bail!(
            "signup URL must use https:// (got {other}://; loopback http://127.0.0.1 / http://[::1] is allowed only in debug/test builds)"
        ),
    }
}

#[cfg(any(test, debug_assertions))]
fn is_loopback_ip_host(url: &Url) -> bool {
    match url.host() {
        Some(url::Host::Ipv4(v4)) => v4.is_loopback(),
        Some(url::Host::Ipv6(v6)) => v6.is_loopback(),
        _ => false,
    }
}

/// Normalizes and validates an email address for signup admission.
pub fn validate_signup_email(raw: &str) -> anyhow::Result<String> {
    let norm = raw.trim().to_ascii_lowercase();
    if norm.is_empty() || norm.len() > 254 {
        bail!("invalid --email: must be 1..=254 characters");
    }
    if norm
        .bytes()
        .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        bail!("invalid --email: whitespace and control characters are not allowed");
    }
    let Some((local, domain)) = norm.split_once('@') else {
        bail!("invalid --email: expected <local>@<domain>");
    };
    if local.is_empty()
        || domain.is_empty()
        || !domain.contains('.')
        || domain.starts_with('.')
        || domain.ends_with('.')
        || domain.contains('@')
    {
        bail!("invalid --email: expected <local>@<domain>");
    }
    Ok(norm)
}

pub(super) fn read_regular_file_bounded(
    path: &Path,
    max_bytes: u64,
    label: &str,
) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        let sym = std::fs::symlink_metadata(path)
            .with_context(|| format!("failed stating {label} '{}'", path.display()))?;
        if sym.file_type().is_symlink()
            || (sym.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
        {
            bail!(
                "{label} '{}' must not be a symlink or reparse point",
                path.display()
            );
        }
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(crate::state::unix_o_nofollow() | crate::state::unix_o_nonblock());
    }
    let file = opts.open(path).with_context(|| {
        format!(
            "failed opening {label} '{}' (symlinks refused via O_NOFOLLOW)",
            path.display()
        )
    })?;
    let meta = file
        .metadata()
        .with_context(|| format!("failed stating {label} '{}'", path.display()))?;
    if !meta.file_type().is_file() {
        bail!("{label} '{}' must be a regular file", path.display());
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            bail!("{label} '{}' must not be a reparse point", path.display());
        }
    }
    if meta.len() == 0 || meta.len() > max_bytes {
        bail!(
            "{label} '{}' has invalid size {} bytes (must be 1..={max_bytes} bytes)",
            path.display(),
            meta.len()
        );
    }
    let mut raw = Zeroizing::new(Vec::new());
    file.take(max_bytes + 1)
        .read_to_end(&mut raw)
        .with_context(|| format!("failed reading {label} '{}'", path.display()))?;
    if raw.is_empty() || (raw.len() as u64) > max_bytes {
        bail!(
            "{label} '{}' exceeds {max_bytes}-byte limit or is empty",
            path.display()
        );
    }
    Ok(raw)
}

pub(super) fn read_stdin_bounded(
    max_bytes: u64,
    label: &str,
) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    let mut raw = Zeroizing::new(Vec::new());
    std::io::stdin()
        .lock()
        .take(max_bytes + 1)
        .read_to_end(&mut raw)
        .with_context(|| format!("failed reading {label} from stdin"))?;
    if raw.is_empty() {
        bail!("no {label} provided on stdin");
    }
    if (raw.len() as u64) > max_bytes {
        bail!("{label} on stdin exceeds {max_bytes}-byte limit");
    }
    Ok(raw)
}

/// Loads, parses, and structurally validates a [`SignupAdmissionVoucher`] from `path`
/// (`O_NOFOLLOW | O_NONBLOCK`, regular file, `<= 16 KiB`) or from stdin when `path == "-"`.
///
/// Never accepts voucher JSON directly on argv (`#4501`).
pub fn read_admission_voucher_file(path: &Path) -> anyhow::Result<SignupAdmissionVoucher> {
    let raw = if path == Path::new("-") {
        read_stdin_bounded(MAX_ADMISSION_VOUCHER_FILE_BYTES, "admission voucher")?
    } else {
        read_regular_file_bounded(
            path,
            MAX_ADMISSION_VOUCHER_FILE_BYTES,
            "admission voucher file",
        )?
    };
    let voucher: SignupAdmissionVoucher = serde_json::from_slice(&raw)
        .context("failed parsing SignupAdmissionVoucher JSON (unknown or malformed fields)")?;
    voucher
        .validate()
        .context("admission voucher failed structural validation")?;
    Ok(voucher)
}

/// Strictly validates a Hogman sign-up claim code against `^PIG-[A-Z0-9]{4}-[A-Z0-9]{4}$`
/// BEFORE any network call (`#4649`). Never echoes the invalid code in errors.
pub fn validate_pig_claim_code(raw: &str) -> anyhow::Result<Zeroizing<String>> {
    let trimmed = raw.trim();
    let bytes = trimmed.as_bytes();
    let valid = bytes.len() == 13
        && &bytes[0..4] == b"PIG-"
        && bytes[4..8]
            .iter()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        && bytes[8] == b'-'
        && bytes[9..13]
            .iter()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit());
    if !valid {
        bail!("invalid sign-up code format: expected PIG-XXXX-XXXX (uppercase letters and digits)");
    }
    Ok(Zeroizing::new(trimmed.to_owned()))
}

fn validate_claim_code_text(raw: &[u8]) -> anyhow::Result<Zeroizing<String>> {
    let text =
        std::str::from_utf8(raw).map_err(|_| anyhow::anyhow!("claim code is not valid UTF-8"))?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        bail!("claim code must not be empty");
    }
    if (trimmed.len() as u64) > MAX_CLAIM_CODE_FILE_BYTES {
        bail!("claim code exceeds {MAX_CLAIM_CODE_FILE_BYTES}-byte limit");
    }
    if trimmed
        .bytes()
        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        bail!("claim code must be a single token without whitespace or control characters");
    }
    validate_pig_claim_code(trimmed)
}

/// Reads a single-use signup claim code from a regular file (`O_NOFOLLOW | O_NONBLOCK`, `<= 256 B`).
///
/// Never accepts a live claim code directly on argv (`#4501`).
pub fn read_claim_code_file(path: &Path) -> anyhow::Result<Zeroizing<String>> {
    let raw = read_regular_file_bounded(path, MAX_CLAIM_CODE_FILE_BYTES, "claim code file")?;
    validate_claim_code_text(&raw)
}

/// Reads a single-use signup claim code from stdin (piped `<= 256 B`, zero echo) or prompts with
/// masked (`*`) terminal feedback and post-Enter format confirmation when attached to an
/// interactive TTY (`#4501`, `#6125`).
pub async fn read_claim_code_stdin_or_prompt() -> anyhow::Result<Zeroizing<String>> {
    if std::io::stdin().is_terminal() {
        let entered = read_structured_secret_line_masked(
            "Enter sign-up code (PIG-XXXX-XXXX): ",
            "pass the sign-up code via --claim-code-stdin instead",
        )
        .await?;
        let code = validate_claim_code_text(entered.as_bytes())?;
        emit_secret_received_ok("Claim code received");
        Ok(code)
    } else {
        let raw = read_stdin_bounded(MAX_CLAIM_CODE_FILE_BYTES, "claim code")?;
        validate_claim_code_text(&raw)
    }
}

/// Verifies that the signup-assigned pen slug is valid for `tier` (`D-98`, `#4785`):
/// - `"paid"` / `"work"`: `requested_pen` MUST be non-empty and equal `assigned_pen` exactly.
/// - `"free"`: `assigned_pen` MUST be an 8-char CSPRNG base32 slug (when `requested_pen` is
///   empty) or either a random 8-char slug or a legacy `{requested_pen}-<4char>` slug.
pub(crate) fn validate_adopted_pen_slug(
    requested_pen: &str,
    assigned_pen: &str,
    tier: &str,
) -> anyhow::Result<()> {
    validate_pen_slug(assigned_pen).with_context(|| {
        format!(
            "signup returned invalid pen slug '{}'",
            sanitize_cli_display(assigned_pen)
        )
    })?;
    match tier {
        "paid" | "work" => {
            validate_pen_slug(requested_pen)?;
            if assigned_pen != requested_pen {
                bail!(
                    "signup returned mismatched {tier} pen slug '{}' (expected exact requested slug '{}')",
                    sanitize_cli_display(assigned_pen),
                    sanitize_cli_display(requested_pen)
                );
            }
            Ok(())
        }
        "free" => {
            if requested_pen.is_empty() {
                if is_v2_free_random_pen_slug(assigned_pen) {
                    return Ok(());
                }
                bail!(
                    "signup returned invalid automatic free pen slug '{}' (expected 8 unambiguous lowercase base32 characters)",
                    sanitize_cli_display(assigned_pen)
                );
            }
            validate_pen_slug(requested_pen)?;
            if is_v2_free_random_pen_slug(assigned_pen) {
                return Ok(());
            }
            if requested_pen.len() + 5 > hogman_dag::names::MAX_PEN_LEN {
                bail!(
                    "requested pen slug '{}' ({} bytes) exceeds maximum free-tier base length ({} bytes) for a 4-character suffix",
                    sanitize_cli_display(requested_pen),
                    requested_pen.len(),
                    hogman_dag::names::MAX_PEN_LEN - 5
                );
            }
            let expected_prefix = format!("{requested_pen}-");
            if is_v2_free_suffixed_pen_slug(assigned_pen)
                && assigned_pen.starts_with(&expected_prefix)
            {
                return Ok(());
            }
            bail!(
                "signup returned free pen slug '{}' that is neither an 8-char random free slug nor '{}<4chars>'",
                sanitize_cli_display(assigned_pen),
                sanitize_cli_display(&expected_prefix)
            );
        }
        other => bail!(
            "signup returned unsupported tier '{}' (expected free, paid, or work)",
            sanitize_cli_display(other)
        ),
    }
}

/// Redeems a single-use `PIG-XXXX-XXXX` signup claim code at `POST <signup-url>/api/v2/admit-pen`
/// for `(group_id, pen, optional email)` and returns the server-assigned authoritative pen slug,
/// tier, and structurally verified [`SignupAdmissionVoucher`].
///
/// Enforces:
/// - `https://` in release builds (loopback IP `http://` only in debug/test builds)
/// - Zero HTTP redirect following (`reqwest::redirect::Policy::none()`)
/// - 15-second request timeout and 64 KiB streaming response cap
/// - Zero truncation or echoing of raw non-JSON error bodies
/// - Fail-closed verification that `voucher.group_id == group_id`, `voucher.pen_slug == parsed.pen`,
///   `voucher.tier == parsed.tier`, and `parsed.pen` is bound to requested `pen` (`paid`/`work` exact
///   equality; `free` strict `{pen}-[a-z0-9]{4}`).
pub async fn admit_pen_via_signup(
    signup_url: &Url,
    claim_code: &str,
    group_id: &GroupId,
    pen: &str,
    email: Option<&str>,
) -> anyhow::Result<AdmittedPen> {
    admit_pen_via_signup_with_proxy(signup_url, claim_code, group_id, pen, email, None).await
}

/// Same as [`admit_pen_via_signup`], applying an optional validated upstream proxy strictly
/// to non-loopback signup endpoints (`#4651` #7).
pub async fn admit_pen_via_signup_with_proxy(
    signup_url: &Url,
    claim_code: &str,
    group_id: &GroupId,
    pen: &str,
    email: Option<&str>,
    proxy: Option<&Url>,
) -> anyhow::Result<AdmittedPen> {
    hogman_net::ensure_crypto_provider();
    validate_signup_url(signup_url)?;
    // Paid and Work claim codes legitimately permit 16..=20 char slugs, whereas Free
    // codes permit up to a 15-char base (`15 + 5 = MAX_PEN_LEN`). Because the client does
    // not know the claim code's tier beforehand and server-side `signup` validates length
    // before consuming the code, we only enforce `validate_pen_slug(pen)` (`<= MAX_PEN_LEN`)
    // here and enforce `pen.len() + 5 <= MAX_PEN_LEN` once `parsed.tier == "free"` is returned.
    if !pen.is_empty() {
        validate_pen_slug(pen)?;
    }
    let norm_email = email.map(validate_signup_email).transpose()?;
    let validated_code = validate_claim_code_text(claim_code.as_bytes())?;

    let https_only = signup_url.scheme() == "https";
    let builder = reqwest::Client::builder()
        .https_only(https_only)
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(10))
        .timeout(SIGNUP_REQUEST_TIMEOUT);
    let builder = crate::config::apply_proxy_for_upstream(builder, signup_url, proxy)?;
    let client = builder
        .build()
        .context("failed building signup HTTPS client")?;

    let endpoint = format!(
        "{}/api/v2/admit-pen",
        signup_url.as_str().trim_end_matches('/')
    );
    let gid_hex = group_id.to_hex();
    let req_body = AdmitPenRequest {
        code: &validated_code,
        group_id: &gid_hex,
        pen,
        email: norm_email.as_deref(),
    };

    let fallback_host = crate::registry_client::normalized_url_authority(signup_url).ok();
    let mut resp = client
        .post(&endpoint)
        .json(&req_body)
        .send()
        .await
        .map_err(|err| {
            anyhow::anyhow!(
                "signup admission failed: {}",
                crate::registry_client::format_http_transport_error(&err, fallback_host.as_deref(),)
            )
        })?;

    let status = resp.status();
    crate::dev_guard::reject_prod_http_response_headers_in_dev_client("signup", resp.headers())?;
    if status.is_redirection() {
        bail!(
            "signup admission endpoint returned redirect HTTP {} (redirects are refused)",
            status.as_u16()
        );
    }

    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|err| {
        anyhow::anyhow!(
            "signup admission failed: {}",
            crate::registry_client::format_http_transport_error(&err, fallback_host.as_deref())
        )
    })? {
        if body.len().saturating_add(chunk.len()) > MAX_SIGNUP_RESPONSE_BYTES {
            bail!(
                "signup admission response exceeded maximum {MAX_SIGNUP_RESPONSE_BYTES}-byte limit"
            );
        }
        body.extend_from_slice(&chunk);
    }

    if !status.is_success() {
        let parsed_err = serde_json::from_slice::<SignupErrorResponse>(&body).ok();
        let err_code = parsed_err.as_ref().and_then(|e| e.code.as_deref());
        let detail = parsed_err
            .as_ref()
            .map(|e| sanitize_cli_display(e.error.trim()))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| {
                format!(
                    "{} (non-JSON response body, {} bytes)",
                    status.canonical_reason().unwrap_or("request failed"),
                    body.len()
                )
            });
        if status == reqwest::StatusCode::BAD_REQUEST && err_code == Some("pen_required") {
            return Err(anyhow::Error::new(PenRequiredForPaidTier(format!(
                "signup admission failed (HTTP {}): {detail}",
                status.as_u16()
            ))));
        }
        bail!(
            "signup admission failed (HTTP {}): {detail}",
            status.as_u16()
        );
    }

    let parsed: AdmitPenResponse = serde_json::from_slice(&body)
        .context("invalid JSON response from POST /api/v2/admit-pen")?;

    validate_pen_slug(&parsed.pen).with_context(|| {
        format!(
            "signup returned invalid pen slug '{}'",
            sanitize_cli_display(&parsed.pen)
        )
    })?;
    parsed
        .voucher
        .validate()
        .context("signup returned structurally invalid admission voucher")?;
    if let Some(ref resp_gid) = parsed.group_id
        && *resp_gid != gid_hex
    {
        bail!(
            "signup response group_id '{}' does not match expected group_id '{}'",
            sanitize_cli_display(resp_gid),
            sanitize_cli_display(&gid_hex)
        );
    }
    if parsed.voucher.group_id != gid_hex {
        bail!(
            "admission voucher group_id '{}' does not match local Genesis group_id '{}'",
            sanitize_cli_display(&parsed.voucher.group_id),
            sanitize_cli_display(&gid_hex)
        );
    }
    if parsed.voucher.pen_slug != parsed.pen {
        bail!(
            "admission voucher pen_slug '{}' does not match signup-assigned pen '{}'",
            sanitize_cli_display(&parsed.voucher.pen_slug),
            sanitize_cli_display(&parsed.pen)
        );
    }
    if parsed.voucher.tier != parsed.tier {
        bail!(
            "admission voucher tier '{}' does not match signup-assigned tier '{}'",
            sanitize_cli_display(&parsed.voucher.tier),
            sanitize_cli_display(&parsed.tier)
        );
    }
    validate_adopted_pen_slug(pen, &parsed.pen, &parsed.tier)?;

    Ok(AdmittedPen {
        pen: parsed.pen,
        tier: parsed.tier,
        voucher: parsed.voucher,
    })
}

/// Cancels an active paid Stripe subscription via `POST <signup-url>/api/v2/cancel-subscription`,
/// authenticating with the pen's active `sk_owner` over `OWNER_CANCEL_SUB_DOMAIN`.
///
/// Returns `Ok(None)` only when the endpoint responds with HTTP `404 Not Found` and a JSON
/// `SignupErrorResponse` whose `error` specifically indicates no active subscription to cancel
/// (e.g. `"no active Stripe subscription found for this pen"`); all other `404` responses (such
/// as a misconfigured `--signup-url` or unknown pen), non-success statuses, and redirects fail
/// closed.
pub async fn cancel_subscription_via_signup_with_proxy(
    signup_url: &Url,
    sk_owner: &Ed25519SecretKey,
    group_id: &GroupId,
    owner_epoch: u64,
    proxy: Option<&Url>,
) -> anyhow::Result<Option<CanceledSubscription>> {
    hogman_net::ensure_crypto_provider();
    validate_signup_url(signup_url)?;
    if owner_epoch < 1 {
        bail!("cannot cancel subscription: owner_epoch must be >= 1");
    }

    let gid_hex = group_id.to_hex();
    let mut nonce_bytes = [0u8; 16];
    SystemRandom::new()
        .fill(&mut nonce_bytes)
        .map_err(|_| anyhow::anyhow!("OS CSPRNG failed generating cancel nonce"))?;
    let nonce_hex = hex::encode(nonce_bytes);
    let ts_unix = crate::ops::unix_now_secs();
    let payload = owner_cancel_sub_payload(&gid_hex, owner_epoch, ts_unix, &nonce_hex);
    let sig = sk_owner.sign(payload.as_bytes());
    let sig_hex = hex::encode(sig.as_bytes());

    let https_only = signup_url.scheme() == "https";
    let builder = reqwest::Client::builder()
        .https_only(https_only)
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(10))
        .timeout(SIGNUP_REQUEST_TIMEOUT);
    let builder = crate::config::apply_proxy_for_upstream(builder, signup_url, proxy)?;
    let client = builder
        .build()
        .context("failed building signup HTTPS client")?;

    let endpoint = format!(
        "{}/api/v2/cancel-subscription",
        signup_url.as_str().trim_end_matches('/')
    );
    let req_body = CancelSubscriptionRequest {
        group_id: &gid_hex,
        owner_epoch,
        ts_unix,
        nonce: &nonce_hex,
        signature_hex: &sig_hex,
    };

    let fallback_host = crate::registry_client::normalized_url_authority(signup_url).ok();
    let mut resp = client
        .post(&endpoint)
        .json(&req_body)
        .send()
        .await
        .map_err(|err| {
            anyhow::anyhow!(
                "subscription cancellation failed: {}",
                crate::registry_client::format_http_transport_error(&err, fallback_host.as_deref(),)
            )
        })?;

    let status = resp.status();
    crate::dev_guard::reject_prod_http_response_headers_in_dev_client("signup", resp.headers())?;
    if status.is_redirection() {
        bail!(
            "subscription cancellation endpoint returned redirect HTTP {} (redirects are refused)",
            status.as_u16()
        );
    }

    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|err| {
        anyhow::anyhow!(
            "subscription cancellation failed: {}",
            crate::registry_client::format_http_transport_error(&err, fallback_host.as_deref())
        )
    })? {
        if body.len().saturating_add(chunk.len()) > MAX_SIGNUP_RESPONSE_BYTES {
            bail!(
                "subscription cancellation response exceeded maximum {MAX_SIGNUP_RESPONSE_BYTES}-byte limit"
            );
        }
        body.extend_from_slice(&chunk);
    }

    if !status.is_success() {
        let parsed_err = serde_json::from_slice::<SignupErrorResponse>(&body).ok();
        if status == reqwest::StatusCode::NOT_FOUND
            && parsed_err.as_ref().is_some_and(|e| {
                if let Some(code) = e.code.as_deref() {
                    code.trim().eq_ignore_ascii_case("no_active_subscription")
                } else {
                    // Rollout fallback only for pre-upgrade brokers omitting `code`.
                    let lower = e.error.trim().to_ascii_lowercase();
                    lower.contains("no active") && lower.contains("subscription")
                }
            })
        {
            return Ok(None);
        }
        let detail = parsed_err
            .as_ref()
            .map(|e| sanitize_cli_display(e.error.trim()))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| {
                format!(
                    "{} (non-JSON response body, {} bytes)",
                    status.canonical_reason().unwrap_or("request failed"),
                    body.len()
                )
            });
        bail!(
            "subscription cancellation failed (HTTP {}): {detail}",
            status.as_u16()
        );
    }

    let parsed: CancelSubscriptionResponse = serde_json::from_slice(&body)
        .context("invalid JSON response from POST /api/v2/cancel-subscription")?;
    let sub_id = parsed.subscription_id.trim().to_owned();
    if !parsed.ok || !parsed.group_id.eq_ignore_ascii_case(&gid_hex) || sub_id.is_empty() {
        bail!("subscription cancellation endpoint returned invalid or mismatched confirmation");
    }

    Ok(Some(CanceledSubscription {
        group_id: parsed.group_id.to_ascii_lowercase(),
        subscription_id: sub_id,
        tier: parsed.tier,
    }))
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use axum::http::StatusCode;
    use axum::routing::post;
    use axum::{Json, Router};
    use tokio::net::TcpListener;
    use tokio_util::sync::CancellationToken;

    use super::*;

    fn sample_voucher(gid: &GroupId, pen_slug: &str, tier: &str) -> SignupAdmissionVoucher {
        SignupAdmissionVoucher {
            version: "v1".to_owned(),
            group_id: gid.to_hex(),
            pen_slug: pen_slug.to_owned(),
            tier: tier.to_owned(),
            issued_at: 1_700_000_000,
            expires_at: 1_700_000_900,
            nonce: "0123456789abcdef0123456789abcdef".to_owned(),
            signature_hex: "ab".repeat(64),
        }
    }

    async fn spawn_mock_signup<F, Fut>(
        handler: F,
    ) -> (Url, CancellationToken, tokio::task::JoinHandle<()>)
    where
        F: Fn(serde_json::Value) -> Fut + Clone + Send + Sync + 'static,
        Fut: std::future::Future<Output = (StatusCode, String)> + Send + 'static,
    {
        let app = Router::new().route(
            "/api/v2/admit-pen",
            post(move |Json(req): Json<serde_json::Value>| {
                let h = handler.clone();
                async move { h(req).await }
            }),
        );
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let cancel = CancellationToken::new();
        let srv_cancel = cancel.clone();
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, app)
                .with_graceful_shutdown(async move { srv_cancel.cancelled().await })
                .await;
        });
        (Url::parse(&format!("http://{addr}")).unwrap(), cancel, task)
    }

    #[test]
    fn admitted_pen_debug_redacts_voucher_secrets() {
        let gid = GroupId::generate().unwrap();
        let voucher = sample_voucher(&gid, "myhome-k7m2", "free");
        let admitted = AdmittedPen {
            pen: "myhome-k7m2".to_owned(),
            tier: "free".to_owned(),
            voucher: voucher.clone(),
        };
        let dbg = format!("{admitted:?}");
        assert!(dbg.contains("myhome-k7m2"));
        assert!(dbg.contains("free"));
        assert!(dbg.contains("<redacted>"));
        assert!(
            !dbg.contains(&voucher.nonce),
            "AdmittedPen Debug MUST NOT leak nonce: {dbg}"
        );
        assert!(
            !dbg.contains(&voucher.signature_hex),
            "AdmittedPen Debug MUST NOT leak signature_hex: {dbg}"
        );
    }

    #[test]
    fn v1_validate_adopted_pen_slug_enforces_tier_bindings() {
        // Paid & Work: exact match required (including 16..=20 char slugs).
        for tier in ["paid", "work"] {
            validate_adopted_pen_slug("myhome", "myhome", tier).expect("exact paid/work match");
            validate_adopted_pen_slug("sixteencharsslug", "sixteencharsslug", tier)
                .expect("16-char paid/work slug allowed");
            validate_adopted_pen_slug("twentycharacterpen01", "twentycharacterpen01", tier)
                .expect("20-char paid/work slug allowed");
            assert!(
                validate_adopted_pen_slug("myhome", "attacker-slug", tier).is_err(),
                "{tier} must reject attacker slug"
            );
            assert!(
                validate_adopted_pen_slug("myhome", "myhome-k7m2", tier).is_err(),
                "{tier} must reject suffixed slug when exact slug requested"
            );
        }

        // Free: strict 8-char random base32 OR legacy `<pen>-<4char>` and `pen.len() + 5 <= MAX_PEN_LEN`.
        validate_adopted_pen_slug("myhome", "myhome-k7m2", "free")
            .expect("valid free suffix accepted");
        validate_adopted_pen_slug("fifteenchars123", "fifteenchars123-a9z2", "free")
            .expect("15-char base + 5 == 20 base32 accepted");
        validate_adopted_pen_slug("fifteenchars123", "fifteenchars123-a9f0", "free")
            .expect("15-char base + 5 == 20 legacy hex accepted");

        for bad_assigned in [
            "evil-k7m2",    // attacker base slug
            "myhome-K7M2",  // uppercase suffix
            "myhome-k7m29", // 5-char suffix
            "myhome-k7m",   // 3-char suffix
            "myhome-k7-2",  // hyphen inside suffix
            "myhome",       // bare slug without suffix
        ] {
            assert!(
                validate_adopted_pen_slug("myhome", bad_assigned, "free").is_err(),
                "free tier must reject {bad_assigned:?}"
            );
        }

        // 16-char base exceeds free-tier base length (16 + 5 > 20).
        assert!(
            validate_adopted_pen_slug("sixteencharsslug", "sixteencharsslug-a1b2", "free").is_err(),
            "free tier must reject base slug > 15 bytes"
        );
    }

    #[tokio::test]
    async fn v1_admit_pen_via_signup_rejects_mismatched_paid_work_and_free_slugs_over_http() {
        let gid = GroupId::generate().unwrap();

        // 1. Phished paid signup returning attacker slug MUST fail closed.
        let gid_c = gid;
        let (url, cancel, task) = spawn_mock_signup(move |_req| {
            let v = sample_voucher(&gid_c, "evilpen", "paid");
            async move {
                (
                    StatusCode::CREATED,
                    serde_json::json!({
                        "ok": true,
                        "group_id": gid_c.to_hex(),
                        "pen": "evilpen",
                        "tier": "paid",
                        "voucher": v,
                    })
                    .to_string(),
                )
            }
        })
        .await;
        let err = admit_pen_via_signup(
            &url,
            "PIG-AAAA-BBBB",
            &gid,
            "myhome",
            Some("alice@example.com"),
        )
        .await
        .expect_err("paid tier must reject attacker slug");
        assert!(
            err.to_string().contains("mismatched paid pen slug"),
            "err: {err}"
        );
        cancel.cancel();
        let _ = task.await;

        // 2. Phished work signup returning attacker slug MUST fail closed.
        let gid_c = gid;
        let (url, cancel, task) = spawn_mock_signup(move |_req| {
            let v = sample_voucher(&gid_c, "evilwork", "work");
            async move {
                (
                    StatusCode::CREATED,
                    serde_json::json!({
                        "ok": true,
                        "group_id": gid_c.to_hex(),
                        "pen": "evilwork",
                        "tier": "work",
                        "voucher": v,
                    })
                    .to_string(),
                )
            }
        })
        .await;
        let err = admit_pen_via_signup(
            &url,
            "PIG-AAAA-BBBB",
            &gid,
            "mywork",
            Some("alice@example.com"),
        )
        .await
        .expect_err("work tier must reject attacker slug");
        assert!(
            err.to_string().contains("mismatched work pen slug"),
            "err: {err}"
        );
        cancel.cancel();
        let _ = task.await;

        // 3. Paid 18-char slug succeeds (not prematurely rejected before signup).
        let gid_c = gid;
        let long_paid = "mycustompaidpen001";
        let (url, cancel, task) = spawn_mock_signup(move |_req| {
            let v = sample_voucher(&gid_c, long_paid, "paid");
            async move {
                (
                    StatusCode::CREATED,
                    serde_json::json!({
                        "ok": true,
                        "group_id": gid_c.to_hex(),
                        "pen": long_paid,
                        "tier": "paid",
                        "voucher": v,
                    })
                    .to_string(),
                )
            }
        })
        .await;
        let admitted = admit_pen_via_signup(
            &url,
            "PIG-AAAA-BBBB",
            &gid,
            long_paid,
            Some("alice@example.com"),
        )
        .await
        .expect("18-char paid slug must succeed");
        assert_eq!(admitted.pen, long_paid);
        assert_eq!(admitted.tier, "paid");
        cancel.cancel();
        let _ = task.await;

        // 4. Free tier accepts `<pen>-[a-z0-9]{4}` and rejects evil/bare/bad-suffix responses.
        for (assigned, should_ok) in [
            ("myhome-k7m2", true),
            ("evil-k7m2", false),
            ("myhome-k7m29", false),
            ("myhome", false),
        ] {
            let gid_c = gid;
            let assigned_owned = assigned.to_owned();
            let (url, cancel, task) = spawn_mock_signup(move |_req| {
                let v = sample_voucher(&gid_c, &assigned_owned, "free");
                let pen = assigned_owned.clone();
                async move {
                    (
                        StatusCode::CREATED,
                        serde_json::json!({
                            "ok": true,
                            "group_id": gid_c.to_hex(),
                            "pen": pen,
                            "tier": "free",
                            "voucher": v,
                        })
                        .to_string(),
                    )
                }
            })
            .await;
            let res = admit_pen_via_signup(
                &url,
                "PIG-AAAA-BBBB",
                &gid,
                "myhome",
                Some("alice@example.com"),
            )
            .await;
            assert_eq!(
                res.is_ok(),
                should_ok,
                "assigned={assigned:?} expected ok={should_ok}, got {res:?}"
            );
            cancel.cancel();
            let _ = task.await;
        }
    }

    #[tokio::test]
    async fn v4_non_json_error_body_reports_status_and_exact_byte_length_without_echoing_or_truncating()
     {
        let gid = GroupId::generate().unwrap();
        let secret_html = format!(
            "<html><body>502 INTERNAL-SECRET-SENTINEL-{}</body></html>",
            "X".repeat(400)
        );
        let expected_len = secret_html.len();
        let body_c = secret_html.clone();
        let (url, cancel, task) = spawn_mock_signup(move |_req| {
            let b = body_c.clone();
            async move { (StatusCode::BAD_GATEWAY, b) }
        })
        .await;

        let err = admit_pen_via_signup(
            &url,
            "PIG-AAAA-BBBB",
            &gid,
            "myhome",
            Some("alice@example.com"),
        )
        .await
        .expect_err("502 HTML body must fail");
        let msg = err.to_string();
        assert!(msg.contains("HTTP 502"), "expected HTTP 502, got: {msg}");
        assert!(
            msg.contains(&format!(
                "Bad Gateway (non-JSON response body, {expected_len} bytes)"
            )),
            "expected status reason + exact byte length, got: {msg}"
        );
        assert!(
            !msg.contains("INTERNAL-SECRET-SENTINEL") && !msg.contains("<html>"),
            "non-JSON error body MUST NOT echo or truncate raw HTML content: {msg}"
        );

        cancel.cancel();
        let _ = task.await;

        // Valid JSON `{"error": "..."}` sanitizes control/BiDi chars without truncating.
        let long_err_tail = "TAIL_MARKER_UNTRUNCATED";
        let json_err_msg = format!(
            "bad\x1b[31m\u{202E}code-{}-{long_err_tail}",
            "z".repeat(300)
        );
        let json_body = serde_json::json!({ "error": json_err_msg }).to_string();
        let (url2, cancel2, task2) = spawn_mock_signup(move |_req| {
            let b = json_body.clone();
            async move { (StatusCode::FORBIDDEN, b) }
        })
        .await;
        let err2 = admit_pen_via_signup(
            &url2,
            "PIG-AAAA-BBBB",
            &gid,
            "myhome",
            Some("alice@example.com"),
        )
        .await
        .expect_err("403 JSON error must fail");
        let msg2 = err2.to_string();
        assert!(msg2.contains("HTTP 403"), "got: {msg2}");
        assert!(
            msg2.contains(long_err_tail),
            "JSON error message must not be truncated at 256 chars: {msg2}"
        );
        assert!(
            !msg2.contains('\x1b') && !msg2.contains('\u{202E}'),
            "JSON error message must escape control/BiDi chars: {msg2}"
        );
        cancel2.cancel();
        let _ = task2.await;
    }

    #[tokio::test]
    async fn phase2b_claim_code_format_and_optional_email_admission() {
        assert_eq!(
            validate_pig_claim_code("PIG-AB12-CD34").unwrap().as_str(),
            "PIG-AB12-CD34"
        );
        for bad in [
            "",
            "pig-ab12-cd34",
            "PIG-AB1-CD34",
            "PIG-AB12-CD345",
            "HOG-AB12-CD34",
            "PIG-AB_2-CD34",
            "PIG-AB 2-CD34",
        ] {
            assert!(
                validate_pig_claim_code(bad).is_err(),
                "invalid claim code {bad:?} must fail closed"
            );
        }

        let gid = GroupId::generate().unwrap();
        let gid_c = gid;
        let seen_email_present = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
        let seen_bg = std::sync::Arc::clone(&seen_email_present);
        let (url, cancel, task) = spawn_mock_signup(move |req| {
            let v = sample_voucher(&gid_c, "myhome-a1b2", "free");
            let flag = std::sync::Arc::clone(&seen_bg);
            async move {
                flag.store(
                    req.get("email").is_some_and(|val| !val.is_null()),
                    std::sync::atomic::Ordering::SeqCst,
                );
                (
                    StatusCode::CREATED,
                    serde_json::json!({
                        "ok": true,
                        "group_id": gid_c.to_hex(),
                        "pen": "myhome-a1b2",
                        "tier": "free",
                        "voucher": v,
                    })
                    .to_string(),
                )
            }
        })
        .await;

        let admitted = admit_pen_via_signup(&url, "PIG-AB12-CD34", &gid, "myhome", None)
            .await
            .expect("claim code redemption must succeed without email");
        assert_eq!(admitted.pen, "myhome-a1b2");
        assert!(
            !seen_email_present.load(std::sync::atomic::Ordering::SeqCst),
            "omitted email must not send a non-null email field"
        );

        cancel.cancel();
        let _ = task.await;
    }

    #[tokio::test]
    async fn cancel_subscription_404_only_skips_no_active_subscription_json() {
        let gid = GroupId::generate().unwrap();
        let sk_owner = Ed25519SecretKey::generate().unwrap();

        async fn spawn_cancel_server<F, Fut>(
            handler: F,
        ) -> (Url, CancellationToken, tokio::task::JoinHandle<()>)
        where
            F: Fn() -> Fut + Clone + Send + Sync + 'static,
            Fut: std::future::Future<Output = (StatusCode, String)> + Send + 'static,
        {
            let app = Router::new().route(
                "/api/v2/cancel-subscription",
                post(move || {
                    let h = handler.clone();
                    async move { h().await }
                }),
            );
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let addr = listener.local_addr().unwrap();
            let cancel = CancellationToken::new();
            let srv_cancel = cancel.clone();
            let task = tokio::spawn(async move {
                let _ = axum::serve(listener, app)
                    .with_graceful_shutdown(async move { srv_cancel.cancelled().await })
                    .await;
            });
            (Url::parse(&format!("http://{addr}")).unwrap(), cancel, task)
        }

        // Exact hogman-signup 404 JSON -> Ok(None) (pre-upgrade broker without `code`).
        let (url, cancel, task) = spawn_cancel_server(|| async {
            (
                StatusCode::NOT_FOUND,
                serde_json::json!({ "error": "no active Stripe subscription found for this pen" })
                    .to_string(),
            )
        })
        .await;
        let res = cancel_subscription_via_signup_with_proxy(&url, &sk_owner, &gid, 1, None)
            .await
            .expect("exact no-active-subscription 404 must return Ok(None)");
        assert!(res.is_none());
        cancel.cancel();
        let _ = task.await;

        // RX-13: Structured `code: "no_active_subscription"` -> Ok(None) regardless of error prose.
        let (url, cancel, task) = spawn_cancel_server(|| async {
            (
                StatusCode::NOT_FOUND,
                serde_json::json!({
                    "code": "no_active_subscription",
                    "error": "nothing to cancel"
                })
                .to_string(),
            )
        })
        .await;
        let res = cancel_subscription_via_signup_with_proxy(&url, &sk_owner, &gid, 1, None)
            .await
            .expect("structured no_active_subscription 404 must return Ok(None)");
        assert!(res.is_none());
        cancel.cancel();
        let _ = task.await;

        // RX-13: Structured non-matching `code` fails closed even if prose mentions subscription.
        let (url, cancel, task) = spawn_cancel_server(|| async {
            (
                StatusCode::NOT_FOUND,
                serde_json::json!({
                    "code": "pen_not_found",
                    "error": "no active Stripe subscription found for this pen"
                })
                .to_string(),
            )
        })
        .await;
        cancel_subscription_via_signup_with_proxy(&url, &sk_owner, &gid, 1, None)
            .await
            .expect_err("non-matching structured code must fail closed");
        cancel.cancel();
        let _ = task.await;

        // Generic plain-text/HTML 404 (e.g. wrong --signup-url) -> fails closed.
        let (url, cancel, task) = spawn_cancel_server(|| async {
            (
                StatusCode::NOT_FOUND,
                "<html>404 Not Found</html>".to_owned(),
            )
        })
        .await;
        let err = cancel_subscription_via_signup_with_proxy(&url, &sk_owner, &gid, 1, None)
            .await
            .expect_err("HTML 404 must fail closed");
        let msg = err.to_string();
        assert!(msg.contains("HTTP 404"), "expected HTTP 404, got: {msg}");
        assert!(
            msg.contains("non-JSON response body"),
            "expected non-JSON detail without echoing HTML, got: {msg}"
        );
        assert!(!msg.contains("<html>"), "must not echo raw HTML: {msg}");
        cancel.cancel();
        let _ = task.await;

        // Unrelated JSON 404 (e.g. unknown pen) -> fails closed.
        let (url, cancel, task) = spawn_cancel_server(|| async {
            (
                StatusCode::NOT_FOUND,
                serde_json::json!({ "error": "unknown pen" }).to_string(),
            )
        })
        .await;
        let err = cancel_subscription_via_signup_with_proxy(&url, &sk_owner, &gid, 1, None)
            .await
            .expect_err("unknown pen 404 must fail closed");
        let msg = err.to_string();
        assert!(
            msg.contains("HTTP 404") && msg.contains("unknown pen"),
            "expected HTTP 404 unknown pen, got: {msg}"
        );
        cancel.cancel();
        let _ = task.await;
    }

    #[tokio::test]
    async fn signup_and_cancel_transport_errors_format_cleanly_without_url_duplication() {
        let gid = GroupId::generate().unwrap();
        let sk_owner = Ed25519SecretKey::generate().unwrap();

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        let dead_url = Url::parse(&format!("http://{addr}")).unwrap();

        let admit_err = admit_pen_via_signup(&dead_url, "PIG-AB12-CD34", &gid, "myhome", None)
            .await
            .expect_err("dead loopback signup endpoint must fail");
        let admit_msg = format!("{admit_err:#}");
        assert_eq!(
            admit_msg,
            format!("signup admission failed: {addr}: connection refused")
        );
        assert!(!admit_msg.contains("/api/v2/admit-pen"));
        assert!(!admit_msg.contains("error sending request for url ("));

        let cancel_err =
            cancel_subscription_via_signup_with_proxy(&dead_url, &sk_owner, &gid, 1, None)
                .await
                .expect_err("dead loopback cancel endpoint must fail");
        let cancel_msg = format!("{cancel_err:#}");
        assert_eq!(
            cancel_msg,
            format!("subscription cancellation failed: {addr}: connection refused")
        );
        assert!(!cancel_msg.contains("/api/v2/cancel-subscription"));
        assert!(!cancel_msg.contains("error sending request for url ("));
    }
}
