//! Hardened V2 signup admission voucher file loading, no-argv claim-code loading,
//! and `POST <signup-url>/api/v2/admit-pen` client (`#4501`).

use std::io::{IsTerminal, Read as _};
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, bail};
use serde::{Deserialize, Serialize};
use url::Url;
use zeroize::Zeroizing;

use hogman_dag::{GroupId, SignupAdmissionVoucher, validate_pen_slug};

use super::terminal::{read_secret_line_no_echo, sanitize_cli_display};

/// Production Hogman V2 signup admission base URL.
pub const DEFAULT_SIGNUP_URL: &str = "https://get.hogman.network";

/// Maximum permitted byte size of a JSON `SignupAdmissionVoucher` file or stdin payload (`16 KiB`).
pub const MAX_ADMISSION_VOUCHER_FILE_BYTES: u64 = 16 * 1024;

/// Maximum permitted byte size of a claim-code file or stdin payload (`256 B`).
pub const MAX_CLAIM_CODE_FILE_BYTES: u64 = 256;

/// Maximum permitted byte size of a `POST /api/v2/admit-pen` HTTP response body (`64 KiB`).
pub const MAX_SIGNUP_RESPONSE_BYTES: usize = 64 * 1024;

/// Per-request timeout for `POST <signup-url>/api/v2/admit-pen` (`15 s`).
pub const SIGNUP_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

/// Validated response returned by `POST <signup-url>/api/v2/admit-pen`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdmittedPen {
    pub pen: String,
    pub tier: String,
    pub voucher: SignupAdmissionVoucher,
}

#[derive(Serialize)]
struct AdmitPenRequest<'a> {
    code: &'a str,
    group_id: &'a str,
    pen: &'a str,
    email: &'a str,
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
}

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

fn read_regular_file_bounded(
    path: &Path,
    max_bytes: u64,
    label: &str,
) -> anyhow::Result<Zeroizing<Vec<u8>>> {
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

fn read_stdin_bounded(max_bytes: u64, label: &str) -> anyhow::Result<Zeroizing<Vec<u8>>> {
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

fn validate_claim_code_text(raw: &[u8]) -> anyhow::Result<Zeroizing<String>> {
    let text = std::str::from_utf8(raw).map_err(|_| anyhow::anyhow!("claim code is not valid UTF-8"))?;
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
    Ok(Zeroizing::new(trimmed.to_owned()))
}

/// Reads a single-use signup claim code from a regular file (`O_NOFOLLOW | O_NONBLOCK`, `<= 256 B`).
///
/// Never accepts a live claim code directly on argv (`#4501`).
pub fn read_claim_code_file(path: &Path) -> anyhow::Result<Zeroizing<String>> {
    let raw = read_regular_file_bounded(path, MAX_CLAIM_CODE_FILE_BYTES, "claim code file")?;
    validate_claim_code_text(&raw)
}

/// Reads a single-use signup claim code from stdin (piped `<= 256 B`) or prompts with
/// no-echo terminal input when attached to an interactive TTY (`#4501`).
pub async fn read_claim_code_stdin_or_prompt() -> anyhow::Result<Zeroizing<String>> {
    if std::io::stdin().is_terminal() {
        let entered = read_secret_line_no_echo("Enter sign-up code (PIG-XXXX-XXXX): ").await?;
        validate_claim_code_text(entered.as_bytes())
    } else {
        let raw = read_stdin_bounded(MAX_CLAIM_CODE_FILE_BYTES, "claim code")?;
        validate_claim_code_text(&raw)
    }
}

/// Redeems a single-use `PIG-XXXX-XXXX` signup claim code at `POST <signup-url>/api/v2/admit-pen`
/// for `(group_id, pen, email)` and returns the server-assigned authoritative pen slug, tier,
/// and structurally verified [`SignupAdmissionVoucher`].
///
/// Enforces:
/// - `https://` in release builds (loopback IP `http://` only in debug/test builds)
/// - Zero HTTP redirect following (`reqwest::redirect::Policy::none()`)
/// - 15-second request timeout and 64 KiB streaming response cap
/// - Fail-closed verification that `voucher.group_id == group_id` and `voucher.pen_slug == pen`.
pub async fn admit_pen_via_signup(
    signup_url: &Url,
    claim_code: &str,
    group_id: &GroupId,
    pen: &str,
    email: &str,
) -> anyhow::Result<AdmittedPen> {
    hogman_net::ensure_crypto_provider();
    validate_signup_url(signup_url)?;
    validate_pen_slug(pen)?;
    let norm_email = validate_signup_email(email)?;
    let _ = validate_claim_code_text(claim_code.as_bytes())?;

    let https_only = signup_url.scheme() == "https";
    let client = reqwest::Client::builder()
        .https_only(https_only)
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(10))
        .timeout(SIGNUP_REQUEST_TIMEOUT)
        .build()
        .context("failed building signup HTTPS client")?;

    let endpoint = format!(
        "{}/api/v2/admit-pen",
        signup_url.as_str().trim_end_matches('/')
    );
    let gid_hex = group_id.to_hex();
    let req_body = AdmitPenRequest {
        code: claim_code,
        group_id: &gid_hex,
        pen,
        email: &norm_email,
    };

    let mut resp = client
        .post(&endpoint)
        .json(&req_body)
        .send()
        .await
        .map_err(|err| anyhow::anyhow!("signup admission request to {endpoint} failed: {err}"))?;

    let status = resp.status();
    if status.is_redirection() {
        bail!(
            "signup admission endpoint returned redirect HTTP {} (redirects are refused)",
            status.as_u16()
        );
    }

    let mut body = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .context("failed reading signup admission response body")?
    {
        if body.len().saturating_add(chunk.len()) > MAX_SIGNUP_RESPONSE_BYTES {
            bail!(
                "signup admission response exceeded maximum {MAX_SIGNUP_RESPONSE_BYTES}-byte limit"
            );
        }
        body.extend_from_slice(&chunk);
    }

    if !status.is_success() {
        let detail = serde_json::from_slice::<SignupErrorResponse>(&body)
            .ok()
            .map(|e| sanitize_cli_display(e.error.trim()))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| {
                let raw = String::from_utf8_lossy(&body);
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    status.canonical_reason().unwrap_or("request failed").to_owned()
                } else {
                    sanitize_cli_display(&trimmed.chars().take(256).collect::<String>())
                }
            });
        bail!(
            "signup admission failed (HTTP {}): {detail}",
            status.as_u16()
        );
    }

    let parsed: AdmitPenResponse = serde_json::from_slice(&body)
        .context("invalid JSON response from POST /api/v2/admit-pen")?;

    validate_pen_slug(&parsed.pen)
        .with_context(|| format!("signup returned invalid pen slug {:?}", parsed.pen))?;
    parsed
        .voucher
        .validate()
        .context("signup returned structurally invalid admission voucher")?;
    if let Some(ref resp_gid) = parsed.group_id
        && *resp_gid != gid_hex
    {
        bail!(
            "signup response group_id {resp_gid:?} does not match expected group_id {gid_hex:?}"
        );
    }
    if parsed.voucher.group_id != gid_hex {
        bail!(
            "admission voucher group_id {:?} does not match local Genesis group_id {gid_hex:?}",
            parsed.voucher.group_id
        );
    }
    if parsed.voucher.pen_slug != parsed.pen {
        bail!(
            "admission voucher pen_slug {:?} does not match signup-assigned pen {:?}",
            parsed.voucher.pen_slug,
            parsed.pen
        );
    }
    if parsed.voucher.tier != parsed.tier {
        bail!(
            "admission voucher tier {:?} does not match signup-assigned tier {:?}",
            parsed.voucher.tier,
            parsed.tier
        );
    }

    Ok(AdmittedPen {
        pen: parsed.pen,
        tier: parsed.tier,
        voucher: parsed.voucher,
    })
}
