//! Hardened V2 signup-broker HTTPS client & validators (`POST <signup-url>/api/v2/admit-pen`
//! and `POST <signup-url>/api/v2/cancel-subscription`, `#4501`).

use std::fmt;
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

pub use crate::dev_guard::DEFAULT_SIGNUP_URL;
use crate::sanitize_cli_display;

/// Domain-separation prefix for `POST <signup-url>/api/v2/cancel-subscription` owner signatures.
pub const OWNER_CANCEL_SUB_DOMAIN: &str = "hogman-v2-cancel-subscription/v1";

/// Maximum permitted byte size of a JSON `SignupAdmissionVoucher` file or stdin payload (`16 KiB`).
pub const MAX_ADMISSION_VOUCHER_FILE_BYTES: u64 = 16 * 1024;

/// Maximum permitted byte size of a claim-code file or stdin payload (`256 B`).
pub const MAX_CLAIM_CODE_FILE_BYTES: u64 = 256;

/// Maximum permitted byte size of a `POST /api/v2/admit-pen` HTTP response body (`64 KiB`).
pub const MAX_SIGNUP_RESPONSE_BYTES: usize = 64 * 1024;

/// Per-request timeout for `POST <signup-url>/api/v2/admit-pen` (`15 s`).
pub const SIGNUP_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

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
pub struct PenRequiredForPaidTier(pub String);

impl fmt::Display for PenRequiredForPaidTier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for PenRequiredForPaidTier {}

/// Validates a signup admission base URL (`https://` in release; loopback IP `http://` only in
/// debug/test builds; rejects missing host, credentials, query, and fragment).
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
        "http" if matches!(
            url.host(),
            Some(url::Host::Ipv4(v4)) if v4.is_loopback()
        ) || matches!(
            url.host(),
            Some(url::Host::Ipv6(v6)) if v6.is_loopback()
        ) =>
        {
            Ok(())
        }
        other => bail!(
            "signup URL must use https:// (got {other}://; loopback http://127.0.0.1 / http://[::1] is allowed only in debug/test builds)"
        ),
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

/// Strictly validates a Hogman sign-up claim code against `^PIG-[A-Z0-9]{4}-[A-Z0-9]{4}$`
/// BEFORE any network call (`#4649`). Never echoes the invalid code in errors.
pub fn validate_pig_claim_code(raw: &str) -> anyhow::Result<Zeroizing<String>> {
    let trimmed = raw.trim();
    let b = trimmed.as_bytes();
    let is_alnum_upper = |c: &u8| c.is_ascii_uppercase() || c.is_ascii_digit();
    if b.len() != 13
        || &b[0..4] != b"PIG-"
        || b[8] != b'-'
        || !b[4..8].iter().all(is_alnum_upper)
        || !b[9..13].iter().all(is_alnum_upper)
    {
        bail!("invalid sign-up code format: expected PIG-XXXX-XXXX (uppercase letters and digits)");
    }
    Ok(Zeroizing::new(trimmed.to_owned()))
}

/// Validates raw UTF-8 claim-code bytes from file, stdin, or prompt before redeeming.
pub fn validate_claim_code_text(raw: &[u8]) -> anyhow::Result<Zeroizing<String>> {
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

/// Verifies that the signup-assigned pen slug is valid for `tier` (`D-98`, `#4785`).
pub fn validate_adopted_pen_slug(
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

async fn post_signup_json<T: Serialize + ?Sized>(
    client: &reqwest::Client,
    signup_url: &Url,
    path: &str,
    req_body: &T,
    label: &str,
) -> anyhow::Result<(reqwest::StatusCode, Vec<u8>)> {
    let endpoint = format!("{}{path}", signup_url.as_str().trim_end_matches('/'));
    let fallback_host = crate::registry_client::normalized_url_authority(signup_url).ok();
    let mut resp = client
        .post(&endpoint)
        .json(req_body)
        .send()
        .await
        .map_err(|err| {
            anyhow::anyhow!(
                "{label} failed: {}",
                crate::registry_client::format_http_transport_error(&err, fallback_host.as_deref())
            )
        })?;
    let status = resp.status();
    crate::dev_guard::reject_prod_http_response_headers_in_dev_client("signup", resp.headers())?;
    if status.is_redirection() {
        bail!(
            "{label} endpoint returned redirect HTTP {} (redirects are refused)",
            status.as_u16()
        );
    }
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|err| {
        anyhow::anyhow!(
            "{label} failed: {}",
            crate::registry_client::format_http_transport_error(&err, fallback_host.as_deref())
        )
    })? {
        if body.len().saturating_add(chunk.len()) > MAX_SIGNUP_RESPONSE_BYTES {
            bail!("{label} response exceeded maximum {MAX_SIGNUP_RESPONSE_BYTES}-byte limit");
        }
        body.extend_from_slice(&chunk);
    }
    Ok((status, body))
}

fn format_signup_error_detail(
    status: reqwest::StatusCode,
    parsed_err: Option<&SignupErrorResponse>,
    body_len: usize,
) -> String {
    parsed_err
        .map(|e| sanitize_cli_display(e.error.trim()))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            format!(
                "{} (non-JSON response body, {body_len} bytes)",
                status.canonical_reason().unwrap_or("request failed"),
            )
        })
}

/// Redeems a single-use `PIG-XXXX-XXXX` signup claim code at `POST <signup-url>/api/v2/admit-pen`.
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
    if !pen.is_empty() {
        validate_pen_slug(pen)?;
    }
    let norm_email = email.map(validate_signup_email).transpose()?;
    let validated_code = validate_claim_code_text(claim_code.as_bytes())?;

    let builder = reqwest::Client::builder()
        .https_only(signup_url.scheme() == "https")
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(10))
        .timeout(SIGNUP_REQUEST_TIMEOUT);
    let client = crate::config::apply_proxy_for_upstream(builder, signup_url, proxy)?
        .build()
        .context("failed building signup HTTPS client")?;

    let gid_hex = group_id.to_hex();
    let req_body = AdmitPenRequest {
        code: &validated_code,
        group_id: &gid_hex,
        pen,
        email: norm_email.as_deref(),
    };
    let (status, body) = post_signup_json(
        &client,
        signup_url,
        "/api/v2/admit-pen",
        &req_body,
        "signup admission",
    )
    .await?;

    if !status.is_success() {
        let parsed_err = serde_json::from_slice::<SignupErrorResponse>(&body).ok();
        let detail = format_signup_error_detail(status, parsed_err.as_ref(), body.len());
        if status == reqwest::StatusCode::BAD_REQUEST
            && parsed_err.as_ref().and_then(|e| e.code.as_deref()) == Some("pen_required")
        {
            return Err(anyhow::Error::new(PenRequiredForPaidTier(format!(
                "signup admission failed (HTTP {}): {detail}",
                status.as_u16()
            ))));
        }
        bail!("signup admission failed (HTTP {}): {detail}", status.as_u16());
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
    let ts_unix = crate::unix_now_secs();
    let sig_hex = hex::encode(
        sk_owner
            .sign(owner_cancel_sub_payload(&gid_hex, owner_epoch, ts_unix, &nonce_hex).as_bytes())
            .as_bytes(),
    );

    let builder = reqwest::Client::builder()
        .https_only(signup_url.scheme() == "https")
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(10))
        .timeout(SIGNUP_REQUEST_TIMEOUT);
    let client = crate::config::apply_proxy_for_upstream(builder, signup_url, proxy)?
        .build()
        .context("failed building signup HTTPS client")?;

    let req_body = CancelSubscriptionRequest {
        group_id: &gid_hex,
        owner_epoch,
        ts_unix,
        nonce: &nonce_hex,
        signature_hex: &sig_hex,
    };
    let (status, body) = post_signup_json(
        &client,
        signup_url,
        "/api/v2/cancel-subscription",
        &req_body,
        "subscription cancellation",
    )
    .await?;

    if !status.is_success() {
        let parsed_err = serde_json::from_slice::<SignupErrorResponse>(&body).ok();
        if status == reqwest::StatusCode::NOT_FOUND
            && parsed_err.as_ref().is_some_and(|e| {
                if let Some(code) = e.code.as_deref() {
                    code.trim().eq_ignore_ascii_case("no_active_subscription")
                } else {
                    let lower = e.error.trim().to_ascii_lowercase();
                    lower.contains("no active") && lower.contains("subscription")
                }
            })
        {
            return Ok(None);
        }
        let detail = format_signup_error_detail(status, parsed_err.as_ref(), body.len());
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
