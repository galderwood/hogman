//! Safe HTTPS download, host-allowlisted redirects, streaming SHA-256 verification,
//! and atomic self-binary replacement for `hogman update` (`M3`, `#4330`).

use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context, bail};
use aws_lc_rs::digest::{Context as DigestContext, SHA256};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use serde::Serialize;
use subtle::ConstantTimeEq;
use url::Url;

use crate::service::{
    format_timeout_duration, verify_executable_binary, verify_windows_staging_dir_acl,
};

use super::verifier::{
    MAX_BINARY_BYTES, MAX_MANIFEST_BYTES, MAX_PROMOTION_BYTES, MAX_SIG_BYTES, PromotionKeyring,
    ReleaseKeyring, VerifiedReleaseManifest, parse_semver, validate_release_version,
    verify_promotion_statement,
};
use super::{
    ensure_update_serial_not_symlink, read_update_serial, read_update_serial_unlocked,
    write_update_serial_unlocked,
};

/// Evaluates anti-rollback serial watermark + strict SemVer 2.0 anti-downgrade rules, returning
/// `Ok(true)` when already up to date, `Ok(false)` when an upgrade should proceed, or `Err`
/// on serial rollback/replay, malformed SemVer (never silently skipped), or SemVer downgrade
/// (including cold-start `last_seen_serial == 0`).
fn evaluate_update_eligibility(
    verified_version: &str,
    verified_serial: u64,
    current_version: &str,
    last_seen_serial: u64,
) -> anyhow::Result<bool> {
    if verified_serial < last_seen_serial {
        bail!(
            "release rollback detected: manifest serial {verified_serial} < persisted serial watermark {last_seen_serial}"
        );
    }
    let verified_sv = parse_semver(verified_version)
        .with_context(|| format!("invalid manifest release version {verified_version:?}"))?;
    let current_sv = parse_semver(current_version)
        .with_context(|| format!("invalid installed version {current_version:?}"))?;
    if verified_sv < current_sv {
        bail!(
            "release rollback/downgrade detected: manifest version '{verified_version}' < installed version '{current_version}'"
        );
    }
    let versions_equal = verified_sv == current_sv;
    if verified_serial == last_seen_serial {
        if versions_equal {
            return Ok(true);
        }
        bail!(
            "release rollback/replay detected: manifest serial {verified_serial} <= persisted serial watermark {last_seen_serial}"
        );
    }
    if last_seen_serial == 0 && versions_equal {
        return Ok(true);
    }
    Ok(false)
}

/// Default immutable GitHub Releases base URL for `hogman` V2 client updates.
pub const DEFAULT_RELEASES_BASE_URL: &str = "https://github.com/galderwood/hogman/releases";

/// Maximum permitted byte length of the `latest` version marker asset.
const MAX_LATEST_MARKER_BYTES: usize = 128;

/// Maximum number of HTTP redirects allowed during release asset fetches.
const MAX_REDIRECT_HOPS: usize = 5;

/// Strict redirect host allowlist for official GitHub release downloads (zero SSRF).
pub const GITHUB_ALLOWED_REDIRECT_HOSTS: &[&str] = &[
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
];

/// Default maximum total attempts per metadata or binary download.
pub const DEFAULT_DOWNLOAD_MAX_ATTEMPTS: usize = 3;

/// Default initial retry backoff delay before attempt 2 (subsequent retries scale exponentially).
pub const DEFAULT_DOWNLOAD_INITIAL_BACKOFF: Duration = Duration::from_millis(500);

/// Default overall wall-clock budget per metadata asset fetch across all attempts (`60s`).
pub const DEFAULT_METADATA_DOWNLOAD_BUDGET: Duration = Duration::from_secs(60);

/// Default overall wall-clock budget per release binary download across all attempts (`300s`).
pub const DEFAULT_ASSET_DOWNLOAD_BUDGET: Duration = Duration::from_secs(300);

/// Maximum single retry backoff delay cap.
const MAX_RETRY_BACKOFF: Duration = Duration::from_secs(10);

/// Bounded retry and overall wall-clock budget policy for `hogman update` HTTP downloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DownloadRetryPolicy {
    /// Maximum total attempts per metadata or binary asset download (clamped to `>= 1`).
    pub max_attempts: usize,
    /// Backoff delay after attempt 1 fails (attempt 2 scales by 3x, capped at `10s`).
    pub initial_backoff: Duration,
    /// Overall wall-clock budget across all attempts for a metadata asset fetch.
    pub metadata_budget: Duration,
    /// Overall wall-clock budget across all attempts for a binary asset download.
    pub asset_budget: Duration,
}

impl Default for DownloadRetryPolicy {
    fn default() -> Self {
        Self {
            max_attempts: DEFAULT_DOWNLOAD_MAX_ATTEMPTS,
            initial_backoff: DEFAULT_DOWNLOAD_INITIAL_BACKOFF,
            metadata_budget: DEFAULT_METADATA_DOWNLOAD_BUDGET,
            asset_budget: DEFAULT_ASSET_DOWNLOAD_BUDGET,
        }
    }
}

impl DownloadRetryPolicy {
    /// Returns the backoff delay after failed 1-based `attempt` (e.g. `500ms`, `1500ms` under the
    /// default policy), capped at `10s`.
    pub fn backoff_for_retry(&self, attempt: usize) -> Duration {
        let exp = attempt.saturating_sub(1).min(10) as u32;
        let factor = 3u32.saturating_pow(exp);
        self.initial_backoff
            .saturating_mul(factor)
            .min(MAX_RETRY_BACKOFF)
    }
}

/// Structured lifecycle and download progress events emitted during `hogman update`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateProgressEvent<'a> {
    CheckingForUpdates,
    VerifyingSignatures {
        version: &'a str,
    },
    Downloading {
        label: &'a str,
        version: &'a str,
        downloaded_bytes: u64,
        total_bytes: Option<u64>,
    },
    RetryingDownload {
        label: &'a str,
        attempt: usize,
        max_attempts: usize,
        retry_in: Duration,
    },
    DownloadFinished {
        label: &'a str,
        version: &'a str,
        total_bytes: u64,
    },
    Installing {
        label: &'a str,
        version: &'a str,
    },
}

/// Callback type for receiving live [`UpdateProgressEvent`] notifications.
pub type UpdateProgressCallback<'a> = &'a mut (dyn FnMut(UpdateProgressEvent<'_>) + Send);

/// Minimum wall-clock interval between consecutive in-flight download progress emissions.
const DOWNLOAD_PROGRESS_MIN_INTERVAL: Duration = Duration::from_millis(100);

/// Minimum byte delta between consecutive in-flight download progress emissions.
const DOWNLOAD_PROGRESS_MIN_BYTES: u64 = 256 * 1024;

fn emit_progress(
    progress: &mut Option<UpdateProgressCallback<'_>>,
    event: UpdateProgressEvent<'_>,
) {
    if let Some(cb) = progress.as_deref_mut() {
        cb(event);
    }
}

/// Outcome of `hogman update` (`--check-only` or full atomic self-update).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UpdateOutcome {
    pub current_version: String,
    pub available_version: String,
    pub release_serial: u64,
    pub last_seen_serial: u64,
    pub asset_name: String,
    pub sha256: String,
    pub check_only: bool,
    pub up_to_date: bool,
    pub updated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_path: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hostd_asset_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hostd_sha256: Option<String>,
    pub hostd_updated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hostd_target_path: Option<PathBuf>,
}

/// Filename of the sibling `hogman-hostd` binary in the same install directory as `hogman`.
pub const HOSTD_BINARY_NAME: &str = if cfg!(windows) {
    "hogman-hostd.exe"
} else {
    "hogman-hostd"
};

/// Returns the canonical V2 release binary asset filename for the current OS and CPU arch.
pub fn platform_asset_name() -> anyhow::Result<&'static str> {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("macos", "aarch64") => Ok("hogman-darwin-arm64"),
        ("macos", "x86_64") => Ok("hogman-darwin-amd64"),
        ("linux", "x86_64") => Ok("hogman-linux-amd64"),
        ("linux", "aarch64") => Ok("hogman-linux-arm64"),
        ("windows", "x86_64") => Ok("hogman-windows-amd64.exe"),
        (os, arch) => bail!("unsupported platform for hogman update: {os}/{arch}"),
    }
}

/// Returns the canonical V2 release binary asset filename for sibling `hogman-hostd` on the
/// current OS and CPU arch.
pub fn platform_hostd_asset_name() -> anyhow::Result<&'static str> {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("macos", "aarch64") => Ok("hogman-hostd-darwin-arm64"),
        ("macos", "x86_64") => Ok("hogman-hostd-darwin-amd64"),
        ("linux", "x86_64") => Ok("hogman-hostd-linux-amd64"),
        ("linux", "aarch64") => Ok("hogman-hostd-linux-arm64"),
        ("windows", "x86_64") => Ok("hogman-hostd-windows-amd64.exe"),
        (os, arch) => bail!("unsupported platform for hogman-hostd update: {os}/{arch}"),
    }
}

/// Validates a `--releases-base-url` value:
/// - In release builds: strictly `https://` with valid host and zero userinfo/query/fragment.
/// - In debug/test builds: allows `https://` OR loopback `http://127.0.0.1` / `[::1]` / `localhost`.
pub fn validate_releases_base_url(url: &Url) -> anyhow::Result<()> {
    if url.host_str().is_none() {
        bail!("releases base URL missing host");
    }
    if !url.username().is_empty() || url.password().is_some() {
        bail!("releases base URL must not contain userinfo credentials");
    }
    if url.query().is_some() || url.fragment().is_some() {
        bail!("releases base URL must not contain query or fragment");
    }
    match url.scheme() {
        "https" => Ok(()),
        #[cfg(any(test, debug_assertions))]
        "http" if crate::state::is_loopback_control_plane_host(url) => Ok(()),
        other => bail!(
            "releases base URL must use https:// (got {other}://; plaintext loopback http:// is only allowed in debug/test builds)"
        ),
    }
}

pub(super) fn validate_redirect_target(
    base_host: &str,
    allow_loopback_http: bool,
    hops_so_far: usize,
    next: &Url,
) -> Result<(), String> {
    if hops_so_far >= MAX_REDIRECT_HOPS {
        return Err("too many redirects while downloading release asset".to_owned());
    }
    if !next.username().is_empty() || next.password().is_some() {
        return Err("refusing redirect URL containing userinfo credentials".to_owned());
    }
    let Some(host) = next.host_str() else {
        return Err("refusing redirect URL without host".to_owned());
    };
    let host_lc = host.to_ascii_lowercase();
    let scheme = next.scheme();
    let scheme_ok = match scheme {
        "https" => true,
        "http" if allow_loopback_http => {
            crate::state::is_loopback_control_plane_host(next) && host_lc == base_host
        }
        _ => false,
    };
    if !scheme_ok {
        return Err(format!(
            "refusing redirect to disallowed scheme/origin '{scheme}'"
        ));
    }
    let host_allowed = host_lc == base_host
        || GITHUB_ALLOWED_REDIRECT_HOSTS
            .iter()
            .any(|allowed| host_lc == *allowed);
    if !host_allowed {
        return Err(format!(
            "refusing redirect to untrusted host '{host_lc}' (outside release host allowlist)"
        ));
    }
    Ok(())
}

/// Builds a hardened `reqwest::Client` whose redirect policy enforces the strict host allowlist
/// and forbids any `https:// -> http://` downgrade, using an idle read timeout (`30s`) paired with
/// per-asset overall wall-clock budgets and bounded retries in [`DownloadRetryPolicy`].
pub fn build_update_http_client(base_url: &Url) -> anyhow::Result<reqwest::Client> {
    build_update_http_client_with_proxy(base_url, None)
}

/// Same as [`build_update_http_client`], applying an optional validated upstream `proxy` strictly
/// to non-loopback release servers (`#4651` #7).
pub fn build_update_http_client_with_proxy(
    base_url: &Url,
    proxy: Option<&Url>,
) -> anyhow::Result<reqwest::Client> {
    validate_releases_base_url(base_url)?;
    let base_host = base_url
        .host_str()
        .ok_or_else(|| anyhow::anyhow!("releases base URL missing host"))?
        .to_ascii_lowercase();
    let allow_loopback_http = {
        #[cfg(any(test, debug_assertions))]
        {
            base_url.scheme() == "http" && crate::state::is_loopback_control_plane_host(base_url)
        }
        #[cfg(not(any(test, debug_assertions)))]
        {
            false
        }
    };

    let policy = reqwest::redirect::Policy::custom(move |attempt| {
        match validate_redirect_target(
            &base_host,
            allow_loopback_http,
            attempt.previous().len(),
            attempt.url(),
        ) {
            Ok(()) => attempt.follow(),
            Err(msg) => attempt.error(msg),
        }
    });

    let builder = reqwest::Client::builder()
        .redirect(policy)
        .connect_timeout(Duration::from_secs(15))
        .read_timeout(Duration::from_secs(30))
        .user_agent(format!("hogman/{}", crate::CRATE_VERSION));
    let builder = crate::config::apply_proxy_for_upstream(builder, base_url, proxy)?;
    builder
        .build()
        .context("failed building update HTTP client")
}

/// Normalizes an optional `--version` argument (accepting `v2.0.0` or `2.0.0`) into `(tag, ver)`.
pub fn normalize_requested_version(raw: &str) -> anyhow::Result<(String, String)> {
    let trimmed = raw.trim();
    let ver = trimmed.strip_prefix('v').unwrap_or(trimmed);
    validate_release_version(ver)?;
    Ok((format!("v{ver}"), ver.to_owned()))
}

fn join_release_url(base_url: &Url, suffix: &str) -> anyhow::Result<Url> {
    let base_trimmed = base_url.as_str().trim_end_matches('/');
    let full = format!("{base_trimmed}/{suffix}");
    Url::parse(&full).with_context(|| format!("failed constructing release URL {full:?}"))
}

enum AttemptError {
    /// Transient transport/read/idle-timeout error or retryable HTTP status (`408`/`429`/`5xx`).
    Retryable(anyhow::Error),
    /// Non-retryable error (redirect SSRF rejection, other HTTP `4xx`, oversize, SHA-256 mismatch,
    /// local disk error, etc.) that must fail immediately without retrying.
    Fatal(anyhow::Error),
}

fn is_retryable_http_status(status: reqwest::StatusCode) -> bool {
    status.is_server_error()
        || status == reqwest::StatusCode::REQUEST_TIMEOUT
        || status == reqwest::StatusCode::TOO_MANY_REQUESTS
}

fn is_retryable_reqwest_error(err: &reqwest::Error) -> bool {
    // Never retry redirect policy rejections (SSRF / untrusted host / disallowed scheme / hop limit),
    // client builder errors, or decode errors.
    if err.is_redirect() || err.is_builder() || err.is_decode() {
        return false;
    }
    if err.is_timeout() || err.is_connect() || err.is_body() || err.is_request() {
        return true;
    }
    if let Some(status) = err.status() {
        return is_retryable_http_status(status);
    }
    false
}

fn classify_reqwest_error(err: reqwest::Error, context: impl FnOnce() -> String) -> AttemptError {
    let retryable = is_retryable_reqwest_error(&err);
    let wrapped = anyhow::Error::new(err).context(context());
    if retryable {
        AttemptError::Retryable(wrapped)
    } else {
        AttemptError::Fatal(wrapped)
    }
}

/// RAII cleanup guard for staged download temporary files.
///
/// Declared before opening the file handle so on normal failure, retry, or async timeout
/// cancellation, the open file handle drops first and this guard unlinks the temporary file cleanly
/// on both Unix and Windows.
struct StagedTempFileGuard {
    path: Option<PathBuf>,
}

impl StagedTempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn disarm(&mut self) -> PathBuf {
        self.path
            .take()
            .expect("staged temp file guard already disarmed")
    }
}

impl Drop for StagedTempFileGuard {
    fn drop(&mut self) {
        if let Some(path) = self.path.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}

async fn fetch_bounded_bytes_once(
    client: &reqwest::Client,
    url: &Url,
    max_bytes: usize,
    label: &str,
) -> Result<Vec<u8>, AttemptError> {
    let mut resp = client.get(url.clone()).send().await.map_err(|err| {
        classify_reqwest_error(err, || format!("failed fetching {label} from {url}"))
    })?;
    let status = resp.status();
    if !status.is_success() {
        let err = anyhow::anyhow!("fetching {label} from {url} returned HTTP {status}");
        return Err(if is_retryable_http_status(status) {
            AttemptError::Retryable(err)
        } else {
            AttemptError::Fatal(err)
        });
    }
    if let Some(cl) = resp.content_length()
        && cl > max_bytes as u64
    {
        return Err(AttemptError::Fatal(anyhow::anyhow!(
            "{label} Content-Length {cl} exceeds limit of {max_bytes} bytes"
        )));
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|err| {
        classify_reqwest_error(err, || format!("error reading {label} response body"))
    })? {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(AttemptError::Fatal(anyhow::anyhow!(
                "{label} response exceeded maximum limit of {max_bytes} bytes"
            )));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

async fn fetch_bounded_bytes(
    client: &reqwest::Client,
    url: &Url,
    max_bytes: usize,
    label: &str,
    policy: DownloadRetryPolicy,
    progress: &mut Option<UpdateProgressCallback<'_>>,
) -> anyhow::Result<Vec<u8>> {
    let max_attempts = policy.max_attempts.max(1);
    let budget = policy.metadata_budget;
    let deadline = Instant::now() + budget;

    let res = tokio::time::timeout(budget, async {
        let mut attempt = 1usize;
        loop {
            match fetch_bounded_bytes_once(client, url, max_bytes, label).await {
                Ok(bytes) => return Ok(bytes),
                Err(AttemptError::Fatal(err)) => return Err(err),
                Err(AttemptError::Retryable(err)) => {
                    if attempt >= max_attempts {
                        bail!(
                            "fetching {label} from {url} failed after {max_attempts} attempts: {err:#}"
                        );
                    }
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        bail!(
                            "fetching {label} from {url} exceeded overall download time budget of {} (last error: {err:#})",
                            format_timeout_duration(budget)
                        );
                    }
                    let next_attempt = attempt + 1;
                    let retry_in = policy.backoff_for_retry(attempt).min(remaining);
                    emit_progress(
                        progress,
                        UpdateProgressEvent::RetryingDownload {
                            label,
                            attempt: next_attempt,
                            max_attempts,
                            retry_in,
                        },
                    );
                    if !retry_in.is_zero() {
                        tokio::time::sleep(retry_in).await;
                    }
                    attempt = next_attempt;
                }
            }
        }
    })
    .await;

    match res {
        Ok(inner) => inner,
        Err(_elapsed) => bail!(
            "fetching {label} from {url} exceeded overall download time budget of {}",
            format_timeout_duration(budget)
        ),
    }
}

#[allow(clippy::too_many_arguments)]
async fn fetch_and_verify_manifest(
    client: &reqwest::Client,
    base_url: &Url,
    requested_version: Option<&str>,
    keyring: &ReleaseKeyring,
    promotion_keyring: &PromotionKeyring,
    policy: DownloadRetryPolicy,
    progress: &mut Option<UpdateProgressCallback<'_>>,
) -> anyhow::Result<(String, VerifiedReleaseManifest)> {
    emit_progress(progress, UpdateProgressEvent::CheckingForUpdates);
    let (tag, expected_ver) = match requested_version {
        Some(raw) => normalize_requested_version(raw)?,
        None => {
            let latest_url = join_release_url(base_url, "latest/download/latest")?;
            let raw_latest = fetch_bounded_bytes(
                client,
                &latest_url,
                MAX_LATEST_MARKER_BYTES,
                "latest marker",
                policy,
                progress,
            )
            .await?;
            let latest_str = std::str::from_utf8(&raw_latest)
                .context("latest marker is not valid UTF-8")?
                .trim();
            normalize_requested_version(latest_str)?
        }
    };

    emit_progress(
        progress,
        UpdateProgressEvent::VerifyingSignatures {
            version: &expected_ver,
        },
    );

    let manifest_url = join_release_url(base_url, &format!("download/{tag}/hogman-SHA256SUMS"))?;
    let ed_sig_url = join_release_url(base_url, &format!("download/{tag}/hogman-SHA256SUMS.sig"))?;
    let pq_sig_url = join_release_url(
        base_url,
        &format!("download/{tag}/hogman-SHA256SUMS.mldsa87.sig"),
    )?;

    let manifest_bytes = fetch_bounded_bytes(
        client,
        &manifest_url,
        MAX_MANIFEST_BYTES,
        "hogman-SHA256SUMS",
        policy,
        progress,
    )
    .await?;
    let ed_sig = fetch_bounded_bytes(
        client,
        &ed_sig_url,
        MAX_SIG_BYTES,
        "hogman-SHA256SUMS.sig",
        policy,
        progress,
    )
    .await?;
    let pq_env = fetch_bounded_bytes(
        client,
        &pq_sig_url,
        MAX_SIG_BYTES,
        "hogman-SHA256SUMS.mldsa87.sig",
        policy,
        progress,
    )
    .await?;

    let verified = keyring.verify_manifest(
        &manifest_bytes,
        &ed_sig,
        &pq_env,
        Some(expected_ver.as_str()),
    )?;

    // C1: Unconditionally require dual-signed `hogman-PROMOTION` statement binding this exact
    // manifest hash, version tag, and serial under `hogman-client-promote-v2` so an attacker who
    // flips `--latest` on an unpromoted prerelease cannot trick `hogman update`.
    let promo_url = join_release_url(base_url, &format!("download/{tag}/hogman-PROMOTION"))?;
    let promo_ed_url = join_release_url(base_url, &format!("download/{tag}/hogman-PROMOTION.sig"))?;
    let promo_pq_url = join_release_url(
        base_url,
        &format!("download/{tag}/hogman-PROMOTION.ml-dsa-87.sig"),
    )?;

    let promo_bytes = fetch_bounded_bytes(
        client,
        &promo_url,
        MAX_PROMOTION_BYTES,
        "hogman-PROMOTION",
        policy,
        progress,
    )
    .await?;
    let promo_ed_sig = fetch_bounded_bytes(
        client,
        &promo_ed_url,
        MAX_SIG_BYTES,
        "hogman-PROMOTION.sig",
        policy,
        progress,
    )
    .await?;
    let promo_pq_env = fetch_bounded_bytes(
        client,
        &promo_pq_url,
        MAX_SIG_BYTES,
        "hogman-PROMOTION.ml-dsa-87.sig",
        policy,
        progress,
    )
    .await?;

    verify_promotion_statement(
        &promo_bytes,
        &promo_ed_sig,
        &promo_pq_env,
        &manifest_bytes,
        &tag,
        verified.serial,
        promotion_keyring,
    )?;

    Ok((tag, verified))
}

/// Returns `true` when a verified regular sibling `hogman-hostd` binary exists next to `binary_path`.
pub(super) fn has_sibling_hostd_next_to(binary_path: &Path) -> bool {
    let Ok(verified_target) = verify_executable_binary(binary_path) else {
        return false;
    };
    matches!(detect_sibling_hostd(&verified_target), Ok(Some(_)))
}

/// Checks for an available signed V2 release without modifying the installed binary or
/// advancing `<state_dir>/update_serial`, applying an optional validated upstream proxy (`#4651`).
pub async fn check_for_update_with_proxy(
    state_dir: &Path,
    releases_base_url: Option<&Url>,
    requested_version: Option<&str>,
    current_version: &str,
    proxy: Option<&Url>,
    keyring: &ReleaseKeyring,
    promotion_keyring: &PromotionKeyring,
) -> anyhow::Result<UpdateOutcome> {
    check_for_update_with_progress(
        state_dir,
        releases_base_url,
        requested_version,
        current_version,
        proxy,
        keyring,
        promotion_keyring,
        None,
    )
    .await
}

/// Same as [`check_for_update_with_proxy`], emitting live [`UpdateProgressEvent`] updates.
#[allow(clippy::too_many_arguments)]
pub async fn check_for_update_with_progress(
    state_dir: &Path,
    releases_base_url: Option<&Url>,
    requested_version: Option<&str>,
    current_version: &str,
    proxy: Option<&Url>,
    keyring: &ReleaseKeyring,
    promotion_keyring: &PromotionKeyring,
    progress: Option<UpdateProgressCallback<'_>>,
) -> anyhow::Result<UpdateOutcome> {
    let sibling_hostd_present = std::env::current_exe()
        .ok()
        .is_some_and(|exe| has_sibling_hostd_next_to(&exe));
    check_for_update_with_sibling_and_proxy(
        state_dir,
        releases_base_url,
        requested_version,
        current_version,
        sibling_hostd_present,
        proxy,
        keyring,
        promotion_keyring,
        progress,
    )
    .await
}

/// Checks for an available signed V2 release without modifying the installed binary or
/// advancing `<state_dir>/update_serial`.
///
/// Only populates `hostd_asset_name` / `hostd_sha256` when a verified sibling `hogman-hostd`
/// exists next to the current executable.
pub async fn check_for_update(
    state_dir: &Path,
    releases_base_url: Option<&Url>,
    requested_version: Option<&str>,
    current_version: &str,
    keyring: &ReleaseKeyring,
    promotion_keyring: &PromotionKeyring,
) -> anyhow::Result<UpdateOutcome> {
    check_for_update_with_proxy(
        state_dir,
        releases_base_url,
        requested_version,
        current_version,
        None,
        keyring,
        promotion_keyring,
    )
    .await
}

/// Like [`check_for_update`], with an explicit `sibling_hostd_present` flag controlling
/// whether `hostd_asset_name` / `hostd_sha256` are included in [`UpdateOutcome`].
pub async fn check_for_update_with_sibling(
    state_dir: &Path,
    releases_base_url: Option<&Url>,
    requested_version: Option<&str>,
    current_version: &str,
    sibling_hostd_present: bool,
    keyring: &ReleaseKeyring,
    promotion_keyring: &PromotionKeyring,
) -> anyhow::Result<UpdateOutcome> {
    check_for_update_with_sibling_and_proxy(
        state_dir,
        releases_base_url,
        requested_version,
        current_version,
        sibling_hostd_present,
        None,
        keyring,
        promotion_keyring,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn check_for_update_with_sibling_and_proxy(
    state_dir: &Path,
    releases_base_url: Option<&Url>,
    requested_version: Option<&str>,
    current_version: &str,
    sibling_hostd_present: bool,
    proxy: Option<&Url>,
    keyring: &ReleaseKeyring,
    promotion_keyring: &PromotionKeyring,
    progress: Option<UpdateProgressCallback<'_>>,
) -> anyhow::Result<UpdateOutcome> {
    check_for_update_with_policy(
        state_dir,
        releases_base_url,
        requested_version,
        current_version,
        sibling_hostd_present,
        proxy,
        keyring,
        promotion_keyring,
        DownloadRetryPolicy::default(),
        progress,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn check_for_update_with_policy(
    state_dir: &Path,
    releases_base_url: Option<&Url>,
    requested_version: Option<&str>,
    current_version: &str,
    sibling_hostd_present: bool,
    proxy: Option<&Url>,
    keyring: &ReleaseKeyring,
    promotion_keyring: &PromotionKeyring,
    policy: DownloadRetryPolicy,
    mut progress: Option<UpdateProgressCallback<'_>>,
) -> anyhow::Result<UpdateOutcome> {
    let base_url = match releases_base_url {
        Some(u) => u.clone(),
        None => Url::parse(DEFAULT_RELEASES_BASE_URL).expect("default releases URL is valid"),
    };
    let client = build_update_http_client_with_proxy(&base_url, proxy)?;
    let (_tag, verified) = fetch_and_verify_manifest(
        &client,
        &base_url,
        requested_version,
        keyring,
        promotion_keyring,
        policy,
        &mut progress,
    )
    .await?;

    let last_seen_serial = read_update_serial(state_dir)?;
    let asset_name = platform_asset_name()?;
    let expected_sha = verified.checksums.get(asset_name).ok_or_else(|| {
        anyhow::anyhow!(
            "verified release manifest for '{}' does not contain asset '{asset_name}'",
            verified.version
        )
    })?;

    let up_to_date = evaluate_update_eligibility(
        &verified.version,
        verified.serial,
        current_version,
        last_seen_serial,
    )?;

    let (hostd_asset_name, hostd_sha256) = if sibling_hostd_present {
        match platform_hostd_asset_name()
            .ok()
            .and_then(|name| verified.checksums.get(name).map(|sha| (name, sha)))
        {
            Some((name, sha)) => (Some(name.to_owned()), Some(hex::encode(sha))),
            None => (None, None),
        }
    } else {
        (None, None)
    };

    Ok(UpdateOutcome {
        current_version: current_version.to_owned(),
        available_version: verified.version,
        release_serial: verified.serial,
        last_seen_serial,
        asset_name: asset_name.to_owned(),
        sha256: hex::encode(expected_sha),
        check_only: true,
        up_to_date,
        updated: false,
        target_path: None,
        hostd_asset_name,
        hostd_sha256,
        hostd_updated: false,
        hostd_target_path: None,
    })
}

fn detect_sibling_hostd(verified_target: &Path) -> anyhow::Result<Option<PathBuf>> {
    let Some(parent) = verified_target.parent() else {
        return Ok(None);
    };
    let candidate = parent.join(HOSTD_BINARY_NAME);
    if candidate == verified_target {
        return Ok(None);
    }
    match std::fs::symlink_metadata(&candidate) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err).with_context(|| {
            format!(
                "failed inspecting sibling {HOSTD_BINARY_NAME} at '{}'",
                candidate.display()
            )
        }),
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                bail!(
                    "refusing to update non-regular/symlink sibling binary '{}'",
                    candidate.display()
                );
            }
            let verified = verify_executable_binary(&candidate).with_context(|| {
                format!(
                    "sibling {HOSTD_BINARY_NAME} at '{}' failed executable security verification",
                    candidate.display()
                )
            })?;
            if verified.parent() != verified_target.parent() {
                bail!(
                    "refusing sibling binary '{}' resolving outside install directory '{}'",
                    candidate.display(),
                    parent.display()
                );
            }
            Ok(Some(verified))
        }
    }
}

fn compute_verified_binary_sha256(path: &Path) -> anyhow::Result<[u8; 32]> {
    let verified = verify_executable_binary(path)?;
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(crate::state::unix_o_nofollow() | crate::state::unix_o_nonblock());
    }
    let mut file = opts.open(&verified).with_context(|| {
        format!(
            "failed opening existing binary '{}' for SHA-256 verification",
            verified.display()
        )
    })?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        bail!(
            "refusing non-regular existing binary '{}'",
            verified.display()
        );
    }
    if meta.len() > MAX_BINARY_BYTES {
        bail!(
            "existing binary '{}' exceeds maximum limit of {MAX_BINARY_BYTES} bytes",
            verified.display()
        );
    }
    let mut hasher = DigestContext::new(&SHA256);
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total = total
            .checked_add(n as u64)
            .ok_or_else(|| anyhow::anyhow!("existing binary size overflow"))?;
        if total > MAX_BINARY_BYTES {
            bail!(
                "existing binary '{}' exceeds maximum limit of {MAX_BINARY_BYTES} bytes",
                verified.display()
            );
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finish();
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_ref());
    Ok(out)
}

fn pin_fresh_install_serial_if_zero(
    state_dir: &Path,
    last_seen_serial: u64,
    verified_serial: u64,
) -> anyhow::Result<u64> {
    let mut reported_prev_serial = last_seen_serial;
    if last_seen_serial == 0 {
        crate::state::ensure_private_dir(state_dir)?;
        let _lock = crate::state::acquire_state_lock_exclusive(state_dir)?;
        let cur_serial = read_update_serial_unlocked(state_dir)?;
        reported_prev_serial = cur_serial;
        if cur_serial == 0 {
            write_update_serial_unlocked(state_dir, verified_serial)?;
        } else if verified_serial < cur_serial {
            bail!(
                "release rollback detected: manifest serial {verified_serial} < persisted serial watermark {cur_serial}"
            );
        }
    }
    Ok(reported_prev_serial)
}

#[allow(clippy::too_many_arguments)]
async fn download_verify_and_repair_sibling_hostd(
    client: &reqwest::Client,
    hostd_url: &Url,
    expected_hostd_sha256: &[u8; 32],
    hostd_target: &Path,
    state_dir: &Path,
    verified_version: &str,
    verified_serial: u64,
    policy: DownloadRetryPolicy,
    progress: &mut Option<UpdateProgressCallback<'_>>,
) -> anyhow::Result<u64> {
    let parent = hostd_target.parent().ok_or_else(|| {
        anyhow::anyhow!(
            "sibling binary '{}' has no parent directory",
            hostd_target.display()
        )
    })?;
    verify_windows_staging_dir_acl(parent)?;

    let mut staged_hostd = download_and_stage_binary(
        client,
        hostd_url,
        expected_hostd_sha256,
        hostd_target,
        parent,
        ".hogman-hostd-update-",
        "hogman-hostd",
        verified_version,
        policy,
        progress,
    )
    .await?;
    let hostd_tmp = staged_hostd.tmp_path.clone();

    emit_progress(
        progress,
        UpdateProgressEvent::Installing {
            label: "hogman-hostd",
            version: verified_version,
        },
    );

    let commit_res: anyhow::Result<u64> = (|| {
        crate::state::ensure_private_dir(state_dir)?;
        let _lock = crate::state::acquire_state_lock_exclusive(state_dir)?;
        ensure_update_serial_not_symlink(state_dir)?;
        let latest_serial = read_update_serial_unlocked(state_dir)?;
        if verified_serial < latest_serial {
            bail!(
                "release rollback detected: manifest serial {verified_serial} < persisted serial watermark {latest_serial}"
            );
        }
        verify_target_and_staged_before_commit(&mut staged_hostd)?;
        let h_target = staged_hostd.target_path.clone();
        drop(staged_hostd);

        replace_binary_atomic(&hostd_tmp, &h_target, parent)?;
        #[cfg(windows)]
        cleanup_stale_windows_backups(parent);
        Ok(latest_serial)
    })();

    match commit_res {
        Ok(latest_serial) => Ok(latest_serial),
        Err(err) => {
            let _ = std::fs::remove_file(&hostd_tmp);
            Err(err)
        }
    }
}

/// Downloads, dual-sig verifies, SHA-256 verifies, and atomically installs a V2 `hogman` release
/// binary over `target_binary_path` (and any verified sibling `hogman-hostd` in the same install
/// directory), persisting the new `<state_dir>/update_serial` watermark.
pub async fn apply_update(
    state_dir: &Path,
    target_binary_path: &Path,
    releases_base_url: Option<&Url>,
    requested_version: Option<&str>,
    current_version: &str,
    keyring: &ReleaseKeyring,
    promotion_keyring: &PromotionKeyring,
) -> anyhow::Result<UpdateOutcome> {
    apply_update_with_proxy(
        state_dir,
        target_binary_path,
        releases_base_url,
        requested_version,
        current_version,
        None,
        keyring,
        promotion_keyring,
    )
    .await
}

/// Same as [`apply_update`], applying an optional validated upstream proxy strictly to
/// non-loopback release endpoints (`#4651` #7).
#[allow(clippy::too_many_arguments)]
pub async fn apply_update_with_proxy(
    state_dir: &Path,
    target_binary_path: &Path,
    releases_base_url: Option<&Url>,
    requested_version: Option<&str>,
    current_version: &str,
    proxy: Option<&Url>,
    keyring: &ReleaseKeyring,
    promotion_keyring: &PromotionKeyring,
) -> anyhow::Result<UpdateOutcome> {
    apply_update_with_progress(
        state_dir,
        target_binary_path,
        releases_base_url,
        requested_version,
        current_version,
        proxy,
        keyring,
        promotion_keyring,
        None,
    )
    .await
}

/// Same as [`apply_update_with_proxy`], emitting live [`UpdateProgressEvent`] updates.
#[allow(clippy::too_many_arguments)]
pub async fn apply_update_with_progress(
    state_dir: &Path,
    target_binary_path: &Path,
    releases_base_url: Option<&Url>,
    requested_version: Option<&str>,
    current_version: &str,
    proxy: Option<&Url>,
    keyring: &ReleaseKeyring,
    promotion_keyring: &PromotionKeyring,
    progress: Option<UpdateProgressCallback<'_>>,
) -> anyhow::Result<UpdateOutcome> {
    apply_update_with_policy(
        state_dir,
        target_binary_path,
        releases_base_url,
        requested_version,
        current_version,
        proxy,
        keyring,
        promotion_keyring,
        DownloadRetryPolicy::default(),
        progress,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn apply_update_with_policy(
    state_dir: &Path,
    target_binary_path: &Path,
    releases_base_url: Option<&Url>,
    requested_version: Option<&str>,
    current_version: &str,
    proxy: Option<&Url>,
    keyring: &ReleaseKeyring,
    promotion_keyring: &PromotionKeyring,
    policy: DownloadRetryPolicy,
    mut progress: Option<UpdateProgressCallback<'_>>,
) -> anyhow::Result<UpdateOutcome> {
    let verified_target = verify_executable_binary(target_binary_path)?;
    // Clean up any stray rollback backup files left behind by an interrupted prior swap.
    // Guard with `.state.lock` whenever `state_dir` already exists so we never race with an
    // active concurrent commit in another process.
    if let Some(parent) = verified_target.parent() {
        if state_dir.exists() {
            let _lock = crate::state::acquire_state_lock_exclusive(state_dir)?;
            cleanup_stale_rollback_backups(parent);
        } else {
            cleanup_stale_rollback_backups(parent);
        }
    }
    let sibling_hostd = detect_sibling_hostd(&verified_target)?;
    let base_url = match releases_base_url {
        Some(u) => u.clone(),
        None => Url::parse(DEFAULT_RELEASES_BASE_URL).expect("default releases URL is valid"),
    };
    let client = build_update_http_client_with_proxy(&base_url, proxy)?;
    let (tag, verified) = fetch_and_verify_manifest(
        &client,
        &base_url,
        requested_version,
        keyring,
        promotion_keyring,
        policy,
        &mut progress,
    )
    .await?;

    let last_seen_serial = read_update_serial(state_dir)?;
    let asset_name = platform_asset_name()?;
    let expected_sha = *verified.checksums.get(asset_name).ok_or_else(|| {
        anyhow::anyhow!(
            "verified release manifest for '{}' does not contain asset '{asset_name}'",
            verified.version
        )
    })?;

    if evaluate_update_eligibility(
        &verified.version,
        verified.serial,
        current_version,
        last_seen_serial,
    )? {
        if let Some(hostd_target) = sibling_hostd {
            let hostd_asset = platform_hostd_asset_name()?;
            let expected_hostd_sha = *verified.checksums.get(hostd_asset).ok_or_else(|| {
                anyhow::anyhow!(
                    "verified release manifest for '{}' does not contain sibling asset '{hostd_asset}'",
                    verified.version
                )
            })?;
            let current_hostd_sha = compute_verified_binary_sha256(&hostd_target)?;
            if !bool::from(
                current_hostd_sha
                    .as_slice()
                    .ct_eq(expected_hostd_sha.as_slice()),
            ) {
                let hostd_url =
                    join_release_url(&base_url, &format!("download/{tag}/{hostd_asset}"))?;
                let reported_prev_serial = download_verify_and_repair_sibling_hostd(
                    &client,
                    &hostd_url,
                    &expected_hostd_sha,
                    &hostd_target,
                    state_dir,
                    &verified.version,
                    verified.serial,
                    policy,
                    &mut progress,
                )
                .await?;
                tracing::info!(
                    hostd = %hostd_target.display(),
                    version = %verified.version,
                    serial = verified.serial,
                    "repaired stale sibling hogman-hostd"
                );
                return Ok(UpdateOutcome {
                    current_version: current_version.to_owned(),
                    available_version: verified.version,
                    release_serial: verified.serial,
                    last_seen_serial: reported_prev_serial,
                    asset_name: asset_name.to_owned(),
                    sha256: hex::encode(expected_sha),
                    check_only: false,
                    up_to_date: false,
                    updated: false,
                    target_path: Some(verified_target),
                    hostd_asset_name: Some(hostd_asset.to_owned()),
                    hostd_sha256: Some(hex::encode(expected_hostd_sha)),
                    hostd_updated: true,
                    hostd_target_path: Some(hostd_target),
                });
            }

            let reported_prev_serial =
                pin_fresh_install_serial_if_zero(state_dir, last_seen_serial, verified.serial)?;
            return Ok(UpdateOutcome {
                current_version: current_version.to_owned(),
                available_version: verified.version,
                release_serial: verified.serial,
                last_seen_serial: reported_prev_serial,
                asset_name: asset_name.to_owned(),
                sha256: hex::encode(expected_sha),
                check_only: false,
                up_to_date: true,
                updated: false,
                target_path: Some(verified_target),
                hostd_asset_name: Some(hostd_asset.to_owned()),
                hostd_sha256: Some(hex::encode(expected_hostd_sha)),
                hostd_updated: false,
                hostd_target_path: Some(hostd_target),
            });
        }

        let reported_prev_serial =
            pin_fresh_install_serial_if_zero(state_dir, last_seen_serial, verified.serial)?;
        return Ok(UpdateOutcome {
            current_version: current_version.to_owned(),
            available_version: verified.version,
            release_serial: verified.serial,
            last_seen_serial: reported_prev_serial,
            asset_name: asset_name.to_owned(),
            sha256: hex::encode(expected_sha),
            check_only: false,
            up_to_date: true,
            updated: false,
            target_path: Some(verified_target),
            hostd_asset_name: None,
            hostd_sha256: None,
            hostd_updated: false,
            hostd_target_path: None,
        });
    }

    let asset_url = join_release_url(&base_url, &format!("download/{tag}/{asset_name}"))?;
    let hostd_plan = match sibling_hostd {
        Some(hostd_target) => {
            let hostd_asset = platform_hostd_asset_name()?;
            let hostd_sha = *verified.checksums.get(hostd_asset).ok_or_else(|| {
                anyhow::anyhow!(
                    "verified release manifest for '{}' does not contain sibling asset '{hostd_asset}'",
                    verified.version
                )
            })?;
            let hostd_url = join_release_url(&base_url, &format!("download/{tag}/{hostd_asset}"))?;
            Some(SiblingBinaryPlan {
                asset_name: hostd_asset,
                asset_url: hostd_url,
                expected_sha256: hostd_sha,
                target_path: hostd_target,
            })
        }
        None => None,
    };

    let committed_prev_serial = download_verify_and_commit_binaries(
        &client,
        &asset_url,
        &expected_sha,
        &verified_target,
        hostd_plan.as_ref(),
        state_dir,
        &verified.version,
        verified.serial,
        policy,
        &mut progress,
    )
    .await?;

    let (hostd_asset_name, hostd_sha256, hostd_updated, hostd_target_path) = match hostd_plan {
        Some(plan) => {
            tracing::info!(
                hogman = %verified_target.display(),
                hostd = %plan.target_path.display(),
                version = %verified.version,
                serial = verified.serial,
                "updated hogman and sibling hogman-hostd"
            );
            (
                Some(plan.asset_name.to_owned()),
                Some(hex::encode(plan.expected_sha256)),
                true,
                Some(plan.target_path),
            )
        }
        None => {
            tracing::info!(
                hogman = %verified_target.display(),
                version = %verified.version,
                serial = verified.serial,
                "updated hogman"
            );
            (None, None, false, None)
        }
    };

    Ok(UpdateOutcome {
        current_version: current_version.to_owned(),
        available_version: verified.version,
        release_serial: verified.serial,
        last_seen_serial: committed_prev_serial,
        asset_name: asset_name.to_owned(),
        sha256: hex::encode(expected_sha),
        check_only: false,
        up_to_date: false,
        updated: true,
        target_path: Some(verified_target),
        hostd_asset_name,
        hostd_sha256,
        hostd_updated,
        hostd_target_path,
    })
}

struct SiblingBinaryPlan {
    asset_name: &'static str,
    asset_url: Url,
    expected_sha256: [u8; 32],
    target_path: PathBuf,
}

pub(super) struct StagedBinary {
    pub(super) tmp_path: PathBuf,
    pub(super) file: std::fs::File,
    pub(super) target_path: PathBuf,
    pub(super) expected_sha256: [u8; 32],
}

#[allow(clippy::too_many_arguments)]
async fn download_and_stage_binary_once(
    client: &reqwest::Client,
    asset_url: &Url,
    expected_sha256: &[u8; 32],
    target_path: &Path,
    parent: &Path,
    tmp_prefix: &str,
    label: &str,
    version: &str,
    progress: &mut Option<UpdateProgressCallback<'_>>,
) -> Result<(StagedBinary, u64), AttemptError> {
    let mut resp = client.get(asset_url.clone()).send().await.map_err(|err| {
        classify_reqwest_error(err, || {
            format!("failed downloading {label} release binary from {asset_url}")
        })
    })?;
    let status = resp.status();
    if !status.is_success() {
        let err = anyhow::anyhow!(
            "downloading {label} release binary from {asset_url} returned HTTP {status}"
        );
        return Err(if is_retryable_http_status(status) {
            AttemptError::Retryable(err)
        } else {
            AttemptError::Fatal(err)
        });
    }
    let total_bytes = resp.content_length();
    if let Some(cl) = total_bytes
        && cl > MAX_BINARY_BYTES
    {
        return Err(AttemptError::Fatal(anyhow::anyhow!(
            "{label} release binary Content-Length {cl} exceeds limit of {MAX_BINARY_BYTES} bytes"
        )));
    }

    let mut rand_suffix = [0u8; 8];
    SystemRandom::new().fill(&mut rand_suffix).map_err(|_| {
        AttemptError::Fatal(anyhow::anyhow!(
            "OS CSPRNG failed generating update temp filename"
        ))
    })?;
    let tmp_path = parent.join(format!("{tmp_prefix}{}.tmp", hex::encode(rand_suffix)));
    // Declare cleanup guard BEFORE opening the file handle so on failure or timeout cancellation
    // the file handle closes first and the temp file is unlinked cleanly on all platforms.
    let mut temp_guard = StagedTempFileGuard::new(tmp_path.clone());

    let mut opts = std::fs::OpenOptions::new();
    opts.read(true).write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o755)
            .custom_flags(crate::state::unix_o_nofollow());
    }
    let mut file = opts.open(&tmp_path).map_err(|err| {
        AttemptError::Fatal(anyhow::Error::new(err).context(format!(
            "failed creating temporary {label} update binary '{}'",
            tmp_path.display()
        )))
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o755))
            .map_err(|err| AttemptError::Fatal(err.into()))?;
    }

    let mut hasher = DigestContext::new(&SHA256);
    let mut total_written: u64 = 0;
    let mut last_emit_at = Instant::now();
    let mut last_emit_bytes: u64 = 0;
    while let Some(chunk) = resp.chunk().await.map_err(|err| {
        classify_reqwest_error(err, || {
            format!("error streaming {label} release binary download")
        })
    })? {
        if chunk.is_empty() {
            continue;
        }
        total_written = total_written
            .checked_add(chunk.len() as u64)
            .ok_or_else(|| {
                AttemptError::Fatal(anyhow::anyhow!("{label} release binary size overflow"))
            })?;
        if total_written > MAX_BINARY_BYTES {
            return Err(AttemptError::Fatal(anyhow::anyhow!(
                "{label} release binary download exceeded maximum limit of {MAX_BINARY_BYTES} bytes"
            )));
        }
        hasher.update(&chunk);
        file.write_all(&chunk)
            .map_err(|err| AttemptError::Fatal(err.into()))?;
        if last_emit_bytes == 0
            || last_emit_at.elapsed() >= DOWNLOAD_PROGRESS_MIN_INTERVAL
            || total_written.saturating_sub(last_emit_bytes) >= DOWNLOAD_PROGRESS_MIN_BYTES
            || total_bytes == Some(total_written)
        {
            emit_progress(
                progress,
                UpdateProgressEvent::Downloading {
                    label,
                    version,
                    downloaded_bytes: total_written,
                    total_bytes,
                },
            );
            last_emit_at = Instant::now();
            last_emit_bytes = total_written;
        }
    }
    if total_written == 0 {
        return Err(AttemptError::Fatal(anyhow::anyhow!(
            "downloaded {label} release binary is empty"
        )));
    }
    let actual_digest = hasher.finish();
    if !bool::from(actual_digest.as_ref().ct_eq(expected_sha256.as_slice())) {
        return Err(AttemptError::Fatal(anyhow::anyhow!(
            "downloaded {label} binary SHA-256 mismatch (expected {}, got {})",
            hex::encode(expected_sha256),
            hex::encode(actual_digest.as_ref())
        )));
    }

    file.sync_all()
        .map_err(|err| AttemptError::Fatal(err.into()))?;
    let tmp_path = temp_guard.disarm();
    Ok((
        StagedBinary {
            tmp_path,
            file,
            target_path: target_path.to_path_buf(),
            expected_sha256: *expected_sha256,
        },
        total_written,
    ))
}

#[allow(clippy::too_many_arguments)]
async fn download_and_stage_binary(
    client: &reqwest::Client,
    asset_url: &Url,
    expected_sha256: &[u8; 32],
    target_path: &Path,
    parent: &Path,
    tmp_prefix: &str,
    label: &str,
    version: &str,
    policy: DownloadRetryPolicy,
    progress: &mut Option<UpdateProgressCallback<'_>>,
) -> anyhow::Result<StagedBinary> {
    emit_progress(
        progress,
        UpdateProgressEvent::Downloading {
            label,
            version,
            downloaded_bytes: 0,
            total_bytes: None,
        },
    );

    let max_attempts = policy.max_attempts.max(1);
    let budget = policy.asset_budget;
    let deadline = Instant::now() + budget;

    let res = tokio::time::timeout(budget, async {
        let mut attempt = 1usize;
        loop {
            match download_and_stage_binary_once(
                client,
                asset_url,
                expected_sha256,
                target_path,
                parent,
                tmp_prefix,
                label,
                version,
                progress,
            )
            .await
            {
                Ok((staged, total_written)) => {
                    emit_progress(
                        progress,
                        UpdateProgressEvent::DownloadFinished {
                            label,
                            version,
                            total_bytes: total_written,
                        },
                    );
                    return Ok(staged);
                }
                Err(AttemptError::Fatal(err)) => return Err(err),
                Err(AttemptError::Retryable(err)) => {
                    if attempt >= max_attempts {
                        bail!(
                            "downloading {label} release binary from {asset_url} failed after {max_attempts} attempts: {err:#}"
                        );
                    }
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        bail!(
                            "downloading {label} release binary from {asset_url} exceeded overall download time budget of {} (last error: {err:#})",
                            format_timeout_duration(budget)
                        );
                    }
                    let next_attempt = attempt + 1;
                    let retry_in = policy.backoff_for_retry(attempt).min(remaining);
                    emit_progress(
                        progress,
                        UpdateProgressEvent::RetryingDownload {
                            label,
                            attempt: next_attempt,
                            max_attempts,
                            retry_in,
                        },
                    );
                    if !retry_in.is_zero() {
                        tokio::time::sleep(retry_in).await;
                    }
                    attempt = next_attempt;
                }
            }
        }
    })
    .await;

    match res {
        Ok(inner) => inner,
        Err(_elapsed) => bail!(
            "downloading {label} release binary from {asset_url} exceeded overall download time budget of {}",
            format_timeout_duration(budget)
        ),
    }
}

fn verify_target_and_staged_before_commit(staged: &mut StagedBinary) -> anyhow::Result<()> {
    let target_lmeta = std::fs::symlink_metadata(&staged.target_path)?;
    if target_lmeta.file_type().is_symlink() || !target_lmeta.file_type().is_file() {
        bail!(
            "refusing to replace non-regular/symlink binary '{}'",
            staged.target_path.display()
        );
    }
    verify_open_staged_file_sha256(&mut staged.file, &staged.tmp_path, &staged.expected_sha256)
}

#[cfg(unix)]
pub(super) fn create_unix_rollback_link(target: &Path, parent: &Path) -> anyhow::Result<PathBuf> {
    let mut rand_suffix = [0u8; 8];
    SystemRandom::new()
        .fill(&mut rand_suffix)
        .map_err(|_| anyhow::anyhow!("OS CSPRNG failed generating rollback backup filename"))?;
    let backup = parent.join(format!(".hogman-rollback-{}.tmp", hex::encode(rand_suffix)));
    if std::fs::hard_link(target, &backup).is_ok() {
        return Ok(backup);
    }
    // Fallback for filesystems without hard-link support: copy with O_NOFOLLOW + create_new.
    use std::os::unix::fs::OpenOptionsExt;
    let copy_res: anyhow::Result<()> = (|| {
        let mut src = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(crate::state::unix_o_nofollow() | crate::state::unix_o_nonblock())
            .open(target)
            .with_context(|| {
                format!(
                    "failed opening '{}' to create rollback backup",
                    target.display()
                )
            })?;
        let mut dst = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o755)
            .custom_flags(crate::state::unix_o_nofollow())
            .open(&backup)
            .with_context(|| format!("failed creating rollback backup '{}'", backup.display()))?;
        std::io::copy(&mut src, &mut dst)?;
        dst.sync_all()?;
        Ok(())
    })();
    match copy_res {
        Ok(()) => Ok(backup),
        Err(err) => {
            let _ = std::fs::remove_file(&backup);
            Err(err).with_context(|| {
                format!(
                    "refusing two-binary update: could not create rollback backup of '{}' in '{}'",
                    target.display(),
                    parent.display()
                )
            })
        }
    }
}

pub(super) fn commit_staged_binaries_with<F>(
    mut staged_cli: StagedBinary,
    mut staged_hostd: Option<StagedBinary>,
    parent: &Path,
    state_dir: &Path,
    new_serial: u64,
    mut replace_hostd: F,
) -> anyhow::Result<u64>
where
    F: FnMut(&Path, &Path, &Path) -> anyhow::Result<()>,
{
    let cli_tmp = staged_cli.tmp_path.clone();
    let hostd_tmp = staged_hostd.as_ref().map(|s| s.tmp_path.clone());
    #[cfg(windows)]
    let expected_cli_sha256 = staged_cli.expected_sha256;

    let commit_res: anyhow::Result<u64> = (|| {
        // Hold ONE exclusive `.state.lock` across the final serial re-check, open-fd re-hash,
        // atomic binary replacement(s), and serial watermark persistence so concurrent
        // `hogman update` runs can never race a lower serial over a higher serial.
        crate::state::ensure_private_dir(state_dir)?;
        let _lock = crate::state::acquire_state_lock_exclusive(state_dir)?;
        ensure_update_serial_not_symlink(state_dir)?;
        let latest_serial = read_update_serial_unlocked(state_dir)?;
        if new_serial <= latest_serial {
            bail!(
                "release rollback detected: manifest serial {new_serial} <= persisted serial watermark {latest_serial}"
            );
        }

        // Re-verify targets are still regular non-symlinks and re-hash open staged File fds
        // under `.state.lock` (binding fstat `(dev, ino)` to `tmp_path` on Unix) immediately
        // before atomic rename (defeats TOCTOU path-swap / staging tamper).
        verify_target_and_staged_before_commit(&mut staged_cli)?;
        if let Some(ref mut staged_h) = staged_hostd {
            verify_target_and_staged_before_commit(staged_h)?;
        }

        let cli_target = staged_cli.target_path.clone();
        let hostd_target = staged_hostd.as_ref().map(|s| s.target_path.clone());
        drop(staged_cli);
        drop(staged_hostd);

        match (hostd_tmp.as_deref(), hostd_target.as_deref()) {
            (Some(h_tmp), Some(h_target)) => {
                #[cfg(unix)]
                {
                    // Fail closed BEFORE swapping `hogman` if the rollback backup cannot be created.
                    let cli_backup = create_unix_rollback_link(&cli_target, parent)?;
                    if let Err(err) = replace_binary_atomic(&cli_tmp, &cli_target, parent) {
                        let _ = std::fs::remove_file(&cli_backup);
                        return Err(err);
                    }
                    if let Err(err) = replace_hostd(h_tmp, h_target, parent) {
                        match replace_binary_atomic(&cli_backup, &cli_target, parent) {
                            Ok(()) => {
                                return Err(err).context(
                                    "failed replacing sibling hogman-hostd (rolled back hogman cleanly)",
                                );
                            }
                            Err(rb_err) => {
                                tracing::warn!(
                                    "failed rolling back hogman after sibling hogman-hostd update error: {rb_err}"
                                );
                                let _ = std::fs::remove_file(&cli_backup);
                            }
                        }
                        return Err(err).context("failed replacing sibling hogman-hostd");
                    }
                    let _ = std::fs::remove_file(&cli_backup);
                }
                #[cfg(not(unix))]
                {
                    // Use a dedicated `.hogman-swap-rollback-*.exe` prefix for `hogman.exe`'s
                    // in-flight rollback backup so `cleanup_stale_windows_backups` can never
                    // delete it during the second (`hogman-hostd.exe`) swap.
                    let cli_backup = replace_binary_atomic_keep_backup(
                        &cli_tmp,
                        &cli_target,
                        parent,
                        ".hogman-swap-rollback-",
                        true,
                    )?;
                    if let Err(err) = replace_hostd(h_tmp, h_target, parent) {
                        match restore_windows_backup(&cli_backup, &cli_target, parent) {
                            Ok(()) => {
                                return Err(err).context(
                                    "failed replacing sibling hogman-hostd.exe (rolled back hogman.exe cleanly)",
                                );
                            }
                            Err(rb_err) => {
                                tracing::warn!(
                                    "failed rolling back hogman.exe after sibling hogman-hostd.exe update error: {rb_err}"
                                );
                            }
                        }
                        return Err(err).context("failed replacing sibling hogman-hostd.exe");
                    }
                    let _ = std::fs::remove_file(&cli_backup);
                }
            }
            _ => {
                replace_binary_atomic(&cli_tmp, &cli_target, parent)?;
            }
        }

        #[cfg(windows)]
        {
            cleanup_stale_windows_backups(parent);
            if let Err(err) = refresh_windows_native_host_copy_if_present(
                state_dir,
                &cli_target,
                &expected_cli_sha256,
            ) {
                tracing::warn!(
                    "failed refreshing Windows hogman-native-host.exe copy after update: {err}"
                );
            }
        }
        write_update_serial_unlocked(state_dir, new_serial)?;
        Ok(latest_serial)
    })();

    match commit_res {
        Ok(latest_serial) => Ok(latest_serial),
        Err(err) => {
            let _ = std::fs::remove_file(&cli_tmp);
            if let Some(h_tmp) = hostd_tmp {
                let _ = std::fs::remove_file(&h_tmp);
            }
            Err(err)
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn download_verify_and_commit_binaries(
    client: &reqwest::Client,
    asset_url: &Url,
    expected_sha256: &[u8; 32],
    verified_target: &Path,
    sibling_hostd: Option<&SiblingBinaryPlan>,
    state_dir: &Path,
    verified_version: &str,
    new_serial: u64,
    policy: DownloadRetryPolicy,
    progress: &mut Option<UpdateProgressCallback<'_>>,
) -> anyhow::Result<u64> {
    let parent = verified_target.parent().ok_or_else(|| {
        anyhow::anyhow!(
            "target binary '{}' has no parent directory",
            verified_target.display()
        )
    })?;
    // C2: On Windows, enforce owner SID + DACL security on the staging parent directory
    // before creating temporary update files for atomic rename.
    verify_windows_staging_dir_acl(parent)?;

    let staged_cli = download_and_stage_binary(
        client,
        asset_url,
        expected_sha256,
        verified_target,
        parent,
        ".hogman-update-",
        "hogman",
        verified_version,
        policy,
        progress,
    )
    .await?;

    let staged_hostd = match sibling_hostd {
        Some(plan) => match download_and_stage_binary(
            client,
            &plan.asset_url,
            &plan.expected_sha256,
            &plan.target_path,
            parent,
            ".hogman-hostd-update-",
            "hogman-hostd",
            verified_version,
            policy,
            progress,
        )
        .await
        {
            Ok(staged) => Some(staged),
            Err(err) => {
                let _ = std::fs::remove_file(&staged_cli.tmp_path);
                return Err(err);
            }
        },
        None => None,
    };

    emit_progress(
        progress,
        UpdateProgressEvent::Installing {
            label: if staged_hostd.is_some() {
                "hogman and hogman-hostd"
            } else {
                "hogman"
            },
            version: verified_version,
        },
    );

    #[cfg(unix)]
    {
        commit_staged_binaries_with(
            staged_cli,
            staged_hostd,
            parent,
            state_dir,
            new_serial,
            replace_binary_atomic,
        )
    }
    #[cfg(not(unix))]
    {
        commit_staged_binaries_with(
            staged_cli,
            staged_hostd,
            parent,
            state_dir,
            new_serial,
            replace_binary_atomic_no_cleanup,
        )
    }
}

pub(super) fn verify_open_staged_file_sha256(
    file: &mut std::fs::File,
    path: &Path,
    expected_sha256: &[u8; 32],
) -> anyhow::Result<()> {
    let fmeta = file.metadata()?;
    if !fmeta.file_type().is_file() {
        bail!("refusing non-regular staged binary '{}'", path.display());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let pmeta = std::fs::symlink_metadata(path).with_context(|| {
            format!(
                "failed stating staged binary '{}' before commit",
                path.display()
            )
        })?;
        if pmeta.file_type().is_symlink() || !pmeta.file_type().is_file() {
            bail!(
                "refusing symlink or non-regular staged binary '{}'",
                path.display()
            );
        }
        if fmeta.dev() != pmeta.dev() || fmeta.ino() != pmeta.ino() {
            bail!(
                "staged binary '{}' changed on disk (dev/ino mismatch) before commit",
                path.display()
            );
        }
    }
    file.seek(SeekFrom::Start(0)).with_context(|| {
        format!(
            "failed rewinding staged binary '{}' for re-hash",
            path.display()
        )
    })?;
    let mut hasher = DigestContext::new(&SHA256);
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total = total
            .checked_add(n as u64)
            .ok_or_else(|| anyhow::anyhow!("staged binary size overflow"))?;
        if total > MAX_BINARY_BYTES {
            bail!("staged binary exceeds maximum limit of {MAX_BINARY_BYTES} bytes");
        }
        hasher.update(&buf[..n]);
    }
    if total == 0 {
        bail!("staged binary '{}' is empty", path.display());
    }
    let digest = hasher.finish();
    if !bool::from(digest.as_ref().ct_eq(expected_sha256.as_slice())) {
        bail!(
            "staged binary SHA-256 mismatch before commit (expected {}, got {})",
            hex::encode(expected_sha256),
            hex::encode(digest.as_ref())
        );
    }
    Ok(())
}

/// Best-effort cleanup of stray rollback backup files left behind in `parent` by an
/// interrupted previous two-binary update (`.hogman-rollback-*.tmp` on Unix and
/// `.hogman-swap-rollback-*.exe` on Windows).
pub(super) fn cleanup_stale_rollback_backups(parent: &Path) {
    let Ok(entries) = std::fs::read_dir(parent) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let is_rollback_file = (name_str.starts_with(".hogman-rollback-")
            && name_str.ends_with(".tmp"))
            || (name_str.starts_with(".hogman-swap-rollback-") && name_str.ends_with(".exe"));
        if !is_rollback_file {
            continue;
        }
        let path = entry.path();
        if let Ok(meta) = std::fs::symlink_metadata(&path)
            && !meta.file_type().is_symlink()
            && meta.file_type().is_file()
        {
            let _ = std::fs::remove_file(&path);
        }
    }
}

/// Best-effort cleanup of stale `.hogman-old-*.exe` backup binaries left behind from previous
/// Windows in-use self-updates. Never touches `.hogman-swap-rollback-*.exe` backups.
#[cfg_attr(not(windows), allow(dead_code))]
pub(super) fn cleanup_stale_windows_backups(parent: &Path) {
    let Ok(entries) = std::fs::read_dir(parent) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !(name_str.starts_with(".hogman-old-") && name_str.ends_with(".exe")) {
            continue;
        }
        let path = entry.path();
        if let Ok(meta) = std::fs::symlink_metadata(&path)
            && !meta.file_type().is_symlink()
            && meta.file_type().is_file()
        {
            let _ = std::fs::remove_file(&path);
        }
    }
}

/// Refreshes `<state_dir>/bin/hogman-native-host.exe` when present as a regular file copy on
/// Windows so the browser Native Messaging launcher stays in sync with the updated `hogman.exe`.
#[cfg_attr(not(windows), allow(dead_code))]
pub(super) fn refresh_windows_native_host_copy_if_present(
    state_dir: &Path,
    updated_binary: &Path,
    expected_sha256: &[u8; 32],
) -> anyhow::Result<bool> {
    let bin_dir = state_dir.join("bin");
    let native_host = bin_dir.join(format!(
        "{}.exe",
        crate::native_host::NATIVE_HOST_LAUNCHER_NAME
    ));
    let meta = match std::fs::symlink_metadata(&native_host) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(err.into()),
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Ok(false);
    }
    verify_windows_staging_dir_acl(&bin_dir)?;

    let mut rand_suffix = [0u8; 8];
    SystemRandom::new()
        .fill(&mut rand_suffix)
        .map_err(|_| anyhow::anyhow!("OS CSPRNG failed generating native-host temp filename"))?;
    let tmp_copy = bin_dir.join(format!(
        ".hogman-native-host-update-{}.tmp",
        hex::encode(rand_suffix)
    ));
    let copy_res: anyhow::Result<()> = (|| {
        let mut src = std::fs::File::open(updated_binary)?;
        let mut dst_opts = std::fs::OpenOptions::new();
        dst_opts.read(true).write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            dst_opts
                .mode(0o755)
                .custom_flags(crate::state::unix_o_nofollow());
        }
        let mut dst = dst_opts.open(&tmp_copy)?;
        std::io::copy(&mut src, &mut dst)?;
        dst.sync_all()?;
        verify_open_staged_file_sha256(&mut dst, &tmp_copy, expected_sha256)?;
        drop(dst);
        replace_binary_atomic(&tmp_copy, &native_host, &bin_dir)?;
        cleanup_stale_windows_backups(&bin_dir);
        Ok(())
    })();
    if let Err(err) = copy_res {
        let _ = std::fs::remove_file(&tmp_copy);
        return Err(err);
    }
    Ok(true)
}

#[cfg(unix)]
fn replace_binary_atomic(tmp_path: &Path, target: &Path, parent: &Path) -> anyhow::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;

    std::fs::rename(tmp_path, target).with_context(|| {
        format!(
            "failed atomically replacing '{}' with '{}'",
            target.display(),
            tmp_path.display()
        )
    })?;
    let mut dir_opts = std::fs::OpenOptions::new();
    dir_opts
        .read(true)
        .custom_flags(crate::state::unix_o_nofollow());
    if let Ok(dir) = dir_opts.open(parent) {
        let _ = dir.sync_all();
    }
    Ok(())
}

#[cfg(not(unix))]
fn replace_binary_atomic_keep_backup(
    tmp_path: &Path,
    target: &Path,
    parent: &Path,
    backup_prefix: &str,
    run_stale_cleanup: bool,
) -> anyhow::Result<PathBuf> {
    if run_stale_cleanup {
        cleanup_stale_windows_backups(parent);
    }
    // On Windows a running executable cannot be overwritten directly, but it can be renamed aside.
    let mut rand_suffix = [0u8; 4];
    SystemRandom::new()
        .fill(&mut rand_suffix)
        .map_err(|_| anyhow::anyhow!("OS CSPRNG failed generating backup filename"))?;
    let backup = parent.join(format!("{backup_prefix}{}.exe", hex::encode(rand_suffix)));
    std::fs::rename(target, &backup).with_context(|| {
        format!(
            "failed moving existing binary '{}' aside to '{}'",
            target.display(),
            backup.display()
        )
    })?;
    if let Err(err) = std::fs::rename(tmp_path, target) {
        let _ = std::fs::rename(&backup, target);
        return Err(err).with_context(|| {
            format!(
                "failed moving staged update '{}' into '{}'",
                tmp_path.display(),
                target.display()
            )
        });
    }
    Ok(backup)
}

#[cfg(not(unix))]
fn restore_windows_backup(backup: &Path, target: &Path, parent: &Path) -> anyhow::Result<()> {
    let mut rand_suffix = [0u8; 4];
    SystemRandom::new()
        .fill(&mut rand_suffix)
        .map_err(|_| anyhow::anyhow!("OS CSPRNG failed generating rollback filename"))?;
    let displaced = parent.join(format!(".hogman-old-{}.exe", hex::encode(rand_suffix)));
    std::fs::rename(target, &displaced)?;
    if let Err(err) = std::fs::rename(backup, target) {
        let _ = std::fs::rename(&displaced, target);
        return Err(err.into());
    }
    let _ = std::fs::remove_file(&displaced);
    Ok(())
}

#[cfg(not(unix))]
fn replace_binary_atomic_no_cleanup(
    tmp_path: &Path,
    target: &Path,
    parent: &Path,
) -> anyhow::Result<()> {
    let backup =
        replace_binary_atomic_keep_backup(tmp_path, target, parent, ".hogman-old-", false)?;
    let _ = std::fs::remove_file(&backup);
    Ok(())
}

#[cfg(not(unix))]
fn replace_binary_atomic(tmp_path: &Path, target: &Path, parent: &Path) -> anyhow::Result<()> {
    let backup = replace_binary_atomic_keep_backup(tmp_path, target, parent, ".hogman-old-", true)?;
    let _ = std::fs::remove_file(&backup);
    Ok(())
}
