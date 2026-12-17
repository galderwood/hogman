//! Safe HTTPS download, host-allowlisted redirects, streaming SHA-256 verification,
//! and atomic self-binary replacement for `hogman update` (`M3`, `#4330`).

use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, bail};
use aws_lc_rs::digest::{Context as DigestContext, SHA256};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use serde::Serialize;
use subtle::ConstantTimeEq;
use url::Url;

use crate::service::verify_executable_binary;

use super::verifier::{
    MAX_BINARY_BYTES, MAX_MANIFEST_BYTES, MAX_SIG_BYTES, ReleaseKeyring, VerifiedReleaseManifest,
    validate_release_version,
};
use super::{read_update_serial, write_update_serial};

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
}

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

/// Builds a hardened `reqwest::Client` whose redirect policy enforces the strict host allowlist
/// and forbids any `https:// -> http://` downgrade.
pub fn build_update_http_client(base_url: &Url) -> anyhow::Result<reqwest::Client> {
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
        if attempt.previous().len() >= MAX_REDIRECT_HOPS {
            return attempt.error("too many redirects while downloading release asset");
        }
        let next = attempt.url();
        if !next.username().is_empty() || next.password().is_some() {
            return attempt.error("refusing redirect URL containing userinfo credentials");
        }
        let Some(host) = next.host_str() else {
            return attempt.error("refusing redirect URL without host");
        };
        let host_lc = host.to_ascii_lowercase();
        let scheme = next.scheme().to_owned();
        let scheme_ok = match scheme.as_str() {
            "https" => true,
            "http" if allow_loopback_http => {
                crate::state::is_loopback_control_plane_host(next) && host_lc == base_host
            }
            _ => false,
        };
        if !scheme_ok {
            return attempt.error(format!(
                "refusing redirect to disallowed scheme/origin '{scheme}'"
            ));
        }
        let host_allowed = host_lc == base_host
            || GITHUB_ALLOWED_REDIRECT_HOSTS
                .iter()
                .any(|allowed| host_lc == *allowed);
        if !host_allowed {
            return attempt.error(format!(
                "refusing redirect to untrusted host '{host_lc}' (outside release host allowlist)"
            ));
        }
        attempt.follow()
    });

    reqwest::Client::builder()
        .redirect(policy)
        .connect_timeout(Duration::from_secs(15))
        .timeout(Duration::from_secs(120))
        .user_agent(format!("hogman/{}", crate::CRATE_VERSION))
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

async fn fetch_bounded_bytes(
    client: &reqwest::Client,
    url: &Url,
    max_bytes: usize,
    label: &str,
) -> anyhow::Result<Vec<u8>> {
    let mut resp = client
        .get(url.clone())
        .send()
        .await
        .with_context(|| format!("failed fetching {label} from {url}"))?;
    let status = resp.status();
    if !status.is_success() {
        bail!("fetching {label} from {url} returned HTTP {status}");
    }
    if let Some(cl) = resp.content_length()
        && cl > max_bytes as u64
    {
        bail!("{label} Content-Length {cl} exceeds limit of {max_bytes} bytes");
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .with_context(|| format!("error reading {label} response body"))?
    {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            bail!("{label} response exceeded maximum limit of {max_bytes} bytes");
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

async fn fetch_and_verify_manifest(
    client: &reqwest::Client,
    base_url: &Url,
    requested_version: Option<&str>,
    keyring: &ReleaseKeyring,
) -> anyhow::Result<(String, VerifiedReleaseManifest)> {
    let (tag, expected_ver) = match requested_version {
        Some(raw) => normalize_requested_version(raw)?,
        None => {
            let latest_url = join_release_url(base_url, "latest/download/latest")?;
            let raw_latest =
                fetch_bounded_bytes(client, &latest_url, MAX_LATEST_MARKER_BYTES, "latest marker")
                    .await?;
            let latest_str = std::str::from_utf8(&raw_latest)
                .context("latest marker is not valid UTF-8")?
                .trim();
            normalize_requested_version(latest_str)?
        }
    };

    let manifest_url = join_release_url(base_url, &format!("download/{tag}/hogman-SHA256SUMS"))?;
    let ed_sig_url =
        join_release_url(base_url, &format!("download/{tag}/hogman-SHA256SUMS.sig"))?;
    let pq_sig_url = join_release_url(
        base_url,
        &format!("download/{tag}/hogman-SHA256SUMS.mldsa87.sig"),
    )?;

    let manifest_bytes =
        fetch_bounded_bytes(client, &manifest_url, MAX_MANIFEST_BYTES, "hogman-SHA256SUMS")
            .await?;
    let ed_sig =
        fetch_bounded_bytes(client, &ed_sig_url, MAX_SIG_BYTES, "hogman-SHA256SUMS.sig").await?;
    let pq_env = fetch_bounded_bytes(
        client,
        &pq_sig_url,
        MAX_SIG_BYTES,
        "hogman-SHA256SUMS.mldsa87.sig",
    )
    .await?;

    let verified = keyring.verify_manifest(
        &manifest_bytes,
        &ed_sig,
        &pq_env,
        Some(expected_ver.as_str()),
    )?;
    Ok((tag, verified))
}

/// Checks for an available signed V2 release without modifying the installed binary or
/// advancing `<state_dir>/update_serial`.
pub async fn check_for_update(
    state_dir: &Path,
    releases_base_url: Option<&Url>,
    requested_version: Option<&str>,
    current_version: &str,
    keyring: &ReleaseKeyring,
) -> anyhow::Result<UpdateOutcome> {
    let base_url = match releases_base_url {
        Some(u) => u.clone(),
        None => Url::parse(DEFAULT_RELEASES_BASE_URL).expect("default releases URL is valid"),
    };
    let client = build_update_http_client(&base_url)?;
    let (_tag, verified) =
        fetch_and_verify_manifest(&client, &base_url, requested_version, keyring).await?;

    let last_seen_serial = read_update_serial(state_dir)?;
    let asset_name = platform_asset_name()?;
    let expected_sha = verified.checksums.get(asset_name).ok_or_else(|| {
        anyhow::anyhow!(
            "verified release manifest for '{}' does not contain asset '{asset_name}'",
            verified.version
        )
    })?;

    if verified.serial < last_seen_serial {
        bail!(
            "release rollback detected: manifest serial {} < persisted serial watermark {last_seen_serial}",
            verified.serial
        );
    }
    let up_to_date = if verified.serial == last_seen_serial {
        if verified.version == current_version {
            true
        } else {
            bail!(
                "release rollback/replay detected: manifest serial {} <= persisted serial watermark {last_seen_serial}",
                verified.serial
            );
        }
    } else {
        false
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
    })
}

/// Downloads, dual-sig verifies, SHA-256 verifies, and atomically installs a V2 `hogman` release
/// binary over `target_binary_path`, persisting the new `<state_dir>/update_serial` watermark.
pub async fn apply_update(
    state_dir: &Path,
    target_binary_path: &Path,
    releases_base_url: Option<&Url>,
    requested_version: Option<&str>,
    current_version: &str,
    keyring: &ReleaseKeyring,
) -> anyhow::Result<UpdateOutcome> {
    let verified_target = verify_executable_binary(target_binary_path)?;
    let base_url = match releases_base_url {
        Some(u) => u.clone(),
        None => Url::parse(DEFAULT_RELEASES_BASE_URL).expect("default releases URL is valid"),
    };
    let client = build_update_http_client(&base_url)?;
    let (tag, verified) =
        fetch_and_verify_manifest(&client, &base_url, requested_version, keyring).await?;

    let last_seen_serial = read_update_serial(state_dir)?;
    let asset_name = platform_asset_name()?;
    let expected_sha = *verified.checksums.get(asset_name).ok_or_else(|| {
        anyhow::anyhow!(
            "verified release manifest for '{}' does not contain asset '{asset_name}'",
            verified.version
        )
    })?;

    if verified.serial <= last_seen_serial {
        if verified.serial == last_seen_serial && verified.version == current_version {
            return Ok(UpdateOutcome {
                current_version: current_version.to_owned(),
                available_version: verified.version,
                release_serial: verified.serial,
                last_seen_serial,
                asset_name: asset_name.to_owned(),
                sha256: hex::encode(expected_sha),
                check_only: false,
                up_to_date: true,
                updated: false,
                target_path: Some(verified_target),
            });
        }
        bail!(
            "release rollback detected: manifest serial {} <= persisted serial watermark {last_seen_serial}",
            verified.serial
        );
    }

    let asset_url = join_release_url(&base_url, &format!("download/{tag}/{asset_name}"))?;
    download_verify_and_replace_binary(&client, &asset_url, &expected_sha, &verified_target)
        .await?;

    // Persist anti-rollback serial watermark strictly AFTER atomic binary installation succeeds.
    write_update_serial(state_dir, verified.serial)?;

    Ok(UpdateOutcome {
        current_version: current_version.to_owned(),
        available_version: verified.version,
        release_serial: verified.serial,
        last_seen_serial,
        asset_name: asset_name.to_owned(),
        sha256: hex::encode(expected_sha),
        check_only: false,
        up_to_date: false,
        updated: true,
        target_path: Some(verified_target),
    })
}

async fn download_verify_and_replace_binary(
    client: &reqwest::Client,
    asset_url: &Url,
    expected_sha256: &[u8; 32],
    verified_target: &Path,
) -> anyhow::Result<()> {
    let parent = verified_target.parent().ok_or_else(|| {
        anyhow::anyhow!(
            "target binary '{}' has no parent directory",
            verified_target.display()
        )
    })?;

    let mut resp = client
        .get(asset_url.clone())
        .send()
        .await
        .with_context(|| format!("failed downloading release binary from {asset_url}"))?;
    let status = resp.status();
    if !status.is_success() {
        bail!("downloading release binary from {asset_url} returned HTTP {status}");
    }
    if let Some(cl) = resp.content_length()
        && cl > MAX_BINARY_BYTES
    {
        bail!("release binary Content-Length {cl} exceeds limit of {MAX_BINARY_BYTES} bytes");
    }

    let mut rand_suffix = [0u8; 8];
    SystemRandom::new()
        .fill(&mut rand_suffix)
        .map_err(|_| anyhow::anyhow!("OS CSPRNG failed generating update temp filename"))?;
    let tmp_path = parent.join(format!(".hogman-update-{}.tmp", hex::encode(rand_suffix)));

    let stage_res: anyhow::Result<()> = async {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o755)
                .custom_flags(crate::state::unix_o_nofollow());
        }
        let mut file = opts.open(&tmp_path).with_context(|| {
            format!(
                "failed creating temporary update binary '{}'",
                tmp_path.display()
            )
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(std::fs::Permissions::from_mode(0o755))?;
        }

        let mut hasher = DigestContext::new(&SHA256);
        let mut total_written: u64 = 0;
        while let Some(chunk) = resp
            .chunk()
            .await
            .context("error streaming release binary download")?
        {
            total_written = total_written
                .checked_add(chunk.len() as u64)
                .ok_or_else(|| anyhow::anyhow!("release binary size overflow"))?;
            if total_written > MAX_BINARY_BYTES {
                bail!("release binary download exceeded maximum limit of {MAX_BINARY_BYTES} bytes");
            }
            hasher.update(&chunk);
            file.write_all(&chunk)?;
        }
        if total_written == 0 {
            bail!("downloaded release binary is empty");
        }
        let actual_digest = hasher.finish();
        if !bool::from(actual_digest.as_ref().ct_eq(expected_sha256.as_slice())) {
            bail!(
                "downloaded binary SHA-256 mismatch (expected {}, got {})",
                hex::encode(expected_sha256),
                hex::encode(actual_digest.as_ref())
            );
        }

        file.sync_all()?;
        drop(file);

        // Re-verify target is still not a symlink before atomic rename.
        let target_lmeta = std::fs::symlink_metadata(verified_target)?;
        if target_lmeta.file_type().is_symlink() || !target_lmeta.file_type().is_file() {
            bail!(
                "refusing to replace non-regular/symlink binary '{}'",
                verified_target.display()
            );
        }

        replace_binary_atomic(&tmp_path, verified_target, parent)?;
        Ok(())
    }
    .await;

    if let Err(err) = stage_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }
    Ok(())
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
fn replace_binary_atomic(tmp_path: &Path, target: &Path, parent: &Path) -> anyhow::Result<()> {
    // On Windows a running executable cannot be overwritten directly, but it can be renamed aside.
    let mut rand_suffix = [0u8; 4];
    SystemRandom::new()
        .fill(&mut rand_suffix)
        .map_err(|_| anyhow::anyhow!("OS CSPRNG failed generating backup filename"))?;
    let backup = parent.join(format!(".hogman-old-{}.exe", hex::encode(rand_suffix)));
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
    let _ = std::fs::remove_file(&backup);
    Ok(())
}
