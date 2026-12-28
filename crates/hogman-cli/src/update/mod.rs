//! Dual-signed (`Ed25519` domain-separated + FIPS 204 `ML-DSA-87`) self-updater and
//! anti-rollback release serial watermark storage for `hogman update` (`M3`, `#4330`).

mod download;
mod verifier;

#[cfg(test)]
mod tests;

use std::io::Read;
use std::path::Path;

use anyhow::{Context, bail};

pub use download::{
    DEFAULT_ASSET_DOWNLOAD_BUDGET, DEFAULT_DOWNLOAD_INITIAL_BACKOFF, DEFAULT_DOWNLOAD_MAX_ATTEMPTS,
    DEFAULT_LOW_SPEED_WINDOW, DEFAULT_METADATA_DOWNLOAD_BUDGET, DEFAULT_MIN_DOWNLOAD_SPEED_BPS,
    DEFAULT_RELEASES_BASE_URL, DownloadRetryPolicy, GITHUB_ALLOWED_REDIRECT_HOSTS, UpdateOutcome,
    UpdateProgressCallback, UpdateProgressEvent, apply_update, apply_update_with_progress,
    apply_update_with_proxy, build_update_http_client, build_update_http_client_with_proxy,
    check_for_update, check_for_update_with_progress, check_for_update_with_proxy,
    normalize_requested_version, platform_asset_name, platform_asset_name_for,
    validate_releases_base_url,
};
pub use verifier::{
    ED25519_PUBLIC_KEY_LEN, ED25519_SIG_LEN, MAX_BINARY_BYTES, MAX_MANIFEST_BYTES,
    MAX_PROMOTION_BYTES, MAX_SIG_BYTES, ML_DSA_87_PUBLIC_KEY_LEN, ML_DSA_87_SIG_LEN,
    PINNED_ED25519_SPKI_B64, PINNED_MLDSA87_PUB_B64, PINNED_PROMOTION_ED25519_SPKI_B64,
    PINNED_PROMOTION_MLDSA87_PUB_B64, PROMOTE_ED25519_PREFIX, PROMOTE_SIG_CONTEXT,
    PromotionKeyring, RELEASE_ED25519_PREFIX, RELEASE_SIG_CONTEXT, ReleaseKeyring,
    VerifiedPromotionStatement, VerifiedReleaseManifest, build_v2_ed25519_message,
    build_v2_promote_ed25519_message, parse_ed25519_spki_b64, parse_mldsa87_pub_b64,
    parse_mldsa87_raw_pubkey, parse_mldsa87_sig_envelope, parse_mldsa87_sig_envelope_with_context,
    parse_signed_manifest, validate_release_version, verify_promotion_statement,
    verify_release_manifest_dual_sig, verify_sha256_bytes,
};

/// Filename of the `0600` monotonic release serial watermark inside `<state_dir>`.
pub const UPDATE_SERIAL_FILENAME: &str = "update_serial";

/// Maximum permitted byte size of `<state_dir>/update_serial`.
const MAX_UPDATE_SERIAL_BYTES: u64 = 64;

pub(super) fn read_update_serial_unlocked(state_dir: &Path) -> anyhow::Result<u64> {
    let path = state_dir.join(UPDATE_SERIAL_FILENAME);
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(crate::state::unix_o_nofollow() | crate::state::unix_o_nonblock());
    }
    let file = match opts.open(&path) {
        Ok(f) => f,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(err) => {
            bail!(
                "failed opening update serial watermark '{}' with O_NOFOLLOW: {err}",
                path.display()
            );
        }
    };
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        bail!(
            "refusing non-regular update serial watermark file '{}'",
            path.display()
        );
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let expected_uid = crate::peer_uid::current_uid().map_err(anyhow::Error::msg)?;
        if meta.uid() != expected_uid {
            bail!(
                "refusing update serial file '{}' owned by UID {} (expected UID {expected_uid})",
                path.display(),
                meta.uid()
            );
        }
        let mode = meta.permissions().mode() & 0o7777;
        if (mode & 0o7177) != 0 {
            bail!(
                "refusing update serial file '{}' with unsafe mode {:04o} (require 0600 or 0400)",
                path.display(),
                mode
            );
        }
    }
    let mut bytes = Vec::new();
    file.take(MAX_UPDATE_SERIAL_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if (bytes.len() as u64) > MAX_UPDATE_SERIAL_BYTES {
        bail!(
            "update serial file '{}' exceeds {MAX_UPDATE_SERIAL_BYTES}-byte limit",
            path.display()
        );
    }
    let raw = String::from_utf8(bytes)
        .with_context(|| format!("invalid UTF-8 in '{}'", path.display()))?;
    let trimmed = raw.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        bail!("corrupt update serial watermark file '{}'", path.display());
    }
    trimmed
        .parse::<u64>()
        .with_context(|| format!("invalid u64 in '{}'", path.display()))
}

/// Reads the persisted anti-rollback release serial watermark from `<state_dir>/update_serial`
/// (`0600`, `O_NOFOLLOW | O_NONBLOCK`, owner UID verified, shared lock). Returns `0` when absent.
pub fn read_update_serial(state_dir: &Path) -> anyhow::Result<u64> {
    if !state_dir.exists() {
        return Ok(0);
    }
    let _lock = crate::state::acquire_state_lock_shared(state_dir)?;
    read_update_serial_unlocked(state_dir)
}

pub(super) fn ensure_update_serial_not_symlink(state_dir: &Path) -> anyhow::Result<()> {
    let path = state_dir.join(UPDATE_SERIAL_FILENAME);
    match std::fs::symlink_metadata(&path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            bail!(
                "refusing to overwrite symlink update serial file '{}'",
                path.display()
            );
        }
        Ok(_) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err.into()),
    }
}

pub(super) fn write_update_serial_unlocked(
    state_dir: &Path,
    new_serial: u64,
) -> anyhow::Result<()> {
    if new_serial == 0 {
        bail!("refusing to persist zero release serial watermark");
    }
    ensure_update_serial_not_symlink(state_dir)?;
    let path = state_dir.join(UPDATE_SERIAL_FILENAME);
    let current = read_update_serial_unlocked(state_dir)?;
    if new_serial <= current {
        bail!(
            "refusing anti-rollback update serial regression: incoming {new_serial} <= persisted {current}"
        );
    }
    let payload = format!("{new_serial}\n");
    crate::state::atomic_write_private(&path, payload.as_bytes())?;
    Ok(())
}

/// Atomically persists a strictly higher release serial watermark into `<state_dir>/update_serial`
/// (`0600`, `O_NOFOLLOW`, exclusive lock), refusing any regression (`new_serial <= current`).
pub fn write_update_serial(state_dir: &Path, new_serial: u64) -> anyhow::Result<()> {
    if new_serial == 0 {
        bail!("refusing to persist zero release serial watermark");
    }
    crate::state::ensure_private_dir(state_dir)?;
    let _lock = crate::state::acquire_state_lock_exclusive(state_dir)?;
    write_update_serial_unlocked(state_dir, new_serial)
}
