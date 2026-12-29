//! Direct-only P2P file and folder transfer engine (`hogman send` / `hogman receive`, `#6178`).
//!
//! Security & confinement invariants:
//! - `#![forbid(unsafe_code)]`: macOS `com.apple.quarantine` `fsetxattr` FFI is strictly
//!   isolated in `hogman-darwin-proc`, and POSIX `fstatvfs` runs via safe `rustix::fs::fstatvfs`.
//! - Zero owner key custody (`#5608`): uses only `HotKeychain` / Layer-0 `AuthorityState` caches
//!   and NEVER touches owner vaults or owner signing keys.
//! - Receiver writes are strictly jailed inside an `O_NOFOLLOW | O_NONBLOCK`-validated
//!   `cap_std::fs::Dir` handle after upfront POSIX `hard_link` probing, aggregate
//!   `in_flight_reserved_bytes` + `64 MiB` `fstatvfs` headroom verification, Accept-time
//!   TOCTOU re-verification, per-chunk + full-file BLAKE3 verification, macOS Gatekeeper
//!   quarantine stamping on every received regular file FD AND top-level directory FD, and
//!   atomic non-clobbering finalization (`hard_link` for files; `O_EXCL` `create_dir` for folders).

#![forbid(unsafe_code)]

#[cfg(unix)]
pub mod manager;
#[cfg(unix)]
pub mod receiver;
#[cfg(unix)]
pub mod sender;

#[cfg(all(test, unix))]
mod tests;

use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use hogman_net::send::TransferKind;

/// Default timeout (seconds) waiting for the recipient to accept/decline after the direct path is up.
pub const DEFAULT_OFFER_TIMEOUT_SECS: u64 = 300;

/// Minimum allowed `--timeout` seconds on `hogman send`.
pub const MIN_OFFER_TIMEOUT_SECS: u64 = 5;

/// Maximum allowed `--timeout` seconds on `hogman send`.
pub const MAX_OFFER_TIMEOUT_SECS: u64 = 600;

/// Pending offer lifetime on the receiver before auto-expiry (`300 s`).
pub const OFFER_TTL: Duration = Duration::from_secs(300);

/// Per-sender cooldown on the receiver after an explicit recipient Decline (`30 s`).
pub const POST_DECLINE_COOLDOWN: Duration = Duration::from_secs(30);

/// Maximum simultaneous pending (unaccepted) offers allowed per sender peer in a pen (`1`).
pub const MAX_PENDING_OFFERS_PER_PEER: usize = 1;

/// Maximum simultaneous pending (unaccepted) offers allowed per pen (`4` -> `<= 64 KiB` pre-consent).
pub const MAX_PENDING_OFFERS_PER_PEN: usize = 4;

/// Maximum concurrent accepted incoming receives daemon-wide (`4` -> `<= 64 MiB` promoted windows).
pub const MAX_CONCURRENT_SEND_RECEIVE: usize = 4;

/// Maximum concurrent outbound sends daemon-wide (`8`).
pub const MAX_CONCURRENT_SEND_OUTBOUND: usize = 8;

/// Retention duration for interrupted `.hogman-part-*` staging directories (`24 h`).
pub const STAGING_RETENTION_SECS: i64 = 24 * 3600;

/// Mandatory free disk headroom reserved beyond aggregate in-flight receives (`64 MiB`).
pub const SEND_MIN_FREE_DISK_HEADROOM_BYTES: u64 = 64 * 1024 * 1024;

/// Throttle interval for progress updates emitted to IPC clients and `DaemonEvent::TransferProgress`.
pub const PROGRESS_EMIT_INTERVAL: Duration = Duration::from_millis(250);

/// Directory prefix for confined same-filesystem staging directories inside `<dest>`.
pub const STAGING_DIR_PREFIX: &str = ".hogman-part-";

/// Private metadata filename inside each `.hogman-part-<resume_key_hex>/` staging directory.
pub const STAGING_META_FILENAME: &str = ".meta.json";

/// Daemon-wide `0600` index tracking active/interrupted staging directories for `receive list`,
/// `receive clean`, 24 h expiry sweeps, and immediate revocation purge.
pub const SEND_STAGING_INDEX_FILENAME: &str = "send_staging.json";

/// Maximum collision disambiguation suffix index (`name (1)` .. `name (999)`).
pub const MAX_COLLISION_SUFFIX: u32 = 999;

/// Exact fail-closed Windows message referencing `I-156`.
pub const WINDOWS_UNSUPPORTED_SEND_MSG: &str = "hogman send and hogman receive are not yet supported on Windows (pending I-156: named-pipe daemon IPC, native Windows reparse-point confinement, and Mark-of-the-Web Zone.Identifier stamping)";

/// Direct-IP privacy disclosure displayed in `--help` and interactive prompts (`#6170` / `#6204`).
pub const SEND_DIRECT_IP_PRIVACY_NOTE: &str = "Privacy note: Direct paths reveal each side's public IP and UDP port. `hogman send` requires a direct peer-to-peer UDP path and never falls back to a relay.";

/// Formats the actionable sender hint when the peer endpoint refuses `ALPN_SEND`.
pub fn format_send_disabled_by_peer_error(target_label: &str) -> String {
    format!(
        "{target_label} isn't accepting files right now; ask them to run 'hogman receive' (one-time) or 'hogman receive enable' (always-on)."
    )
}

/// Formats `@marketing`'s verbatim 5 s direct-only barrier failure error (`#6270`, distinct from
/// `NetError::HandshakeTimeout` per `#222`).
pub fn format_direct_barrier_timeout_error(target_label: &str) -> String {
    format!(
        "could not establish a direct peer-to-peer UDP connection to {target_label} within 5 seconds.\n`hogman send` is direct-only and never sends file data over a relay (common behind symmetric NAT or strict UDP firewalls).\nTry again on the same LAN, use `hogman share` to host a folder over HTTPS, or `hogman msg --secret-file` for small secrets (<= 44 KiB)."
    )
}

/// Formats `@marketing`'s verbatim mid-transfer `Direct -> Relay` drop error (`#6270`).
pub fn format_mid_transfer_direct_loss_error() -> String {
    "direct peer-to-peer connection dropped mid-transfer (zero bytes were sent over the relay).\nVerified progress was kept on the receiver — re-run the same `hogman send` command within 24h to resume."
        .to_owned()
}

/// Formats an offline/unreachable recipient handshake timeout error (distinct from symmetric NAT
/// direct-path failure per `#222`).
pub fn format_handshake_timeout_error(target_label: &str) -> String {
    format!(
        "could not reach {target_label} (QUIC handshake timed out — the recipient device may be offline or hogman daemon may not be running)."
    )
}

/// Serialized transfer kind wire label for IPC/CLI JSON responses and `DaemonEvent`s.
pub const fn transfer_kind_str(kind: TransferKind) -> &'static str {
    match kind {
        TransferKind::File => "file",
        TransferKind::Folder => "folder",
    }
}

/// Parses a serialized transfer kind wire label (`"file"` or `"folder"`).
pub fn parse_transfer_kind_str(s: &str) -> Option<TransferKind> {
    match s {
        "file" => Some(TransferKind::File),
        "folder" => Some(TransferKind::Folder),
        _ => None,
    }
}

/// Builds the collision-disambiguated candidate filename for attempt `n` (`0` = original name,
/// `1..=999` = `stem (N).ext` for files or `name (N)` for folders / extensionless files).
pub fn collision_candidate_name(root_name: &str, kind: TransferKind, n: u32) -> String {
    if n == 0 {
        return root_name.to_owned();
    }
    match kind {
        TransferKind::Folder => format!("{root_name} ({n})"),
        TransferKind::File => match root_name.rsplit_once('.') {
            Some((stem, ext)) if !stem.is_empty() && !ext.is_empty() => {
                format!("{stem} ({n}).{ext}")
            }
            _ => format!("{root_name} ({n})"),
        },
    }
}

/// Returns current Unix timestamp in seconds (clamped to `>= 0`).
pub fn unix_now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Stamps macOS `com.apple.quarantine` directly on an open regular file or directory FD via
/// `hogman_darwin_proc::stamp_quarantine_fd` (zero `unsafe` in `hogman-cli`, zero path TOCTOU).
#[cfg(target_os = "macos")]
pub fn stamp_quarantine_fd(
    fd: std::os::fd::BorrowedFd<'_>,
    timestamp_secs: u64,
) -> std::io::Result<()> {
    hogman_darwin_proc::stamp_quarantine_fd(fd, timestamp_secs)
}

/// No-op on Linux (`com.apple.quarantine` is macOS-specific).
#[cfg(all(unix, not(target_os = "macos")))]
pub fn stamp_quarantine_fd(
    _fd: std::os::fd::BorrowedFd<'_>,
    _timestamp_secs: u64,
) -> std::io::Result<()> {
    Ok(())
}

/// Summary of a live pending incoming transfer offer (returned over host-only `ipc.sock`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingOfferSummary {
    pub pen_slug: String,
    pub group_id: String,
    pub transfer_id: String,
    pub sender_peer_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender_handle: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender_device_name: Option<String>,
    pub sender_fingerprint: String,
    /// `"file"` or `"folder"`
    pub kind: String,
    pub root_name: String,
    pub file_count: u32,
    pub empty_dir_count: u32,
    pub total_bytes: u64,
    pub expires_at_unix: i64,
    pub remaining_ttl_secs: u64,
}

/// Summary of an interrupted resumable `.hogman-part-*` staging directory on disk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResumablePartialSummary {
    pub group_id: String,
    pub sender_peer_id: String,
    pub resume_key: String,
    pub dest_dir: PathBuf,
    pub root_name: String,
    /// `"file"` or `"folder"`
    pub kind: String,
    pub verified_bytes: u64,
    pub total_bytes: u64,
    pub created_at_unix: i64,
    pub expires_at_unix: i64,
    pub remaining_expiry_secs: u64,
}

/// Streamed NDJSON update sent by `hogman daemon` to CLI clients during `send_start`,
/// `receive_listen`, and `receive_accept`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case", deny_unknown_fields)]
pub enum TransferIpcStreamEvent {
    OfferSent {
        transfer_id: String,
        root_name: String,
        kind: String,
        file_count: u32,
        empty_dir_count: u32,
        total_bytes: u64,
        skipped_macos_metadata: usize,
    },
    OfferAccepted {
        transfer_id: String,
    },
    OfferReceived {
        offer: PendingOfferSummary,
    },
    Progress {
        transfer_id: String,
        files_done: u32,
        file_count: u32,
        bytes_done: u64,
        total_bytes: u64,
    },
    Completed {
        transfer_id: String,
        files_verified: u32,
        bytes_verified: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        saved_path: Option<PathBuf>,
        #[serde(default)]
        collided: bool,
    },
    Declined {
        transfer_id: String,
        reason: String,
    },
    Failed {
        transfer_id: String,
        reason: String,
        message: String,
    },
}

/// Metadata stored inside `.hogman-part-<resume_key_hex>/.meta.json` (`0600`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StagingDirMeta {
    pub version: u32,
    pub group_id: String,
    pub sender_peer_id: String,
    pub resume_key: String,
    pub root_name: String,
    pub kind: String,
    pub total_bytes: u64,
    pub verified_bytes: u64,
    pub created_at_unix: i64,
    pub updated_at_unix: i64,
}

/// Entry persisted in `<state_dir>/send_staging.json` (`0600`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SendStagingIndexEntry {
    pub group_id: String,
    pub sender_peer_id: String,
    pub resume_key: String,
    pub dest_dir: PathBuf,
    pub root_name: String,
    pub kind: String,
    pub total_bytes: u64,
    pub verified_bytes: u64,
    pub created_at_unix: i64,
    pub updated_at_unix: i64,
}

/// Top-level `<state_dir>/send_staging.json` persistence file (`0600`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SendStagingIndexFile {
    pub version: u32,
    #[serde(default)]
    pub entries: Vec<SendStagingIndexEntry>,
}

impl SendStagingIndexFile {
    pub fn empty() -> Self {
        Self {
            version: 1,
            entries: Vec::new(),
        }
    }
}

/// Path to the daemon's `0600` staging index file (`<state_dir>/send_staging.json`).
pub fn default_send_staging_index_path(state_dir: &Path) -> PathBuf {
    state_dir.join(SEND_STAGING_INDEX_FILENAME)
}

/// Loads `<state_dir>/send_staging.json` if present (bounded `256 KiB`, `O_NOFOLLOW`).
pub fn load_send_staging_index(state_dir: &Path) -> SendStagingIndexFile {
    let path = default_send_staging_index_path(state_dir);
    match crate::state::read_regular_file_nofollow_bounded_optional(&path, 256 * 1024) {
        Ok(Some(bytes)) => serde_json::from_slice(&bytes).unwrap_or_else(|_| SendStagingIndexFile::empty()),
        _ => SendStagingIndexFile::empty(),
    }
}

/// Atomically writes `<state_dir>/send_staging.json` (`0600`).
pub fn save_send_staging_index(
    state_dir: &Path,
    index: &SendStagingIndexFile,
) -> anyhow::Result<()> {
    let path = default_send_staging_index_path(state_dir);
    let bytes = serde_json::to_vec_pretty(index)?;
    crate::state::atomic_write_private(&path, &bytes)?;
    Ok(())
}

/// Builds the `TargetValidationPolicy` forbidding `<state_dir>` (raw + canonical) and
/// sensitive subdirectories for receive destination directory validation.
#[cfg(unix)]
pub fn build_receive_dir_policy(state_dir: &Path) -> hogman_hostd::config::TargetValidationPolicy {
    let mut forbidden = vec![
        state_dir.to_path_buf(),
        state_dir.join("keys"),
        state_dir.join("pens"),
        state_dir.join("api"),
        state_dir.join("acme"),
    ];
    if let Ok(canon) = std::fs::canonicalize(state_dir) {
        if !forbidden.contains(&canon) {
            forbidden.push(canon.clone());
        }
        for sub in ["keys", "pens", "api", "acme"] {
            let p = canon.join(sub);
            if !forbidden.contains(&p) {
                forbidden.push(p);
            }
        }
    }
    hogman_hostd::config::TargetValidationPolicy {
        forbidden_folder_roots: forbidden,
        ..hogman_hostd::config::TargetValidationPolicy::default()
    }
}

/// Probes that the confined destination directory resides on a writable filesystem supporting
/// atomic POSIX `hard_link` (`@shepherd` `#6271` #2 & `@swinherd` `#6272`).
///
/// Fails closed on exFAT/FAT USB drives or read-only mounts BEFORE transferring a single byte,
/// ensuring single-file commits never degrade to clobbering `rename`.
#[cfg(unix)]
pub fn probe_hard_link_support(dir: &cap_std::fs::Dir) -> anyhow::Result<()> {
    use cap_std::fs::{OpenOptions, OpenOptionsExt};
    use rand::Rng;

    let mut suffix = [0u8; 8];
    rand::rng().fill_bytes(&mut suffix);
    let tag = hex::encode(suffix);
    let probe_a = format!(".hogman-hlprobe-a-{tag}");
    let probe_b = format!(".hogman-hlprobe-b-{tag}");

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true).mode(0o600);
    let file = dir.open_with(&probe_a, &opts).map_err(|err| {
        anyhow::anyhow!("destination directory is not writable: {err}")
    })?;
    drop(file);

    let link_res = dir.hard_link(&probe_a, dir, &probe_b);
    let _ = dir.remove_file(&probe_b);
    let _ = dir.remove_file(&probe_a);

    if let Err(err) = link_res {
        anyhow::bail!(
            "destination filesystem does not support atomic non-clobbering hard links (e.g. exFAT/FAT); choose a local POSIX filesystem ({err})"
        );
    }
    Ok(())
}

/// Validates `dest_path` against full `cap-std` `O_NOFOLLOW | O_NONBLOCK` confinement rules
/// (rejecting `/`, `$HOME`, `SENSITIVE_SYSTEM_DIRS`, dot-prefixed paths, `<state_dir>`, and
/// untrusted symlinks) AND probes POSIX `hard_link` support on the opened directory FD.
#[cfg(unix)]
pub fn open_validated_receive_dir(
    dest_path: &Path,
    state_dir: &Path,
) -> anyhow::Result<cap_std::fs::Dir> {
    let abs = if dest_path.is_absolute() {
        dest_path.to_path_buf()
    } else {
        std::env::current_dir()?.join(dest_path)
    };
    let policy = build_receive_dir_policy(state_dir);
    let dir = hogman_hostd::config::open_validated_folder_dir(&abs, &policy)
        .map_err(|err| anyhow::anyhow!("invalid receive destination directory: {err}"))?;
    probe_hard_link_support(&dir)?;
    Ok(dir)
}

/// Queries available free bytes on the filesystem of an already-opened confined `cap_std::fs::Dir`
/// via `rustix::fs::fstatvfs` (zero path TOCTOU, zero `unsafe`).
#[cfg(unix)]
pub fn available_disk_bytes_fd(dir: &cap_std::fs::Dir) -> anyhow::Result<u64> {
    let vfs = rustix::fs::fstatvfs(dir)
        .map_err(|err| anyhow::anyhow!("fstatvfs failed on destination directory: {err}"))?;
    let block_size = if vfs.f_frsize > 0 {
        vfs.f_frsize
    } else {
        vfs.f_bsize
    };
    Ok(vfs.f_bavail.saturating_mul(block_size))
}

/// Resolves the default receive directory (`XDG_DOWNLOAD_DIR` on Linux if absolute, else
/// `$HOME/Downloads`) without ever falling back to `$HOME` or `$PWD`.
#[cfg(unix)]
pub fn resolve_default_receive_dir(state_dir: &Path) -> anyhow::Result<PathBuf> {
    let candidate = resolve_default_receive_dir_path()?;
    if std::fs::symlink_metadata(&candidate).is_err() {
        anyhow::bail!(
            "default download directory {} does not exist; create it or pass --dir <DIR>",
            candidate.display()
        );
    }
    let _dir = open_validated_receive_dir(&candidate, state_dir)?;
    Ok(candidate)
}

/// Computes the default download directory path (`XDG_DOWNLOAD_DIR` on Linux if absolute,
/// otherwise `$HOME/Downloads`).
#[cfg(unix)]
pub fn resolve_default_receive_dir_path() -> anyhow::Result<PathBuf> {
    #[cfg(target_os = "linux")]
    if let Some(xdg) = std::env::var_os("XDG_DOWNLOAD_DIR") {
        let p = PathBuf::from(xdg);
        if p.is_absolute() {
            return Ok(p);
        }
    }
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|p| !p.as_os_str().is_empty() && p.is_absolute())
        .ok_or_else(|| {
            anyhow::anyhow!(
                "HOME is not set; pass --dir <DIR> explicitly to specify a receive directory"
            )
        })?;
    Ok(home.join("Downloads"))
}

/// Non-mutating collision preview for confirmation prompts (`Save to: ~/Downloads/report (1).pdf`).
///
/// The actual commit still uses atomic `hard_link` / `create_dir` (`O_EXCL`) loops to remain
/// 100% TOCTOU-free even if another file appears concurrently.
#[cfg(unix)]
pub fn predict_collision_free_name(
    dir: &cap_std::fs::Dir,
    root_name: &str,
    kind: TransferKind,
) -> (String, bool) {
    for n in 0..=MAX_COLLISION_SUFFIX {
        let candidate = collision_candidate_name(root_name, kind, n);
        match dir.symlink_metadata(&candidate) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return (candidate, n > 0);
            }
            _ => continue,
        }
    }
    (
        collision_candidate_name(root_name, kind, MAX_COLLISION_SUFFIX),
        true,
    )
}

/// Reads `.meta.json` (`<= 16 KiB`) from an already-opened confined staging directory.
#[cfg(unix)]
pub fn read_staging_dir_meta(staging_dir: &cap_std::fs::Dir) -> Option<StagingDirMeta> {
    use std::io::Read;
    let file = staging_dir.open(STAGING_META_FILENAME).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() > 16 * 1024 {
        return None;
    }
    let mut buf = Vec::with_capacity(meta.len() as usize);
    file.take(16 * 1024 + 1).read_to_end(&mut buf).ok()?;
    serde_json::from_slice(&buf).ok()
}

/// Writes `.meta.json` (`0600`) inside an already-opened confined staging directory.
#[cfg(unix)]
pub fn write_staging_dir_meta(
    staging_dir: &cap_std::fs::Dir,
    meta: &StagingDirMeta,
) -> anyhow::Result<()> {
    use cap_std::fs::{OpenOptions, OpenOptionsExt};
    use std::io::Write;

    let bytes = serde_json::to_vec_pretty(meta)?;
    let tmp_name = ".meta.json.tmp";
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true).mode(0o600);
    let mut file = staging_dir.open_with(tmp_name, &opts)?;
    file.write_all(&bytes)?;
    file.sync_data()?;
    drop(file);
    staging_dir.rename(tmp_name, staging_dir, STAGING_META_FILENAME)?;
    Ok(())
}

/// Safely removes expired (`> 24 h`) `.hogman-part-*` staging directories inside an
/// already-opened confined destination `cap_std::fs::Dir`.
#[cfg(unix)]
pub fn sweep_expired_partials_in_dir(dir: &cap_std::fs::Dir, now_unix: i64) -> usize {
    let Ok(entries) = dir.entries() else {
        return 0;
    };
    let mut removed = 0usize;
    for entry in entries.flatten() {
        let name_os = entry.file_name();
        let Some(name) = name_os.to_str() else {
            continue;
        };
        if !name.starts_with(STAGING_DIR_PREFIX) {
            continue;
        }
        let Ok(meta) = dir.symlink_metadata(name) else {
            continue;
        };
        if !meta.is_dir() {
            continue;
        }
        let expired = match dir.open_dir(name) {
            Ok(sub) => {
                if let Some(m) = read_staging_dir_meta(&sub) {
                    now_unix.saturating_sub(m.updated_at_unix.max(m.created_at_unix))
                        > STAGING_RETENTION_SECS
                } else {
                    meta.modified()
                        .ok()
                        .and_then(|t| t.into_std().duration_since(std::time::UNIX_EPOCH).ok())
                        .is_some_and(|d| {
                            now_unix.saturating_sub(d.as_secs() as i64) > STAGING_RETENTION_SECS
                        })
                }
            }
            Err(_) => false,
        };
        if expired && dir.remove_dir_all(name).is_ok() {
            removed += 1;
        }
    }
    removed
}

/// Safely removes `.hogman-part-*` staging directories inside an already-opened confined
/// destination `cap_std::fs::Dir`, optionally filtered by `group_id` and/or `sender_peer_id`.
#[cfg(unix)]
pub fn clean_partials_in_dir(
    dir: &cap_std::fs::Dir,
    group_filter: Option<&str>,
    sender_filter: Option<&str>,
) -> usize {
    let Ok(entries) = dir.entries() else {
        return 0;
    };
    let mut removed = 0usize;
    for entry in entries.flatten() {
        let name_os = entry.file_name();
        let Some(name) = name_os.to_str() else {
            continue;
        };
        if !name.starts_with(STAGING_DIR_PREFIX) {
            continue;
        }
        let Ok(meta) = dir.symlink_metadata(name) else {
            continue;
        };
        if !meta.is_dir() {
            continue;
        }
        let matches = match (group_filter, sender_filter) {
            (None, None) => true,
            _ => dir
                .open_dir(name)
                .ok()
                .and_then(|sub| read_staging_dir_meta(&sub))
                .is_some_and(|m| {
                    group_filter.is_none_or(|g| m.group_id.eq_ignore_ascii_case(g))
                        && sender_filter.is_none_or(|s| m.sender_peer_id.eq_ignore_ascii_case(s))
                }),
        };
        if matches && dir.remove_dir_all(name).is_ok() {
            removed += 1;
        }
    }
    removed
}

/// Lists non-expired resumable `.hogman-part-*` partials inside a confined destination dir.
#[cfg(unix)]
pub fn list_partials_in_dir(
    dir: &cap_std::fs::Dir,
    dest_dir_display: &Path,
    group_filter: Option<&str>,
    now_unix: i64,
) -> Vec<ResumablePartialSummary> {
    let Ok(entries) = dir.entries() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let name_os = entry.file_name();
        let Some(name) = name_os.to_str() else {
            continue;
        };
        let Some(resume_key) = name.strip_prefix(STAGING_DIR_PREFIX) else {
            continue;
        };
        if !dir.symlink_metadata(name).is_ok_and(|m| m.is_dir()) {
            continue;
        }
        let Ok(sub) = dir.open_dir(name) else {
            continue;
        };
        let Some(m) = read_staging_dir_meta(&sub) else {
            continue;
        };
        if let Some(g) = group_filter
            && !m.group_id.eq_ignore_ascii_case(g)
        {
            continue;
        }
        let anchor = m.updated_at_unix.max(m.created_at_unix);
        let expires_at = anchor.saturating_add(STAGING_RETENTION_SECS);
        let remaining = expires_at.saturating_sub(now_unix);
        if remaining <= 0 {
            continue;
        }
        out.push(ResumablePartialSummary {
            group_id: m.group_id,
            sender_peer_id: m.sender_peer_id,
            resume_key: resume_key.to_owned(),
            dest_dir: dest_dir_display.to_path_buf(),
            root_name: m.root_name,
            kind: m.kind,
            verified_bytes: m.verified_bytes,
            total_bytes: m.total_bytes,
            created_at_unix: m.created_at_unix,
            expires_at_unix: expires_at,
            remaining_expiry_secs: remaining as u64,
        });
    }
    out.sort_by(|a, b| a.resume_key.cmp(&b.resume_key));
    out
}

/// Builds the concise `[XXXX-XXXX]` short fingerprint for a peer pubkey.
pub fn peer_short_fingerprint(pk: &hogman_dag::Ed25519PublicKey) -> String {
    let hex_str = pk.to_hex().to_ascii_uppercase();
    format!("{}-{}", &hex_str[0..4], &hex_str[4..8])
}

/// Computes the deterministic, `transfer_id`-independent content digest of a verified
/// transfer manifest so re-running `hogman send` after a mid-transfer drop (which generates
/// a fresh random `transfer_id`) deterministically maps to the exact same
/// `.hogman-part-<resume_key_hex>/` staging directory on the receiver.
pub fn compute_manifest_content_digest(
    kind: TransferKind,
    root_name: &str,
    entries: &[hogman_net::send::ManifestEntry],
    empty_dirs: &[String],
) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"hogman-send-v1-content-digest\0");
    h.update(&[kind as u8]);
    h.update(&(root_name.len() as u64).to_be_bytes());
    h.update(root_name.as_bytes());
    h.update(&(entries.len() as u64).to_be_bytes());
    for e in entries {
        h.update(&(e.rel_path.len() as u64).to_be_bytes());
        h.update(e.rel_path.as_bytes());
        h.update(&e.size_bytes.to_be_bytes());
        h.update(&e.file_blake3);
    }
    h.update(&(empty_dirs.len() as u64).to_be_bytes());
    for d in empty_dirs {
        h.update(&(d.len() as u64).to_be_bytes());
        h.update(d.as_bytes());
    }
    *h.finalize().as_bytes()
}
