//! Isolated direct-only P2P file and folder transfer leaf crate (`hogman-send`).
//!
//! Architecture & strict crate isolation (`#![forbid(unsafe_code)]`, zero `dev-client`):
//! - Consumes ONLY Core Primitive #3 (ephemeral peer-authenticated `ALPN_STREAM` via
//!   `hogman_client_core::ephemeral_stream`) and Core Primitive #4 (signed E2EE app messages
//!   via `hogman_client_core::app_msg` + `PoboxEnvelopeStore`).
//! - Allowed workspace dependencies (strictly 4): `hogman-dag`, `hogman-client-core`,
//!   `hogman-darwin-proc` (`cfg(macos)` quarantine), `hogman-win-proc` (`cfg(windows)` MOTW +
//!   disk headroom).
//! - Zero key material, zero `HotKeychain`, zero `OwnerKeyVault`, zero `hogman-net`, zero `iroh`,
//!   zero `hogman-daemon`, zero `hogman-hostd`.
//! - Sender-listens pull-only model: recipient devices keep ZERO open inbound QUIC listeners.

#![forbid(unsafe_code)]

mod casefold_table;
pub mod lockfile;
pub mod path;
pub mod receiver;
pub mod sender;
pub mod signaling;
pub mod wire;

#[cfg(test)]
mod tests;

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use hogman_client_core::state::{
    ClientStore, PenLifecycleStatus, atomic_write_private, open_validated_folder_file,
    read_regular_file_nofollow_bounded_optional,
};
use hogman_dag::{Ed25519PublicKey, GroupId};

pub use lockfile::{
    CrossProcessReceiveReservation, SEND_ACTIVE_DIR_NAME, SEND_STAGING_LOCK_FILENAME,
};
pub use path::{
    MAX_PATH_DEPTH, MAX_REL_PATH_BYTES, MAX_SEGMENT_BYTES, canonical_casefold_segment,
    validate_manifest_entries, validate_send_rel_path, validate_send_root_name,
    validate_send_segment,
};
pub use receiver::{
    ReceiveAbortError, ReceiveCompletedOutcome, ReceiveIoParams, ReceiverAcceptParams,
    run_receiver_accept, stream_receive_over_io,
};
pub use sender::{
    OutboundSendOutcome, PreparedSend, PreparedSourceHandle, SenderSessionParams,
    prepare_send_source, run_sender_session, stream_send_over_io,
};
pub use signaling::{
    PendingOfferRecord, SEND_SIGNAL_VERSION, SEND_SIGNALING_APP, SendSignalMessage,
    consume_matching_decline, decline_and_wipe_offer, is_authorized_transfer_peer,
    load_and_prune_pending_offers, load_pending_offers_readonly, send_cancel_best_effort,
    send_signal_message, wipe_signal_blob,
};
pub use wire::{
    AbortReason, CHUNK_HEADER_LEN, ChunkHeader, DoneStatus, FRAME_TAG_ABORT, FRAME_TAG_CHUNK,
    FRAME_TAG_END_OF_DATA, MAX_ABORT_BYTES, MAX_DONE_BYTES, MAX_FILES_PER_TRANSFER,
    MAX_MANIFEST_BYTES, MAX_OFFER_BYTES, MAX_RESUME_PLAN_BYTES, MAX_TOTAL_TRANSFER_BYTES,
    ManifestEntry, ReceiverDoneOrAbort, ReceiverResumeOrAbort, ResumeCursor, ResumePlan,
    SEND_CHUNK_BYTES, SEND_RESUME_KEY_CONTEXT, SEND_WIRE_VERSION, SenderDataFrameTag,
    TransferAbort, TransferDone, TransferKind, TransferManifest, TransferOffer,
    derive_send_resume_key, read_cbor_frame, read_cbor_frame_with_timeout, read_done_or_abort,
    read_resume_or_abort, read_sender_data_tag, verified_prefix_len_bytes, write_cbor_frame,
    write_end_of_data, write_tagged_abort, write_tagged_chunk,
};

/// Top-level error type for `hogman-send` wire & path operations.
#[derive(Debug, Error)]
pub enum SendError {
    #[error("send framing error: {0}")]
    Framing(String),

    #[error("authority/CBOR error: {0}")]
    Dag(#[from] hogman_dag::DagError),

    #[error("send I/O error: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, SendError>;

/// Default timeout (seconds) waiting for the recipient to accept/decline.
pub const DEFAULT_OFFER_TIMEOUT_SECS: u64 = 300;

/// Minimum allowed `--timeout` seconds on `hogman send`.
pub const MIN_OFFER_TIMEOUT_SECS: u64 = 5;

/// Maximum allowed `--timeout` seconds on `hogman send`.
pub const MAX_OFFER_TIMEOUT_SECS: u64 = 600;

/// Maximum concurrent incoming receives enforced via cross-process OS advisory lockfiles (`4`).
pub const MAX_CONCURRENT_SEND_RECEIVE: usize = 4;

/// Retention duration for interrupted `.hogman-part-*` staging directories (`24 h`).
pub const STAGING_RETENTION_SECS: i64 = 24 * 3600;

/// Mandatory free disk headroom reserved beyond aggregate in-flight receives (`64 MiB`).
pub const SEND_MIN_FREE_DISK_HEADROOM_BYTES: u64 = 64 * 1024 * 1024;

/// Throttle interval for progress updates emitted to CLI callers (`250 ms`).
pub const PROGRESS_EMIT_INTERVAL: Duration = Duration::from_millis(250);

/// Directory prefix for confined same-filesystem staging directories inside `<dest>`.
pub const STAGING_DIR_PREFIX: &str = ".hogman-part-";

/// Private metadata filename inside each `.hogman-part-<resume_key_hex>/` staging directory.
pub const STAGING_META_FILENAME: &str = ".meta.json";

/// State-dir `0600` index tracking active/interrupted staging directories for `receive list`,
/// `receive clean`, 24 h expiry sweeps, and revocation purge.
pub const SEND_STAGING_INDEX_FILENAME: &str = "send_staging.json";

/// Maximum collision disambiguation suffix index (`name (1)` .. `name (999)`).
pub const MAX_COLLISION_SUFFIX: u32 = 999;

/// Direct-IP privacy disclosure displayed in `--help` and interactive prompts (`#6170` / `#6204`).
pub const SEND_DIRECT_IP_PRIVACY_NOTE: &str = "Privacy note: Direct paths reveal each side's public IP and UDP port. `hogman send` requires a direct peer-to-peer UDP path and never falls back to a relay.";

/// Formats the 5 s direct-only barrier failure error (`#6270`, distinct from handshake timeout
/// per `#222`).
pub fn format_direct_barrier_timeout_error(target_label: &str) -> String {
    format!(
        "could not establish a direct peer-to-peer UDP connection to {target_label} within 5 seconds.\n`hogman send` is direct-only and never sends file data over a relay (common behind symmetric NAT or strict UDP firewalls).\nTry again on the same LAN or use `hogman share` to host a folder over HTTPS."
    )
}

/// Formats `@marketing`'s verbatim mid-transfer `Direct -> Relay` drop error (`#6270`).
pub fn format_mid_transfer_direct_loss_error() -> String {
    "direct peer-to-peer connection dropped mid-transfer (zero bytes were sent over the relay).\nVerified progress was kept on the receiver — re-run the same `hogman send` command within 24h to resume."
        .to_owned()
}

/// Formats an offline/unreachable peer handshake timeout error (distinct from symmetric NAT
/// direct-path failure per `#222`).
pub fn format_handshake_timeout_error(target_label: &str) -> String {
    format!(
        "could not reach {target_label} (QUIC handshake timed out — the peer device may be offline or hogman daemon may not be running)."
    )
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

/// Formats a byte count cleanly for CLI progress and transfer summaries.
pub fn format_bytes_human(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.2} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.1} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

/// Returns current Unix timestamp in seconds (clamped to `>= 0`).
pub fn unix_now_secs() -> i64 {
    hogman_client_core::unix_now_secs()
}

/// Builds the concise `[XXXX-XXXX]` short fingerprint for a peer pubkey.
pub fn peer_short_fingerprint(pk: &Ed25519PublicKey) -> String {
    let hex_str = pk.to_hex().to_ascii_uppercase();
    format!("{}-{}", &hex_str[0..4], &hex_str[4..8])
}

/// Stamps platform untrusted-origin metadata directly on an open received regular file handle
/// BEFORE atomic `hard_link` / `rename` commit (fail-closed):
/// - macOS: `com.apple.quarantine` extended attribute via `hogman-darwin-proc`
/// - Windows: TOCTOU-proof NTFS `:Zone.Identifier` (`ZoneId=3`) ADS via `hogman-win-proc`
/// - Linux: no-op
pub fn stamp_received_file_quarantine(
    file: &cap_std::fs::File,
    timestamp_secs: u64,
) -> std::io::Result<()> {
    #[cfg(target_os = "macos")]
    {
        use std::os::fd::AsFd;
        hogman_darwin_proc::stamp_quarantine_fd(file.as_fd(), timestamp_secs)
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsHandle;
        let _ = timestamp_secs;
        hogman_win_proc::stamp_motw_zone_identifier_handle(file.as_handle())
            .map_err(std::io::Error::other)
    }
    #[cfg(not(any(target_os = "macos", windows)))]
    {
        let _ = (file, timestamp_secs);
        Ok(())
    }
}

/// Stamps platform untrusted-origin metadata directly on an open received top-level directory
/// handle (macOS `com.apple.quarantine`; no-op on Linux and Windows where SmartScreen evaluates
/// `:Zone.Identifier` per regular file).
pub fn stamp_received_dir_quarantine(
    dir: &cap_std::fs::Dir,
    timestamp_secs: u64,
) -> std::io::Result<()> {
    #[cfg(target_os = "macos")]
    {
        use std::os::fd::AsFd;
        hogman_darwin_proc::stamp_quarantine_fd(dir.as_fd(), timestamp_secs)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (dir, timestamp_secs);
        Ok(())
    }
}

/// Win32 `FILE_ATTRIBUTE_REPARSE_POINT` (`0x0400`) used in pure-safe Windows confinement checks.
#[cfg(windows)]
pub(crate) const WIN_FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

/// Win32 `FILE_FLAG_BACKUP_SEMANTICS` (`0x0200_0000`) for opening directory handles safely.
#[cfg(windows)]
pub(crate) const WIN_FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;

/// Win32 `FILE_FLAG_OPEN_REPARSE_POINT` (`0x0020_0000`) preventing reparse-point traversal.
#[cfg(windows)]
pub(crate) const WIN_FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

/// Returns `true` iff `meta` carries `FILE_ATTRIBUTE_REPARSE_POINT` on Windows (always `false` on Unix).
pub(crate) fn is_cap_reparse_point(meta: &cap_std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use cap_std::fs::MetadataExt;
        (meta.file_attributes() & WIN_FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        let _ = meta;
        false
    }
}

/// Returns `true` iff `meta` carries `FILE_ATTRIBUTE_REPARSE_POINT` on Windows (always `false` on Unix).
pub(crate) fn is_std_reparse_point(meta: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        (meta.file_attributes() & WIN_FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        let _ = meta;
        false
    }
}

/// Configures `cap_std::fs::OpenOptions` with `mode` on Unix and `FILE_FLAG_OPEN_REPARSE_POINT`
/// on Windows.
pub(crate) fn set_unix_open_mode(opts: &mut cap_std::fs::OpenOptions, mode: u32) {
    #[cfg(unix)]
    {
        use cap_std::fs::OpenOptionsExt;
        opts.mode(mode);
    }
    #[cfg(windows)]
    {
        use cap_std::fs::OpenOptionsExt;
        let _ = mode;
        opts.custom_flags(WIN_FILE_FLAG_OPEN_REPARSE_POINT);
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (opts, mode);
    }
}

/// Prevents following NTFS reparse points when opening an existing file via `cap_std`.
pub(crate) fn set_windows_open_no_reparse(opts: &mut cap_std::fs::OpenOptions) {
    #[cfg(windows)]
    {
        use cap_std::fs::OpenOptionsExt;
        opts.custom_flags(WIN_FILE_FLAG_OPEN_REPARSE_POINT);
    }
    #[cfg(not(windows))]
    {
        let _ = opts;
    }
}

/// Configures `cap_std::fs::DirBuilder` with `mode` on Unix (no-op on Windows).
pub(crate) fn set_unix_dir_mode(db: &mut cap_std::fs::DirBuilder, mode: u32) {
    #[cfg(unix)]
    {
        use cap_std::fs::DirBuilderExt;
        db.mode(mode);
    }
    #[cfg(not(unix))]
    {
        let _ = (db, mode);
    }
}

/// Token-free summary of a live pending incoming transfer offer (for `receive list` / CLI prompts).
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

/// Progress/lifecycle events emitted by `hogman-send` sessions to thin CLI callers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case", deny_unknown_fields)]
pub enum TransferProgressEvent {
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

/// Path to `<state_dir>/send_staging.json`.
pub fn default_send_staging_index_path(state_dir: &Path) -> PathBuf {
    state_dir.join(SEND_STAGING_INDEX_FILENAME)
}

/// Loads `<state_dir>/send_staging.json` if present (bounded `256 KiB`, `O_NOFOLLOW`).
pub fn load_send_staging_index(state_dir: &Path) -> SendStagingIndexFile {
    let path = default_send_staging_index_path(state_dir);
    match read_regular_file_nofollow_bounded_optional(&path, 256 * 1024) {
        Ok(Some(bytes)) => {
            serde_json::from_slice(&bytes).unwrap_or_else(|_| SendStagingIndexFile::empty())
        }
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
    atomic_write_private(&path, &bytes)?;
    Ok(())
}

/// Upserts one entry in `<state_dir>/send_staging.json`.
pub fn upsert_send_staging_index_entry(state_dir: &Path, entry: SendStagingIndexEntry) {
    let mut index = load_send_staging_index(state_dir);
    index.entries.retain(|e| e.resume_key != entry.resume_key);
    index.entries.push(entry);
    let _ = save_send_staging_index(state_dir, &index);
}

/// Removes one entry by `resume_key` from `<state_dir>/send_staging.json`.
pub fn remove_send_staging_index_entry(state_dir: &Path, resume_key: &str) {
    let mut index = load_send_staging_index(state_dir);
    let before = index.entries.len();
    index.entries.retain(|e| e.resume_key != resume_key);
    if index.entries.len() != before {
        let _ = save_send_staging_index(state_dir, &index);
    }
}

/// Builds the list of forbidden folder roots (`<state_dir>` raw + canonical + sensitive subdirs).
fn forbidden_receive_folder_roots(state_dir: &Path) -> Vec<PathBuf> {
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
    forbidden
}

/// Probes that the confined destination directory resides on a writable filesystem supporting
/// atomic `hard_link` (`@shepherd` `#6271` #2 & `@swinherd` `#6272`).
///
/// Fails closed on exFAT/FAT USB drives or read-only mounts BEFORE transferring a single byte,
/// ensuring single-file commits never degrade to clobbering `rename`.
pub fn probe_hard_link_support(dir: &cap_std::fs::Dir) -> anyhow::Result<()> {
    use cap_std::fs::OpenOptions;
    use rand::Rng;

    let mut suffix = [0u8; 8];
    rand::rng().fill_bytes(&mut suffix);
    let tag = hex::encode(suffix);
    let probe_a = format!(".hogman-hlprobe-a-{tag}");
    let probe_b = format!(".hogman-hlprobe-b-{tag}");

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    set_unix_open_mode(&mut opts, 0o600);
    let file = dir
        .open_with(&probe_a, &opts)
        .map_err(|err| anyhow::anyhow!("destination directory is not writable: {err}"))?;
    drop(file);

    let link_res = dir.hard_link(&probe_a, dir, &probe_b);
    let _ = dir.remove_file(&probe_b);
    let _ = dir.remove_file(&probe_a);

    if let Err(err) = link_res {
        anyhow::bail!(
            "destination filesystem does not support atomic non-clobbering hard links (e.g. exFAT/FAT); choose a local NTFS/POSIX filesystem ({err})"
        );
    }
    Ok(())
}

/// Validates `dest_path` against full `cap-std` no-follow confinement rules (rejecting root,
/// home dir, system dirs, dot-prefixed paths, `<state_dir>`, symlinks, and NTFS junctions/reparse
/// points) AND probes atomic `hard_link` support on the opened directory handle.
pub fn open_validated_receive_dir(
    dest_path: &Path,
    state_dir: &Path,
) -> anyhow::Result<cap_std::fs::Dir> {
    let abs = if dest_path.is_absolute() {
        dest_path.to_path_buf()
    } else {
        std::env::current_dir()?.join(dest_path)
    };
    let forbidden = forbidden_receive_folder_roots(state_dir);
    let dir_file = open_validated_folder_file(&abs, forbidden)
        .map_err(|err| anyhow::anyhow!("invalid receive destination directory: {err}"))?;
    let dir = cap_std::fs::Dir::from_std_file(dir_file);
    probe_hard_link_support(&dir)?;
    Ok(dir)
}

/// Queries available free bytes on the filesystem of an already-opened confined `cap_std::fs::Dir`
/// via `rustix::fs::fstatvfs` on Unix or `hogman_win_proc::available_disk_bytes_on_handle` on
/// Windows (zero path TOCTOU, zero `unsafe`).
pub fn available_disk_bytes_fd(dir: &cap_std::fs::Dir) -> anyhow::Result<u64> {
    #[cfg(unix)]
    {
        let vfs = rustix::fs::fstatvfs(dir)
            .map_err(|err| anyhow::anyhow!("fstatvfs failed on destination directory: {err}"))?;
        let block_size = if vfs.f_frsize > 0 {
            vfs.f_frsize
        } else {
            vfs.f_bsize
        };
        Ok(vfs.f_bavail.saturating_mul(block_size))
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsHandle;
        hogman_win_proc::available_disk_bytes_on_handle(dir.as_handle()).map_err(|err| {
            anyhow::anyhow!("available_disk_bytes_on_handle failed on destination directory: {err}")
        })
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = dir;
        anyhow::bail!("disk free space query is not supported on this platform")
    }
}

/// Resolves the default receive directory (`XDG_DOWNLOAD_DIR` on Linux if absolute, else
/// `$HOME/Downloads` or `%USERPROFILE%\Downloads` on Windows) without ever falling back to
/// `$HOME` / `%USERPROFILE%` itself or `$PWD`.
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
/// otherwise `$HOME/Downloads`, falling back to `%USERPROFILE%\Downloads` on Windows when `HOME`
/// is unset).
pub fn resolve_default_receive_dir_path() -> anyhow::Result<PathBuf> {
    #[cfg(target_os = "linux")]
    if let Some(xdg) = std::env::var_os("XDG_DOWNLOAD_DIR") {
        let p = PathBuf::from(xdg);
        if p.is_absolute() {
            return Ok(p);
        }
    }
    if let Some(home) = std::env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|p| !p.as_os_str().is_empty() && p.is_absolute())
    {
        return Ok(home.join("Downloads"));
    }
    #[cfg(windows)]
    if let Some(profile) = std::env::var_os("USERPROFILE")
        .map(PathBuf::from)
        .filter(|p| !p.as_os_str().is_empty() && p.is_absolute())
    {
        return Ok(profile.join("Downloads"));
    }
    anyhow::bail!(
        "HOME/USERPROFILE is not set; pass --dir <DIR> explicitly to specify a receive directory"
    )
}

/// Non-mutating collision preview for confirmation prompts (`Save to: ~/Downloads/report (1).pdf`).
///
/// The actual commit still uses atomic `hard_link` / `create_dir` (`O_EXCL`) loops to remain
/// 100% TOCTOU-free even if another file appears concurrently.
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
pub fn read_staging_dir_meta(staging_dir: &cap_std::fs::Dir) -> Option<StagingDirMeta> {
    use std::io::Read;
    let mut opts = cap_std::fs::OpenOptions::new();
    opts.read(true);
    set_windows_open_no_reparse(&mut opts);
    let file = staging_dir.open_with(STAGING_META_FILENAME, &opts).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || is_cap_reparse_point(&meta) || meta.len() > 16 * 1024 {
        return None;
    }
    let mut buf = Vec::with_capacity(meta.len() as usize);
    file.take(16 * 1024 + 1).read_to_end(&mut buf).ok()?;
    serde_json::from_slice(&buf).ok()
}

/// Writes `.meta.json` (`0600`) inside an already-opened confined staging directory.
pub fn write_staging_dir_meta(
    staging_dir: &cap_std::fs::Dir,
    meta: &StagingDirMeta,
) -> anyhow::Result<()> {
    use cap_std::fs::OpenOptions;
    use std::io::Write;

    let bytes = serde_json::to_vec_pretty(meta)?;
    let tmp_name = ".meta.json.tmp";
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    set_unix_open_mode(&mut opts, 0o600);
    let mut file = staging_dir.open_with(tmp_name, &opts)?;
    file.write_all(&bytes)?;
    file.sync_data()?;
    drop(file);
    staging_dir.rename(tmp_name, staging_dir, STAGING_META_FILENAME)?;
    Ok(())
}

/// Safely removes expired (`> 24 h`) `.hogman-part-*` staging directories inside an
/// already-opened confined destination `cap_std::fs::Dir`.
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
        if !meta.is_dir() || is_cap_reparse_point(&meta) {
            continue;
        }
        // NTFS invariant: `sub` MUST be dropped strictly BEFORE `dir.remove_dir_all(name)`!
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
        if !meta.is_dir() || is_cap_reparse_point(&meta) {
            continue;
        }
        // NTFS invariant: temporary `sub` handle drops strictly BEFORE `dir.remove_dir_all(name)`.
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
        if !dir
            .symlink_metadata(name)
            .is_ok_and(|m| m.is_dir() && !is_cap_reparse_point(&m))
        {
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

/// Startup & pre-receive staging sweep: purges any indexed `.hogman-part-*` staging directory
/// that is expired (`> 24 h`) OR belongs to a revoked sender, frozen/pending-delete pen, or
/// quarantined/removed pen.
pub fn purge_stale_and_revoked_staging(state_dir: &Path, now_unix: i64) -> usize {
    let mut index = load_send_staging_index(state_dir);
    if index.entries.is_empty() {
        return 0;
    }

    let mut store = match ClientStore::open_readonly(state_dir.to_path_buf()) {
        Ok(s) => s,
        Err(_) => return 0,
    };

    let mut kept = Vec::with_capacity(index.entries.len());
    let mut purged = 0usize;

    for entry in index.entries.drain(..) {
        let anchor = entry.updated_at_unix.max(entry.created_at_unix);
        let expired = now_unix.saturating_sub(anchor) > STAGING_RETENTION_SECS;

        let sender_still_authorized = GroupId::from_hex(&entry.group_id)
            .ok()
            .and_then(|gid| {
                let rec = store.get_pen(&gid)?.clone();
                if !matches!(rec.status, PenLifecycleStatus::Active) {
                    return Some(false);
                }
                let sender_pk = Ed25519PublicKey::from_hex(&entry.sender_peer_id).ok()?;
                let auth = store.load_pen_authority_log(&gid).ok()??;
                Some(is_authorized_transfer_peer(
                    &auth,
                    &rec.device_pubkey,
                    &sender_pk,
                ))
            })
            .unwrap_or(false);

        if expired || !sender_still_authorized {
            let staging_name = format!("{STAGING_DIR_PREFIX}{}", entry.resume_key);
            if let Ok(cap_dir) = open_validated_receive_dir(&entry.dest_dir, state_dir)
                && cap_dir.remove_dir_all(&staging_name).is_ok()
            {
                purged += 1;
            }
        } else {
            kept.push(entry);
        }
    }

    index.entries = kept;
    let _ = save_send_staging_index(state_dir, &index);
    purged
}

/// Lists all non-expired resumable partials across indexed destination directories AND an
/// optional caller-specified `scan_dir`, after sweeping expired and revoked-sender partials.
pub fn list_resumable_partials(
    state_dir: &Path,
    group_filter: Option<&str>,
    scan_dir: Option<&Path>,
    now_unix: i64,
) -> Vec<ResumablePartialSummary> {
    list_resumable_partials_inner(state_dir, group_filter, scan_dir, now_unix, true)
}

/// Strictly read-only variant of [`list_resumable_partials`] for inspection (`hogman inbox`,
/// `hogman inbox --file`): never deletes staging directories or rewrites `send_staging.json`.
pub fn list_resumable_partials_readonly(
    state_dir: &Path,
    group_filter: Option<&str>,
    scan_dir: Option<&Path>,
    now_unix: i64,
) -> Vec<ResumablePartialSummary> {
    list_resumable_partials_inner(state_dir, group_filter, scan_dir, now_unix, false)
}

fn list_resumable_partials_inner(
    state_dir: &Path,
    group_filter: Option<&str>,
    scan_dir: Option<&Path>,
    now_unix: i64,
    prune: bool,
) -> Vec<ResumablePartialSummary> {
    if prune {
        let _ = purge_stale_and_revoked_staging(state_dir, now_unix);
    }
    let mut dirs_to_scan: Vec<PathBuf> = Vec::new();
    let mut seen_dirs: HashSet<PathBuf> = HashSet::new();

    if let Some(dir) = scan_dir
        && seen_dirs.insert(dir.to_path_buf())
    {
        dirs_to_scan.push(dir.to_path_buf());
    }
    for entry in load_send_staging_index(state_dir).entries {
        if group_filter.is_none_or(|g| entry.group_id.eq_ignore_ascii_case(g))
            && seen_dirs.insert(entry.dest_dir.clone())
        {
            dirs_to_scan.push(entry.dest_dir);
        }
    }

    let mut partials = Vec::new();
    let mut seen_keys = HashSet::new();
    for dir_path in dirs_to_scan {
        if let Ok(cap_dir) = open_validated_receive_dir(&dir_path, state_dir) {
            if prune {
                let _ = sweep_expired_partials_in_dir(&cap_dir, now_unix);
            }
            for p in list_partials_in_dir(&cap_dir, &dir_path, group_filter, now_unix) {
                if seen_keys.insert((p.dest_dir.clone(), p.resume_key.clone())) {
                    partials.push(p);
                }
            }
        }
    }
    partials.sort_by(|a, b| a.resume_key.cmp(&b.resume_key));
    partials
}

/// Cleans `.hogman-part-*` staging directories across `dir` (if provided) and indexed
/// staging directories (if `dir` is `None`), filtered optionally by `group_filter`.
pub fn clean_resumable_partials(
    state_dir: &Path,
    group_filter: Option<&str>,
    dir: Option<&Path>,
) -> anyhow::Result<usize> {
    let mut removed = 0usize;
    let mut dirs_to_clean: Vec<PathBuf> = Vec::new();
    let mut seen_dirs: HashSet<PathBuf> = HashSet::new();

    if let Some(explicit_dir) = dir {
        let cap_dir = open_validated_receive_dir(explicit_dir, state_dir)?;
        removed += clean_partials_in_dir(&cap_dir, group_filter, None);
        seen_dirs.insert(explicit_dir.to_path_buf());
    } else {
        if let Ok(default_dir) = resolve_default_receive_dir_path()
            && default_dir.is_dir()
            && seen_dirs.insert(default_dir.clone())
        {
            dirs_to_clean.push(default_dir);
        }
        for entry in load_send_staging_index(state_dir).entries {
            if group_filter.is_none_or(|g| entry.group_id.eq_ignore_ascii_case(g))
                && seen_dirs.insert(entry.dest_dir.clone())
            {
                dirs_to_clean.push(entry.dest_dir);
            }
        }
        for d in dirs_to_clean {
            if let Ok(cap_dir) = open_validated_receive_dir(&d, state_dir) {
                removed += clean_partials_in_dir(&cap_dir, group_filter, None);
            }
        }
    }

    // Update staging index to drop cleaned entries.
    let mut index = load_send_staging_index(state_dir);
    let before = index.entries.len();
    index.entries.retain(|e| {
        let matches_group = group_filter.is_none_or(|g| e.group_id.eq_ignore_ascii_case(g));
        let matches_dir = dir.is_none_or(|d| e.dest_dir == d);
        !(matches_group && matches_dir)
    });
    if index.entries.len() != before {
        let _ = save_send_staging_index(state_dir, &index);
    }

    Ok(removed)
}

/// Computes the deterministic, `transfer_id`-independent content digest of a verified
/// transfer manifest so re-running `hogman send` after a mid-transfer drop (which generates
/// a fresh random `transfer_id`) deterministically maps to the exact same
/// `.hogman-part-<resume_key_hex>/` staging directory on the receiver.
pub fn compute_manifest_content_digest(
    kind: TransferKind,
    root_name: &str,
    entries: &[ManifestEntry],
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
