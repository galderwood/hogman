//! Confined sender preflight, manifest construction, and streaming outbound transfer engine
//! for `hogman send` (`ALPN_SEND = b"hogman-send/1"`).
//!
//! Security & correctness invariants:
//! - Source `<PATH>` is opened strictly with `O_NOFOLLOW | O_NONBLOCK`, rejecting symlinks,
//!   FIFOs, Unix sockets, and device nodes before dialing.
//! - Folder walk runs strictly through `cap_std::fs::Dir` (`O_NOFOLLOW`):
//!   - Auto-skips ONLY regular files named exact `.DS_Store` or `._*` AppleDouble metadata,
//!     recording `skipped_macos_metadata` so the CLI prints `"Skipped N macOS metadata file(s)"`.
//!   - Uniform fail-closed preflight collects ALL other dotfiles (`.env`, `.git`, `.ssh`, ...),
//!     ALL symlinks, special files, invalid names, and Unicode 17 casefold/NFC collisions,
//!     failing BEFORE opening any QUIC connection with a `zip`/`tar` archive hint.
//! - While streaming `256 KiB` chunks on the data uni-stream, re-hashes every chunk and verifies
//!   the full-file BLAKE3 digest against the pre-computed manifest, aborting immediately on
//!   mid-transfer sender-side file mutations.

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context, bail};
use iroh::EndpointAddr;
use rand::Rng;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use hogman_dag::GroupId;
use hogman_net::endpoint::ManagedPenEndpoint;
use hogman_net::game::DirectLossReason;
use hogman_net::send::{
    AbortReason, ChunkHeader, DeclineReason, DoneStatus, MAX_FILES_PER_TRANSFER,
    MAX_MANIFEST_BYTES, MAX_TOTAL_TRANSFER_BYTES, ManifestEntry, OfferDecision, ResumeCursor,
    ResumePlan, SEND_CHUNK_BYTES, SEND_CLOSE_CODE_CANCELLED, SEND_CLOSE_CODE_HASH_MISMATCH,
    SEND_CLOSE_CODE_PROTOCOL_ERROR, SEND_CLOSE_CODE_RELAY_FALLBACK, SEND_DIRECT_BARRIER_TIMEOUT,
    SEND_WIRE_VERSION, TransferAbort, TransferDone, TransferKind, TransferManifest, TransferOffer,
    connect_send_direct_with_budget, validate_manifest_entries, validate_send_root_name,
    validate_send_segment, verified_prefix_len_bytes, write_cbor_frame,
};
use hogman_net::transport::PeerConnection;
use hogman_net::NetError;

use crate::daemon::{DaemonEvent, DaemonEventBus};
#[cfg(unix)]
use crate::state::{unix_o_nofollow, unix_o_nonblock};

use super::{
    DEFAULT_OFFER_TIMEOUT_SECS, MAX_OFFER_TIMEOUT_SECS, MIN_OFFER_TIMEOUT_SECS,
    PROGRESS_EMIT_INTERVAL, TransferIpcStreamEvent, format_direct_barrier_timeout_error,
    format_handshake_timeout_error, format_mid_transfer_direct_loss_error,
    format_send_disabled_by_peer_error, is_cap_reparse_point, is_std_reparse_point,
    set_windows_open_no_reparse, transfer_kind_str,
};

const MAX_PREFLIGHT_OFFENDING_DISPLAY: usize = 50;
const RESUME_PLAN_READ_TIMEOUT: Duration = Duration::from_secs(30);
const DONE_READ_TIMEOUT: Duration = Duration::from_secs(30);
const ABORT_CONTROL_FLUSH_GRACE: Duration = Duration::from_secs(2);

/// Holds the already-opened, `O_NOFOLLOW`-confined source handle prepared during preflight.
pub enum PreparedSourceHandle {
    File(std::fs::File),
    Folder(cap_std::fs::Dir),
}

impl std::fmt::Debug for PreparedSourceHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::File(_) => f.write_str("PreparedSourceHandle::File(..)"),
            Self::Folder(_) => f.write_str("PreparedSourceHandle::Folder(..)"),
        }
    }
}

/// Verified pre-connect transfer payload built by [`prepare_send_source`].
#[derive(Debug)]
pub struct PreparedSend {
    pub kind: TransferKind,
    pub root_name: String,
    pub offer: TransferOffer,
    pub manifest: TransferManifest,
    pub manifest_raw: Vec<u8>,
    pub skipped_macos_metadata: usize,
    pub source_handle: PreparedSourceHandle,
}

/// Completed outbound send result returned by [`run_outbound_send`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundSendOutcome {
    pub transfer_id_hex: String,
    pub files_verified: u32,
    pub bytes_verified: u64,
    pub skipped_macos_metadata: usize,
}

fn is_auto_skipped_macos_metadata(name: &str) -> bool {
    name == ".DS_Store" || name.starts_with("._")
}

fn is_unsupported_special_file(ft: &std::fs::FileType) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        ft.is_fifo() || ft.is_socket() || ft.is_block_device() || ft.is_char_device()
    }
    #[cfg(not(unix))]
    {
        !ft.is_file() && !ft.is_dir() && !ft.is_symlink()
    }
}

fn open_source_nofollow(path: &Path, is_dir: bool) -> std::io::Result<std::fs::File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let _ = is_dir;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(unix_o_nofollow() | unix_o_nonblock())
            .open(path)
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        let mut flags = super::WIN_FILE_FLAG_OPEN_REPARSE_POINT;
        if is_dir {
            flags |= super::WIN_FILE_FLAG_BACKUP_SEMANTICS;
        }
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(flags)
            .open(path)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = is_dir;
        std::fs::OpenOptions::new().read(true).open(path)
    }
}

/// On Windows, resolves and verifies the real long filename of `path` (rejecting trailing `.`/` `
/// and 8.3 short aliases such as `SSH~1` that could otherwise bypass dotfile rejection).
#[cfg(windows)]
fn resolve_verified_windows_send_root_name(path: &Path) -> anyhow::Result<String> {
    let raw_str = path.to_string_lossy();
    let trimmed_sep = raw_str.trim_end_matches(['\\', '/']);
    let raw_leaf = trimmed_sep
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(trimmed_sep);
    if raw_leaf.ends_with('.') || raw_leaf.ends_with(' ') {
        bail!(
            "cannot send '{}': path segment {:?} has trailing dot or space",
            path.display(),
            raw_leaf
        );
    }

    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    let canon = std::fs::canonicalize(&abs)
        .with_context(|| format!("cannot resolve path '{}'", path.display()))?;
    let canon_name = canon
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| {
            anyhow::anyhow!(
                "cannot send '{}': path has no valid UTF-8 file or folder name",
                path.display()
            )
        })?
        .to_owned();

    // Match the caller-supplied leaf (when present and not `.`/`..`) against the parent's real
    // long entry names from `read_dir` (which returns `cFileName`, never 8.3 `cAlternateFileName`)
    // so an 8.3 short alias like `SSH~1` cannot masquerade as a non-dotfile!
    if let (Some(parent), Some(raw_os)) = (abs.parent(), abs.file_name())
        && let Some(raw_name) = raw_os.to_str()
        && raw_name != "."
        && raw_name != ".."
        && let Ok(entries) = std::fs::read_dir(parent)
    {
        let mut matched_real: Option<String> = None;
        for entry in entries.flatten() {
            if let Some(long_name) = entry.file_name().to_str()
                && long_name.to_lowercase() == raw_name.to_lowercase()
            {
                matched_real = Some(long_name.to_owned());
                break;
            }
        }
        let Some(real_name) = matched_real else {
            bail!(
                "cannot send '{}': leaf {:?} does not match a real long filename (8.3 short-name aliases are rejected)",
                path.display(),
                raw_name
            );
        };
        if !real_name.eq_ignore_ascii_case(&canon_name) {
            bail!(
                "cannot send '{}': resolved filename {:?} differs from canonical name {:?}",
                path.display(),
                real_name,
                canon_name
            );
        }
        return Ok(real_name);
    }

    Ok(canon_name)
}

fn hash_std_file_prefix_or_full(
    file: &mut std::fs::File,
    max_bytes: u64,
) -> anyhow::Result<(u64, [u8; 32])> {
    file.seek(SeekFrom::Start(0))?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; SEND_CHUNK_BYTES];
    let mut total = 0u64;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total = total
            .checked_add(n as u64)
            .ok_or_else(|| anyhow::anyhow!("file size overflow"))?;
        if total > max_bytes {
            bail!(
                "transfer total size exceeds maximum allowed ({MAX_TOTAL_TRANSFER_BYTES} bytes)"
            );
        }
        hasher.update(&buf[..n]);
    }
    file.seek(SeekFrom::Start(0))?;
    Ok((total, *hasher.finalize().as_bytes()))
}

fn hash_cap_file(file: &mut cap_std::fs::File, remaining_budget: u64) -> anyhow::Result<(u64, [u8; 32])> {
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; SEND_CHUNK_BYTES];
    let mut total = 0u64;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total = total
            .checked_add(n as u64)
            .ok_or_else(|| anyhow::anyhow!("file size overflow"))?;
        if total > remaining_budget {
            bail!(
                "transfer total size exceeds maximum allowed ({MAX_TOTAL_TRANSFER_BYTES} bytes)"
            );
        }
        hasher.update(&buf[..n]);
    }
    Ok((total, *hasher.finalize().as_bytes()))
}

struct WalkAccumulator {
    entries: Vec<ManifestEntry>,
    empty_dirs: Vec<String>,
    offending: Vec<String>,
    skipped_macos_metadata: usize,
    total_bytes: u64,
    total_items: usize,
}

fn walk_folder_confined(
    dir: &cap_std::fs::Dir,
    rel_prefix: &str,
    depth: usize,
    acc: &mut WalkAccumulator,
) -> anyhow::Result<bool> {
    let mut names: Vec<std::ffi::OsString> = Vec::new();
    for entry_res in dir.entries()? {
        let entry = entry_res?;
        names.push(entry.file_name());
    }
    names.sort();

    let mut had_any_included_child = false;

    for name_os in names {
        let Some(name) = name_os.to_str() else {
            acc.offending.push(format!(
                "{rel_prefix}/<non-utf8:{}> (non-UTF-8 filename)",
                name_os.to_string_lossy()
            ));
            continue;
        };

        let child_rel = format!("{rel_prefix}/{name}");
        let meta = match dir.symlink_metadata(name) {
            Ok(m) => m,
            Err(err) => {
                acc.offending.push(format!("{child_rel} (unreadable: {err})"));
                continue;
            }
        };
        let ft = meta.file_type();

        // Check symlinks and Windows reparse points (junctions, mount points, symlinks)
        // BEFORE macOS metadata skip so a symlink/reparse point named `.DS_Store` is NEVER skipped!
        if ft.is_symlink() || is_cap_reparse_point(&meta) {
            acc.offending
                .push(format!("{child_rel} (symlink/reparse point)"));
            continue;
        }

        if ft.is_file() && is_auto_skipped_macos_metadata(name) {
            acc.skipped_macos_metadata = acc.skipped_macos_metadata.saturating_add(1);
            continue;
        }

        if name.starts_with('.') {
            let kind_lbl = if ft.is_dir() { "dot-directory" } else { "dotfile" };
            acc.offending.push(format!("{child_rel} ({kind_lbl})"));
            continue;
        }

        if !ft.is_file() && !ft.is_dir() {
            acc.offending
                .push(format!("{child_rel} (unsupported special file)"));
            continue;
        }

        if let Err(err) = validate_send_segment(name) {
            acc.offending.push(format!("{child_rel} ({err})"));
            continue;
        }

        let child_depth = depth + 1;
        if child_depth > hogman_net::send::MAX_PATH_DEPTH {
            acc.offending.push(format!(
                "{child_rel} (exceeds max path depth {})",
                hogman_net::send::MAX_PATH_DEPTH
            ));
            continue;
        }

        if ft.is_dir() {
            let sub = match dir.open_dir(name) {
                Ok(d) => d,
                Err(err) => {
                    acc.offending
                        .push(format!("{child_rel} (cannot open directory: {err})"));
                    continue;
                }
            };
            let sub_has_children = walk_folder_confined(&sub, &child_rel, child_depth, acc)?;
            if !sub_has_children {
                acc.total_items += 1;
                if acc.total_items > MAX_FILES_PER_TRANSFER as usize {
                    acc.offending.push(format!(
                        "{child_rel} (exceeds max {MAX_FILES_PER_TRANSFER} files/directories per transfer)"
                    ));
                    return Ok(true);
                }
                acc.empty_dirs.push(child_rel);
            }
            had_any_included_child = true;
        } else {
            acc.total_items += 1;
            if acc.total_items > MAX_FILES_PER_TRANSFER as usize {
                acc.offending.push(format!(
                    "{child_rel} (exceeds max {MAX_FILES_PER_TRANSFER} files/directories per transfer)"
                ));
                return Ok(true);
            }
            if !acc.offending.is_empty() {
                // Already failing preflight; continue walking only to report remaining offending paths.
                had_any_included_child = true;
                continue;
            }
            let remaining = MAX_TOTAL_TRANSFER_BYTES.saturating_sub(acc.total_bytes);
            let mut open_opts = cap_std::fs::OpenOptions::new();
            open_opts.read(true);
            set_windows_open_no_reparse(&mut open_opts);
            let mut file = match dir.open_with(name, &open_opts) {
                Ok(f) => f,
                Err(err) => {
                    acc.offending
                        .push(format!("{child_rel} (cannot open file: {err})"));
                    continue;
                }
            };
            let fmeta = file.metadata()?;
            if !fmeta.is_file() || is_cap_reparse_point(&fmeta) {
                acc.offending
                    .push(format!("{child_rel} (not a regular file)"));
                continue;
            }
            let (size_bytes, file_blake3) = hash_cap_file(&mut file, remaining)?;
            acc.total_bytes = acc
                .total_bytes
                .checked_add(size_bytes)
                .ok_or_else(|| anyhow::anyhow!("transfer size overflow"))?;
            acc.entries.push(ManifestEntry {
                rel_path: child_rel,
                size_bytes,
                file_blake3,
            });
            had_any_included_child = true;
        }
    }

    Ok(had_any_included_child)
}

/// Runs strict pre-connect preflight on `<PATH>` (no-follow / no-reparse), computing
/// BLAKE3 hashes and constructing the validated [`TransferOffer`] + [`TransferManifest`].
pub fn prepare_send_source(path: &Path) -> anyhow::Result<PreparedSend> {
    // 1. Inspect with lstat/symlink_metadata first to reject symlinks & NTFS reparse points.
    let lmeta = std::fs::symlink_metadata(path)
        .with_context(|| format!("cannot access '{}'", path.display()))?;
    let lft = lmeta.file_type();
    if lft.is_symlink() || is_std_reparse_point(&lmeta) {
        bail!(
            "cannot send '{}': symlinks and reparse points are not supported by `hogman send`.\nTo preserve symlinks, dotfiles, or POSIX permissions, archive with 'zip' or 'tar' first and send the archive.",
            path.display()
        );
    }
    if is_unsupported_special_file(&lft) {
        bail!(
            "cannot send '{}': special files (FIFOs, sockets, device nodes) are not supported",
            path.display()
        );
    }

    // 2. Extract and validate root filename (strip trailing slashes safely; on Windows verify
    //    real long filename against parent `read_dir` + `canonicalize` to block 8.3 short aliases).
    #[cfg(windows)]
    let root_name = resolve_verified_windows_send_root_name(path)?;
    #[cfg(not(windows))]
    let root_name = {
        let canonical_for_name = if path.file_name().is_none() {
            std::fs::canonicalize(path)
                .with_context(|| format!("cannot resolve path '{}'", path.display()))?
        } else {
            path.to_path_buf()
        };
        let root_os = canonical_for_name.file_name().ok_or_else(|| {
            anyhow::anyhow!(
                "cannot send '{}': path has no valid file or folder name",
                path.display()
            )
        })?;
        root_os
            .to_str()
            .ok_or_else(|| {
                anyhow::anyhow!("cannot send '{}': name is not valid UTF-8", path.display())
            })?
            .to_owned()
    };
    validate_send_root_name(&root_name).map_err(|err| {
        anyhow::anyhow!(
            "cannot send '{}': invalid transfer root name {:?}: {err}",
            path.display(),
            root_name
        )
    })?;

    // 3. Open strictly without following symlinks/reparse points and re-check handle metadata.
    let mut opened = open_source_nofollow(path, lft.is_dir())
        .with_context(|| format!("failed opening '{}' safely (no-follow)", path.display()))?;
    let fmeta = opened
        .metadata()
        .with_context(|| format!("failed stating opened handle for '{}'", path.display()))?;
    let fft = fmeta.file_type();
    if fft.is_symlink() || is_std_reparse_point(&fmeta) {
        bail!(
            "cannot send '{}': symlinks and reparse points are not supported by `hogman send`.",
            path.display()
        );
    }
    if is_unsupported_special_file(&fft) {
        bail!(
            "cannot send '{}': special files (FIFOs, sockets, device nodes) are not supported",
            path.display()
        );
    }

    let mut transfer_id = [0u8; 16];
    rand::rng().fill_bytes(&mut transfer_id);

    if fft.is_file() {
        let (size_bytes, file_blake3) =
            hash_std_file_prefix_or_full(&mut opened, MAX_TOTAL_TRANSFER_BYTES)?;
        let manifest = TransferManifest {
            version: SEND_WIRE_VERSION,
            transfer_id,
            entries: vec![ManifestEntry {
                rel_path: root_name.clone(),
                size_bytes,
                file_blake3,
            }],
            empty_dirs: Vec::new(),
        };
        validate_manifest_entries(TransferKind::File, &root_name, &manifest.entries, &[])?;
        let manifest_raw = manifest.to_canonical_cbor()?;
        let manifest_blake3 = *blake3::hash(&manifest_raw).as_bytes();
        let offer = TransferOffer {
            version: SEND_WIRE_VERSION,
            transfer_id,
            kind: TransferKind::File,
            root_name: root_name.clone(),
            file_count: 1,
            empty_dir_count: 0,
            total_bytes: size_bytes,
            chunk_size: SEND_CHUNK_BYTES as u32,
            manifest_bytes: u32::try_from(manifest_raw.len())
                .map_err(|_| anyhow::anyhow!("manifest size exceeds u32"))?,
            manifest_blake3,
        };
        offer.validate()?;
        return Ok(PreparedSend {
            kind: TransferKind::File,
            root_name,
            offer,
            manifest,
            manifest_raw,
            skipped_macos_metadata: 0,
            source_handle: PreparedSourceHandle::File(opened),
        });
    }

    if !fft.is_dir() {
        bail!(
            "cannot send '{}': only regular files and directories are supported",
            path.display()
        );
    }

    // Folder path: confine traversal strictly inside cap_std::fs::Dir.
    let cap_dir = cap_std::fs::Dir::from_std_file(opened);
    let mut acc = WalkAccumulator {
        entries: Vec::new(),
        empty_dirs: Vec::new(),
        offending: Vec::new(),
        skipped_macos_metadata: 0,
        total_bytes: 0,
        total_items: 0,
    };
    let had_children = walk_folder_confined(&cap_dir, &root_name, 1, &mut acc)?;
    if !acc.offending.is_empty() {
        let total_offending = acc.offending.len();
        let mut msg = format!(
            "cannot send folder '{}' ({total_offending} unsupported item(s) found before connecting):\n",
            path.display()
        );
        for item in acc.offending.iter().take(MAX_PREFLIGHT_OFFENDING_DISPLAY) {
            msg.push_str(&format!("  - {item}\n"));
        }
        if total_offending > MAX_PREFLIGHT_OFFENDING_DISPLAY {
            msg.push_str(&format!(
                "  ... and {} more\n",
                total_offending - MAX_PREFLIGHT_OFFENDING_DISPLAY
            ));
        }
        msg.push_str("Hint: `hogman send` rejects dotfiles (except .DS_Store / ._*) and symlinks fail-closed. To preserve dotfiles, symlinks, or POSIX permissions, archive the folder with 'zip' or 'tar' first and send the archive.");
        bail!("{msg}");
    }

    if !had_children && acc.entries.is_empty() && acc.empty_dirs.is_empty() {
        acc.empty_dirs.push(root_name.clone());
    }

    validate_manifest_entries(
        TransferKind::Folder,
        &root_name,
        &acc.entries,
        &acc.empty_dirs,
    )
    .map_err(|err| {
        anyhow::anyhow!(
            "cannot send folder '{}': manifest path validation failed before connecting: {err}\nHint: archive with 'zip' or 'tar' first if your folder contains filenames that collide under APFS/Windows case folding or Unicode normalization.",
            path.display()
        )
    })?;

    let manifest = TransferManifest {
        version: SEND_WIRE_VERSION,
        transfer_id,
        entries: acc.entries,
        empty_dirs: acc.empty_dirs,
    };
    let manifest_raw = manifest.to_canonical_cbor()?;
    let manifest_blake3 = *blake3::hash(&manifest_raw).as_bytes();
    let offer = TransferOffer {
        version: SEND_WIRE_VERSION,
        transfer_id,
        kind: TransferKind::Folder,
        root_name: root_name.clone(),
        file_count: u32::try_from(manifest.entries.len())
            .map_err(|_| anyhow::anyhow!("file_count exceeds u32"))?,
        empty_dir_count: u32::try_from(manifest.empty_dirs.len())
            .map_err(|_| anyhow::anyhow!("empty_dir_count exceeds u32"))?,
        total_bytes: acc.total_bytes,
        chunk_size: SEND_CHUNK_BYTES as u32,
        manifest_bytes: u32::try_from(manifest_raw.len())
            .map_err(|_| anyhow::anyhow!("manifest size exceeds u32"))?,
        manifest_blake3,
    };
    offer.validate()?;

    Ok(PreparedSend {
        kind: TransferKind::Folder,
        root_name,
        offer,
        manifest,
        manifest_raw,
        skipped_macos_metadata: acc.skipped_macos_metadata,
        source_handle: PreparedSourceHandle::Folder(cap_dir),
    })
}

/// Parameters for executing one outbound direct-only P2P file/folder transfer.
#[derive(Debug)]
pub struct OutboundSendParams {
    pub pen_slug: String,
    pub group_id: GroupId,
    pub target_label: String,
    pub target_addr: EndpointAddr,
    pub source_path: PathBuf,
    pub offer_timeout_secs: u64,
    pub direct_barrier_timeout: Duration,
}

impl OutboundSendParams {
    pub fn new(
        pen_slug: String,
        group_id: GroupId,
        target_label: String,
        target_addr: EndpointAddr,
        source_path: PathBuf,
        offer_timeout_secs: u64,
    ) -> Self {
        Self {
            pen_slug,
            group_id,
            target_label,
            target_addr,
            source_path,
            offer_timeout_secs: offer_timeout_secs
                .clamp(MIN_OFFER_TIMEOUT_SECS, MAX_OFFER_TIMEOUT_SECS),
            direct_barrier_timeout: SEND_DIRECT_BARRIER_TIMEOUT,
        }
    }
}

/// Runs a complete direct-only outbound `hogman-send/1` transfer over `endpoint`.
pub async fn run_outbound_send(
    endpoint: &ManagedPenEndpoint,
    params: OutboundSendParams,
    event_bus: Option<&DaemonEventBus>,
    progress_tx: Option<mpsc::UnboundedSender<TransferIpcStreamEvent>>,
    cancel: CancellationToken,
) -> anyhow::Result<OutboundSendOutcome> {
    let source_path = params.source_path.clone();
    let mut prepared = tokio::task::spawn_blocking(move || prepare_send_source(&source_path))
        .await
        .map_err(|err| anyhow::anyhow!("sender preflight task panicked: {err}"))??;

    let transfer_id_hex = hex::encode(prepared.offer.transfer_id);
    let group_id_hex = params.group_id.to_hex();
    let offer_timeout = Duration::from_secs(
        params
            .offer_timeout_secs
            .clamp(MIN_OFFER_TIMEOUT_SECS, MAX_OFFER_TIMEOUT_SECS),
    );
    let _ = DEFAULT_OFFER_TIMEOUT_SECS;

    // 1. Connect direct-only (`5 s` Direct-Path Barrier + `DirectPathGuard`).
    let connect_res = tokio::select! {
        biased;
        _ = cancel.cancelled() => {
            bail!("transfer cancelled before connecting");
        }
        res = connect_send_direct_with_budget(
            endpoint.endpoint(),
            params.target_addr.clone(),
            params.direct_barrier_timeout,
        ) => res,
    };

    let (conn, direct_guard) = match connect_res {
        Ok(pair) => pair,
        Err(NetError::SendDisabledByPeer) => {
            emit_failed(
                event_bus,
                &params.pen_slug,
                &group_id_hex,
                &transfer_id_hex,
                "recipient_not_accepting",
            );
            bail!("{}", format_send_disabled_by_peer_error(&params.target_label));
        }
        Err(NetError::DirectPathRequired) => {
            emit_failed(
                event_bus,
                &params.pen_slug,
                &group_id_hex,
                &transfer_id_hex,
                "direct_path_required",
            );
            bail!("{}", format_direct_barrier_timeout_error(&params.target_label));
        }
        Err(NetError::HandshakeTimeout) => {
            emit_failed(
                event_bus,
                &params.pen_slug,
                &group_id_hex,
                &transfer_id_hex,
                "handshake_timeout",
            );
            bail!("{}", format_handshake_timeout_error(&params.target_label));
        }
        Err(err) => {
            emit_failed(
                event_bus,
                &params.pen_slug,
                &group_id_hex,
                &transfer_id_hex,
                "io_error",
            );
            return Err(err.into());
        }
    };

    let (mut direct_loss_rx, direct_abort) = direct_guard.into_parts();
    let _direct_abort_guard = AbortOnDrop(direct_abort);

    // 2. Open control bi-stream and send TransferOffer (<= 16 KiB).
    let (mut ctrl_send, mut ctrl_recv) = tokio::select! {
        biased;
        _ = cancel.cancelled() => {
            conn.close(SEND_CLOSE_CODE_CANCELLED, b"sender cancelled");
            emit_failed(event_bus, &params.pen_slug, &group_id_hex, &transfer_id_hex, "cancelled");
            bail!("transfer cancelled");
        }
        loss = &mut direct_loss_rx => {
            handle_direct_loss_err(loss, event_bus, &params.pen_slug, &group_id_hex, &transfer_id_hex)?;
            unreachable!()
        }
        res = conn.inner().open_bi() => {
            res.map_err(|err| classify_conn_stream_error(&conn, err, event_bus, &params.pen_slug, &group_id_hex, &transfer_id_hex))?
        }
    };

    prepared
        .offer
        .write_to(&mut ctrl_send)
        .await
        .map_err(|err| {
            classify_send_net_error(
                &conn,
                err,
                event_bus,
                &params.pen_slug,
                &group_id_hex,
                &transfer_id_hex,
            )
        })?;

    if let Some(ref tx) = progress_tx {
        let _ = tx.send(TransferIpcStreamEvent::OfferSent {
            transfer_id: transfer_id_hex.clone(),
            root_name: prepared.root_name.clone(),
            kind: transfer_kind_str(prepared.kind).to_owned(),
            file_count: prepared.offer.file_count,
            empty_dir_count: prepared.offer.empty_dir_count,
            total_bytes: prepared.offer.total_bytes,
            skipped_macos_metadata: prepared.skipped_macos_metadata,
        });
    }

    // 3. Wait up to `offer_timeout` for explicit OfferDecision.
    let decision = {
        let read_fut = OfferDecision::read_from(&mut ctrl_recv);
        tokio::pin!(read_fut);
        let deadline = tokio::time::sleep(offer_timeout);
        tokio::pin!(deadline);
        let mut direct_loss_active = true;
        loop {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => {
                    conn.close(SEND_CLOSE_CODE_CANCELLED, b"sender cancelled");
                    emit_failed(event_bus, &params.pen_slug, &group_id_hex, &transfer_id_hex, "cancelled");
                    bail!("transfer cancelled while waiting for recipient");
                }
                loss = &mut direct_loss_rx, if direct_loss_active => {
                    direct_loss_active = false;
                    match loss {
                        Ok(DirectLossReason::ConnectionClosed) if !is_direct_loss_close(&conn) => {
                            // Peer closed cleanly (e.g. immediately after sending OfferDecision::Decline):
                            // keep polling the pinned read future to drain any buffered decision frame.
                            continue;
                        }
                        other => {
                            handle_direct_loss_err(other, event_bus, &params.pen_slug, &group_id_hex, &transfer_id_hex)?;
                            unreachable!()
                        }
                    }
                }
                res = &mut read_fut => {
                    match res {
                        Ok(d) => break d,
                        Err(err) => {
                            return Err(classify_send_net_error(
                                &conn,
                                err,
                                event_bus,
                                &params.pen_slug,
                                &group_id_hex,
                                &transfer_id_hex,
                            ));
                        }
                    }
                }
                _ = &mut deadline => {
                    conn.close(SEND_CLOSE_CODE_CANCELLED, b"offer wait timeout");
                    emit_failed(event_bus, &params.pen_slug, &group_id_hex, &transfer_id_hex, "expired");
                    bail!(
                        "timed out waiting {}s for {} to accept the transfer",
                        offer_timeout.as_secs(),
                        params.target_label
                    );
                }
            }
        }
    };

    match decision {
        OfferDecision::Decline { reason } => {
            let reason_token = decline_reason_str(reason);
            if let Some(bus) = event_bus {
                bus.publish(DaemonEvent::TransferDeclined {
                    pen: params.pen_slug.clone(),
                    group_id: group_id_hex.clone(),
                    transfer_id: transfer_id_hex.clone(),
                    direction: "outbound".to_owned(),
                    reason: reason_token.to_owned(),
                });
            }
            if let Some(ref tx) = progress_tx {
                let _ = tx.send(TransferIpcStreamEvent::Declined {
                    transfer_id: transfer_id_hex.clone(),
                    reason: reason_token.to_owned(),
                });
            }
            let _ = ctrl_send.finish();
            conn.close(SEND_CLOSE_CODE_CANCELLED, b"declined");
            bail!(
                "{} declined the transfer ({})",
                params.target_label,
                decline_reason_human(reason)
            );
        }
        OfferDecision::Accept => {
            if let Some(ref tx) = progress_tx {
                let _ = tx.send(TransferIpcStreamEvent::OfferAccepted {
                    transfer_id: transfer_id_hex.clone(),
                });
            }
        }
    }

    // 4. Send verified canonical TransferManifest bytes (<= 2 MiB).
    write_cbor_frame(&mut ctrl_send, &prepared.manifest_raw, MAX_MANIFEST_BYTES)
        .await
        .map_err(|err| {
            classify_send_net_error(
                &conn,
                err,
                event_bus,
                &params.pen_slug,
                &group_id_hex,
                &transfer_id_hex,
            )
        })?;

    // 5. Read ResumePlan from receiver (30 s timeout to allow receiver local BLAKE3 re-hashing).
    let resume_plan = tokio::select! {
        biased;
        _ = cancel.cancelled() => {
            conn.close(SEND_CLOSE_CODE_CANCELLED, b"sender cancelled");
            emit_failed(event_bus, &params.pen_slug, &group_id_hex, &transfer_id_hex, "cancelled");
            bail!("transfer cancelled");
        }
        loss = &mut direct_loss_rx => {
            handle_direct_loss_err(loss, event_bus, &params.pen_slug, &group_id_hex, &transfer_id_hex)?;
            unreachable!()
        }
        res = tokio::time::timeout(RESUME_PLAN_READ_TIMEOUT, ResumePlan::read_from(&mut ctrl_recv)) => {
            match res {
                Ok(Ok(p)) => p,
                Ok(Err(err)) => {
                    return Err(classify_send_net_error(
                        &conn,
                        err,
                        event_bus,
                        &params.pen_slug,
                        &group_id_hex,
                        &transfer_id_hex,
                    ));
                }
                Err(_) => {
                    conn.close(SEND_CLOSE_CODE_PROTOCOL_ERROR, b"resume plan timeout");
                    emit_failed(event_bus, &params.pen_slug, &group_id_hex, &transfer_id_hex, "io_error");
                    bail!("timed out waiting for receiver resume plan");
                }
            }
        }
    };
    if let Err(err) = resume_plan.validate_against_manifest(&prepared.manifest) {
        conn.close(SEND_CLOSE_CODE_PROTOCOL_ERROR, b"invalid resume plan");
        emit_failed(
            event_bus,
            &params.pen_slug,
            &group_id_hex,
            &transfer_id_hex,
            "manifest_invalid",
        );
        bail!("receiver sent invalid ResumePlan: {err}");
    }

    let cursor_map: HashMap<u32, ResumeCursor> = resume_plan
        .cursors
        .into_iter()
        .map(|c| (c.file_index, c))
        .collect();

    // 6. Open data uni-stream and stream 256 KiB chunks with sender-side BLAKE3 mutation guard!
    let mut data_send = conn.inner().open_uni().await.map_err(|err| {
        classify_conn_stream_error(
            &conn,
            err,
            event_bus,
            &params.pen_slug,
            &group_id_hex,
            &transfer_id_hex,
        )
    })?;

    let mut bytes_done = 0u64;
    let mut files_done = 0u32;
    let total_files = prepared.offer.file_count;
    let total_bytes = prepared.offer.total_bytes;
    let mut last_progress = Instant::now() - PROGRESS_EMIT_INTERVAL;
    let mut chunk_buf = vec![0u8; SEND_CHUNK_BYTES];

    for (idx, entry) in prepared.manifest.entries.iter().enumerate() {
        let file_index = idx as u32;
        let mut reader = open_source_entry_reader(
            &mut prepared.source_handle,
            prepared.kind,
            &prepared.root_name,
            &entry.rel_path,
        )?;

        let mut file_hasher = blake3::Hasher::new();
        let mut start_chunk_index: u32 = 0;
        let mut bytes_read_for_file: u64 = 0;

        // Verify receiver's claimed resume cursor locally before skipping prefix chunks.
        if let Some(cursor) = cursor_map.get(&file_index) {
            let prefix_len = verified_prefix_len_bytes(entry.size_bytes, cursor.verified_chunks)?;
            let mut prefix_hasher = blake3::Hasher::new();
            let mut remaining = prefix_len;
            let mut prefix_ok = true;
            while remaining > 0 {
                let want = (remaining as usize).min(chunk_buf.len());
                let n = read_full_or_eof(&mut reader, &mut chunk_buf[..want])?;
                if n != want {
                    prefix_ok = false;
                    break;
                }
                prefix_hasher.update(&chunk_buf[..n]);
                remaining -= n as u64;
            }
            if prefix_ok && prefix_hasher.finalize().as_bytes() == &cursor.prefix_blake3 {
                // Local source matches receiver's verified prefix — resume directly from `verified_chunks`!
                file_hasher = prefix_hasher;
                start_chunk_index = cursor.verified_chunks;
                bytes_read_for_file = prefix_len;
                bytes_done = bytes_done.saturating_add(prefix_len);
            } else {
                // Prefix mismatch (bit-rot on receiver or truncated): restart file cleanly at chunk 0.
                reader.seek_start()?;
            }
        }

        if entry.size_bytes == 0 {
            // 0-byte file: send 1 explicit 0-length chunk verified against blake3(b"").
            let empty_hash = *blake3::hash(b"").as_bytes();
            if empty_hash != entry.file_blake3 {
                send_abort_and_close(
                    &conn,
                    &mut ctrl_send,
                    prepared.offer.transfer_id,
                    AbortReason::IoError,
                    SEND_CLOSE_CODE_HASH_MISMATCH,
                )
                .await;
                bail!("source file '{}' modified during transfer", entry.rel_path);
            }
            let hdr = ChunkHeader {
                file_index,
                chunk_index: 0,
                chunk_len: 0,
                flags: 0,
                chunk_blake3: empty_hash,
            };
            write_chunk_frame_guarded(
                &mut data_send,
                &hdr,
                &[],
                &cancel,
                &mut direct_loss_rx,
                &conn,
                event_bus,
                &params.pen_slug,
                &group_id_hex,
                &transfer_id_hex,
            )
            .await?;
        } else {
            let mut chunk_index = start_chunk_index;
            while bytes_read_for_file < entry.size_bytes {
                let remaining = entry.size_bytes - bytes_read_for_file;
                let expected_len = (remaining as usize).min(SEND_CHUNK_BYTES);
                let n = read_full_or_eof(&mut reader, &mut chunk_buf[..expected_len])?;
                if n != expected_len {
                    send_abort_and_close(
                        &conn,
                        &mut ctrl_send,
                        prepared.offer.transfer_id,
                        AbortReason::IoError,
                        SEND_CLOSE_CODE_HASH_MISMATCH,
                    )
                    .await;
                    emit_failed(
                        event_bus,
                        &params.pen_slug,
                        &group_id_hex,
                        &transfer_id_hex,
                        "io_error",
                    );
                    bail!(
                        "source file '{}' was truncated during transfer (expected {} bytes)",
                        entry.rel_path,
                        entry.size_bytes
                    );
                }

                let payload = &chunk_buf[..n];
                let chunk_hash = *blake3::hash(payload).as_bytes();
                file_hasher.update(payload);
                bytes_read_for_file += n as u64;

                // On final chunk of this file, verify full-file BLAKE3 BEFORE putting the final
                // chunk on the wire so mid-transfer source mutations fail fast on the sender!
                if bytes_read_for_file == entry.size_bytes {
                    // Also check the source file didn't grow past `entry.size_bytes`.
                    let mut extra = [0u8; 1];
                    let extra_n = reader.read_chunk(&mut extra)?;
                    if extra_n > 0 || file_hasher.finalize().as_bytes() != &entry.file_blake3 {
                        send_abort_and_close(
                            &conn,
                            &mut ctrl_send,
                            prepared.offer.transfer_id,
                            AbortReason::IoError,
                            SEND_CLOSE_CODE_HASH_MISMATCH,
                        )
                        .await;
                        emit_failed(
                            event_bus,
                            &params.pen_slug,
                            &group_id_hex,
                            &transfer_id_hex,
                            "hash_mismatch",
                        );
                        bail!(
                            "source file '{}' was modified during transfer; aborting",
                            entry.rel_path
                        );
                    }
                }

                let hdr = ChunkHeader {
                    file_index,
                    chunk_index,
                    chunk_len: n as u32,
                    flags: 0,
                    chunk_blake3: chunk_hash,
                };
                write_chunk_frame_guarded(
                    &mut data_send,
                    &hdr,
                    payload,
                    &cancel,
                    &mut direct_loss_rx,
                    &conn,
                    event_bus,
                    &params.pen_slug,
                    &group_id_hex,
                    &transfer_id_hex,
                )
                .await?;

                chunk_index = chunk_index
                    .checked_add(1)
                    .ok_or_else(|| anyhow::anyhow!("chunk_index overflow"))?;
                bytes_done = bytes_done.saturating_add(n as u64);

                if last_progress.elapsed() >= PROGRESS_EMIT_INTERVAL {
                    emit_progress(
                        event_bus,
                        progress_tx.as_ref(),
                        &params.pen_slug,
                        &group_id_hex,
                        &transfer_id_hex,
                        "outbound",
                        files_done,
                        total_files,
                        bytes_done,
                        total_bytes,
                    );
                    last_progress = Instant::now();
                }
            }
            // If the file was already 100% resumed (`start_chunk_index` covered full `size_bytes`),
            // verify the full-file hash matched the manifest!
            if start_chunk_index > 0
                && bytes_read_for_file == entry.size_bytes
                && file_hasher.finalize().as_bytes() != &entry.file_blake3
            {
                send_abort_and_close(
                    &conn,
                    &mut ctrl_send,
                    prepared.offer.transfer_id,
                    AbortReason::IoError,
                    SEND_CLOSE_CODE_HASH_MISMATCH,
                )
                .await;
                bail!(
                    "source file '{}' was modified during transfer; aborting",
                    entry.rel_path
                );
            }
        }

        files_done += 1;
        emit_progress(
            event_bus,
            progress_tx.as_ref(),
            &params.pen_slug,
            &group_id_hex,
            &transfer_id_hex,
            "outbound",
            files_done,
            total_files,
            bytes_done,
            total_bytes,
        );
        last_progress = Instant::now();
    }

    data_send
        .finish()
        .map_err(|err| anyhow::anyhow!("failed finishing data stream: {err}"))?;

    // 7. Read TransferDone::Verified on control bi-stream.
    let done = {
        let read_fut = TransferDone::read_from(&mut ctrl_recv);
        tokio::pin!(read_fut);
        let deadline = tokio::time::sleep(DONE_READ_TIMEOUT);
        tokio::pin!(deadline);
        let mut direct_loss_active = true;
        loop {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => {
                    conn.close(SEND_CLOSE_CODE_CANCELLED, b"sender cancelled");
                    emit_failed(event_bus, &params.pen_slug, &group_id_hex, &transfer_id_hex, "cancelled");
                    bail!("transfer cancelled");
                }
                loss = &mut direct_loss_rx, if direct_loss_active => {
                    direct_loss_active = false;
                    match loss {
                        Ok(DirectLossReason::ConnectionClosed) if !is_direct_loss_close(&conn) => {
                            // Peer closed cleanly without losing the direct IP path: keep polling
                            // the pinned read future so any already-buffered TransferDone + FIN is
                            // drained cleanly instead of racing `direct_loss_rx`.
                            continue;
                        }
                        other => {
                            handle_direct_loss_err(other, event_bus, &params.pen_slug, &group_id_hex, &transfer_id_hex)?;
                            unreachable!()
                        }
                    }
                }
                res = &mut read_fut => {
                    match res {
                        Ok(d) => break d,
                        Err(err) => {
                            return Err(classify_send_net_error(
                                &conn,
                                err,
                                event_bus,
                                &params.pen_slug,
                                &group_id_hex,
                                &transfer_id_hex,
                            ));
                        }
                    }
                }
                _ = &mut deadline => {
                    conn.close(SEND_CLOSE_CODE_PROTOCOL_ERROR, b"done timeout");
                    emit_failed(event_bus, &params.pen_slug, &group_id_hex, &transfer_id_hex, "io_error");
                    bail!("timed out waiting for receiver verification confirmation");
                }
            }
        }
    };

    if done.transfer_id != prepared.offer.transfer_id {
        conn.close(SEND_CLOSE_CODE_PROTOCOL_ERROR, b"transfer_id mismatch");
        bail!("receiver returned mismatched transfer_id in TransferDone");
    }
    match done.status {
        DoneStatus::Verified => {
            if done.verified_files != prepared.offer.file_count
                || done.verified_bytes != prepared.offer.total_bytes
            {
                conn.close(SEND_CLOSE_CODE_PROTOCOL_ERROR, b"verified counts mismatch");
                bail!(
                    "receiver verified count mismatch (expected {} files / {} bytes, got {} / {})",
                    prepared.offer.file_count,
                    prepared.offer.total_bytes,
                    done.verified_files,
                    done.verified_bytes
                );
            }
            let _ = ctrl_send.finish();
            // Explicitly close the QUIC connection cleanly after reading and verifying
            // TransferDone so the receiver's bounded `conn.closed()` wait wakes in < 1 RTT.
            conn.close(0, b"complete");
            if let Some(bus) = event_bus {
                bus.publish(DaemonEvent::TransferCompleted {
                    pen: params.pen_slug.clone(),
                    group_id: group_id_hex.clone(),
                    transfer_id: transfer_id_hex.clone(),
                    direction: "outbound".to_owned(),
                    files_verified: done.verified_files,
                    bytes_verified: done.verified_bytes,
                });
            }
            if let Some(ref tx) = progress_tx {
                let _ = tx.send(TransferIpcStreamEvent::Completed {
                    transfer_id: transfer_id_hex.clone(),
                    files_verified: done.verified_files,
                    bytes_verified: done.verified_bytes,
                    saved_path: None,
                    collided: false,
                });
            }
            Ok(OutboundSendOutcome {
                transfer_id_hex,
                files_verified: done.verified_files,
                bytes_verified: done.verified_bytes,
                skipped_macos_metadata: prepared.skipped_macos_metadata,
            })
        }
        DoneStatus::Aborted => {
            let reason = done
                .abort_reason
                .map(abort_reason_str)
                .unwrap_or("io_error");
            let _ = ctrl_send.finish();
            conn.close(SEND_CLOSE_CODE_CANCELLED, b"receiver aborted");
            emit_failed(
                event_bus,
                &params.pen_slug,
                &group_id_hex,
                &transfer_id_hex,
                reason,
            );
            bail!("receiver aborted transfer ({reason})");
        }
    }
}

enum EntryReader<'a> {
    StdFile(&'a mut std::fs::File),
    CapFile(cap_std::fs::File),
}

impl EntryReader<'_> {
    fn seek_start(&mut self) -> std::io::Result<()> {
        match self {
            Self::StdFile(f) => {
                f.seek(SeekFrom::Start(0))?;
                Ok(())
            }
            Self::CapFile(f) => {
                f.seek(SeekFrom::Start(0))?;
                Ok(())
            }
        }
    }

    fn read_chunk(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Self::StdFile(f) => f.read(buf),
            Self::CapFile(f) => f.read(buf),
        }
    }
}

fn read_full_or_eof(reader: &mut EntryReader<'_>, mut buf: &mut [u8]) -> std::io::Result<usize> {
    let mut total = 0usize;
    while !buf.is_empty() {
        match reader.read_chunk(buf) {
            Ok(0) => break,
            Ok(n) => {
                total += n;
                buf = &mut buf[n..];
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
    Ok(total)
}

fn open_source_entry_reader<'a>(
    handle: &'a mut PreparedSourceHandle,
    kind: TransferKind,
    root_name: &str,
    rel_path: &str,
) -> anyhow::Result<EntryReader<'a>> {
    match (handle, kind) {
        (PreparedSourceHandle::File(file), TransferKind::File) => {
            file.seek(SeekFrom::Start(0))?;
            Ok(EntryReader::StdFile(file))
        }
        (PreparedSourceHandle::Folder(dir), TransferKind::Folder) => {
            let sub_rel = rel_path
                .strip_prefix(root_name)
                .and_then(|s| s.strip_prefix('/'))
                .ok_or_else(|| anyhow::anyhow!("manifest entry {rel_path:?} outside root_name"))?;
            let f = dir
                .open(sub_rel)
                .with_context(|| format!("failed opening source file '{rel_path}'"))?;
            Ok(EntryReader::CapFile(f))
        }
        _ => bail!("internal sender handle mismatch"),
    }
}

#[allow(clippy::too_many_arguments)]
async fn write_chunk_frame_guarded(
    data_send: &mut iroh::endpoint::SendStream,
    hdr: &ChunkHeader,
    payload: &[u8],
    cancel: &CancellationToken,
    direct_loss_rx: &mut tokio::sync::oneshot::Receiver<DirectLossReason>,
    conn: &hogman_net::transport::IrohPeerConnection,
    event_bus: Option<&DaemonEventBus>,
    pen_slug: &str,
    group_id_hex: &str,
    transfer_id_hex: &str,
) -> anyhow::Result<()> {
    let hdr_bytes = hdr.encode()?;
    tokio::select! {
        biased;
        _ = cancel.cancelled() => {
            conn.close(SEND_CLOSE_CODE_CANCELLED, b"sender cancelled");
            emit_failed(event_bus, pen_slug, group_id_hex, transfer_id_hex, "cancelled");
            bail!("transfer cancelled");
        }
        loss = direct_loss_rx => {
            handle_direct_loss_err(loss, event_bus, pen_slug, group_id_hex, transfer_id_hex)?;
            unreachable!()
        }
        res = async {
            data_send.write_all(&hdr_bytes).await?;
            if !payload.is_empty() {
                data_send.write_all(payload).await?;
            }
            Ok::<(), iroh::endpoint::WriteError>(())
        } => {
            res.map_err(|err| classify_write_error(conn, err, event_bus, pen_slug, group_id_hex, transfer_id_hex))
        }
    }
}

async fn send_abort_and_close(
    conn: &hogman_net::transport::IrohPeerConnection,
    ctrl_send: &mut iroh::endpoint::SendStream,
    transfer_id: [u8; 16],
    reason: AbortReason,
    close_code: u32,
) {
    let abort = TransferAbort {
        version: SEND_WIRE_VERSION,
        transfer_id,
        reason,
    };
    let _ = abort.write_to(ctrl_send).await;
    let _ = ctrl_send.finish();
    let _ = tokio::time::timeout(ABORT_CONTROL_FLUSH_GRACE, async {
        tokio::select! {
            _ = conn.inner().closed() => {}
            _ = ctrl_send.stopped() => {}
        }
    })
    .await;
    conn.close(close_code, b"sender aborted");
}

struct AbortOnDrop(tokio::task::AbortHandle);
impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

fn is_direct_loss_close(conn: &hogman_net::transport::IrohPeerConnection) -> bool {
    matches!(
        conn.inner().close_reason(),
        Some(iroh::endpoint::ConnectionError::ApplicationClosed(close))
            if close.error_code == iroh::endpoint::VarInt::from_u32(SEND_CLOSE_CODE_RELAY_FALLBACK)
    )
}

fn handle_direct_loss_err(
    loss: Result<DirectLossReason, tokio::sync::oneshot::error::RecvError>,
    event_bus: Option<&DaemonEventBus>,
    pen_slug: &str,
    group_id_hex: &str,
    transfer_id_hex: &str,
) -> anyhow::Result<()> {
    match loss {
        Ok(DirectLossReason::SelectedRelay | DirectLossReason::DirectPathClosed) => {
            emit_failed(event_bus, pen_slug, group_id_hex, transfer_id_hex, "direct_loss");
            bail!("{}", format_mid_transfer_direct_loss_error());
        }
        Ok(DirectLossReason::ConnectionClosed) | Err(_) => {
            emit_failed(event_bus, pen_slug, group_id_hex, transfer_id_hex, "io_error");
            bail!("peer closed connection during transfer");
        }
    }
}

fn classify_conn_stream_error(
    conn: &hogman_net::transport::IrohPeerConnection,
    err: iroh::endpoint::ConnectionError,
    event_bus: Option<&DaemonEventBus>,
    pen_slug: &str,
    group_id_hex: &str,
    transfer_id_hex: &str,
) -> anyhow::Error {
    if is_direct_loss_close(conn) {
        emit_failed(event_bus, pen_slug, group_id_hex, transfer_id_hex, "direct_loss");
        return anyhow::anyhow!("{}", format_mid_transfer_direct_loss_error());
    }
    emit_failed(event_bus, pen_slug, group_id_hex, transfer_id_hex, "io_error");
    anyhow::anyhow!("transfer stream error: {err}")
}

fn classify_write_error(
    conn: &hogman_net::transport::IrohPeerConnection,
    err: iroh::endpoint::WriteError,
    event_bus: Option<&DaemonEventBus>,
    pen_slug: &str,
    group_id_hex: &str,
    transfer_id_hex: &str,
) -> anyhow::Error {
    if is_direct_loss_close(conn) {
        emit_failed(event_bus, pen_slug, group_id_hex, transfer_id_hex, "direct_loss");
        return anyhow::anyhow!("{}", format_mid_transfer_direct_loss_error());
    }
    emit_failed(event_bus, pen_slug, group_id_hex, transfer_id_hex, "io_error");
    anyhow::anyhow!("failed writing chunk data: {err}")
}

fn classify_send_net_error(
    conn: &hogman_net::transport::IrohPeerConnection,
    err: NetError,
    event_bus: Option<&DaemonEventBus>,
    pen_slug: &str,
    group_id_hex: &str,
    transfer_id_hex: &str,
) -> anyhow::Error {
    if is_direct_loss_close(conn) {
        emit_failed(event_bus, pen_slug, group_id_hex, transfer_id_hex, "direct_loss");
        return anyhow::anyhow!("{}", format_mid_transfer_direct_loss_error());
    }
    emit_failed(event_bus, pen_slug, group_id_hex, transfer_id_hex, "io_error");
    anyhow::anyhow!("transfer control error: {err}")
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn emit_progress(
    event_bus: Option<&DaemonEventBus>,
    progress_tx: Option<&mpsc::UnboundedSender<TransferIpcStreamEvent>>,
    pen_slug: &str,
    group_id_hex: &str,
    transfer_id_hex: &str,
    direction: &str,
    files_done: u32,
    file_count: u32,
    bytes_done: u64,
    total_bytes: u64,
) {
    if let Some(bus) = event_bus {
        bus.publish(DaemonEvent::TransferProgress {
            pen: pen_slug.to_owned(),
            group_id: group_id_hex.to_owned(),
            transfer_id: transfer_id_hex.to_owned(),
            direction: direction.to_owned(),
            files_done,
            file_count,
            bytes_done,
            total_bytes,
        });
    }
    if let Some(tx) = progress_tx {
        let _ = tx.send(TransferIpcStreamEvent::Progress {
            transfer_id: transfer_id_hex.to_owned(),
            files_done,
            file_count,
            bytes_done,
            total_bytes,
        });
    }
}

fn emit_failed(
    event_bus: Option<&DaemonEventBus>,
    pen_slug: &str,
    group_id_hex: &str,
    transfer_id_hex: &str,
    reason: &str,
) {
    if let Some(bus) = event_bus {
        bus.publish(DaemonEvent::TransferFailed {
            pen: pen_slug.to_owned(),
            group_id: group_id_hex.to_owned(),
            transfer_id: transfer_id_hex.to_owned(),
            direction: "outbound".to_owned(),
            reason: reason.to_owned(),
        });
    }
}

pub(crate) const fn decline_reason_str(reason: DeclineReason) -> &'static str {
    match reason {
        DeclineReason::UserDeclined => "user_declined",
        DeclineReason::Expired => "expired",
        DeclineReason::QueueFull => "queue_full",
        DeclineReason::PeerLimit => "peer_limit",
        DeclineReason::RateLimited => "rate_limited",
        DeclineReason::InvalidOffer => "invalid_offer",
    }
}

fn decline_reason_human(reason: DeclineReason) -> &'static str {
    match reason {
        DeclineReason::UserDeclined => "declined by recipient",
        DeclineReason::Expired => "offer expired",
        DeclineReason::QueueFull => "recipient pending offer queue is full",
        DeclineReason::PeerLimit => "you already have a pending offer to this recipient",
        DeclineReason::RateLimited => "rate-limited after a recent decline (wait 30s)",
        DeclineReason::InvalidOffer => "offer rejected as invalid",
    }
}

pub(crate) const fn abort_reason_str(reason: AbortReason) -> &'static str {
    match reason {
        AbortReason::Cancelled => "cancelled",
        AbortReason::HashMismatch => "hash_mismatch",
        AbortReason::ManifestMismatch => "manifest_invalid",
        AbortReason::DiskFull => "disk_full",
        AbortReason::Revoked => "peer_revoked",
        AbortReason::IoError => "io_error",
    }
}
