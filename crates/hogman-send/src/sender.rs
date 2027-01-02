//! Confined sender preflight, manifest construction, and pull-only sender-listens transfer
//! engine for `hogman-send` over Core Primitives #3 (`EphemeralStreamIo`) and #4
//! (`msg --app hogman.send`).
//!
//! Security & correctness invariants:
//! - Source `<PATH>` is opened strictly with `O_NOFOLLOW | O_NONBLOCK` on Unix and
//!   `FILE_FLAG_OPEN_REPARSE_POINT` (+ real long-filename 8.3 short-alias rejection) on Windows,
//!   rejecting symlinks, junctions, FIFOs, Unix sockets, and device nodes before signaling.
//! - Folder walk runs strictly through `cap_std::fs::Dir` (`O_NOFOLLOW`):
//!   - Auto-skips ONLY regular files named exact `.DS_Store` or `._*` AppleDouble metadata,
//!     recording `skipped_macos_metadata` so the CLI prints `"Skipped N macOS metadata file(s)"`.
//!   - Uniform fail-closed preflight collects ALL other dotfiles (`.env`, `.git`, `.ssh`, ...),
//!     ALL symlinks/reparse points, special files, invalid names, and Unicode 17 casefold/NFC
//!     collisions, failing BEFORE opening any listener or sending an offer.
//! - While streaming `256 KiB` chunks on the single full-duplex `EphemeralStreamIo`, re-hashes
//!   every chunk and verifies the full-file BLAKE3 digest + extra-byte check BEFORE putting the
//!   final chunk on the wire, aborting immediately on mid-transfer sender-side file mutations.

use std::collections::HashMap;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context, bail};
use rand::Rng;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use hogman_desktop_platform::app_msg::{AppMsgStreamItem, subscribe_app_messages_via_ipc};
use hogman_desktop_platform::ephemeral_stream::{
    EphemeralListenParams, EphemeralStreamClientError, ephemeral_stream_listen_once,
};
#[cfg(unix)]
use hogman_client_core::state::{unix_o_nofollow, unix_o_nonblock};
use hogman_dag::{Ed25519PublicKey, GroupId};

use crate::path::{
    MAX_PATH_DEPTH, validate_manifest_entries, validate_send_root_name, validate_send_segment,
};
use crate::signaling::{
    SEND_SIGNALING_APP, SendSignalMessage, consume_matching_decline, send_cancel_best_effort,
    send_signal_message,
};
use crate::wire::{
    AbortReason, ChunkHeader, DoneStatus, MAX_FILES_PER_TRANSFER, MAX_MANIFEST_BYTES,
    MAX_TOTAL_TRANSFER_BYTES, ManifestEntry, ReceiverDoneOrAbort, ReceiverResumeOrAbort,
    ResumeCursor, SEND_CHUNK_BYTES, SEND_WIRE_VERSION, TransferAbort, TransferKind,
    TransferManifest, TransferOffer, read_done_or_abort, read_resume_or_abort,
    verified_prefix_len_bytes, write_cbor_frame, write_end_of_data, write_tagged_abort,
    write_tagged_chunk,
};
use crate::{
    MAX_OFFER_TIMEOUT_SECS, MIN_OFFER_TIMEOUT_SECS, PROGRESS_EMIT_INTERVAL, TransferProgressEvent,
    format_direct_barrier_timeout_error, is_cap_reparse_point, is_std_reparse_point,
    set_windows_open_no_reparse,
};

const MAX_PREFLIGHT_OFFENDING_DISPLAY: usize = 50;
const RESUME_PLAN_READ_TIMEOUT: Duration = Duration::from_secs(30);
const DONE_READ_TIMEOUT: Duration = Duration::from_secs(30);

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

/// Completed outbound send result returned by [`stream_send_over_io`] and [`run_sender_session`].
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
        let mut flags = crate::WIN_FILE_FLAG_OPEN_REPARSE_POINT;
        if is_dir {
            flags |= crate::WIN_FILE_FLAG_BACKUP_SEMANTICS;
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
            bail!("transfer total size exceeds maximum allowed ({MAX_TOTAL_TRANSFER_BYTES} bytes)");
        }
        hasher.update(&buf[..n]);
    }
    file.seek(SeekFrom::Start(0))?;
    Ok((total, *hasher.finalize().as_bytes()))
}

fn hash_cap_file(
    file: &mut cap_std::fs::File,
    remaining_budget: u64,
) -> anyhow::Result<(u64, [u8; 32])> {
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
            bail!("transfer total size exceeds maximum allowed ({MAX_TOTAL_TRANSFER_BYTES} bytes)");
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
        if child_depth > MAX_PATH_DEPTH {
            acc.offending.push(format!(
                "{child_rel} (exceeds max path depth {MAX_PATH_DEPTH})"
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

/// Runs the single full-duplex bi-stream sender protocol over ANY `AsyncRead + AsyncWrite`
/// (`EphemeralStreamIo` in production; `tokio::io::duplex` in unit tests).
pub async fn stream_send_over_io<IO>(
    io: IO,
    prepared: &mut PreparedSend,
    progress_tx: Option<&mpsc::UnboundedSender<TransferProgressEvent>>,
    cancel: CancellationToken,
) -> anyhow::Result<OutboundSendOutcome>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let transfer_id_hex = hex::encode(prepared.offer.transfer_id);
    let (mut read_half, mut write_half) = tokio::io::split(io);

    // 1. Send verified canonical TransferManifest bytes (<= 2 MiB).
    write_cbor_frame(&mut write_half, &prepared.manifest_raw, MAX_MANIFEST_BYTES)
        .await
        .map_err(|err| anyhow::anyhow!("failed sending TransferManifest: {err}"))?;

    // 2. Read ResumePlan (or early 0x03 || TransferAbort) from receiver (30 s timeout).
    let resume_plan = tokio::select! {
        biased;
        _ = cancel.cancelled() => {
            let _ = write_tagged_abort(
                &mut write_half,
                TransferAbort {
                    version: SEND_WIRE_VERSION,
                    transfer_id: prepared.offer.transfer_id,
                    reason: AbortReason::Cancelled,
                },
            )
            .await;
            let _ = write_half.shutdown().await;
            bail!("transfer cancelled");
        }
        res = tokio::time::timeout(RESUME_PLAN_READ_TIMEOUT, read_resume_or_abort(&mut read_half)) => {
            match res {
                Ok(Ok(ReceiverResumeOrAbort::Resume(plan))) => plan,
                Ok(Ok(ReceiverResumeOrAbort::Abort(abort))) => {
                    bail!("receiver aborted transfer ({})", abort.reason.as_str());
                }
                Ok(Err(err)) => {
                    bail!("failed reading receiver ResumePlan: {err}");
                }
                Err(_) => {
                    bail!("timed out waiting for receiver resume plan");
                }
            }
        }
    };
    if let Err(err) = resume_plan.validate_against_manifest(&prepared.manifest) {
        let _ = write_tagged_abort(
            &mut write_half,
            TransferAbort {
                version: SEND_WIRE_VERSION,
                transfer_id: prepared.offer.transfer_id,
                reason: AbortReason::ManifestMismatch,
            },
        )
        .await;
        let _ = write_half.shutdown().await;
        bail!("receiver sent invalid ResumePlan: {err}");
    }

    let cursor_map: HashMap<u32, ResumeCursor> = resume_plan
        .cursors
        .into_iter()
        .map(|c| (c.file_index, c))
        .collect();

    // 3. Concurrently monitor R -> S for async TransferAbort / TransferDone while streaming chunks.
    let mut recv_fut = Box::pin(read_done_or_abort(&mut read_half));
    let mut early_recv_result: Option<crate::Result<ReceiverDoneOrAbort>> = None;

    let mut bytes_done = 0u64;
    let total_files = prepared.offer.file_count;
    let total_bytes = prepared.offer.total_bytes;
    let mut last_progress = Instant::now() - PROGRESS_EMIT_INTERVAL;
    let mut chunk_buf = vec![0u8; SEND_CHUNK_BYTES];

    for (idx, entry) in prepared.manifest.entries.iter().enumerate() {
        let file_index = idx as u32;
        let files_done_before = file_index;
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
                file_hasher = prefix_hasher;
                start_chunk_index = cursor.verified_chunks;
                bytes_read_for_file = prefix_len;
                bytes_done = bytes_done.saturating_add(prefix_len);
            } else {
                reader.seek_start()?;
            }
        }

        if entry.size_bytes == 0 {
            let empty_hash = *blake3::hash(b"").as_bytes();
            if empty_hash != entry.file_blake3 {
                let _ = write_tagged_abort(
                    &mut write_half,
                    TransferAbort {
                        version: SEND_WIRE_VERSION,
                        transfer_id: prepared.offer.transfer_id,
                        reason: AbortReason::IoError,
                    },
                )
                .await;
                let _ = write_half.shutdown().await;
                bail!("source file '{}' modified during transfer", entry.rel_path);
            }
            let hdr = ChunkHeader {
                file_index,
                chunk_index: 0,
                chunk_len: 0,
                flags: 0,
                chunk_blake3: empty_hash,
            };
            if let Some(early) = write_chunk_guarded(
                &mut write_half,
                &hdr,
                &[],
                &cancel,
                prepared.offer.transfer_id,
                &mut recv_fut,
            )
            .await?
            {
                early_recv_result = Some(early);
                break;
            }
        } else {
            let mut chunk_index = start_chunk_index;
            while bytes_read_for_file < entry.size_bytes {
                let remaining = entry.size_bytes - bytes_read_for_file;
                let expected_len = (remaining as usize).min(SEND_CHUNK_BYTES);
                let n = read_full_or_eof(&mut reader, &mut chunk_buf[..expected_len])?;
                if n != expected_len {
                    let _ = write_tagged_abort(
                        &mut write_half,
                        TransferAbort {
                            version: SEND_WIRE_VERSION,
                            transfer_id: prepared.offer.transfer_id,
                            reason: AbortReason::IoError,
                        },
                    )
                    .await;
                    let _ = write_half.shutdown().await;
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

                // On final chunk of this file, verify full-file BLAKE3 & no growth BEFORE putting
                // the final chunk on the wire so mid-transfer source mutations fail fast!
                if bytes_read_for_file == entry.size_bytes {
                    let mut extra = [0u8; 1];
                    let extra_n = reader.read_chunk(&mut extra)?;
                    if extra_n > 0 || file_hasher.finalize().as_bytes() != &entry.file_blake3 {
                        let _ = write_tagged_abort(
                            &mut write_half,
                            TransferAbort {
                                version: SEND_WIRE_VERSION,
                                transfer_id: prepared.offer.transfer_id,
                                reason: AbortReason::HashMismatch,
                            },
                        )
                        .await;
                        let _ = write_half.shutdown().await;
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
                if let Some(early) = write_chunk_guarded(
                    &mut write_half,
                    &hdr,
                    payload,
                    &cancel,
                    prepared.offer.transfer_id,
                    &mut recv_fut,
                )
                .await?
                {
                    early_recv_result = Some(early);
                    break;
                }

                chunk_index = chunk_index
                    .checked_add(1)
                    .ok_or_else(|| anyhow::anyhow!("chunk_index overflow"))?;
                bytes_done = bytes_done.saturating_add(n as u64);

                if last_progress.elapsed() >= PROGRESS_EMIT_INTERVAL {
                    if let Some(tx) = progress_tx {
                        let _ = tx.send(TransferProgressEvent::Progress {
                            transfer_id: transfer_id_hex.clone(),
                            files_done: files_done_before,
                            file_count: total_files,
                            bytes_done,
                            total_bytes,
                        });
                    }
                    last_progress = Instant::now();
                }
            }
            if early_recv_result.is_some() {
                break;
            }
            // If the file was already 100% resumed, verify its full-file hash matches the manifest.
            if start_chunk_index > 0
                && bytes_read_for_file == entry.size_bytes
                && file_hasher.finalize().as_bytes() != &entry.file_blake3
            {
                let _ = write_tagged_abort(
                    &mut write_half,
                    TransferAbort {
                        version: SEND_WIRE_VERSION,
                        transfer_id: prepared.offer.transfer_id,
                        reason: AbortReason::HashMismatch,
                    },
                )
                .await;
                let _ = write_half.shutdown().await;
                bail!(
                    "source file '{}' was modified during transfer; aborting",
                    entry.rel_path
                );
            }
        }

        let files_done_after = file_index.saturating_add(1);
        if let Some(tx) = progress_tx {
            let _ = tx.send(TransferProgressEvent::Progress {
                transfer_id: transfer_id_hex.clone(),
                files_done: files_done_after,
                file_count: total_files,
                bytes_done,
                total_bytes,
            });
        }
        last_progress = Instant::now();
    }

    // 4. Send 0x02 END_OF_DATA unless receiver already sent an early abort.
    if early_recv_result.is_none()
        && let Err(err) = write_end_of_data(&mut write_half).await
    {
        // Receiver may have just written an abort and closed; check recv_fut briefly before reporting I/O error.
        if let Ok(res) = tokio::time::timeout(Duration::from_millis(500), &mut recv_fut).await {
            early_recv_result = Some(res);
        } else {
            bail!("failed finishing data transfer stream: {err}");
        }
    }

    // 5. Await terminal TransferDone::Verified or TransferAbort on R -> S.
    let terminal = match early_recv_result {
        Some(res) => res,
        None => tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                let _ = write_tagged_abort(
                    &mut write_half,
                    TransferAbort {
                        version: SEND_WIRE_VERSION,
                        transfer_id: prepared.offer.transfer_id,
                        reason: AbortReason::Cancelled,
                    },
                )
                .await;
                let _ = write_half.shutdown().await;
                bail!("transfer cancelled");
            }
            res = tokio::time::timeout(DONE_READ_TIMEOUT, &mut recv_fut) => {
                match res {
                    Ok(r) => r,
                    Err(_) => bail!("timed out waiting for receiver verification confirmation"),
                }
            }
        },
    };

    let _ = write_half.shutdown().await;

    match terminal {
        Ok(ReceiverDoneOrAbort::Abort(abort)) => {
            bail!("receiver aborted transfer ({})", abort.reason.as_str());
        }
        Ok(ReceiverDoneOrAbort::Done(done)) => {
            if done.transfer_id != prepared.offer.transfer_id {
                bail!("receiver returned mismatched transfer_id in TransferDone");
            }
            match done.status {
                DoneStatus::Verified => {
                    if done.verified_files != prepared.offer.file_count
                        || done.verified_bytes != prepared.offer.total_bytes
                    {
                        bail!(
                            "receiver verified count mismatch (expected {} files / {} bytes, got {} / {})",
                            prepared.offer.file_count,
                            prepared.offer.total_bytes,
                            done.verified_files,
                            done.verified_bytes
                        );
                    }
                    if let Some(tx) = progress_tx {
                        let _ = tx.send(TransferProgressEvent::Completed {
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
                        .map(AbortReason::as_str)
                        .unwrap_or("io_error");
                    bail!("receiver aborted transfer ({reason})");
                }
            }
        }
        Err(err) => {
            bail!("failed reading receiver completion confirmation: {err}");
        }
    }
}

async fn write_chunk_guarded<W, F>(
    write_half: &mut W,
    hdr: &ChunkHeader,
    payload: &[u8],
    cancel: &CancellationToken,
    transfer_id: [u8; 16],
    recv_fut: &mut std::pin::Pin<Box<F>>,
) -> anyhow::Result<Option<crate::Result<ReceiverDoneOrAbort>>>
where
    W: AsyncWrite + Unpin,
    F: std::future::Future<Output = crate::Result<ReceiverDoneOrAbort>>,
{
    tokio::select! {
        biased;
        _ = cancel.cancelled() => {
            let _ = write_tagged_abort(
                write_half,
                TransferAbort {
                    version: SEND_WIRE_VERSION,
                    transfer_id,
                    reason: AbortReason::Cancelled,
                },
            )
            .await;
            let _ = write_half.shutdown().await;
            bail!("transfer cancelled");
        }
        early = recv_fut.as_mut() => {
            Ok(Some(early))
        }
        res = write_tagged_chunk(write_half, hdr, payload) => {
            match res {
                Ok(()) => Ok(None),
                Err(err) => {
                    // Check if receiver sent an abort right before closing.
                    if let Ok(early) = tokio::time::timeout(Duration::from_millis(300), recv_fut.as_mut()).await {
                        Ok(Some(early))
                    } else {
                        bail!("failed writing chunk data: {err}")
                    }
                }
            }
        }
    }
}

/// Parameters for executing a complete pull-only sender-listens transfer session over
/// Core Primitives #3 (`ephemeral_stream_listen_once`) and #4 (`app_msg_send`).
pub struct SenderSessionParams {
    pub state_dir: PathBuf,
    pub ipc_path: PathBuf,
    pub group_id: GroupId,
    pub recipient_peer_id: Ed25519PublicKey,
    pub target_label: String,
    pub prepared: PreparedSend,
    pub timeout_secs: u64,
}

impl std::fmt::Debug for SenderSessionParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SenderSessionParams")
            .field("group_id", &self.group_id.to_hex())
            .field("recipient_peer_id", &self.recipient_peer_id.to_hex())
            .field("target_label", &self.target_label)
            .field("root_name", &self.prepared.root_name)
            .field("timeout_secs", &self.timeout_secs)
            .finish_non_exhaustive()
    }
}

/// Runs a complete sender-listens pull-only file/folder transfer using ONLY Core Primitives #3
/// (single-use direct-only ephemeral `ALPN_STREAM`) and #4 (`msg --app hogman.send`).
pub async fn run_sender_session(
    mut params: SenderSessionParams,
    progress_tx: Option<mpsc::UnboundedSender<TransferProgressEvent>>,
    cancel: CancellationToken,
) -> anyhow::Result<OutboundSendOutcome> {
    let timeout_secs = params
        .timeout_secs
        .clamp(MIN_OFFER_TIMEOUT_SECS, MAX_OFFER_TIMEOUT_SECS);
    let transfer_id_hex = hex::encode(params.prepared.offer.transfer_id);
    let group_id_hex = params.group_id.to_hex();
    let recip_hex = params.recipient_peer_id.to_hex();

    // 1. Subscribe to live `hogman.send` app messages & revocations BEFORE sending offer so a
    //    fast recipient decline or kick is never missed.
    let mut app_events = subscribe_app_messages_via_ipc(
        &params.ipc_path,
        Some(group_id_hex.clone()),
        Some(SEND_SIGNALING_APP.to_owned()),
    )
    .await
    .map_err(|err| {
        anyhow::anyhow!(
            "failed subscribing to hogman daemon events (is `hogman daemon` running?): {err}"
        )
    })?;

    // 2. Register 1-use direct-only ephemeral `ALPN_STREAM` listener restricted strictly to recipient.
    let listen_params = EphemeralListenParams {
        group_id: params.group_id,
        allowed_peers: vec![params.recipient_peer_id],
        direct_only: true,
        ttl_secs: timeout_secs,
        max_connections: 1,
    };
    let listener = ephemeral_stream_listen_once(&params.ipc_path, listen_params)
        .await
        .map_err(|err| match err {
            EphemeralStreamClientError::DirectRequired(_) => {
                anyhow::anyhow!("{}", format_direct_barrier_timeout_error(&params.target_label))
            }
            other => anyhow::anyhow!(
                "failed registering ephemeral stream listener via hogman daemon: {other}"
            ),
        })?;

    // 3. Post signed E2EE offer (`app = "hogman.send"`) containing the 256-bit ephemeral token.
    let offer_msg = SendSignalMessage::from_offer(
        &params.prepared.offer,
        &listener.info().token,
        listener.info().expires_at_unix,
    )?;
    if let Err(err) = send_signal_message(
        &params.ipc_path,
        params.group_id,
        params.recipient_peer_id,
        &offer_msg,
    )
    .await
    {
        drop(listener);
        return Err(err);
    }

    if let Some(ref tx) = progress_tx {
        let _ = tx.send(TransferProgressEvent::OfferSent {
            transfer_id: transfer_id_hex.clone(),
            root_name: params.prepared.root_name.clone(),
            kind: params.prepared.kind.as_str().to_owned(),
            file_count: params.prepared.offer.file_count,
            empty_dir_count: params.prepared.offer.empty_dir_count,
            total_bytes: params.prepared.offer.total_bytes,
            skipped_macos_metadata: params.prepared.skipped_macos_metadata,
        });
    }

    // 4. Wait for recipient to accept (dial our ephemeral stream), decline (via hogman.send),
    //    revocation, Ctrl-C, or timeout.
    let accept_fut = listener.accept();
    tokio::pin!(accept_fut);
    let wait_deadline = tokio::time::sleep(Duration::from_secs(timeout_secs));
    tokio::pin!(wait_deadline);

    let (peer, io) = loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                send_cancel_best_effort(
                    &params.ipc_path,
                    params.group_id,
                    params.recipient_peer_id,
                    &transfer_id_hex,
                )
                .await;
                bail!("transfer cancelled while waiting for recipient");
            }
            res = &mut accept_fut => {
                match res {
                    Ok(pair) => break pair,
                    Err(EphemeralStreamClientError::Timeout(_)) => {
                        send_cancel_best_effort(
                            &params.ipc_path,
                            params.group_id,
                            params.recipient_peer_id,
                            &transfer_id_hex,
                        )
                        .await;
                        bail!(
                            "timed out waiting {timeout_secs}s for {} to accept the transfer",
                            params.target_label
                        );
                    }
                    Err(EphemeralStreamClientError::DirectRequired(_)) => {
                        bail!("{}", format_direct_barrier_timeout_error(&params.target_label));
                    }
                    Err(EphemeralStreamClientError::Revoked(msg)) => {
                        bail!("transfer aborted: {msg}");
                    }
                    Err(err) => {
                        bail!("ephemeral stream listener failed: {err}");
                    }
                }
            }
            ev_res = app_events.next_item() => {
                match ev_res {
                    Ok(Some(AppMsgStreamItem::AppMessage(notif))) => {
                        if notif.group_id == group_id_hex
                            && notif.sender_peer_id == recip_hex
                            && let Ok(Some(reason)) = consume_matching_decline(
                                &params.state_dir,
                                &params.group_id,
                                &params.recipient_peer_id,
                                &transfer_id_hex,
                            )
                        {
                            if let Some(ref tx) = progress_tx {
                                let _ = tx.send(TransferProgressEvent::Declined {
                                    transfer_id: transfer_id_hex.clone(),
                                    reason: reason.clone(),
                                });
                            }
                            bail!("{} declined the transfer ({reason})", params.target_label);
                        }
                    }
                    Ok(Some(AppMsgStreamItem::MemberRevoked { group_id, peer_id })) => {
                        if group_id == group_id_hex && peer_id == recip_hex {
                            bail!("{} was revoked from this pen", params.target_label);
                        }
                    }
                    Ok(Some(AppMsgStreamItem::PenRevoked { group_id, reason })) => {
                        if group_id == group_id_hex {
                            bail!("pen became unavailable ({reason})");
                        }
                    }
                    Ok(None) | Err(_) => {
                        // Event stream closed; keep waiting on listener accept / timeout.
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                }
            }
            _ = &mut wait_deadline => {
                send_cancel_best_effort(
                    &params.ipc_path,
                    params.group_id,
                    params.recipient_peer_id,
                    &transfer_id_hex,
                )
                .await;
                bail!(
                    "timed out waiting {timeout_secs}s for {} to accept the transfer",
                    params.target_label
                );
            }
        }
    };

    // Defense-in-depth identity & direct-only verification before transmitting a single byte.
    if peer.peer_id != params.recipient_peer_id {
        bail!(
            "ephemeral stream accepted unexpected peer {} (expected {})",
            peer.peer_id.to_hex(),
            recip_hex
        );
    }
    if peer.relayed {
        bail!("{}", format_direct_barrier_timeout_error(&params.target_label));
    }

    if let Some(ref tx) = progress_tx {
        let _ = tx.send(TransferProgressEvent::OfferAccepted {
            transfer_id: transfer_id_hex.clone(),
        });
    }

    // 5. Run the full-duplex single-bi-stream transfer protocol over `io`.
    stream_send_over_io(io, &mut params.prepared, progress_tx.as_ref(), cancel).await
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
            let mut opts = cap_std::fs::OpenOptions::new();
            opts.read(true);
            set_windows_open_no_reparse(&mut opts);
            let f = dir
                .open_with(sub_rel, &opts)
                .with_context(|| format!("failed opening source file '{rel_path}'"))?;
            Ok(EntryReader::CapFile(f))
        }
        _ => bail!("internal sender handle mismatch"),
    }
}
