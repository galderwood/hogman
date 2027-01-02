//! Confined `cap-std` pull-only receiver engine for `hogman-send` over Core Primitives #3
//! (`EphemeralStreamIo`) and #4 (`msg --app hogman.send` + `PoboxEnvelopeStore`).
//!
//! Security & confinement invariants:
//! - Accept-time Layer-0 TOCTOU re-verification (`is_authorized_transfer_peer`, non-expired,
//!   non-frozen, non-pending-delete) + immediate `PoboxEnvelopeStore::delete` wipe & replay tombstone.
//! - Cross-process OS advisory lockfile enforcement (`<= 4` concurrent receives, aggregate
//!   `in_flight_reserved_bytes + 64 MiB` disk headroom, kernel auto-release on `SIGKILL`).
//! - Strict `TransferManifest` verification (`manifest_blake3`, exact counts/sums, NFC + Unicode 17 casefold)
//!   BEFORE creating any staging directory.
//! - Deterministic `.hogman-part-<resume_key_hex>/` staging inside `<dest>` with local BLAKE3
//!   re-hash resume.
//! - Pre-write per-chunk BLAKE3 + hard byte counter + full-file BLAKE3 verification.
//! - Zero execute/setuid bits on Unix (`0644` masked by umask for files, `0755` for dirs).
//! - Platform untrusted-origin stamping BEFORE commit:
//!   - macOS: `com.apple.quarantine` on every regular file FD AND claimed top-level directory FD
//!   - Windows: TOCTOU-proof NTFS `:Zone.Identifier` (`ZoneId=3`) MOTW on every regular file handle
//! - Atomic non-clobbering commit (`hard_link` + unlink for files; `O_EXCL` `create_dir` + rollback-safe
//!   rename for folders).
//! - Strict NTFS open-handle discipline: EVERY open file/dir handle inside staging is explicitly
//!   dropped BEFORE calling `dest_dir.remove_dir_all(&staging_dir_name)`.

use std::ffi::OsString;
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context, bail};
use cap_std::fs::{Dir, DirBuilder, OpenOptions};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use hogman_desktop_platform::ephemeral_stream::{
    EphemeralDialParams, EphemeralStreamClientError, ephemeral_stream_dial,
};
use hogman_client_core::state::{ClientStore, PenLifecycleStatus};
use hogman_dag::{Ed25519PublicKey, GroupId};

use crate::lockfile::CrossProcessReceiveReservation;
use crate::signaling::{PendingOfferRecord, is_authorized_transfer_peer, wipe_signal_blob};
use crate::wire::{
    AbortReason, ChunkHeader, DoneStatus, ResumeCursor, ResumePlan, SEND_CHUNK_BYTES,
    SEND_WIRE_VERSION, SenderDataFrameTag, TransferAbort, TransferDone, TransferKind,
    TransferManifest, TransferOffer, derive_send_resume_key, read_sender_data_tag,
    verified_prefix_len_bytes, write_tagged_abort,
};
use crate::{
    MAX_COLLISION_SUFFIX, PROGRESS_EMIT_INTERVAL, STAGING_DIR_PREFIX, SendStagingIndexEntry,
    StagingDirMeta, TransferProgressEvent, available_disk_bytes_fd, collision_candidate_name,
    compute_manifest_content_digest, format_direct_barrier_timeout_error,
    format_handshake_timeout_error, is_cap_reparse_point, open_validated_receive_dir,
    purge_stale_and_revoked_staging, remove_send_staging_index_entry, set_unix_dir_mode,
    set_unix_open_mode, set_windows_open_no_reparse, stamp_received_dir_quarantine,
    stamp_received_file_quarantine, sweep_expired_partials_in_dir, unix_now_secs,
    upsert_send_staging_index_entry, write_staging_dir_meta,
};

const MANIFEST_READ_TIMEOUT: Duration = Duration::from_secs(15);
const TRANSFER_DONE_PEER_EOF_GRACE: Duration = Duration::from_secs(5);
const DIAL_TIMEOUT_SECS: u64 = 15;

/// Final verified outcome returned on successful receiver commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiveCompletedOutcome {
    pub transfer_id_hex: String,
    pub saved_name: String,
    pub saved_path: PathBuf,
    pub collided: bool,
    pub files_verified: u32,
    pub bytes_verified: u64,
}

/// Reason category returned when a receive aborts before commit, controlling whether
/// `.hogman-part-*` staging is deleted immediately or preserved for 24 h resume.
#[derive(Debug)]
pub struct ReceiveAbortError {
    pub reason_token: &'static str,
    pub message: String,
    pub preserve_staging_for_resume: bool,
}

impl std::fmt::Display for ReceiveAbortError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ReceiveAbortError {}

struct StagedFileResume {
    verified_chunks: u32,
    verified_bytes: u64,
    hasher: blake3::Hasher,
    already_complete_and_valid: bool,
}

fn create_dir_all_confined(base: &Dir, rel_dir: &str, mode: u32) -> anyhow::Result<()> {
    let mut db = DirBuilder::new();
    db.recursive(true);
    set_unix_dir_mode(&mut db, mode);
    base.create_dir_with(rel_dir, &db)
        .with_context(|| format!("failed creating confined directory '{rel_dir}'"))?;
    Ok(())
}

/// Drops the open `staging_dir` directory handle strictly BEFORE calling
/// `dest_dir.remove_dir_all(staging_dir_name)` so Windows NTFS `RemoveDirectoryW` never fails
/// with `ERROR_SHARING_VIOLATION` (`os error 32`).
///
/// Callers MUST also have dropped any open staged file handles strictly BEFORE invoking this.
fn drop_and_remove_staging(
    dest_dir: &Dir,
    staging_dir: &mut Option<Dir>,
    staging_dir_name: &str,
    on_staging_remove: &(dyn Fn(&str) + Send + Sync),
    resume_key_hex: &str,
) {
    let _ = staging_dir.take();
    let _ = dest_dir.remove_dir_all(staging_dir_name);
    on_staging_remove(resume_key_hex);
}

fn ensure_parent_dirs_confined(base: &Dir, rel_file_path: &str) -> anyhow::Result<()> {
    if let Some((parent, _)) = rel_file_path.rsplit_once('/')
        && !parent.is_empty()
    {
        create_dir_all_confined(base, parent, 0o755)?;
    }
    Ok(())
}

/// Inspects an existing staged file inside `staging_dir`, truncates any ragged tail past
/// complete `256 KiB` chunks, and locally re-hashes the prefix with BLAKE3 (never trusting
/// unverified byte lengths).
fn inspect_staged_file_for_resume(
    staging_dir: &Dir,
    rel_path: &str,
    expected_size: u64,
    expected_file_blake3: &[u8; 32],
) -> anyhow::Result<(Option<StagedFileResume>, Option<ResumeCursor>)> {
    if expected_size == 0 {
        return Ok((None, None));
    }
    let meta = match staging_dir.symlink_metadata(rel_path) {
        Ok(m) => m,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok((None, None)),
        Err(err) => return Err(err.into()),
    };
    if !meta.is_file() || is_cap_reparse_point(&meta) {
        bail!("unexpected non-regular staged entry '{rel_path}'");
    }

    let mut opts = OpenOptions::new();
    opts.read(true).write(true);
    set_windows_open_no_reparse(&mut opts);
    let mut file = staging_dir.open_with(rel_path, &opts)?;
    let actual_len = file.metadata()?.len();
    let usable_len = actual_len.min(expected_size);
    let chunk_size = SEND_CHUNK_BYTES as u64;

    let complete_chunks_u64 = if usable_len == expected_size {
        expected_size.div_ceil(chunk_size)
    } else {
        usable_len / chunk_size
    };
    if complete_chunks_u64 == 0 {
        if actual_len > 0 {
            file.set_len(0)?;
        }
        return Ok((None, None));
    }
    let Ok(verified_chunks) = u32::try_from(complete_chunks_u64) else {
        file.set_len(0)?;
        return Ok((None, None));
    };
    let prefix_len = verified_prefix_len_bytes(expected_size, verified_chunks)?;
    if actual_len != prefix_len {
        file.set_len(prefix_len)?;
    }

    file.seek(SeekFrom::Start(0))?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; SEND_CHUNK_BYTES];
    let mut remaining = prefix_len;
    while remaining > 0 {
        let want = (remaining as usize).min(buf.len());
        let n = file.read(&mut buf[..want])?;
        if n == 0 {
            file.set_len(0)?;
            return Ok((None, None));
        }
        hasher.update(&buf[..n]);
        remaining -= n as u64;
    }

    let prefix_blake3 = *hasher.finalize().as_bytes();
    if prefix_len == expected_size && &prefix_blake3 != expected_file_blake3 {
        // Corrupt full-length staged file: truncate cleanly to 0 so sender restarts from chunk 0.
        file.set_len(0)?;
        return Ok((None, None));
    }

    let already_complete_and_valid =
        prefix_len == expected_size && &prefix_blake3 == expected_file_blake3;
    let resume = StagedFileResume {
        verified_chunks,
        verified_bytes: prefix_len,
        hasher,
        already_complete_and_valid,
    };
    let cursor = ResumeCursor {
        file_index: 0, // filled by caller
        verified_chunks,
        prefix_blake3,
    };
    Ok((Some(resume), Some(cursor)))
}

/// Parameters for [`stream_receive_over_io`] (usable directly over `EphemeralStreamIo` in
/// production AND over `tokio::io::duplex` in unit tests).
pub struct ReceiveIoParams<'a> {
    pub group_id: GroupId,
    pub sender_peer_id: Ed25519PublicKey,
    pub offer: &'a TransferOffer,
    pub dest_dir: &'a Dir,
    pub dest_dir_path: &'a Path,
    pub disk_reservation: &'a mut CrossProcessReceiveReservation,
    pub progress_tx: Option<&'a mpsc::UnboundedSender<TransferProgressEvent>>,
    pub on_staging_update: &'a (dyn Fn(SendStagingIndexEntry) + Send + Sync),
    pub on_staging_remove: &'a (dyn Fn(&str) + Send + Sync),
}

impl std::fmt::Debug for ReceiveIoParams<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReceiveIoParams")
            .field("group_id", &self.group_id.to_hex())
            .field("sender_peer_id", &self.sender_peer_id.to_hex())
            .field("offer", &self.offer)
            .field("dest_dir_path", &self.dest_dir_path)
            .finish_non_exhaustive()
    }
}

/// Runs the single full-duplex bi-stream receiver state machine strictly inside `params.dest_dir`.
pub async fn stream_receive_over_io<IO>(
    io: IO,
    params: ReceiveIoParams<'_>,
    cancel: CancellationToken,
) -> std::result::Result<ReceiveCompletedOutcome, ReceiveAbortError>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let transfer_id_hex = hex::encode(params.offer.transfer_id);
    let group_id_hex = params.group_id.to_hex();
    let sender_peer_hex = params.sender_peer_id.to_hex();

    let (mut read_half, mut write_half) = tokio::io::split(io);

    // 1. Read and strictly verify TransferManifest against offer.manifest_blake3 (`15 s` timeout)
    //    BEFORE creating any staging directory.
    let manifest = tokio::select! {
        biased;
        _ = cancel.cancelled() => {
            let _ = write_tagged_abort(
                &mut write_half,
                TransferAbort {
                    version: SEND_WIRE_VERSION,
                    transfer_id: params.offer.transfer_id,
                    reason: AbortReason::Cancelled,
                },
            )
            .await;
            let _ = write_half.shutdown().await;
            return Err(ReceiveAbortError {
                reason_token: "cancelled",
                message: "receive cancelled while reading manifest".to_owned(),
                preserve_staging_for_resume: false,
            });
        }
        res = tokio::time::timeout(
            MANIFEST_READ_TIMEOUT,
            TransferManifest::read_verified_from(&mut read_half, params.offer),
        ) => {
            match res {
                Ok(Ok(m)) => m,
                Ok(Err(err)) => {
                    let _ = write_tagged_abort(
                        &mut write_half,
                        TransferAbort {
                            version: SEND_WIRE_VERSION,
                            transfer_id: params.offer.transfer_id,
                            reason: AbortReason::ManifestMismatch,
                        },
                    )
                    .await;
                    let _ = write_half.shutdown().await;
                    return Err(ReceiveAbortError {
                        reason_token: "manifest_invalid",
                        message: format!("invalid TransferManifest: {err}"),
                        preserve_staging_for_resume: false,
                    });
                }
                Err(_) => {
                    let _ = write_half.shutdown().await;
                    return Err(ReceiveAbortError {
                        reason_token: "io_error",
                        message: "timed out waiting for TransferManifest".to_owned(),
                        preserve_staging_for_resume: false,
                    });
                }
            }
        }
    };

    // Derive deterministic resume_key from `(group_id, sender_peer_id, content_digest)` so
    // re-running `hogman send` with a fresh random `transfer_id` resumes the exact staging dir!
    let content_digest = compute_manifest_content_digest(
        params.offer.kind,
        &params.offer.root_name,
        &manifest.entries,
        &manifest.empty_dirs,
    );
    let resume_key = derive_send_resume_key(
        params.group_id.as_bytes(),
        params.sender_peer_id.as_bytes(),
        &content_digest,
    );
    let resume_key_hex = hex::encode(resume_key);
    let staging_dir_name = format!("{STAGING_DIR_PREFIX}{resume_key_hex}");

    // 2. Open or create `.hogman-part-<resume_key_hex>/` (`0700`) inside confined `dest_dir`.
    //    Held inside `Option<Dir>` so EVERY abort/commit path structurally drops the handle
    //    strictly BEFORE `dest_dir.remove_dir_all(&staging_dir_name)` (NTFS open-handle invariant).
    let mut staging_dir: Option<Dir> =
        match open_or_create_staging_dir(params.dest_dir, &staging_dir_name) {
            Ok(d) => Some(d),
            Err(err) => {
                let _ = write_tagged_abort(
                    &mut write_half,
                    TransferAbort {
                        version: SEND_WIRE_VERSION,
                        transfer_id: params.offer.transfer_id,
                        reason: AbortReason::IoError,
                    },
                )
                .await;
                let _ = write_half.shutdown().await;
                return Err(ReceiveAbortError {
                    reason_token: "io_error",
                    message: format!("failed opening confined staging directory: {err}"),
                    preserve_staging_for_resume: false,
                });
            }
        };

    let now_unix = unix_now_secs();
    let created_at_unix = crate::read_staging_dir_meta(staging_dir.as_ref().expect("staging_dir"))
        .map(|m| m.created_at_unix)
        .unwrap_or(now_unix);

    // 3. Re-hash any existing complete staged chunks locally to build ResumePlan.
    let mut resume_states: Vec<Option<StagedFileResume>> =
        Vec::with_capacity(manifest.entries.len());
    let mut cursors: Vec<ResumeCursor> = Vec::new();
    let mut total_already_verified: u64 = 0;

    for (idx, entry) in manifest.entries.iter().enumerate() {
        match inspect_staged_file_for_resume(
            staging_dir.as_ref().expect("staging_dir"),
            &entry.rel_path,
            entry.size_bytes,
            &entry.file_blake3,
        ) {
            Ok((state_opt, cursor_opt)) => {
                if let Some(ref st) = state_opt {
                    total_already_verified =
                        total_already_verified.saturating_add(st.verified_bytes);
                }
                if let Some(mut c) = cursor_opt {
                    c.file_index = idx as u32;
                    cursors.push(c);
                }
                resume_states.push(state_opt);
            }
            Err(err) => {
                drop_and_remove_staging(
                    params.dest_dir,
                    &mut staging_dir,
                    &staging_dir_name,
                    params.on_staging_remove,
                    &resume_key_hex,
                );
                let _ = write_tagged_abort(
                    &mut write_half,
                    TransferAbort {
                        version: SEND_WIRE_VERSION,
                        transfer_id: params.offer.transfer_id,
                        reason: AbortReason::IoError,
                    },
                )
                .await;
                let _ = write_half.shutdown().await;
                return Err(ReceiveAbortError {
                    reason_token: "io_error",
                    message: format!("failed inspecting staged partial file: {err}"),
                    preserve_staging_for_resume: false,
                });
            }
        }
    }

    // 4. Adjust cross-process aggregate disk reservation to remaining bytes after resume and re-check free disk!
    let remaining_bytes_needed = params
        .offer
        .total_bytes
        .saturating_sub(total_already_verified);
    let avail_bytes = match available_disk_bytes_fd(params.dest_dir) {
        Ok(b) => b,
        Err(err) => {
            drop_and_remove_staging(
                params.dest_dir,
                &mut staging_dir,
                &staging_dir_name,
                params.on_staging_remove,
                &resume_key_hex,
            );
            return Err(ReceiveAbortError {
                reason_token: "io_error",
                message: format!("failed checking free disk space: {err}"),
                preserve_staging_for_resume: false,
            });
        }
    };
    if let Err(err) = params
        .disk_reservation
        .update_and_check_headroom(avail_bytes, remaining_bytes_needed)
    {
        drop_and_remove_staging(
            params.dest_dir,
            &mut staging_dir,
            &staging_dir_name,
            params.on_staging_remove,
            &resume_key_hex,
        );
        let _ = write_tagged_abort(
            &mut write_half,
            TransferAbort {
                version: SEND_WIRE_VERSION,
                transfer_id: params.offer.transfer_id,
                reason: AbortReason::DiskFull,
            },
        )
        .await;
        let _ = write_half.shutdown().await;
        return Err(ReceiveAbortError {
            reason_token: "disk_full",
            message: err.to_string(),
            preserve_staging_for_resume: false,
        });
    }

    // Persist staging metadata (`0600`) and staging index (`0600`).
    let mut staging_meta = StagingDirMeta {
        version: 1,
        group_id: group_id_hex.clone(),
        sender_peer_id: sender_peer_hex.clone(),
        resume_key: resume_key_hex.clone(),
        root_name: params.offer.root_name.clone(),
        kind: params.offer.kind.as_str().to_owned(),
        total_bytes: params.offer.total_bytes,
        verified_bytes: total_already_verified,
        created_at_unix,
        updated_at_unix: now_unix,
    };
    if let Err(err) =
        write_staging_dir_meta(staging_dir.as_ref().expect("staging_dir"), &staging_meta)
    {
        drop_and_remove_staging(
            params.dest_dir,
            &mut staging_dir,
            &staging_dir_name,
            params.on_staging_remove,
            &resume_key_hex,
        );
        return Err(ReceiveAbortError {
            reason_token: "io_error",
            message: format!("failed writing staging metadata: {err}"),
            preserve_staging_for_resume: false,
        });
    }
    (params.on_staging_update)(SendStagingIndexEntry {
        group_id: group_id_hex.clone(),
        sender_peer_id: sender_peer_hex.clone(),
        resume_key: resume_key_hex.clone(),
        dest_dir: params.dest_dir_path.to_path_buf(),
        root_name: params.offer.root_name.clone(),
        kind: params.offer.kind.as_str().to_owned(),
        total_bytes: params.offer.total_bytes,
        verified_bytes: total_already_verified,
        created_at_unix,
        updated_at_unix: now_unix,
    });

    // 5. Send ResumePlan on R -> S.
    let resume_plan = ResumePlan {
        version: SEND_WIRE_VERSION,
        transfer_id: params.offer.transfer_id,
        cursors,
    };
    if let Err(err) = resume_plan.write_to(&mut write_half).await {
        return Err(ReceiveAbortError {
            reason_token: "io_error",
            message: format!("failed sending ResumePlan: {err}"),
            preserve_staging_for_resume: true,
        });
    }

    // 6. Receive and verify all chunks strictly in manifest order on S -> R.
    let mut total_bytes_verified = total_already_verified;
    let mut files_done = 0u32;
    let total_files = params.offer.file_count;
    let total_bytes = params.offer.total_bytes;
    let mut last_progress = Instant::now() - PROGRESS_EMIT_INTERVAL;
    let mut peeked_hdr: Option<ChunkHeader> = None;
    let mut saw_end_of_data = false;
    let mut payload_buf = vec![0u8; SEND_CHUNK_BYTES];

    for (idx, entry) in manifest.entries.iter().enumerate() {
        let file_index = idx as u32;
        if let Err(err) = ensure_parent_dirs_confined(
            staging_dir.as_ref().expect("staging_dir"),
            &entry.rel_path,
        ) {
            drop_and_remove_staging(
                params.dest_dir,
                &mut staging_dir,
                &staging_dir_name,
                params.on_staging_remove,
                &resume_key_hex,
            );
            return Err(ReceiveAbortError {
                reason_token: "io_error",
                message: format!("failed preparing staging parent directory: {err}"),
                preserve_staging_for_resume: false,
            });
        }

        let mut file_resume = resume_states[idx].take();

        // Check if file was already 100% staged & verified locally; sender skips sending chunks
        // unless its local file differed (in which case it sends chunk_index == 0).
        if let Some(ref st) = file_resume
            && st.already_complete_and_valid
        {
            let next_hdr_opt = match peeked_hdr.take() {
                Some(h) => Some(h),
                None => {
                    if saw_end_of_data {
                        None
                    } else {
                        match read_next_chunk_or_end(
                            &mut read_half,
                            &mut write_half,
                            &cancel,
                            params.offer.transfer_id,
                        )
                        .await
                        {
                            Ok(NextSenderItem::Chunk(h)) => Some(h),
                            Ok(NextSenderItem::EndOfData) => {
                                saw_end_of_data = true;
                                None
                            }
                            Err(abort) => {
                                if !abort.preserve_staging_for_resume {
                                    drop_and_remove_staging(
                                        params.dest_dir,
                                        &mut staging_dir,
                                        &staging_dir_name,
                                        params.on_staging_remove,
                                        &resume_key_hex,
                                    );
                                }
                                return Err(abort);
                            }
                        }
                    }
                }
            };
            match next_hdr_opt {
                Some(h) if h.file_index == file_index && h.chunk_index == 0 => {
                    // Sender is restarting this file cleanly from chunk 0.
                    total_bytes_verified = total_bytes_verified.saturating_sub(st.verified_bytes);
                    file_resume = None;
                    peeked_hdr = Some(h);
                }
                other => {
                    peeked_hdr = other;
                    // Already complete & verified: stamp quarantine / Windows MOTW before commit.
                    let mut opts = OpenOptions::new();
                    opts.read(true).write(true);
                    set_windows_open_no_reparse(&mut opts);
                    let f = match staging_dir
                        .as_ref()
                        .expect("staging_dir")
                        .open_with(&entry.rel_path, &opts)
                    {
                        Ok(f) => f,
                        Err(err) => {
                            drop_and_remove_staging(
                                params.dest_dir,
                                &mut staging_dir,
                                &staging_dir_name,
                                params.on_staging_remove,
                                &resume_key_hex,
                            );
                            return Err(ReceiveAbortError {
                                reason_token: "io_error",
                                message: format!(
                                    "failed opening resumed file for quarantine/MOTW: {err}"
                                ),
                                preserve_staging_for_resume: false,
                            });
                        }
                    };
                    if let Err(err) =
                        stamp_received_file_quarantine(&f, unix_now_secs().max(0) as u64)
                    {
                        drop(f);
                        drop_and_remove_staging(
                            params.dest_dir,
                            &mut staging_dir,
                            &staging_dir_name,
                            params.on_staging_remove,
                            &resume_key_hex,
                        );
                        return Err(ReceiveAbortError {
                            reason_token: "io_error",
                            message: format!("failed stamping quarantine/MOTW metadata: {err}"),
                            preserve_staging_for_resume: false,
                        });
                    }
                    drop(f);
                    files_done += 1;
                    if let Some(tx) = params.progress_tx {
                        let _ = tx.send(TransferProgressEvent::Progress {
                            transfer_id: transfer_id_hex.clone(),
                            files_done,
                            file_count: total_files,
                            bytes_done: total_bytes_verified,
                            total_bytes,
                        });
                    }
                    continue;
                }
            }
        }

        if entry.size_bytes == 0 {
            let hdr = match peeked_hdr.take() {
                Some(h) => h,
                None => {
                    if saw_end_of_data {
                        drop_and_remove_staging(
                            params.dest_dir,
                            &mut staging_dir,
                            &staging_dir_name,
                            params.on_staging_remove,
                            &resume_key_hex,
                        );
                        return Err(ReceiveAbortError {
                            reason_token: "manifest_invalid",
                            message: "sender sent END_OF_DATA before empty file chunk".to_owned(),
                            preserve_staging_for_resume: false,
                        });
                    }
                    match read_required_chunk(
                        &mut read_half,
                        &mut write_half,
                        &cancel,
                        params.offer.transfer_id,
                    )
                    .await
                    {
                        Ok(h) => h,
                        Err(abort) => {
                            if !abort.preserve_staging_for_resume {
                                drop_and_remove_staging(
                                    params.dest_dir,
                                    &mut staging_dir,
                                    &staging_dir_name,
                                    params.on_staging_remove,
                                    &resume_key_hex,
                                );
                            }
                            return Err(abort);
                        }
                    }
                }
            };
            let empty_hash = *blake3::hash(b"").as_bytes();
            if hdr.file_index != file_index
                || hdr.chunk_index != 0
                || hdr.chunk_len != 0
                || hdr.chunk_blake3 != empty_hash
                || entry.file_blake3 != empty_hash
            {
                let _ = write_tagged_abort(
                    &mut write_half,
                    TransferAbort {
                        version: SEND_WIRE_VERSION,
                        transfer_id: params.offer.transfer_id,
                        reason: AbortReason::HashMismatch,
                    },
                )
                .await;
                let _ = write_half.shutdown().await;
                drop_and_remove_staging(
                    params.dest_dir,
                    &mut staging_dir,
                    &staging_dir_name,
                    params.on_staging_remove,
                    &resume_key_hex,
                );
                return Err(ReceiveAbortError {
                    reason_token: "hash_mismatch",
                    message: format!("invalid zero-byte chunk for '{}'", entry.rel_path),
                    preserve_staging_for_resume: false,
                });
            }
            let mut opts = OpenOptions::new();
            opts.write(true).create(true).truncate(true);
            set_unix_open_mode(&mut opts, 0o644);
            let file = match staging_dir
                .as_ref()
                .expect("staging_dir")
                .open_with(&entry.rel_path, &opts)
            {
                Ok(f) => f,
                Err(err) => {
                    drop_and_remove_staging(
                        params.dest_dir,
                        &mut staging_dir,
                        &staging_dir_name,
                        params.on_staging_remove,
                        &resume_key_hex,
                    );
                    return Err(ReceiveAbortError {
                        reason_token: "io_error",
                        message: format!("failed creating empty staged file: {err}"),
                        preserve_staging_for_resume: false,
                    });
                }
            };
            if let Err(err) = stamp_received_file_quarantine(&file, unix_now_secs().max(0) as u64) {
                drop(file);
                drop_and_remove_staging(
                    params.dest_dir,
                    &mut staging_dir,
                    &staging_dir_name,
                    params.on_staging_remove,
                    &resume_key_hex,
                );
                return Err(ReceiveAbortError {
                    reason_token: "io_error",
                    message: format!("failed stamping quarantine/MOTW metadata: {err}"),
                    preserve_staging_for_resume: false,
                });
            }
            let _ = file.sync_data();
            drop(file);
            files_done += 1;
            if let Some(tx) = params.progress_tx {
                let _ = tx.send(TransferProgressEvent::Progress {
                    transfer_id: transfer_id_hex.clone(),
                    files_done,
                    file_count: total_files,
                    bytes_done: total_bytes_verified,
                    total_bytes,
                });
            }
            continue;
        }

        // Open non-empty regular file (`0644` masked by umask on Unix, ZERO execute/setuid bits!).
        let (mut expected_chunk, mut bytes_written, mut file_hasher, mut file) =
            if let Some(st) = file_resume {
                let mut opts = OpenOptions::new();
                opts.read(true).write(true).create(true);
                set_unix_open_mode(&mut opts, 0o644);
                let mut f = match staging_dir
                    .as_ref()
                    .expect("staging_dir")
                    .open_with(&entry.rel_path, &opts)
                {
                    Ok(f) => f,
                    Err(err) => {
                        drop_and_remove_staging(
                            params.dest_dir,
                            &mut staging_dir,
                            &staging_dir_name,
                            params.on_staging_remove,
                            &resume_key_hex,
                        );
                        return Err(ReceiveAbortError {
                            reason_token: "io_error",
                            message: format!("failed opening staged file for resume: {err}"),
                            preserve_staging_for_resume: false,
                        });
                    }
                };
                if let Err(err) = f.seek(SeekFrom::Start(st.verified_bytes)) {
                    drop(f);
                    drop_and_remove_staging(
                        params.dest_dir,
                        &mut staging_dir,
                        &staging_dir_name,
                        params.on_staging_remove,
                        &resume_key_hex,
                    );
                    return Err(ReceiveAbortError {
                        reason_token: "io_error",
                        message: format!("failed seeking resumed staged file: {err}"),
                        preserve_staging_for_resume: false,
                    });
                }
                (st.verified_chunks, st.verified_bytes, st.hasher, f)
            } else {
                let mut opts = OpenOptions::new();
                opts.write(true).create(true).truncate(true);
                set_unix_open_mode(&mut opts, 0o644);
                let f = match staging_dir
                    .as_ref()
                    .expect("staging_dir")
                    .open_with(&entry.rel_path, &opts)
                {
                    Ok(f) => f,
                    Err(err) => {
                        drop_and_remove_staging(
                            params.dest_dir,
                            &mut staging_dir,
                            &staging_dir_name,
                            params.on_staging_remove,
                            &resume_key_hex,
                        );
                        return Err(ReceiveAbortError {
                            reason_token: "io_error",
                            message: format!("failed creating staged file: {err}"),
                            preserve_staging_for_resume: false,
                        });
                    }
                };
                (0u32, 0u64, blake3::Hasher::new(), f)
            };

        let mut first_chunk_for_file = true;
        while bytes_written < entry.size_bytes {
            let hdr = match peeked_hdr.take() {
                Some(h) => h,
                None => {
                    if saw_end_of_data {
                        drop(file);
                        drop_and_remove_staging(
                            params.dest_dir,
                            &mut staging_dir,
                            &staging_dir_name,
                            params.on_staging_remove,
                            &resume_key_hex,
                        );
                        return Err(ReceiveAbortError {
                            reason_token: "manifest_invalid",
                            message: "sender sent END_OF_DATA before completing file".to_owned(),
                            preserve_staging_for_resume: false,
                        });
                    }
                    match read_required_chunk(
                        &mut read_half,
                        &mut write_half,
                        &cancel,
                        params.offer.transfer_id,
                    )
                    .await
                    {
                        Ok(h) => h,
                        Err(mut abort) => {
                            if abort.preserve_staging_for_resume {
                                let _ = file.sync_data();
                                drop(file);
                                staging_meta.verified_bytes = total_bytes_verified;
                                staging_meta.updated_at_unix = unix_now_secs();
                                let _ = write_staging_dir_meta(
                                    staging_dir.as_ref().expect("staging_dir"),
                                    &staging_meta,
                                );
                                (params.on_staging_update)(SendStagingIndexEntry {
                                    group_id: group_id_hex.clone(),
                                    sender_peer_id: sender_peer_hex.clone(),
                                    resume_key: resume_key_hex.clone(),
                                    dest_dir: params.dest_dir_path.to_path_buf(),
                                    root_name: params.offer.root_name.clone(),
                                    kind: params.offer.kind.as_str().to_owned(),
                                    total_bytes: params.offer.total_bytes,
                                    verified_bytes: total_bytes_verified,
                                    created_at_unix,
                                    updated_at_unix: staging_meta.updated_at_unix,
                                });
                            } else {
                                drop(file);
                                drop_and_remove_staging(
                                    params.dest_dir,
                                    &mut staging_dir,
                                    &staging_dir_name,
                                    params.on_staging_remove,
                                    &resume_key_hex,
                                );
                                abort.preserve_staging_for_resume = false;
                            }
                            return Err(abort);
                        }
                    }
                }
            };

            // Allow clean restart from chunk 0 on first chunk if sender saw prefix_blake3 mismatch.
            if first_chunk_for_file
                && expected_chunk > 0
                && hdr.file_index == file_index
                && hdr.chunk_index == 0
            {
                total_bytes_verified = total_bytes_verified.saturating_sub(bytes_written);
                bytes_written = 0;
                expected_chunk = 0;
                file_hasher = blake3::Hasher::new();
                if let Err(err) = file.set_len(0) {
                    drop(file);
                    drop_and_remove_staging(
                        params.dest_dir,
                        &mut staging_dir,
                        &staging_dir_name,
                        params.on_staging_remove,
                        &resume_key_hex,
                    );
                    return Err(ReceiveAbortError {
                        reason_token: "io_error",
                        message: format!("failed truncating staged file on restart: {err}"),
                        preserve_staging_for_resume: false,
                    });
                }
                if let Err(err) = file.seek(SeekFrom::Start(0)) {
                    drop(file);
                    drop_and_remove_staging(
                        params.dest_dir,
                        &mut staging_dir,
                        &staging_dir_name,
                        params.on_staging_remove,
                        &resume_key_hex,
                    );
                    return Err(ReceiveAbortError {
                        reason_token: "io_error",
                        message: format!("failed seeking staged file on restart: {err}"),
                        preserve_staging_for_resume: false,
                    });
                }
            }
            first_chunk_for_file = false;

            let remaining_for_file = entry.size_bytes - bytes_written;
            let expected_len = (remaining_for_file as usize).min(SEND_CHUNK_BYTES);
            if hdr.file_index != file_index
                || hdr.chunk_index != expected_chunk
                || hdr.chunk_len as usize != expected_len
                || total_bytes_verified.saturating_add(u64::from(hdr.chunk_len)) > total_bytes
            {
                drop(file);
                let _ = write_tagged_abort(
                    &mut write_half,
                    TransferAbort {
                        version: SEND_WIRE_VERSION,
                        transfer_id: params.offer.transfer_id,
                        reason: AbortReason::ManifestMismatch,
                    },
                )
                .await;
                let _ = write_half.shutdown().await;
                drop_and_remove_staging(
                    params.dest_dir,
                    &mut staging_dir,
                    &staging_dir_name,
                    params.on_staging_remove,
                    &resume_key_hex,
                );
                return Err(ReceiveAbortError {
                    reason_token: "manifest_invalid",
                    message: format!(
                        "unexpected chunk header (got file={} chunk={} len={}, expected file={} chunk={} len={})",
                        hdr.file_index,
                        hdr.chunk_index,
                        hdr.chunk_len,
                        file_index,
                        expected_chunk,
                        expected_len
                    ),
                    preserve_staging_for_resume: false,
                });
            }

            let slice = &mut payload_buf[..expected_len];
            if let Err(abort) = read_exact_guarded(
                &mut read_half,
                &mut write_half,
                slice,
                &cancel,
                params.offer.transfer_id,
            )
            .await
            {
                if abort.preserve_staging_for_resume {
                    let _ = file.sync_data();
                    drop(file);
                    staging_meta.verified_bytes = total_bytes_verified;
                    staging_meta.updated_at_unix = unix_now_secs();
                    let _ = write_staging_dir_meta(
                        staging_dir.as_ref().expect("staging_dir"),
                        &staging_meta,
                    );
                    (params.on_staging_update)(SendStagingIndexEntry {
                        group_id: group_id_hex.clone(),
                        sender_peer_id: sender_peer_hex.clone(),
                        resume_key: resume_key_hex.clone(),
                        dest_dir: params.dest_dir_path.to_path_buf(),
                        root_name: params.offer.root_name.clone(),
                        kind: params.offer.kind.as_str().to_owned(),
                        total_bytes: params.offer.total_bytes,
                        verified_bytes: total_bytes_verified,
                        created_at_unix,
                        updated_at_unix: staging_meta.updated_at_unix,
                    });
                } else {
                    drop(file);
                    drop_and_remove_staging(
                        params.dest_dir,
                        &mut staging_dir,
                        &staging_dir_name,
                        params.on_staging_remove,
                        &resume_key_hex,
                    );
                }
                return Err(abort);
            }

            // Verify chunk BLAKE3 STRICTLY BEFORE writing to disk!
            let computed_chunk_hash = *blake3::hash(slice).as_bytes();
            if computed_chunk_hash != hdr.chunk_blake3 {
                drop(file);
                let _ = write_tagged_abort(
                    &mut write_half,
                    TransferAbort {
                        version: SEND_WIRE_VERSION,
                        transfer_id: params.offer.transfer_id,
                        reason: AbortReason::HashMismatch,
                    },
                )
                .await;
                let _ = write_half.shutdown().await;
                drop_and_remove_staging(
                    params.dest_dir,
                    &mut staging_dir,
                    &staging_dir_name,
                    params.on_staging_remove,
                    &resume_key_hex,
                );
                return Err(ReceiveAbortError {
                    reason_token: "hash_mismatch",
                    message: format!(
                        "chunk BLAKE3 mismatch on '{}' chunk {}",
                        entry.rel_path, hdr.chunk_index
                    ),
                    preserve_staging_for_resume: false,
                });
            }

            if let Err(err) = file.write_all(slice) {
                drop(file);
                drop_and_remove_staging(
                    params.dest_dir,
                    &mut staging_dir,
                    &staging_dir_name,
                    params.on_staging_remove,
                    &resume_key_hex,
                );
                return Err(ReceiveAbortError {
                    reason_token: "io_error",
                    message: format!("failed writing verified chunk to staging: {err}"),
                    preserve_staging_for_resume: false,
                });
            }
            file_hasher.update(slice);
            bytes_written += expected_len as u64;
            expected_chunk = expected_chunk.saturating_add(1);
            total_bytes_verified = total_bytes_verified.saturating_add(expected_len as u64);

            if last_progress.elapsed() >= PROGRESS_EMIT_INTERVAL {
                if let Some(tx) = params.progress_tx {
                    let _ = tx.send(TransferProgressEvent::Progress {
                        transfer_id: transfer_id_hex.clone(),
                        files_done,
                        file_count: total_files,
                        bytes_done: total_bytes_verified,
                        total_bytes,
                    });
                }
                last_progress = Instant::now();
            }
        }

        // Verify final full-file BLAKE3 digest!
        if file_hasher.finalize().as_bytes() != &entry.file_blake3 {
            drop(file);
            let _ = write_tagged_abort(
                &mut write_half,
                TransferAbort {
                    version: SEND_WIRE_VERSION,
                    transfer_id: params.offer.transfer_id,
                    reason: AbortReason::HashMismatch,
                },
            )
            .await;
            let _ = write_half.shutdown().await;
            drop_and_remove_staging(
                params.dest_dir,
                &mut staging_dir,
                &staging_dir_name,
                params.on_staging_remove,
                &resume_key_hex,
            );
            return Err(ReceiveAbortError {
                reason_token: "hash_mismatch",
                message: format!("final file BLAKE3 mismatch on '{}'", entry.rel_path),
                preserve_staging_for_resume: false,
            });
        }

        // Stamp platform untrusted-origin metadata (macOS `com.apple.quarantine` or Windows
        // TOCTOU-proof NTFS `:Zone.Identifier` `ZoneId=3` MOTW) directly on the open file handle
        // strictly BEFORE commit!
        if let Err(err) = stamp_received_file_quarantine(&file, unix_now_secs().max(0) as u64) {
            drop(file);
            let _ = write_tagged_abort(
                &mut write_half,
                TransferAbort {
                    version: SEND_WIRE_VERSION,
                    transfer_id: params.offer.transfer_id,
                    reason: AbortReason::IoError,
                },
            )
            .await;
            let _ = write_half.shutdown().await;
            drop_and_remove_staging(
                params.dest_dir,
                &mut staging_dir,
                &staging_dir_name,
                params.on_staging_remove,
                &resume_key_hex,
            );
            return Err(ReceiveAbortError {
                reason_token: "io_error",
                message: format!(
                    "failed stamping quarantine/MOTW metadata on '{}': {err}",
                    entry.rel_path
                ),
                preserve_staging_for_resume: false,
            });
        }

        if let Err(err) = file.sync_data() {
            drop(file);
            drop_and_remove_staging(
                params.dest_dir,
                &mut staging_dir,
                &staging_dir_name,
                params.on_staging_remove,
                &resume_key_hex,
            );
            return Err(ReceiveAbortError {
                reason_token: "io_error",
                message: format!("failed syncing staged file: {err}"),
                preserve_staging_for_resume: false,
            });
        }
        drop(file);

        files_done += 1;
        if let Some(tx) = params.progress_tx {
            let _ = tx.send(TransferProgressEvent::Progress {
                transfer_id: transfer_id_hex.clone(),
                files_done,
                file_count: total_files,
                bytes_done: total_bytes_verified,
                total_bytes,
            });
        }
        last_progress = Instant::now();
    }

    // 7. Require exact `0x02 END_OF_DATA` (ZERO trailing chunks or unexpected bytes!).
    let trailing_err = if peeked_hdr.is_some() {
        Some("sender transmitted trailing chunk beyond declared manifest".to_owned())
    } else if !saw_end_of_data {
        match read_next_chunk_or_end(
            &mut read_half,
            &mut write_half,
            &cancel,
            params.offer.transfer_id,
        )
        .await
        {
            Ok(NextSenderItem::EndOfData) => None,
            Ok(NextSenderItem::Chunk(_)) => {
                Some("sender transmitted trailing bytes beyond declared manifest".to_owned())
            }
            Err(abort) => {
                if !abort.preserve_staging_for_resume {
                    drop_and_remove_staging(
                        params.dest_dir,
                        &mut staging_dir,
                        &staging_dir_name,
                        params.on_staging_remove,
                        &resume_key_hex,
                    );
                }
                return Err(abort);
            }
        }
    } else {
        None
    };

    if let Some(msg) = trailing_err {
        let _ = write_tagged_abort(
            &mut write_half,
            TransferAbort {
                version: SEND_WIRE_VERSION,
                transfer_id: params.offer.transfer_id,
                reason: AbortReason::ManifestMismatch,
            },
        )
        .await;
        let _ = write_half.shutdown().await;
        drop_and_remove_staging(
            params.dest_dir,
            &mut staging_dir,
            &staging_dir_name,
            params.on_staging_remove,
            &resume_key_hex,
        );
        return Err(ReceiveAbortError {
            reason_token: "manifest_invalid",
            message: msg,
            preserve_staging_for_resume: false,
        });
    }

    // 8. Create declared empty directories inside staging (`0755` masked by umask on Unix).
    for empty_dir in &manifest.empty_dirs {
        if let Err(err) = create_dir_all_confined(
            staging_dir.as_ref().expect("staging_dir"),
            empty_dir,
            0o755,
        ) {
            drop_and_remove_staging(
                params.dest_dir,
                &mut staging_dir,
                &staging_dir_name,
                params.on_staging_remove,
                &resume_key_hex,
            );
            return Err(ReceiveAbortError {
                reason_token: "io_error",
                message: format!("failed creating empty directory '{empty_dir}': {err}"),
                preserve_staging_for_resume: false,
            });
        }
    }

    // 9. Atomic non-clobbering commit inside confined `dest_dir` (+ macOS directory FD quarantine!).
    //    Pass `staging_dir` BY VALUE so `commit_staged_transfer` drops every open directory handle
    //    strictly BEFORE calling `dest_dir.remove_dir_all(&staging_dir_name)` on NTFS!
    let (saved_name, collided) = commit_staged_transfer(
        params.dest_dir,
        staging_dir.take().expect("staging_dir"),
        &staging_dir_name,
        params.offer.kind,
        &params.offer.root_name,
    )
    .map_err(|mut err| {
        if err.staging_intact {
            if let Some(ref sd) = err.staging_dir {
                staging_meta.verified_bytes = total_bytes_verified;
                staging_meta.updated_at_unix = unix_now_secs();
                let _ = write_staging_dir_meta(sd, &staging_meta);
            }
            (params.on_staging_update)(SendStagingIndexEntry {
                group_id: group_id_hex.clone(),
                sender_peer_id: sender_peer_hex.clone(),
                resume_key: resume_key_hex.clone(),
                dest_dir: params.dest_dir_path.to_path_buf(),
                root_name: params.offer.root_name.clone(),
                kind: params.offer.kind.as_str().to_owned(),
                total_bytes: params.offer.total_bytes,
                verified_bytes: total_bytes_verified,
                created_at_unix,
                updated_at_unix: staging_meta.updated_at_unix,
            });
        } else {
            drop(err.staging_dir.take());
            let _ = params.dest_dir.remove_dir_all(&staging_dir_name);
            (params.on_staging_remove)(&resume_key_hex);
        }
        ReceiveAbortError {
            reason_token: "io_error",
            message: format!("failed atomic non-clobbering commit: {}", err.message),
            preserve_staging_for_resume: err.staging_intact,
        }
    })?;

    // Remove staging index entry and release in-flight disk reservation immediately after commit
    // BEFORE waiting for the sender to acknowledge TransferDone.
    (params.on_staging_remove)(&resume_key_hex);
    let _ = params.disk_reservation.update_reserved(0);

    // 10. Send TransferDone::Verified on R -> S and shut down write half.
    let done = TransferDone {
        version: SEND_WIRE_VERSION,
        transfer_id: params.offer.transfer_id,
        status: DoneStatus::Verified,
        verified_files: params.offer.file_count,
        verified_bytes: params.offer.total_bytes,
        abort_reason: None,
    };
    let done_sent = done.write_to(&mut write_half).await.is_ok();
    let _ = write_half.shutdown().await;

    let saved_path = params.dest_dir_path.join(&saved_name);
    if let Some(tx) = params.progress_tx {
        let _ = tx.send(TransferProgressEvent::Completed {
            transfer_id: transfer_id_hex.clone(),
            files_verified: params.offer.file_count,
            bytes_verified: params.offer.total_bytes,
            saved_path: Some(saved_path.clone()),
            collided,
        });
    }

    // Wait (strictly bounded) for sender to observe TransferDone and close its write half cleanly
    // so dropping `io` never resets the IPC/QUIC pipe ahead of the final `TransferDone` bytes.
    if done_sent {
        let mut eof_probe = [0u8; 16];
        let _ = tokio::time::timeout(TRANSFER_DONE_PEER_EOF_GRACE, async {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => {}
                _ = async {
                    while let Ok(n) = read_half.read(&mut eof_probe).await {
                        if n == 0 {
                            break;
                        }
                    }
                } => {}
            }
        })
        .await;
    }

    Ok(ReceiveCompletedOutcome {
        transfer_id_hex,
        saved_name,
        saved_path,
        collided,
        files_verified: params.offer.file_count,
        bytes_verified: params.offer.total_bytes,
    })
}

/// Parameters for executing a full accepted pull-only receive via Core Primitive #3 (`ephemeral_stream_dial`).
pub struct ReceiverAcceptParams {
    pub state_dir: PathBuf,
    pub ipc_path: PathBuf,
    pub offer_record: PendingOfferRecord,
    pub dest_dir: PathBuf,
    pub sender_label: String,
}

impl std::fmt::Debug for ReceiverAcceptParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReceiverAcceptParams")
            .field("offer_record", &self.offer_record)
            .field("dest_dir", &self.dest_dir)
            .field("sender_label", &self.sender_label)
            .finish_non_exhaustive()
    }
}

/// Accepts a pending `hogman.send` offer with full accept-time TOCTOU re-checks, immediate
/// `PoboxEnvelopeStore::delete` wipe & replay tombstone, `cap-std` + `hard_link` pre-validation,
/// cross-process OS advisory lockfile reservation, and direct-only ephemeral `ALPN_STREAM` dial.
pub async fn run_receiver_accept(
    params: ReceiverAcceptParams,
    progress_tx: Option<mpsc::UnboundedSender<TransferProgressEvent>>,
    cancel: CancellationToken,
) -> anyhow::Result<ReceiveCompletedOutcome> {
    let now = unix_now_secs();
    let offer_rec = params.offer_record;
    let transfer_id_hex = offer_rec.transfer_id_hex();

    // 1. Startup / pre-accept staging sweep (purges expired >24h & revoked-sender staging dirs).
    let _ = purge_stale_and_revoked_staging(&params.state_dir, now);

    // 2. Accept-time TOCTOU re-check against verified Layer-0 AuthorityState.
    {
        let mut store = ClientStore::open_readonly(params.state_dir.clone())?;
        let Some(rec) = store.get_pen(&offer_rec.group_id).cloned() else {
            let _ = wipe_signal_blob(
                &params.state_dir,
                &offer_rec.group_id,
                &offer_rec.sender_peer_id,
                &offer_rec.msg_id,
            );
            bail!("pen '{}' is no longer present", offer_rec.pen_slug);
        };
        if !matches!(rec.status, PenLifecycleStatus::Active) {
            let _ = wipe_signal_blob(
                &params.state_dir,
                &offer_rec.group_id,
                &offer_rec.sender_peer_id,
                &offer_rec.msg_id,
            );
            bail!("pen '{}' is not active", offer_rec.pen_slug);
        }
        let authority = store
            .load_pen_authority_log(&offer_rec.group_id)?
            .ok_or_else(|| {
                anyhow::anyhow!("no verified authority log for pen '{}'", offer_rec.pen_slug)
            })?;
        if !is_authorized_transfer_peer(&authority, &rec.device_pubkey, &offer_rec.sender_peer_id) {
            let _ = wipe_signal_blob(
                &params.state_dir,
                &offer_rec.group_id,
                &offer_rec.sender_peer_id,
                &offer_rec.msg_id,
            );
            bail!(
                "refusing transfer: sender {} is no longer an active authorized device in pen '{}'",
                params.sender_label,
                offer_rec.pen_slug
            );
        }
    }

    if offer_rec.expires_at_unix <= now {
        let _ = wipe_signal_blob(
            &params.state_dir,
            &offer_rec.group_id,
            &offer_rec.sender_peer_id,
            &offer_rec.msg_id,
        );
        bail!("transfer offer {transfer_id_hex} has expired");
    }

    // 3. Immediately wipe & replay-tombstone the offer blob so `stream_token` is scrubbed from disk!
    let _ = wipe_signal_blob(
        &params.state_dir,
        &offer_rec.group_id,
        &offer_rec.sender_peer_id,
        &offer_rec.msg_id,
    )?;

    // 4. Validate & confine destination directory + probe atomic `hard_link` support.
    let cap_dest_dir = open_validated_receive_dir(&params.dest_dir, &params.state_dir)?;
    let _ = sweep_expired_partials_in_dir(&cap_dest_dir, now);

    // 5. Acquire cross-process OS advisory lockfile reservation (`<= 4` concurrent receives +
    //    aggregate `in_flight_reserved_bytes + 64 MiB` disk headroom).
    let mut disk_reservation = CrossProcessReceiveReservation::acquire(
        &params.state_dir,
        &transfer_id_hex,
        &cap_dest_dir,
        offer_rec.offer.total_bytes,
    )?;

    // 6. Dial sender's ephemeral `ALPN_STREAM` direct-only (`allow_relay = false`).
    let dial_params = EphemeralDialParams {
        group_id: offer_rec.group_id,
        target_peer: offer_rec.sender_peer_id,
        token: offer_rec.stream_token,
        allow_relay: false,
        timeout_secs: Some(DIAL_TIMEOUT_SECS),
    };
    let (dial_info, io) = tokio::select! {
        biased;
        _ = cancel.cancelled() => {
            bail!("receive cancelled before connecting");
        }
        res = ephemeral_stream_dial(&params.ipc_path, dial_params) => {
            res.map_err(|err| match err {
                EphemeralStreamClientError::DirectRequired(_) => {
                    anyhow::anyhow!("{}", format_direct_barrier_timeout_error(&params.sender_label))
                }
                EphemeralStreamClientError::Timeout(_) => {
                    anyhow::anyhow!("{}", format_handshake_timeout_error(&params.sender_label))
                }
                EphemeralStreamClientError::Denied(_) => {
                    anyhow::anyhow!(
                        "{} is no longer waiting to send this transfer (offer expired, cancelled, or already accepted)",
                        params.sender_label
                    )
                }
                EphemeralStreamClientError::Revoked(msg) => {
                    anyhow::anyhow!("transfer rejected: {msg}")
                }
                other => anyhow::anyhow!("failed dialing sender ephemeral stream: {other}"),
            })?
        }
    };

    // Defense-in-depth direct-only check.
    if dial_info.relayed {
        bail!("{}", format_direct_barrier_timeout_error(&params.sender_label));
    }

    let state_dir_for_upd = params.state_dir.clone();
    let on_staging_update = move |entry: SendStagingIndexEntry| {
        upsert_send_staging_index_entry(&state_dir_for_upd, entry);
    };
    let state_dir_for_rem = params.state_dir.clone();
    let on_staging_remove = move |resume_key: &str| {
        remove_send_staging_index_entry(&state_dir_for_rem, resume_key);
    };

    // 7. Run the confined single-bi-stream receiver state machine.
    let res = stream_receive_over_io(
        io,
        ReceiveIoParams {
            group_id: offer_rec.group_id,
            sender_peer_id: offer_rec.sender_peer_id,
            offer: &offer_rec.offer,
            dest_dir: &cap_dest_dir,
            dest_dir_path: &params.dest_dir,
            disk_reservation: &mut disk_reservation,
            progress_tx: progress_tx.as_ref(),
            on_staging_update: &on_staging_update,
            on_staging_remove: &on_staging_remove,
        },
        cancel,
    )
    .await;

    match res {
        Ok(outcome) => Ok(outcome),
        Err(abort) => {
            if let Some(ref tx) = progress_tx {
                let _ = tx.send(TransferProgressEvent::Failed {
                    transfer_id: transfer_id_hex,
                    reason: abort.reason_token.to_owned(),
                    message: abort.message.clone(),
                });
            }
            bail!("{}", abort.message);
        }
    }
}

enum NextSenderItem {
    Chunk(ChunkHeader),
    EndOfData,
}

async fn read_next_chunk_or_end<R, W>(
    read_half: &mut R,
    write_half: &mut W,
    cancel: &CancellationToken,
    transfer_id: [u8; 16],
) -> std::result::Result<NextSenderItem, ReceiveAbortError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let tag_res = tokio::select! {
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
            return Err(ReceiveAbortError {
                reason_token: "cancelled",
                message: "receive cancelled".to_owned(),
                preserve_staging_for_resume: false,
            });
        }
        r = read_sender_data_tag(read_half) => r,
    };

    let tag = match tag_res {
        Ok(t) => t,
        Err(crate::SendError::Framing(msg)) => {
            return Err(ReceiveAbortError {
                reason_token: "manifest_invalid",
                message: msg,
                preserve_staging_for_resume: false,
            });
        }
        Err(err) => {
            return Err(ReceiveAbortError {
                reason_token: "io_error",
                message: format!(
                    "transfer stream interrupted ({err}); verified progress preserved for 24h resume"
                ),
                preserve_staging_for_resume: true,
            });
        }
    };

    match tag {
        SenderDataFrameTag::EndOfData => Ok(NextSenderItem::EndOfData),
        SenderDataFrameTag::Abort => {
            let abort_msg = TransferAbort::read_from(read_half).await.ok();
            let reason = abort_msg
                .map(|a| a.reason.as_str())
                .unwrap_or("cancelled");
            Err(ReceiveAbortError {
                reason_token: reason,
                message: format!("sender aborted transfer ({reason})"),
                preserve_staging_for_resume: false,
            })
        }
        SenderDataFrameTag::Chunk => {
            let hdr_res = tokio::select! {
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
                    return Err(ReceiveAbortError {
                        reason_token: "cancelled",
                        message: "receive cancelled".to_owned(),
                        preserve_staging_for_resume: false,
                    });
                }
                r = ChunkHeader::read_from(read_half) => r,
            };
            match hdr_res {
                Ok(h) => Ok(NextSenderItem::Chunk(h)),
                Err(crate::SendError::Framing(msg)) => Err(ReceiveAbortError {
                    reason_token: "manifest_invalid",
                    message: format!("malformed chunk header: {msg}"),
                    preserve_staging_for_resume: false,
                }),
                Err(err) => Err(ReceiveAbortError {
                    reason_token: "io_error",
                    message: format!("error reading chunk header: {err}"),
                    preserve_staging_for_resume: true,
                }),
            }
        }
    }
}

async fn read_required_chunk<R, W>(
    read_half: &mut R,
    write_half: &mut W,
    cancel: &CancellationToken,
    transfer_id: [u8; 16],
) -> std::result::Result<ChunkHeader, ReceiveAbortError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    match read_next_chunk_or_end(read_half, write_half, cancel, transfer_id).await? {
        NextSenderItem::Chunk(h) => Ok(h),
        NextSenderItem::EndOfData => Err(ReceiveAbortError {
            reason_token: "manifest_invalid",
            message: "sender sent END_OF_DATA before completing transfer".to_owned(),
            preserve_staging_for_resume: false,
        }),
    }
}

async fn read_exact_guarded<R, W>(
    read_half: &mut R,
    write_half: &mut W,
    buf: &mut [u8],
    cancel: &CancellationToken,
    transfer_id: [u8; 16],
) -> std::result::Result<(), ReceiveAbortError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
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
            Err(ReceiveAbortError {
                reason_token: "cancelled",
                message: "receive cancelled".to_owned(),
                preserve_staging_for_resume: false,
            })
        }
        res = read_half.read_exact(buf) => match res {
            Ok(_) => Ok(()),
            Err(err) => Err(ReceiveAbortError {
                reason_token: "io_error",
                message: format!("data stream interrupted while reading chunk payload: {err}"),
                preserve_staging_for_resume: true,
            }),
        }
    }
}

fn open_or_create_staging_dir(dest_dir: &Dir, staging_dir_name: &str) -> anyhow::Result<Dir> {
    let mut db = DirBuilder::new();
    set_unix_dir_mode(&mut db, 0o700);
    match dest_dir.create_dir_with(staging_dir_name, &db) {
        Ok(()) => {}
        Err(err) if err.kind() == ErrorKind::AlreadyExists => {
            let meta = dest_dir.symlink_metadata(staging_dir_name)?;
            if !meta.is_dir() || is_cap_reparse_point(&meta) {
                bail!("existing staging path '{staging_dir_name}' is not a regular directory");
            }
        }
        Err(err) => return Err(err.into()),
    }
    let dir = dest_dir.open_dir(staging_dir_name)?;
    Ok(dir)
}

/// Structured failure returned by [`commit_staged_transfer`] indicating whether staging
/// remained cleanly intact for verified resume after rolling back any partial folder moves.
///
/// When `staging_intact == true`, `staging_dir` is returned so the caller can persist `.meta.json`;
/// when `staging_intact == false`, every open handle inside staging has ALREADY been dropped so
/// the caller can safely execute `dest_dir.remove_dir_all(staging_dir_name)` on Windows NTFS.
#[derive(Debug)]
pub(crate) struct CommitTransferError {
    pub(crate) message: String,
    pub(crate) staging_intact: bool,
    pub(crate) staging_dir: Option<Dir>,
}

impl std::fmt::Display for CommitTransferError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for CommitTransferError {}

/// Performs atomic non-clobbering finalization inside confined `dest_dir`, consuming `staging_dir`
/// by value so every open directory handle is strictly dropped BEFORE `remove_dir_all`.
fn commit_staged_transfer(
    dest_dir: &Dir,
    staging_dir: Dir,
    staging_dir_name: &str,
    kind: TransferKind,
    root_name: &str,
) -> std::result::Result<(String, bool), CommitTransferError> {
    commit_staged_transfer_with_ops(
        dest_dir,
        staging_dir,
        staging_dir_name,
        kind,
        root_name,
        |staged_root, claimed_dir, child| staged_root.rename(child, claimed_dir, child),
        |dir| stamp_received_dir_quarantine(dir, unix_now_secs().max(0) as u64),
    )
}

/// Testable core of [`commit_staged_transfer`] accepting custom folder-child rename and
/// directory-quarantine callbacks so unit tests can inject mid-folder failures cleanly.
pub(crate) fn commit_staged_transfer_with_ops<FRename, FQuarantine>(
    dest_dir: &Dir,
    staging_dir: Dir,
    staging_dir_name: &str,
    kind: TransferKind,
    root_name: &str,
    mut rename_child: FRename,
    mut stamp_dir_quarantine: FQuarantine,
) -> std::result::Result<(String, bool), CommitTransferError>
where
    FRename: FnMut(&Dir, &Dir, &OsString) -> std::io::Result<()>,
    FQuarantine: FnMut(&Dir) -> std::io::Result<()>,
{
    match kind {
        TransferKind::File => {
            let mut committed_name = None;
            let mut collided = false;
            for n in 0..=MAX_COLLISION_SUFFIX {
                let candidate = collision_candidate_name(root_name, TransferKind::File, n);
                match staging_dir.hard_link(root_name, dest_dir, &candidate) {
                    Ok(()) => {
                        committed_name = Some(candidate);
                        collided = n > 0;
                        break;
                    }
                    Err(err) if err.kind() == ErrorKind::AlreadyExists => continue,
                    Err(err) => {
                        return Err(CommitTransferError {
                            message: err.to_string(),
                            staging_intact: true,
                            staging_dir: Some(staging_dir),
                        });
                    }
                }
            }
            let Some(saved_name) = committed_name else {
                return Err(CommitTransferError {
                    message: format!(
                        "exceeded {MAX_COLLISION_SUFFIX} collision suffixes for '{root_name}'"
                    ),
                    staging_intact: true,
                    staging_dir: Some(staging_dir),
                });
            };
            let _ = staging_dir.remove_file(root_name);
            // MUST drop `staging_dir` strictly BEFORE NTFS `RemoveDirectoryW`!
            drop(staging_dir);
            let _ = dest_dir.remove_dir_all(staging_dir_name);
            Ok((saved_name, collided))
        }
        TransferKind::Folder => {
            let mut db = DirBuilder::new();
            set_unix_dir_mode(&mut db, 0o755);
            let mut claimed_name = None;
            let mut collided = false;
            for n in 0..=MAX_COLLISION_SUFFIX {
                let candidate = collision_candidate_name(root_name, TransferKind::Folder, n);
                match dest_dir.create_dir_with(&candidate, &db) {
                    Ok(()) => {
                        claimed_name = Some(candidate);
                        collided = n > 0;
                        break;
                    }
                    Err(err) if err.kind() == ErrorKind::AlreadyExists => continue,
                    Err(err) => {
                        return Err(CommitTransferError {
                            message: err.to_string(),
                            staging_intact: true,
                            staging_dir: Some(staging_dir),
                        });
                    }
                }
            }
            let Some(saved_name) = claimed_name else {
                return Err(CommitTransferError {
                    message: format!(
                        "exceeded {MAX_COLLISION_SUFFIX} collision suffixes for '{root_name}'"
                    ),
                    staging_intact: true,
                    staging_dir: Some(staging_dir),
                });
            };

            let claimed_dir = match dest_dir.open_dir(&saved_name) {
                Ok(dir) => dir,
                Err(err) => {
                    let _ = dest_dir.remove_dir(&saved_name);
                    return Err(CommitTransferError {
                        message: format!("failed opening claimed directory '{saved_name}': {err}"),
                        staging_intact: true,
                        staging_dir: Some(staging_dir),
                    });
                }
            };

            let staged_root = staging_dir.open_dir(root_name).ok();
            let mut moved_children: Vec<OsString> = Vec::new();
            let rollback_claimed_folder =
                |claimed: Dir, staged: Option<Dir>, moved: &[OsString]| -> bool {
                    let mut all_restored = true;
                    if let Some(ref sr) = staged {
                        for child in moved.iter().rev() {
                            if claimed.rename(child, sr, child).is_err() {
                                all_restored = false;
                            }
                        }
                    } else if !moved.is_empty() {
                        all_restored = false;
                    }
                    drop(claimed);
                    drop(staged);
                    if dest_dir.remove_dir(&saved_name).is_err() {
                        let _ = dest_dir.remove_dir_all(&saved_name);
                    }
                    all_restored
                };

            let make_err = |message: String, intact: bool, sd: Dir| -> CommitTransferError {
                let returned_sd = if intact {
                    Some(sd)
                } else {
                    drop(sd);
                    None
                };
                CommitTransferError {
                    message,
                    staging_intact: intact,
                    staging_dir: returned_sd,
                }
            };

            if let Some(sr) = staged_root {
                let entries = match sr.entries() {
                    Ok(it) => it,
                    Err(err) => {
                        let intact =
                            rollback_claimed_folder(claimed_dir, Some(sr), &moved_children);
                        return Err(make_err(
                            format!("failed listing staged folder '{root_name}': {err}"),
                            intact,
                            staging_dir,
                        ));
                    }
                };
                let mut children: Vec<OsString> = Vec::new();
                for entry_res in entries {
                    match entry_res {
                        Ok(entry) => children.push(entry.file_name()),
                        Err(err) => {
                            let intact =
                                rollback_claimed_folder(claimed_dir, Some(sr), &moved_children);
                            return Err(make_err(
                                format!(
                                    "failed reading staged folder entry in '{root_name}': {err}"
                                ),
                                intact,
                                staging_dir,
                            ));
                        }
                    }
                }
                children.sort();
                for child_name in children {
                    if let Err(err) = rename_child(&sr, &claimed_dir, &child_name) {
                        let intact =
                            rollback_claimed_folder(claimed_dir, Some(sr), &moved_children);
                        return Err(make_err(
                            format!(
                                "failed moving staged entry '{}' into '{saved_name}': {err}",
                                child_name.to_string_lossy()
                            ),
                            intact,
                            staging_dir,
                        ));
                    }
                    moved_children.push(child_name);
                }

                // Stamp platform directory quarantine directly on the claimed top-level directory
                // handle (`@swinherd` `#6274`)! Fails closed and rolls back moved children on error.
                if let Err(err) = stamp_dir_quarantine(&claimed_dir) {
                    let intact = rollback_claimed_folder(claimed_dir, Some(sr), &moved_children);
                    return Err(make_err(
                        format!(
                            "failed stamping directory quarantine on received directory '{saved_name}': {err}"
                        ),
                        intact,
                        staging_dir,
                    ));
                }
                // MUST drop ALL open handles (`claimed_dir`, `sr`, `staging_dir`) strictly BEFORE
                // NTFS `RemoveDirectoryW`!
                drop(claimed_dir);
                drop(sr);
            } else {
                if let Err(err) = stamp_dir_quarantine(&claimed_dir) {
                    let intact = rollback_claimed_folder(claimed_dir, None, &moved_children);
                    return Err(make_err(
                        format!(
                            "failed stamping directory quarantine on received directory '{saved_name}': {err}"
                        ),
                        intact,
                        staging_dir,
                    ));
                }
                drop(claimed_dir);
            }

            drop(staging_dir);
            let _ = dest_dir.remove_dir_all(staging_dir_name);
            Ok((saved_name, collided))
        }
    }
}
