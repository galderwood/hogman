//! Confined static folder HTTP server built on `cap-std 4.0.3`.
//!
//! Security contracts (V1 parity + V2 Blueprint Section 4.3.3):
//! - All filesystem access is strictly confined to a `cap_std::fs::Dir` handle.
//! - Pre-rejects `:`, `\`, NUL (`\0`), `..`, and non-root trailing `/` segments
//!   BEFORE touching the filesystem.
//! - Component-wise `noDotfiles` check rejects any path component — AND any
//!   intra-folder symlink target component — starting with `.` (blocks `.git`,
//!   `.git/config`, `.env`, etc.) as well as symlinks escaping the root directory.
//! - On Unix, opens regular files with `O_NONBLOCK | O_NOFOLLOW` via
//!   `cap_std::fs::OpenOptionsExt::custom_flags` and asserts
//!   `metadata.file_type().is_file()` before reading, defeating planted FIFO
//!   deadlocks and TOCTOU symlink swaps cleanly.
//! - Enforces mandatory `Content-Disposition: attachment` for active web types
//!   (`.html`, `.htm`, `.xhtml`, `.svg`, `.xml`, `.js`, `.mjs`),
//!   `Content-Security-Policy: sandbox allow-downloads; default-src 'none'; style-src 'unsafe-inline'`,
//!   `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`,
//!   `Origin-Agent-Cluster: ?1`, and zero `Set-Cookie` headers.
//! - Supports single-range-only `Range:` requests (`206 Partial Content`), rejecting
//!   multi-range amplification with `416 Range Not Satisfiable`, and streams file
//!   bytes in bounded `64 KiB` chunks with cancellation support.

use std::fmt;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use bytes::Bytes;
use cap_std::fs::{Dir, OpenOptions};
use futures_util::stream;
use http::{HeaderMap, HeaderValue, Method, Response, StatusCode, header};
use http_body_util::{BodyExt, Full, StreamBody, combinators::BoxBody};
use hyper::body::Frame;
use tokio::sync::OwnedSemaphorePermit;
use tokio_util::sync::CancellationToken;

#[cfg(unix)]
use crate::sidecar::{unix_o_nofollow, unix_o_nonblock};
use crate::{HostdError, Result};

/// Maximum symlink hops permitted while walking intra-folder relative symlinks.
const MAX_SYMLINK_HOPS: usize = 16;

/// Bounded streaming read chunk size (`64 KiB`).
const STREAM_CHUNK_BYTES: usize = 64 * 1024;

/// Mandatory sandbox Content-Security-Policy applied to all static folder responses.
pub const FOLDER_SANDBOX_CSP: &str =
    "sandbox allow-downloads; default-src 'none'; style-src 'unsafe-inline'";

/// Boxed HTTP response body type shared between static folder and reverse proxy handlers.
pub type HostdBody = BoxBody<Bytes, HostdError>;

/// Helper wrapping a complete byte buffer in [`HostdBody`].
pub fn full_body(bytes: impl Into<Bytes>) -> HostdBody {
    Full::new(bytes.into())
        .map_err(|never| match never {})
        .boxed()
}

/// Helper wrapping an empty response body in [`HostdBody`].
pub fn empty_body() -> HostdBody {
    full_body(Bytes::new())
}

/// Confined static folder handler backed by `cap_std::fs::Dir`.
pub struct ConfinedFolderServer {
    root: Arc<Dir>,
    allow_directory_listing: bool,
}

impl fmt::Debug for ConfinedFolderServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConfinedFolderServer")
            .field("allow_directory_listing", &self.allow_directory_listing)
            .finish_non_exhaustive()
    }
}

impl ConfinedFolderServer {
    /// Validates `root_dir` against sensitive/dot-prefixed root bans and symlink traversal
    /// (component-wise + `O_NOFOLLOW` on Unix) using default policy and returns a confined
    /// `cap-std` folder handler.
    pub fn open(root_dir: &Path, allow_directory_listing: bool) -> Result<Self> {
        Self::open_with_policy(
            root_dir,
            allow_directory_listing,
            &crate::config::TargetValidationPolicy::default(),
        )
    }

    /// Validates `root_dir` against `policy` (including `forbidden_folder_roots`, dot-prefixed
    /// components, `$HOME`, system sensitive dirs, and symlink traversal) and returns a
    /// confined `cap-std` folder handler.
    pub fn open_with_policy(
        root_dir: &Path,
        allow_directory_listing: bool,
        policy: &crate::config::TargetValidationPolicy,
    ) -> Result<Self> {
        let dir = crate::config::open_validated_folder_dir(root_dir, policy)?;
        Ok(Self {
            root: Arc::new(dir),
            allow_directory_listing,
        })
    }

    /// Serves a single `GET` or `HEAD` request against the confined folder.
    pub async fn serve_request(
        &self,
        method: &Method,
        raw_uri_path: &str,
        req_headers: &HeaderMap,
        cancel: CancellationToken,
    ) -> Response<HostdBody> {
        self.serve_request_with_permit(method, raw_uri_path, req_headers, cancel, None)
            .await
    }

    /// Serves a single `GET` or `HEAD` request against the confined folder, holding
    /// `share_permit` inside any streaming file body for its entire lifetime until EOF
    /// or cancellation.
    pub async fn serve_request_with_permit(
        &self,
        method: &Method,
        raw_uri_path: &str,
        req_headers: &HeaderMap,
        cancel: CancellationToken,
        share_permit: Option<OwnedSemaphorePermit>,
    ) -> Response<HostdBody> {
        if *method != Method::GET && *method != Method::HEAD {
            let mut resp = plain_response(StatusCode::METHOD_NOT_ALLOWED, "method not allowed\n");
            resp.headers_mut()
                .insert(header::ALLOW, HeaderValue::from_static("GET, HEAD"));
            return resp;
        }
        let is_head = *method == Method::HEAD;

        let parsed_segments = match decode_and_validate_request_path(raw_uri_path) {
            Ok(segs) => segs,
            Err(PathRejectReason::BadRequest) => {
                return plain_response(StatusCode::BAD_REQUEST, "invalid path\n");
            }
            Err(PathRejectReason::Forbidden) => {
                return plain_response(StatusCode::NOT_FOUND, "not found\n");
            }
        };

        let range_header = req_headers
            .get(header::RANGE)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);

        let root = Arc::clone(&self.root);
        let allow_listing = self.allow_directory_listing;

        // Run filesystem metadata walk + non-blocking open inside spawn_blocking so
        // async executor threads are never blocked on disk I/O.
        let open_outcome = tokio::task::spawn_blocking(move || {
            open_confined_target(&root, &parsed_segments, allow_listing)
        })
        .await;

        let target = match open_outcome {
            Ok(Ok(t)) => t,
            Ok(Err(FolderError::NotFound)) => {
                return plain_response(StatusCode::NOT_FOUND, "not found\n");
            }
            Ok(Err(FolderError::Forbidden)) => {
                return plain_response(StatusCode::FORBIDDEN, "forbidden\n");
            }
            Ok(Err(FolderError::Io(err))) => {
                tracing::warn!(%err, "static folder filesystem error");
                return plain_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal filesystem error\n",
                );
            }
            Err(_) => {
                return plain_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal filesystem error\n",
                );
            }
        };

        match target {
            OpenedTarget::Directory {
                display_path,
                entries,
            } => {
                let html = render_directory_listing(&display_path, &entries);
                let len = html.len();
                let mut builder = Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
                    .header(header::CONTENT_LENGTH, len.to_string());
                builder = apply_folder_security_headers(builder);
                let body = if is_head {
                    empty_body()
                } else {
                    full_body(html)
                };
                builder.body(body).expect("static response build")
            }
            OpenedTarget::RegularFile {
                file,
                file_name,
                file_len,
            } => {
                let content_type = detect_mime_type(&file_name);
                let attachment_needed =
                    is_active_web_extension(&file_name) || is_active_web_mime(content_type);

                let byte_range = match range_header.as_deref() {
                    None => ResolvedRange::Full { len: file_len },
                    Some(raw_range) => match parse_single_byte_range(raw_range, file_len) {
                        Ok(r) => ResolvedRange::Partial {
                            start: r.start,
                            end: r.end,
                            total: file_len,
                        },
                        Err(_) => {
                            let mut builder = Response::builder()
                                .status(StatusCode::RANGE_NOT_SATISFIABLE)
                                .header(header::CONTENT_RANGE, format!("bytes */{file_len}"))
                                .header(header::CONTENT_TYPE, "text/plain; charset=utf-8");
                            builder = apply_folder_security_headers(builder);
                            return builder
                                .body(full_body("range not satisfiable\n"))
                                .expect("416 response build");
                        }
                    },
                };

                let (status, start, length, content_range_hdr) = match byte_range {
                    ResolvedRange::Full { len } => (StatusCode::OK, 0u64, len, None),
                    ResolvedRange::Partial { start, end, total } => (
                        StatusCode::PARTIAL_CONTENT,
                        start,
                        end - start + 1,
                        Some(format!("bytes {start}-{end}/{total}")),
                    ),
                };

                let mut builder = Response::builder()
                    .status(status)
                    .header(header::CONTENT_TYPE, content_type)
                    .header(header::ACCEPT_RANGES, "bytes")
                    .header(header::CONTENT_LENGTH, length.to_string());
                if let Some(cr) = content_range_hdr {
                    builder = builder.header(header::CONTENT_RANGE, cr);
                }
                if attachment_needed {
                    let safe_name = sanitize_disposition_filename(&file_name);
                    builder = builder.header(
                        header::CONTENT_DISPOSITION,
                        format!("attachment; filename=\"{safe_name}\""),
                    );
                }
                builder = apply_folder_security_headers(builder);

                let body = if is_head || length == 0 {
                    empty_body()
                } else {
                    stream_bounded_file(file, start, length, cancel, share_permit)
                };

                builder.body(body).expect("file response build")
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PathRejectReason {
    BadRequest,
    Forbidden,
}

#[derive(Debug)]
enum FolderError {
    NotFound,
    Forbidden,
    Io(io::Error),
}

enum OpenedTarget {
    RegularFile {
        file: std::fs::File,
        file_name: String,
        file_len: u64,
    },
    Directory {
        display_path: String,
        entries: Vec<(String, bool)>,
    },
}

/// Inclusive byte range (`start..=end`) returned by [`parse_single_byte_range`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ByteRange {
    pub start: u64,
    pub end: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ResolvedRange {
    Full { len: u64 },
    Partial { start: u64, end: u64, total: u64 },
}

/// Strictly percent-decodes and validates a URL request path BEFORE touching the filesystem.
///
/// Pre-rejects:
/// - malformed percent escapes or `%00` / NUL (`\0`)
/// - `:` (Windows drive letters / NTFS alternate data streams)
/// - `\` (Windows path separators / traversal confusion)
/// - `..` and `.` path segments
/// - non-root trailing `/` segments and empty segments (`//`)
/// - any component starting with `.` (`noDotfiles`: `.git`, `.env`, etc.)
fn decode_and_validate_request_path(raw_uri_path: &str) -> std::result::Result<Vec<String>, PathRejectReason> {
    if !raw_uri_path.starts_with('/') {
        return Err(PathRejectReason::BadRequest);
    }

    let decoded = percent_decode_strict(raw_uri_path).ok_or(PathRejectReason::BadRequest)?;

    if decoded.contains('\0') || decoded.contains('\\') || decoded.contains(':') {
        return Err(PathRejectReason::BadRequest);
    }

    // Root directory request "/" -> empty segment list.
    if decoded == "/" {
        return Ok(Vec::new());
    }

    // Pre-reject trailing '/' on non-root paths before opening!
    if decoded.ends_with('/') {
        return Err(PathRejectReason::BadRequest);
    }

    let mut segments = Vec::new();
    for seg in decoded[1..].split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(PathRejectReason::BadRequest);
        }
        if is_dotfile_component(seg) {
            return Err(PathRejectReason::Forbidden);
        }
        segments.push(seg.to_owned());
    }
    Ok(segments)
}

fn percent_decode_strict(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hi = from_hex_digit(bytes[i + 1])?;
            let lo = from_hex_digit(bytes[i + 2])?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

#[inline]
fn from_hex_digit(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Returns `true` for ANY hidden dotfile/dotdir component (e.g. `.git`, `.env`, `.DS_Store`).
#[inline]
fn is_dotfile_component(seg: &str) -> bool {
    seg.starts_with('.')
}

/// Walks every path segment under `root` via `symlink_metadata` + `read_link_contents`,
/// rejecting dotfiles, symlink escapes outside `root`, symlinks targeting dotfiles,
/// symlink loops, and special filesystem objects (FIFOs, sockets, device nodes).
fn resolve_confined_segments(
    root: &Dir,
    initial_segments: &[String],
) -> std::result::Result<Vec<String>, FolderError> {
    let mut remaining: Vec<String> = initial_segments.to_vec();
    let mut resolved: Vec<String> = Vec::new();
    let mut hops: usize = 0;

    while !remaining.is_empty() {
        let seg = remaining.remove(0);
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            if resolved.is_empty() {
                return Err(FolderError::NotFound);
            }
            resolved.pop();
            continue;
        }
        if seg.contains('\0') || seg.contains('\\') || seg.contains(':') || is_dotfile_component(&seg)
        {
            return Err(FolderError::NotFound);
        }

        let candidate = join_relative(&resolved, &seg);
        let lmeta = root.symlink_metadata(&candidate).map_err(map_cap_err)?;

        if lmeta.file_type().is_symlink() {
            hops += 1;
            if hops > MAX_SYMLINK_HOPS {
                return Err(FolderError::NotFound);
            }
            let target_path = root.read_link_contents(&candidate).map_err(|_| FolderError::NotFound)?;
            let target_str = target_path.to_str().ok_or(FolderError::NotFound)?;

            if target_str.is_empty()
                || target_str.starts_with('/')
                || target_str.starts_with('\\')
                || target_str.contains('\0')
                || target_str.contains('\\')
                || target_str.contains(':')
            {
                return Err(FolderError::NotFound);
            }

            let mut expanded = Vec::new();
            for part in target_str.split('/') {
                if part.is_empty() || part == "." {
                    continue;
                }
                if part != ".." && is_dotfile_component(part) {
                    return Err(FolderError::NotFound);
                }
                expanded.push(part.to_owned());
            }
            expanded.extend(remaining);
            remaining = expanded;
            continue;
        }

        resolved.push(seg);
    }

    Ok(resolved)
}

fn join_relative(prefix: &[String], leaf: &str) -> PathBuf {
    let mut p = PathBuf::new();
    for seg in prefix {
        p.push(seg);
    }
    p.push(leaf);
    p
}

fn map_cap_err(err: io::Error) -> FolderError {
    match err.kind() {
        io::ErrorKind::NotFound => FolderError::NotFound,
        io::ErrorKind::PermissionDenied => FolderError::Forbidden,
        _ => FolderError::Io(err),
    }
}

/// Opens a validated confined file or directory under `root`.
///
/// For regular files on Unix, passes `O_NONBLOCK | O_NOFOLLOW` via
/// `cap_std::fs::OpenOptionsExt::custom_flags` and asserts
/// `metadata.file_type().is_file()` before returning — guaranteeing that a planted
/// FIFO never deadlocks and never gets read.
fn open_confined_target(
    root: &Dir,
    segments: &[String],
    allow_directory_listing: bool,
) -> std::result::Result<OpenedTarget, FolderError> {
    let resolved = resolve_confined_segments(root, segments)?;

    if resolved.is_empty() {
        if !allow_directory_listing {
            return Err(FolderError::NotFound);
        }
        let entries = list_safe_dir_entries(root, &[])?;
        return Ok(OpenedTarget::Directory {
            display_path: "/".to_owned(),
            entries,
        });
    }

    let mut rel_path = PathBuf::new();
    for seg in &resolved {
        rel_path.push(seg);
    }

    // Check symlink_metadata first to distinguish directories cleanly without opening a FIFO.
    let lmeta = root.symlink_metadata(&rel_path).map_err(map_cap_err)?;
    if lmeta.file_type().is_symlink() {
        // TOCTOU: replaced with symlink after resolution!
        return Err(FolderError::Forbidden);
    }
    if lmeta.is_dir() {
        if !allow_directory_listing {
            return Err(FolderError::NotFound);
        }
        let entries = list_safe_dir_entries(root, &resolved)?;
        let display_path = format!("/{}", resolved.join("/"));
        return Ok(OpenedTarget::Directory {
            display_path,
            entries,
        });
    }

    // Open with O_NONBLOCK | O_NOFOLLOW on Unix so planted FIFOs return immediately
    // without blocking for a writer and TOCTOU symlinks fail with ELOOP.
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use cap_std::fs::OpenOptionsExt;
        opts.custom_flags(unix_o_nonblock() | unix_o_nofollow());
    }

    let cap_file = root.open_with(&rel_path, &opts).map_err(|err| {
        match err.kind() {
            io::ErrorKind::NotFound => FolderError::NotFound,
            io::ErrorKind::PermissionDenied => FolderError::Forbidden,
            _ => {
                // On Unix, ELOOP / ENXIO / EOPNOTSUPP on special files or TOCTOU symlinks.
                FolderError::Forbidden
            }
        }
    })?;

    // CRITICAL: Assert `file_type().is_file()` on the opened FD before ANY read!
    // Rejects planted FIFOs, character/block devices, and Unix sockets cleanly.
    let meta = cap_file.metadata().map_err(FolderError::Io)?;
    if !meta.file_type().is_file() {
        return Err(FolderError::Forbidden);
    }

    let file_name = resolved
        .last()
        .cloned()
        .unwrap_or_else(|| "download".to_owned());

    Ok(OpenedTarget::RegularFile {
        file: cap_file.into_std(),
        file_name,
        file_len: meta.len(),
    })
}

fn list_safe_dir_entries(
    root: &Dir,
    dir_segments: &[String],
) -> std::result::Result<Vec<(String, bool)>, FolderError> {
    let iter = if dir_segments.is_empty() {
        root.entries().map_err(map_cap_err)?
    } else {
        let mut p = PathBuf::new();
        for seg in dir_segments {
            p.push(seg);
        }
        root.read_dir(&p).map_err(map_cap_err)?
    };

    let mut out = Vec::new();
    for item in iter {
        let Ok(entry) = item else {
            continue;
        };
        let os_name = entry.file_name();
        let Some(name) = os_name.to_str() else {
            continue;
        };
        if is_dotfile_component(name)
            || name.contains('\0')
            || name.contains('\\')
            || name.contains(':')
        {
            continue;
        }
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            let mut candidate = dir_segments.to_vec();
            candidate.push(name.to_owned());
            let Ok(resolved) = resolve_confined_segments(root, &candidate) else {
                continue;
            };
            let mut p = PathBuf::new();
            for seg in &resolved {
                p.push(seg);
            }
            let Ok(meta) = root.symlink_metadata(&p) else {
                continue;
            };
            if meta.file_type().is_file() || meta.is_dir() {
                out.push((name.to_owned(), meta.is_dir()));
            }
        } else if ft.is_file() || ft.is_dir() {
            out.push((name.to_owned(), ft.is_dir()));
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

/// Error returned when an HTTP `Range:` header is malformed, multi-range, or unsatisfiable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RangeParseError;

/// Parses a single HTTP `Range: bytes=...` header.
///
/// Rejects multi-range amplification (`bytes=0-1, 2-3`) and unsatisfiable ranges.
pub fn parse_single_byte_range(
    raw: &str,
    file_len: u64,
) -> std::result::Result<ByteRange, RangeParseError> {
    if file_len == 0 {
        return Err(RangeParseError);
    }
    let trimmed = raw.trim();
    let rest = trimmed
        .strip_prefix("bytes=")
        .or_else(|| trimmed.strip_prefix("BYTES="))
        .ok_or(RangeParseError)?;

    // Reject multi-range requests (amplification defense).
    if rest.contains(',') {
        return Err(RangeParseError);
    }

    let (start_str, end_str) = rest.split_once('-').ok_or(RangeParseError)?;
    let start_str = start_str.trim();
    let end_str = end_str.trim();

    if start_str.is_empty() {
        // Suffix range: bytes=-N (last N bytes)
        let suffix_len: u64 = end_str.parse().map_err(|_| RangeParseError)?;
        if suffix_len == 0 {
            return Err(RangeParseError);
        }
        let start = file_len.saturating_sub(suffix_len);
        Ok(ByteRange {
            start,
            end: file_len - 1,
        })
    } else if end_str.is_empty() {
        // Open-ended range: bytes=START-
        let start: u64 = start_str.parse().map_err(|_| RangeParseError)?;
        if start >= file_len {
            return Err(RangeParseError);
        }
        Ok(ByteRange {
            start,
            end: file_len - 1,
        })
    } else {
        // Explicit range: bytes=START-END
        let start: u64 = start_str.parse().map_err(|_| RangeParseError)?;
        let end_req: u64 = end_str.parse().map_err(|_| RangeParseError)?;
        if start > end_req || start >= file_len {
            return Err(RangeParseError);
        }
        let end = end_req.min(file_len - 1);
        Ok(ByteRange { start, end })
    }
}

/// Streams exactly `length` bytes starting at `offset` in bounded `64 KiB` chunks,
/// holding `share_permit` inside the stream state for the entire streaming body lifetime.
fn stream_bounded_file(
    mut file: std::fs::File,
    offset: u64,
    length: u64,
    cancel: CancellationToken,
    share_permit: Option<OwnedSemaphorePermit>,
) -> HostdBody {
    let seek_res = if offset > 0 {
        file.seek(SeekFrom::Start(offset))
    } else {
        Ok(0)
    };

    if let Err(err) = seek_res {
        drop(share_permit);
        return stream::once(async move { Err(HostdError::Io(err)) })
            .pipe_to_box_body();
    }

    let state = (Some(file), length, cancel, share_permit);
    let body_stream = stream::unfold(
        state,
        |(file_opt, remaining, cancel, share_permit)| async move {
            if remaining == 0 || cancel.is_cancelled() {
                drop(share_permit);
                return None;
            }
            let Some(mut file) = file_opt else {
                drop(share_permit);
                return None;
            };
            let to_read = remaining.min(STREAM_CHUNK_BYTES as u64) as usize;
            let read_res = tokio::task::spawn_blocking(move || {
                let mut buf = vec![0u8; to_read];
                let n = file.read(&mut buf)?;
                buf.truncate(n);
                Ok::<(std::fs::File, Vec<u8>), io::Error>((file, buf))
            })
            .await;

            match read_res {
                Ok(Ok((file, buf))) => {
                    if buf.is_empty() {
                        drop(share_permit);
                        None
                    } else {
                        let next_rem = remaining.saturating_sub(buf.len() as u64);
                        Some((
                            Ok(Frame::data(Bytes::from(buf))),
                            (Some(file), next_rem, cancel, share_permit),
                        ))
                    }
                }
                Ok(Err(err)) => Some((Err(HostdError::Io(err)), (None, 0, cancel, share_permit))),
                Err(err) => Some((
                    Err(HostdError::Io(io::Error::other(err))),
                    (None, 0, cancel, share_permit),
                )),
            }
        },
    );

    BodyExt::boxed(StreamBody::new(body_stream))
}

trait StreamToBodyExt: Sized {
    fn pipe_to_box_body(self) -> HostdBody;
}

impl<S> StreamToBodyExt for S
where
    S: futures_util::Stream<Item = std::result::Result<Frame<Bytes>, HostdError>>
        + Send
        + Sync
        + 'static,
{
    fn pipe_to_box_body(self) -> HostdBody {
        BodyExt::boxed(StreamBody::new(self))
    }
}

fn apply_folder_security_headers(builder: http::response::Builder) -> http::response::Builder {
    builder
        .header(header::CONTENT_SECURITY_POLICY, FOLDER_SANDBOX_CSP)
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header(header::X_FRAME_OPTIONS, "DENY")
        .header("origin-agent-cluster", "?1")
}

fn plain_response(status: StatusCode, msg: &'static str) -> Response<HostdBody> {
    let builder = apply_folder_security_headers(
        Response::builder()
            .status(status)
            .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
            .header(header::CONTENT_LENGTH, msg.len().to_string()),
    );
    builder
        .body(full_body(msg))
        .expect("plain error response build")
}

/// Returns `true` for active web document/script file extensions requiring
/// mandatory `Content-Disposition: attachment`.
pub fn is_active_web_extension(file_name: &str) -> bool {
    let ext = Path::new(file_name)
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase());
    matches!(
        ext.as_deref(),
        Some("html" | "htm" | "xhtml" | "svg" | "xml" | "js" | "mjs")
    )
}

/// Returns `true` for active web MIME types requiring `Content-Disposition: attachment`.
pub fn is_active_web_mime(content_type: &str) -> bool {
    let mime = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    matches!(
        mime.as_str(),
        "text/html"
            | "application/xhtml+xml"
            | "image/svg+xml"
            | "text/xml"
            | "application/xml"
            | "text/javascript"
            | "application/javascript"
            | "application/ecmascript"
            | "application/x-javascript"
    )
}

fn detect_mime_type(file_name: &str) -> &'static str {
    let ext = Path::new(file_name)
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase());
    match ext.as_deref() {
        Some("html" | "htm") => "text/html; charset=utf-8",
        Some("xhtml") => "application/xhtml+xml",
        Some("svg") => "image/svg+xml",
        Some("xml") => "application/xml",
        Some("js" | "mjs") => "text/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("json") => "application/json",
        Some("txt" | "log") => "text/plain; charset=utf-8",
        Some("md") => "text/markdown; charset=utf-8",
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("gif") => "image/gif",
        Some("webp") => "image/webp",
        Some("ico") => "image/x-icon",
        Some("pdf") => "application/pdf",
        Some("mp4") => "video/mp4",
        Some("webm") => "video/webm",
        Some("mp3") => "audio/mpeg",
        Some("wasm") => "application/wasm",
        Some("zip") => "application/zip",
        Some("gz") => "application/gzip",
        _ => "application/octet-stream",
    }
}

fn sanitize_disposition_filename(name: &str) -> String {
    name.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ' ') {
                c
            } else {
                '_'
            }
        })
        .collect()
}

fn render_directory_listing(display_path: &str, entries: &[(String, bool)]) -> String {
    let mut html = String::from(
        "<!doctype html><html><head><meta charset=\"utf-8\"><title>Index</title></head><body><h1>Index of ",
    );
    push_html_escaped(&mut html, display_path);
    html.push_str("</h1><ul>");
    let prefix = if display_path == "/" {
        String::new()
    } else {
        display_path.to_owned()
    };
    for (name, is_dir) in entries {
        html.push_str("<li><a href=\"");
        push_html_escaped(&mut html, &format!("{prefix}/{name}"));
        html.push_str("\">");
        push_html_escaped(&mut html, name);
        if *is_dir {
            html.push('/');
        }
        html.push_str("</a></li>");
    }
    html.push_str("</ul></body></html>");
    html
}

fn push_html_escaped(out: &mut String, s: &str) {
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_validation_blocks_traversal_colons_backslashes_nul_trailing_slash_and_dotfiles() {
        assert_eq!(decode_and_validate_request_path("/").unwrap(), Vec::<String>::new());
        assert_eq!(
            decode_and_validate_request_path("/docs/readme.txt").unwrap(),
            vec!["docs".to_owned(), "readme.txt".to_owned()]
        );

        let must_reject = [
            "/..%2fetc/passwd",
            "/../secret",
            "/a/../b",
            "/a/./b",
            "/file:stream",
            "/file%3astream",
            "/a\\b",
            "/a%5cb",
            "/file%00.txt",
            "/hello.txt/",
            "/docs/",
            "/.git/config",
            "/.env",
            "/sub/.secret",
            "//double",
        ];
        for path in must_reject {
            assert!(
                decode_and_validate_request_path(path).is_err(),
                "path {path:?} must be rejected"
            );
        }
    }

    #[test]
    fn single_range_parser_rejects_multi_range_amplification() {
        assert_eq!(
            parse_single_byte_range("bytes=0-3", 10),
            Ok(ByteRange { start: 0, end: 3 })
        );
        assert_eq!(
            parse_single_byte_range("bytes=5-", 10),
            Ok(ByteRange { start: 5, end: 9 })
        );
        assert_eq!(
            parse_single_byte_range("bytes=-4", 10),
            Ok(ByteRange { start: 6, end: 9 })
        );
        assert_eq!(
            parse_single_byte_range("bytes=0-999", 10),
            Ok(ByteRange { start: 0, end: 9 })
        );
        // Multi-range amplification must fail -> 416!
        assert!(parse_single_byte_range("bytes=0-1, 2-3", 10).is_err());
        assert!(parse_single_byte_range("bytes=0-0,0-0,0-0", 10).is_err());
        assert!(parse_single_byte_range("bytes=10-12", 10).is_err());
        assert!(parse_single_byte_range("bytes=5-2", 10).is_err());
        assert!(parse_single_byte_range("bytes=-0", 10).is_err());
    }
}
